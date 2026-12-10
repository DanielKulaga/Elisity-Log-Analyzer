"""Single-event signature detector (optionally with regex patterns).

Used for SQL injection, path traversal, sensitive-file probes, dangerous sudo
commands, or plain "this event is interesting" rules (``patterns`` omitted).

Matches from the same group key within ``aggregation_window_seconds`` are
folded into one finding listing every pattern that fired.

Security note: patterns run against attacker-controlled text. Input is capped
at ``max_field_length`` and the shipped patterns avoid nested quantifiers, so
catastrophic backtracking (ReDoS) is not reachable with default rules; a
regression test enforces a time budget on pathological inputs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, ClassVar

from log_analyzer.detectors.base import (
    BoundedStateStore,
    Detector,
    DetectorConfigError,
    ParamReader,
)
from log_analyzer.models import UNKNOWN_ENTITY, Finding, LogEvent

MAX_OBSERVED_VALUES = 20


@dataclass(frozen=True, slots=True)
class NamedPattern:
    name: str
    regex: re.Pattern[str]


@dataclass(slots=True)
class _AggState:
    active: Finding | None = None


def _compile_patterns(raw: Any) -> list[NamedPattern]:
    if not isinstance(raw, list) or not raw:
        raise DetectorConfigError("'patterns' must be a non-empty list")
    compiled: list[NamedPattern] = []
    for index, item in enumerate(raw):
        if isinstance(item, str):
            name, pattern = item, item
        elif isinstance(item, dict) and set(item) == {"name", "regex"}:
            name, pattern = str(item["name"]), item["regex"]
        else:
            raise DetectorConfigError(
                f"patterns[{index}] must be a string or a mapping with exactly 'name' and 'regex'"
            )
        if not isinstance(pattern, str):
            raise DetectorConfigError(f"patterns[{index}].regex must be a string")
        try:
            compiled.append(NamedPattern(name, re.compile(pattern, re.IGNORECASE)))
        except re.error as exc:
            raise DetectorConfigError(
                f"patterns[{index}] invalid regex {pattern!r}: {exc}"
            ) from None
    return compiled


class SignatureDetector(Detector):
    type_name: ClassVar[str] = "signature"

    def _configure(self, params: ParamReader) -> None:
        self.field = params.optional_string("field")
        self.patterns = _compile_patterns(params.raw("patterns")) if params.has("patterns") else []
        if self.patterns and self.field is None:
            raise DetectorConfigError("'field' is required when 'patterns' are given")
        if self.field is not None and not self.patterns:
            raise DetectorConfigError("'patterns' are required when 'field' is given")
        self.group_by = params.string_list("group_by", default=["src_ip"])
        self.window = timedelta(seconds=params.integer("aggregation_window_seconds", default=300))
        self.report_fields = params.string_list("report_fields", default=[], allow_empty=True)
        self._store: BoundedStateStore[_AggState] = BoundedStateStore(
            self.settings.max_tracked_keys, _AggState, ttl=self.window
        )

    @property
    def state_evictions(self) -> int:
        return self._store.evictions

    def process(self, event: LogEvent) -> None:
        if not self.selector.selects(event):
            return
        matched = self._matched_patterns(event)
        if matched is None:
            return
        # A single-event detection must never be dropped because e.g. sudo lines
        # carry no source IP; fall back to an explicit "unknown" bucket instead.
        key = tuple(
            str(v) if (v := event.get(name)) not in (None, "") else UNKNOWN_ENTITY
            for name in self.group_by
        )
        state = self._store.get(key, event.timestamp)
        active = state.active
        if active is not None and event.timestamp - active.last_seen <= self.window:
            active.add_event(event)
        else:
            active = self._new_finding(self.group_by, key, [event])
            state.active = active
        self._annotate(active, event, matched)

    def _matched_patterns(self, event: LogEvent) -> list[str] | None:
        if not self.patterns:
            return []
        assert self.field is not None  # guaranteed by _configure
        value = event.get(self.field)
        if not isinstance(value, str):
            return None
        value = value[: self.settings.max_field_length]
        hits = [p.name for p in self.patterns if p.regex.search(value)]
        return hits or None

    def _annotate(self, finding: Finding, event: LogEvent, matched: list[str]) -> None:
        if matched:
            names: list[str] = finding.details.setdefault("matched_patterns", [])
            names.extend(name for name in matched if name not in names)
        for name in self.report_fields:
            value = event.get(name)
            if value is None:
                continue
            observed: dict[str, list[Any]] = finding.details.setdefault("observed", {})
            values = observed.setdefault(name, [])
            if value not in values and len(values) < MAX_OBSERVED_VALUES:
                values.append(value)
