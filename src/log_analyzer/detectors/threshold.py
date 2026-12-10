"""Sliding-window threshold detector.

Covers a whole family of behaviours with one well-tested primitive:

=====================  ==================================================
Behaviour              Configuration
=====================  ==================================================
Brute force            count failures per ``src_ip``
Password spraying /    count **distinct** ``user`` per ``src_ip``
user enumeration
Forced browsing /      count **distinct** ``path`` with 4xx per ``src_ip``
reconnaissance
Request flooding       count requests per ``[src_ip, path]``
=====================  ==================================================

Semantics: an alert fires when the metric within ``window_seconds`` reaches
``threshold``. Subsequent matching events from the same key that arrive within
``window_seconds`` of the burst's last event are folded into the *same* finding
(one alert per burst, with an accurate event count) instead of re-alerting.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, ClassVar

from log_analyzer.detectors.base import BoundedStateStore, Detector, ParamReader
from log_analyzer.models import EventSummary, Finding, LogEvent

MAX_DISTINCT_VALUES_REPORTED = 25


@dataclass(slots=True)
class _WindowState:
    # (slim event, its distinct-field value): the window never holds parsed attributes.
    events: deque[tuple[EventSummary, str | None]] = field(default_factory=deque)
    distinct: Counter[str] = field(default_factory=Counter)
    active: Finding | None = None


class ThresholdDetector(Detector):
    type_name: ClassVar[str] = "threshold"

    def _configure(self, params: ParamReader) -> None:
        self.group_by = params.string_list("group_by", default=["src_ip"])
        self.window = timedelta(seconds=params.integer("window_seconds"))
        self.threshold = params.integer("threshold")
        self.distinct_field = params.optional_string("distinct_field")
        self._store: BoundedStateStore[_WindowState] = BoundedStateStore(
            self.settings.max_tracked_keys, _WindowState, ttl=self.window
        )

    @property
    def state_evictions(self) -> int:
        return self._store.evictions

    def process(self, event: LogEvent) -> None:
        if not self.selector.selects(event):
            return
        distinct_value: str | None = None
        if self.distinct_field is not None:
            raw_value: Any = event.get(self.distinct_field)
            if raw_value is None:
                return
            distinct_value = str(raw_value)
        key = self._group_key(event, self.group_by)
        if key is None:
            return

        state = self._store.get(key, event.timestamp)
        self._slide_window(state, event)
        state.events.append((event.summary(), distinct_value))
        if distinct_value is not None:
            state.distinct[distinct_value] += 1
        metric = len(state.distinct) if self.distinct_field else len(state.events)

        active = state.active
        if active is not None and event.timestamp - active.last_seen <= self.window:
            active.add_event(event)
            self._record_metric(active, metric, distinct_value)
            return

        state.active = None
        if metric >= self.threshold:
            finding = self._new_finding(
                self.group_by, key, [summary for summary, _ in state.events]
            )
            finding.details.update(
                window_seconds=int(self.window.total_seconds()),
                threshold=self.threshold,
                metric="distinct " + self.distinct_field if self.distinct_field else "events",
            )
            for _, windowed_value in state.events:
                self._record_metric(finding, metric, windowed_value)
            state.active = finding

    def _slide_window(self, state: _WindowState, event: LogEvent) -> None:
        cutoff = event.timestamp - self.window
        while state.events and state.events[0][0].timestamp < cutoff:
            _, value = state.events.popleft()
            if value is not None:
                state.distinct[value] -= 1
                if state.distinct[value] <= 0:
                    del state.distinct[value]

    @staticmethod
    def _record_metric(finding: Finding, metric: int, distinct_value: str | None) -> None:
        finding.details["peak_metric"] = max(int(finding.details.get("peak_metric", 0)), metric)
        if distinct_value is not None:
            values: set[str] = finding.details.setdefault("_distinct", set())
            if len(values) < MAX_DISTINCT_VALUES_REPORTED:
                values.add(distinct_value)

    def finalize(self) -> list[Finding]:
        for finding in self._findings:
            values = finding.details.pop("_distinct", None)
            if values is not None:
                finding.details["distinct_values"] = sorted(values)
        return super().finalize()
