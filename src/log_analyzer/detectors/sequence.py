"""Failure-then-success sequence detector (likely account compromise).

``N`` failures followed by a success from the same key within a window is the
single highest-signal pattern in authentication logs: a brute-force *alert* is
noise, a brute-force *that worked* is an incident.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import timedelta
from typing import ClassVar

from log_analyzer.detectors.base import (
    BoundedStateStore,
    Detector,
    DetectorConfigError,
    ParamReader,
)
from log_analyzer.detectors.matching import Matcher
from log_analyzer.models import EventSummary, LogEvent


@dataclass(slots=True)
class _SequenceState:
    failures: deque[EventSummary] = field(default_factory=deque)


class SequenceDetector(Detector):
    type_name: ClassVar[str] = "sequence"

    def _configure(self, params: ParamReader) -> None:
        self.group_by = params.string_list("group_by", default=["src_ip"])
        self.window = timedelta(seconds=params.integer("window_seconds"))
        self.min_failures = params.integer("min_failures")
        self.failure = Matcher.compile(params.raw("failure"))
        self.success = Matcher.compile(params.raw("success"))
        if not self.failure.conditions or not self.success.conditions:
            raise DetectorConfigError("'failure' and 'success' match blocks are both required")
        self._store: BoundedStateStore[_SequenceState] = BoundedStateStore(
            self.settings.max_tracked_keys, _SequenceState, ttl=self.window
        )

    @property
    def state_evictions(self) -> int:
        return self._store.evictions

    def process(self, event: LogEvent) -> None:
        # The common ``match`` block acts as a pre-filter; ``exclude`` allow-lists.
        if not self.selector.selects(event):
            return
        is_failure = self.failure.matches(event)
        is_success = not is_failure and self.success.matches(event)
        if not (is_failure or is_success):
            return
        key = self._group_key(event, self.group_by)
        if key is None:
            return

        state = self._store.get(key, event.timestamp)
        cutoff = event.timestamp - self.window
        while state.failures and state.failures[0].timestamp < cutoff:
            state.failures.popleft()

        if is_failure:
            state.failures.append(event.summary())
            # Bound per-key memory: we only ever need the most recent failures.
            while len(state.failures) > max(self.min_failures * 10, 100):
                state.failures.popleft()
            return

        if len(state.failures) >= self.min_failures:
            finding = self._new_finding(self.group_by, key, [*state.failures, event])
            finding.details.update(
                failures_before_success=len(state.failures),
                window_seconds=int(self.window.total_seconds()),
                success_line=event.line_number,
            )
        state.failures.clear()
