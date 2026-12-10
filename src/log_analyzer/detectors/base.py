"""Detector abstractions shared by all rule types.

Detectors are **streaming state machines**: ``process()`` is called once per
event in timestamp order and ``finalize()`` once at end-of-input. They never
see the whole dataset, so memory is bounded by *active state*, not input size.
State is held in :class:`BoundedStateStore`, an LRU map with a hard cap, so a
spoofed-source flood (millions of distinct IPs) degrades detection gracefully
instead of exhausting memory. Evictions are counted and reported.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, ClassVar, Generic, TypeVar

from log_analyzer.detectors.matching import MatcherError, Selector
from log_analyzer.models import EvidenceSource, Finding, LogEvent, RuleMetadata

S = TypeVar("S")
GroupKey = tuple[str, ...]


class DetectorConfigError(MatcherError):
    """Invalid ``params`` block for a detector."""


@dataclass(frozen=True, slots=True)
class DetectorSettings:
    max_evidence: int = 10
    max_tracked_keys: int = 100_000
    max_field_length: int = 4096


class BoundedStateStore(Generic[S]):
    """``key -> state`` map bounded both by *time* (TTL) and by *capacity* (LRU).

    * **TTL expiry (normal operation).** Events arrive in timestamp order, so the
      least-recently-touched key is also the stalest. Each ``get`` pops keys from
      the LRU front whose last event is older than ``now - ttl``: amortized O(1),
      and memory tracks *active* entities in the window, not every entity ever
      seen. (Found by the perf suite: without this, one-off source IPs piled up
      until the capacity cap and memory grew linearly with input.)
    * **Capacity eviction (overload).** If more than ``max_keys`` entities are
      active inside one window (spoofed-source flood), the LRU key is dropped and
      counted in ``evictions`` so the report can flag degraded detection.
    """

    def __init__(
        self, max_keys: int, factory: Callable[[], S], ttl: timedelta | None = None
    ) -> None:
        if max_keys < 1:
            raise ValueError("max_keys must be >= 1")
        self._max_keys = max_keys
        self._factory = factory
        self._ttl = ttl
        self._data: OrderedDict[GroupKey, tuple[datetime | None, S]] = OrderedDict()
        self.evictions = 0
        self.expired = 0

    def get(self, key: GroupKey, now: datetime | None = None) -> S:
        if now is not None and self._ttl is not None:
            self._expire(now - self._ttl)
        entry = self._data.get(key)
        if entry is not None:
            self._data[key] = (now if now is not None else entry[0], entry[1])
            self._data.move_to_end(key)
            return entry[1]
        state = self._factory()
        self._data[key] = (now, state)
        if len(self._data) > self._max_keys:
            self._data.popitem(last=False)
            self.evictions += 1
        return state

    def _expire(self, cutoff: datetime) -> None:
        while self._data:
            touched, _ = next(iter(self._data.values()))
            if touched is None or touched >= cutoff:
                return
            self._data.popitem(last=False)
            self.expired += 1

    def __len__(self) -> int:
        return len(self._data)


class ParamReader:
    """Typed accessor for a rule's ``params`` that rejects unknown keys (typo safety)."""

    def __init__(self, params: Mapping[str, Any] | None) -> None:
        if params is not None and not isinstance(params, Mapping):
            raise DetectorConfigError("params must be a mapping")
        self._params: dict[str, Any] = dict(params or {})
        self._used: set[str] = set()

    def raw(self, name: str, default: Any = None) -> Any:
        self._used.add(name)
        return self._params.get(name, default)

    def has(self, name: str) -> bool:
        return name in self._params

    def integer(self, name: str, *, default: int | None = None, minimum: int = 1) -> int:
        value = self.raw(name, default)
        if value is None:
            raise DetectorConfigError(f"'{name}' is required")
        if isinstance(value, bool) or not isinstance(value, int):
            raise DetectorConfigError(f"'{name}' must be an integer, got {value!r}")
        if value < minimum:
            raise DetectorConfigError(f"'{name}' must be >= {minimum}, got {value}")
        return value

    def string_list(
        self, name: str, *, default: Sequence[str] | None = None, allow_empty: bool = False
    ) -> list[str]:
        value = self.raw(name, default)
        if value is None:
            raise DetectorConfigError(f"'{name}' is required")
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
            raise DetectorConfigError(f"'{name}' must be a list of non-empty strings")
        if not value and not allow_empty:
            # An empty group_by would silently merge every event into one bucket.
            raise DetectorConfigError(f"'{name}' must be a list of non-empty strings (not empty)")
        return list(value)

    def optional_string(self, name: str) -> str | None:
        value = self.raw(name)
        if value is not None and not (isinstance(value, str) and value):
            raise DetectorConfigError(f"'{name}' must be a non-empty string")
        return value

    def finish(self) -> None:
        unknown = sorted(set(self._params) - self._used)
        if unknown:
            raise DetectorConfigError(f"unknown parameter(s): {', '.join(unknown)}")


class Detector(ABC):
    """Base class: one instance per configured rule."""

    type_name: ClassVar[str]

    def __init__(
        self, rule: RuleMetadata, params: Mapping[str, Any] | None, settings: DetectorSettings
    ) -> None:
        self.rule = rule
        self.settings = settings
        self._findings: list[Finding] = []
        self.events_skipped_missing_key = 0
        reader = ParamReader(params)
        self.selector = Selector.compile(reader.raw("match"), reader.raw("exclude"))
        self._configure(reader)
        reader.finish()

    # -- template methods ------------------------------------------------------
    @abstractmethod
    def _configure(self, params: ParamReader) -> None:
        """Read and validate type-specific parameters."""

    @abstractmethod
    def process(self, event: LogEvent) -> None:
        """Consume one event (timestamp-ordered stream)."""

    def finalize(self) -> list[Finding]:
        """Return all findings; called once after the last event."""
        return list(self._findings)

    @property
    def state_evictions(self) -> int:
        return 0

    # -- helpers -----------------------------------------------------------------
    def _group_key(self, event: LogEvent, fields: Sequence[str]) -> GroupKey | None:
        values: list[str] = []
        for name in fields:
            value = event.get(name)
            if value is None or value == "":
                self.events_skipped_missing_key += 1
                return None
            values.append(str(value))
        return tuple(values)

    def _new_finding(
        self, fields: Sequence[str], key: GroupKey, events: Sequence[EvidenceSource]
    ) -> Finding:
        finding = Finding.from_events(
            self.rule, dict(zip(fields, key, strict=True)), events, self.settings.max_evidence
        )
        self._findings.append(finding)
        return finding
