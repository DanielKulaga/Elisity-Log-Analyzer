"""Core domain model: normalized events, findings and incidents.

Design notes
------------
* ``LogEvent`` is the *only* thing detectors see. Parsers are responsible for
  mapping source-specific formats into it, which keeps detectors format-agnostic
  (a brute-force rule works the same for SSH, HTTP or a future VPN log).
* Timestamps are always timezone-aware UTC. Comparing naive and aware datetimes
  raises at runtime in Python, so enforcing this at the boundary prevents a
  whole class of correlation bugs.
* ``Finding`` is mutable because detectors aggregate many events into one
  finding (one alert per burst, not one alert per line - alert fatigue is a
  real operational cost).
"""

from __future__ import annotations

import enum
import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

# Event fields that live on the dataclass itself; everything else is looked up
# in ``LogEvent.attributes``. Used by rule matchers to resolve field names.
TOP_LEVEL_EVENT_FIELDS = frozenset(
    {
        "timestamp",
        "source_type",
        "source_file",
        "line_number",
        "action",
        "outcome",
        "src_ip",
        "user",
    }
)


#: Placeholder entity value for events lacking a grouping field (e.g. sudo has no IP).
#: Never used to correlate: two findings sharing "unknown" are *not* related.
UNKNOWN_ENTITY = "unknown"


class Severity(enum.IntEnum):
    """Ordered severity scale (comparable, so ``max()`` and thresholds just work)."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[str(value).strip().upper()]
        except KeyError:
            allowed = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"invalid severity {value!r} (allowed: {allowed})") from None

    def bump(self, levels: int = 1) -> Severity:
        return Severity(max(Severity.INFO, min(self + levels, Severity.CRITICAL)))

    def __str__(self) -> str:
        return self.name.lower()


class Confidence(enum.IntEnum):
    """How likely a finding is a true positive (independent of its impact)."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @classmethod
    def parse(cls, value: str) -> Confidence:
        try:
            return cls[str(value).strip().upper()]
        except KeyError:
            allowed = ", ".join(c.name.lower() for c in cls)
            raise ValueError(f"invalid confidence {value!r} (allowed: {allowed})") from None

    def bump(self, levels: int = 1) -> Confidence:
        return Confidence(max(Confidence.LOW, min(self + levels, Confidence.HIGH)))

    def __str__(self) -> str:
        return self.name.lower()


class Outcome(enum.StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class LogEvent:
    """A single normalized log record."""

    timestamp: datetime
    source_type: str
    source_file: str
    line_number: int
    raw: str
    action: str
    outcome: Outcome = Outcome.UNKNOWN
    src_ip: str | None = None
    user: str | None = None
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError("LogEvent.timestamp must be timezone-aware")

    def get(self, name: str) -> Any:
        """Resolve a field by name for rule evaluation (top-level first, then attributes)."""
        if name in TOP_LEVEL_EVENT_FIELDS:
            value = getattr(self, name)
            return value.value if isinstance(value, Outcome) else value
        return self.attributes.get(name)

    def summary(self) -> EventSummary:
        """Slim copy holding only what findings need (see :class:`EventSummary`)."""
        return EventSummary(
            timestamp=self.timestamp,
            source_type=self.source_type,
            source_file=self.source_file,
            line_number=self.line_number,
            raw=self.raw,
            src_ip=self.src_ip,
            user=self.user,
        )


class EvidenceSource(Protocol):
    """What :meth:`Finding.add_event` reads from an event: a full ``LogEvent`` or a summary."""

    @property
    def timestamp(self) -> datetime: ...
    @property
    def source_type(self) -> str: ...
    @property
    def source_file(self) -> str: ...
    @property
    def line_number(self) -> int: ...
    @property
    def raw(self) -> str: ...
    @property
    def src_ip(self) -> str | None: ...
    @property
    def user(self) -> str | None: ...


@dataclass(frozen=True, slots=True)
class EventSummary:
    """The part of a ``LogEvent`` a finding keeps, without the parsed ``attributes``.

    Detectors hold events in sliding windows until a threshold is reached, so window
    memory is ``event rate x window length x bytes per event``. A parsed web event is
    ~950 bytes, mostly the ``attributes`` dict; this summary shares the same strings
    and drops the dict, which cuts window memory several-fold with identical output.
    """

    timestamp: datetime
    source_type: str
    source_file: str
    line_number: int
    raw: str
    src_ip: str | None = None
    user: str | None = None


@dataclass(frozen=True, slots=True)
class MitreRef:
    tactic: str
    technique: str
    name: str = ""


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """Pointer back to the exact source line, so analysts can verify every claim."""

    source_file: str
    line_number: int
    timestamp: datetime
    excerpt: str


@dataclass(frozen=True, slots=True)
class RuleMetadata:
    """Descriptive part of a rule, copied onto every finding it produces."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    category: str
    tags: tuple[str, ...] = ()
    mitre: MitreRef | None = None
    recommendation: str = ""


@dataclass(slots=True)
class Finding:
    """An aggregated detection: one rule, one entity, one burst of activity."""

    rule: RuleMetadata
    entities: dict[str, str]
    first_seen: datetime
    last_seen: datetime
    max_evidence: int = 10
    event_count: int = 0
    evidence: list[EvidenceRef] = field(default_factory=list)
    source_types: set[str] = field(default_factory=set)
    related: dict[str, set[str]] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)
    severity_override: Severity | None = None

    @classmethod
    def from_events(
        cls,
        rule: RuleMetadata,
        entities: Mapping[str, str],
        events: Iterable[EvidenceSource],
        max_evidence: int,
    ) -> Finding:
        events = list(events)
        if not events:
            raise ValueError("a finding requires at least one event")
        finding = cls(
            rule=rule,
            entities=dict(entities),
            first_seen=events[0].timestamp,
            last_seen=events[0].timestamp,
            max_evidence=max_evidence,
        )
        for event in events:
            finding.add_event(event)
        return finding

    # -- aggregation -----------------------------------------------------
    def add_event(self, event: EvidenceSource) -> None:
        self.event_count += 1
        self.first_seen = min(self.first_seen, event.timestamp)
        self.last_seen = max(self.last_seen, event.timestamp)
        self.source_types.add(event.source_type)
        if event.src_ip:
            self.related.setdefault("src_ip", set()).add(event.src_ip)
        if event.user:
            self.related.setdefault("user", set()).add(event.user)
        # Evidence policy: keep the first N-1 events (how it started) and always the
        # most recent one (how it ended - e.g. the *successful* login after failures).
        ref = EvidenceRef(
            source_file=event.source_file,
            line_number=event.line_number,
            timestamp=event.timestamp,
            excerpt=event.raw,
        )
        if len(self.evidence) < self.max_evidence:
            self.evidence.append(ref)
        elif self.max_evidence > 0:
            self.evidence[-1] = ref

    # -- derived properties ----------------------------------------------
    @property
    def severity(self) -> Severity:
        return self.severity_override if self.severity_override is not None else self.rule.severity

    @property
    def confidence(self) -> Confidence:
        return self.rule.confidence

    @property
    def tags(self) -> tuple[str, ...]:
        return self.rule.tags

    @property
    def finding_id(self) -> str:
        """Deterministic ID: identical input always yields identical IDs (diffable reports)."""
        entity_key = ",".join(f"{k}={v}" for k, v in sorted(self.entities.items()))
        digest = hashlib.sha256(
            f"{self.rule.rule_id}|{entity_key}|{self.first_seen.isoformat()}".encode()
        ).hexdigest()
        return f"F-{digest[:10]}"

    def entity_values(self, field_name: str) -> set[str]:
        """Known values of ``field_name`` for correlation (placeholder excluded)."""
        values = set(self.related.get(field_name, set()))
        if field_name in self.entities:
            values.add(self.entities[field_name])
        values.discard(UNKNOWN_ENTITY)
        return values


@dataclass(slots=True)
class Incident:
    """A group of correlated findings that most likely describe one attack."""

    findings: list[Finding]
    severity: Severity
    confidence: Confidence
    title: str
    escalations: list[str] = field(default_factory=list)

    @property
    def first_seen(self) -> datetime:
        return min(f.first_seen for f in self.findings)

    @property
    def last_seen(self) -> datetime:
        return max(f.last_seen for f in self.findings)

    @property
    def source_types(self) -> set[str]:
        return set().union(*(f.source_types for f in self.findings))

    @property
    def tags(self) -> set[str]:
        return set().union(*(set(f.tags) for f in self.findings))

    @property
    def entities(self) -> dict[str, set[str]]:
        merged: dict[str, set[str]] = {}
        for finding in self.findings:
            for key, value in finding.entities.items():
                merged.setdefault(key, set()).add(value)
            for key, values in finding.related.items():
                merged.setdefault(key, set()).update(values)
        return merged

    @property
    def incident_id(self) -> str:
        joined = "|".join(sorted(f.finding_id for f in self.findings))
        return f"INC-{hashlib.sha256(joined.encode()).hexdigest()[:10]}"

    @property
    def timeline(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (f.first_seen, -f.severity, f.rule.rule_id))
