"""Cross-source correlation: findings -> incidents.

Algorithm (O(n log n) in the number of *findings*, which is small relative to events):

1. For each configured entity field (default ``src_ip``) bucket findings by value.
2. Within a bucket, sort by ``first_seen`` and link neighbours whose activity
   spans are within ``window_seconds`` of each other (union-find).
3. Connected components with >= ``min_findings`` members become incidents;
   the rest remain standalone findings.
4. Escalation rules raise severity/confidence when the *combination* tells a
   worse story than any single finding (brute force + success = takeover;
   same source in web *and* SSH logs = deliberate multi-vector attack).

Why not correlate on raw events? Findings are already de-noised and carry
semantics (tags, MITRE tactic). Correlating events would re-implement detection
and scale with input size rather than with signal.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from log_analyzer.config import CorrelationConfig, EscalationRule
from log_analyzer.models import Confidence, Finding, Incident

# MITRE ATT&CK enterprise tactic order, used to render a kill-chain view.
TACTIC_ORDER: tuple[str, ...] = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)


def kill_chain(incident: Incident) -> list[str]:
    """Tactics in the order the attacker reached them.

    Ordered by when each tactic's first finding *fired* (``last_seen`` - a
    failure->success sequence fires on the success), ties broken by canonical
    ATT&CK order. Pure canonical order would print "Initial Access -> Credential
    Access" for a brute force that ended in a login, which reads backwards.
    """
    fired: dict[str, tuple[datetime, int]] = {}
    for finding in incident.findings:
        if finding.rule.mitre is None:
            continue
        tactic = finding.rule.mitre.tactic
        rank = TACTIC_ORDER.index(tactic) if tactic in TACTIC_ORDER else len(TACTIC_ORDER)
        key = (finding.last_seen, rank)
        if tactic not in fired or key < fired[tactic]:
            fired[tactic] = key
    return sorted(fired, key=lambda t: (fired[t], t))


class _UnionFind:
    def __init__(self, size: int) -> None:
        self.parent = list(range(size))

    def find(self, item: int) -> int:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, a: int, b: int) -> None:
        root_a, root_b = self.find(a), self.find(b)
        if root_a != root_b:
            self.parent[max(root_a, root_b)] = min(root_a, root_b)


@dataclass(frozen=True, slots=True)
class CorrelationResult:
    incidents: list[Incident]
    standalone: list[Finding]


class CorrelationEngine:
    def __init__(self, config: CorrelationConfig) -> None:
        self.config = config
        self.window = timedelta(seconds=config.window_seconds)

    def correlate(self, findings: Sequence[Finding]) -> CorrelationResult:
        ordered = sorted(findings, key=lambda f: (f.first_seen, f.rule.rule_id, f.finding_id))
        if not self.config.enabled or not ordered:
            return CorrelationResult(incidents=[], standalone=ordered)

        uf = _UnionFind(len(ordered))
        for field_name in self.config.entity_fields:
            buckets: dict[str, list[int]] = defaultdict(list)
            for index, finding in enumerate(ordered):
                for value in finding.entity_values(field_name):
                    buckets[value].append(index)
            for indices in buckets.values():
                self._link_bucket(ordered, indices, uf)

        groups: dict[int, list[Finding]] = defaultdict(list)
        for index, finding in enumerate(ordered):
            groups[uf.find(index)].append(finding)

        incidents: list[Incident] = []
        standalone: list[Finding] = []
        for members in groups.values():
            if len(members) >= self.config.min_findings:
                incidents.append(self._build_incident(members))
            else:
                standalone.extend(members)

        incidents.sort(key=lambda i: (-i.severity, -i.confidence, i.first_seen, i.incident_id))
        standalone.sort(key=lambda f: (-f.severity, -f.confidence, f.first_seen, f.rule.rule_id))
        return CorrelationResult(incidents=incidents, standalone=standalone)

    def _link_bucket(self, ordered: Sequence[Finding], indices: list[int], uf: _UnionFind) -> None:
        # ``indices`` is already in first_seen order. Track the furthest last_seen of
        # the running chain so long-lived findings still link to later short ones.
        chain_end = None
        previous = None
        for index in indices:
            finding = ordered[index]
            if (
                previous is not None
                and chain_end is not None
                and (finding.first_seen - chain_end <= self.window)
            ):
                uf.union(previous, index)
                chain_end = max(chain_end, finding.last_seen)
            else:
                chain_end = finding.last_seen
            previous = index

    def _build_incident(self, members: list[Finding]) -> Incident:
        incident = Incident(
            findings=members,
            severity=max(f.severity for f in members),
            confidence=max(f.confidence for f in members),
            title="",
        )
        tags = incident.tags
        sources = len(incident.source_types)
        for rule in self.config.escalations:
            if self._applies(rule, tags, sources, len(members)):
                incident.escalations.append(rule.name)
                if rule.severity is not None:
                    incident.severity = max(incident.severity, rule.severity)
                incident.severity = incident.severity.bump(rule.severity_bump)
                incident.confidence = Confidence(incident.confidence).bump(rule.confidence_bump)
        incident.title = (
            incident.escalations[0] if incident.escalations else self._default_title(incident)
        )
        return incident

    @staticmethod
    def _applies(rule: EscalationRule, tags: set[str], sources: int, count: int) -> bool:
        return (
            rule.require_tags <= tags
            and sources >= rule.min_source_types
            and count >= rule.min_findings
        )

    def _default_title(self, incident: Incident) -> str:
        entities = incident.entities
        for name in self.config.entity_fields:
            values = sorted(entities.get(name, set()))
            if values:
                return f"Correlated suspicious activity ({name}={', '.join(values[:3])})"
        return "Correlated suspicious activity"
