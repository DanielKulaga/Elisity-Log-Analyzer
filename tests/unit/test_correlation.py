from __future__ import annotations

from log_analyzer.config import CorrelationConfig, EscalationRule
from log_analyzer.correlation import CorrelationEngine, kill_chain
from log_analyzer.models import Confidence, Finding, Severity

from ..conftest import make_event, make_rule


def finding(
    rule_id: str,
    start: float,
    end: float | None = None,
    *,
    ip: str | None = "10.0.0.50",
    user: str | None = None,
    source: str = "web_access",
    severity: Severity = Severity.MEDIUM,
    confidence: Confidence = Confidence.MEDIUM,
    tags: tuple[str, ...] = (),
    tactic: str | None = "Credential Access",
) -> Finding:
    rule = make_rule(rule_id, severity=severity, confidence=confidence, tags=tags, tactic=tactic)
    events = [make_event(start, src_ip=ip, user=user, source_type=source)]
    if end is not None:
        events.append(make_event(end, src_ip=ip, user=user, source_type=source))
    entities = {"src_ip": ip} if ip else {"user": user or "unknown"}
    return Finding.from_events(rule, entities, events, max_evidence=5)


def engine(**overrides: object) -> CorrelationEngine:
    params: dict[str, object] = {"window_seconds": 900, "min_findings": 2}
    params.update(overrides)
    return CorrelationEngine(CorrelationConfig(**params))  # type: ignore[arg-type]


class TestLinking:
    def test_same_entity_within_window_forms_incident(self) -> None:
        result = engine().correlate([finding("A", 0), finding("B", 10)])
        assert len(result.incidents) == 1
        assert result.standalone == []

    def test_different_entities_stay_standalone(self) -> None:
        result = engine().correlate([finding("A", 0, ip="1.1.1.1"), finding("B", 1, ip="2.2.2.2")])
        assert result.incidents == []
        assert len(result.standalone) == 2

    def test_gap_larger_than_window_splits(self) -> None:
        result = engine(window_seconds=60).correlate([finding("A", 0), finding("B", 61)])
        assert result.incidents == []

    def test_gap_measured_from_end_of_previous_activity(self) -> None:
        # A runs 0..100, B starts at 150: 50s after A ended -> linked with a 60s window.
        result = engine(window_seconds=60).correlate([finding("A", 0, 100), finding("B", 150)])
        assert len(result.incidents) == 1

    def test_transitive_chain(self) -> None:
        findings = [finding("A", 0), finding("B", 50), finding("C", 100)]
        result = engine(window_seconds=60).correlate(findings)
        assert len(result.incidents) == 1
        assert len(result.incidents[0].findings) == 3

    def test_user_entity_links_when_configured(self) -> None:
        findings = [
            finding("A", 0, ip="1.1.1.1", user="bob"),
            finding("B", 5, ip="2.2.2.2", user="bob"),
        ]
        assert engine().correlate(findings).incidents == []
        assert len(engine(entity_fields=("src_ip", "user")).correlate(findings).incidents) == 1

    def test_min_findings(self) -> None:
        result = engine(min_findings=3).correlate([finding("A", 0), finding("B", 1)])
        assert result.incidents == []

    def test_disabled_returns_everything_standalone(self) -> None:
        result = engine(enabled=False).correlate([finding("A", 0), finding("B", 1)])
        assert (len(result.incidents), len(result.standalone)) == (0, 2)

    def test_empty_input(self) -> None:
        result = engine().correlate([])
        assert (result.incidents, result.standalone) == ([], [])

    def test_order_independent_and_deterministic(self) -> None:
        findings = [finding("A", 0), finding("B", 10), finding("C", 5, ip="9.9.9.9")]
        first = engine().correlate(findings)
        second = engine().correlate(list(reversed(findings)))
        assert [i.incident_id for i in first.incidents] == [i.incident_id for i in second.incidents]


class TestEscalation:
    TAKEOVER = EscalationRule(
        name="Takeover", require_tags=frozenset({"account-compromise"}),
        severity=Severity.CRITICAL, confidence_bump=1,
    )  # fmt: skip
    MULTI = EscalationRule(name="Multi", min_source_types=2, severity=Severity.HIGH)

    def test_severity_is_max_of_members_without_escalation(self) -> None:
        result = engine().correlate(
            [finding("A", 0, severity=Severity.LOW), finding("B", 1, severity=Severity.HIGH)]
        )
        assert result.incidents[0].severity is Severity.HIGH

    def test_tag_based_escalation_sets_floor_and_title(self) -> None:
        findings = [finding("A", 0), finding("B", 1, tags=("account-compromise",))]
        [incident] = engine(escalations=(self.TAKEOVER,)).correlate(findings).incidents
        assert incident.severity is Severity.CRITICAL
        assert incident.confidence is Confidence.HIGH
        assert incident.title == "Takeover"

    def test_floor_never_lowers_severity(self) -> None:
        findings = [finding("A", 0, severity=Severity.CRITICAL, source="auth"), finding("B", 1)]
        [incident] = engine(escalations=(self.MULTI,)).correlate(findings).incidents
        assert incident.severity is Severity.CRITICAL

    def test_multi_source_escalation_requires_two_sources(self) -> None:
        single = engine(escalations=(self.MULTI,)).correlate([finding("A", 0), finding("B", 1)])
        assert single.incidents[0].escalations == []
        multi = engine(escalations=(self.MULTI,)).correlate(
            [finding("A", 0), finding("B", 1, source="auth")]
        )
        assert multi.incidents[0].escalations == ["Multi"]

    def test_first_matching_escalation_names_incident_but_all_apply(self) -> None:
        findings = [finding("A", 0, source="auth"), finding("B", 1, tags=("account-compromise",))]
        [incident] = engine(escalations=(self.TAKEOVER, self.MULTI)).correlate(findings).incidents
        assert incident.title == "Takeover"
        assert incident.escalations == ["Takeover", "Multi"]

    def test_severity_bump_is_capped(self) -> None:
        bump = EscalationRule(name="Bump", severity_bump=3)
        findings = [finding("A", 0, severity=Severity.HIGH), finding("B", 1)]
        [incident] = engine(escalations=(bump,)).correlate(findings).incidents
        assert incident.severity is Severity.CRITICAL

    def test_default_title_mentions_entity(self) -> None:
        [incident] = engine().correlate([finding("A", 0), finding("B", 1)]).incidents
        assert "10.0.0.50" in incident.title

    def test_incidents_sorted_by_severity(self) -> None:
        findings = [
            finding("A", 0, ip="1.1.1.1", severity=Severity.LOW), finding("B", 1, ip="1.1.1.1"),
            finding("C", 0, ip="2.2.2.2", severity=Severity.CRITICAL), finding("D", 1, ip="2.2.2.2"),
        ]  # fmt: skip
        result = engine().correlate(findings)
        assert [i.severity for i in result.incidents] == [Severity.CRITICAL, Severity.MEDIUM]


class TestKillChain:
    def test_ordered_by_when_tactic_fired(self) -> None:
        findings = [
            finding("BF", 0, 4, tactic="Credential Access"),
            finding("LOGIN", 0, 5, tactic="Initial Access"),
        ]
        [incident] = engine().correlate(findings).incidents
        assert kill_chain(incident) == ["Credential Access", "Initial Access"]

    def test_ties_use_canonical_attack_order_and_unknown_last(self) -> None:
        findings = [
            finding("X", 0, tactic="Custom Tactic"),
            finding("I", 0, tactic="Initial Access"),
            finding("R", 0, tactic="Reconnaissance"),
            finding("N", 0, tactic=None),
        ]
        [incident] = engine().correlate(findings).incidents
        assert kill_chain(incident) == ["Reconnaissance", "Initial Access", "Custom Tactic"]


def test_unknown_placeholder_entity_never_links_findings() -> None:
    """Regression: signature findings without an IP share the 'unknown' bucket value;
    they must not be correlated into a fake incident on that basis."""
    a = Finding.from_events(make_rule("A"), {"src_ip": "unknown"}, [make_event(0, src_ip=None)], 5)
    b = Finding.from_events(make_rule("B"), {"src_ip": "unknown"}, [make_event(1, src_ip=None)], 5)
    result = engine().correlate([a, b])
    assert result.incidents == []
    assert len(result.standalone) == 2
