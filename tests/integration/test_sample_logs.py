"""Golden acceptance test against the assessment's sample logs.

This is the executable form of docs/02-threat-analysis.md: every finding the
manual analysis identified must be detected, *and* every known-benign line must
not be flagged. False-positive assertions are as important as true-positive
ones - an analyst who gets paged for "O'Brien" stops trusting the tool.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from log_analyzer.detectors import SequenceDetector
from log_analyzer.models import Severity
from log_analyzer.pipeline import AnalysisReport

from ..conftest import AUTH_LOG, WEB_LOG

pytestmark = pytest.mark.integration

EXPECTED_FINDINGS = {
    # (rule_id, primary entity value)
    ("AUTH-001", "10.0.0.50"),  # SSH brute force
    ("AUTH-003", "10.0.0.50"),  # SSH success after failures -> compromise
    ("AUTH-004", "10.0.0.50"),  # password login to 'admin'
    ("WEB-001", "10.0.0.50"),  # web login brute force
    ("WEB-002", "10.0.0.50"),  # web login success after failures
    ("AUTH-001", "203.0.113.5"),  # SSH guessing against invalid users
    ("AUTH-002", "203.0.113.5"),  # username enumeration: test/root/ubuntu
    ("WEB-004", "203.0.113.5"),  # path traversal /admin/../../../etc/passwd
    ("WEB-006", "203.0.113.5"),  # admin area forced browsing
    ("WEB-003", "10.0.0.88"),  # SQL injection (UNION + stacked DROP)
    ("WEB-005", "172.16.0.20"),  # .env / config.php probes
    ("WEB-006", "172.16.0.20"),  # scanner hitting admin panels
    ("WEB-007", "10.0.0.99"),  # 429 rate limit
    ("WEB-008", "10.0.0.99"),  # POST burst to /api/users
    ("PRIV-001", "johndoe"),  # sudo cat /etc/shadow
}

BENIGN_ENTITIES = {
    "192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13",
    "192.168.1.14",  # O'Brien search - classic naive-SQLi false positive
    "192.168.1.15", "192.168.1.16", "192.168.1.17", "192.168.1.18",
    "192.168.1.100", "deploy",  # key-based login + routine sudo systemctl
}  # fmt: skip


def _findings(report: AnalysisReport) -> set[tuple[str, str]]:
    return {(f.rule.rule_id, next(iter(f.entities.values()))) for f in report.all_findings}


def test_detects_exactly_the_expected_findings(sample_report: AnalysisReport) -> None:
    assert _findings(sample_report) == EXPECTED_FINDINGS


@pytest.mark.parametrize("entity", sorted(BENIGN_ENTITIES))
def test_no_false_positives_for_benign_activity(sample_report: AnalysisReport, entity: str) -> None:
    flagged = {
        f.rule.rule_id
        for f in sample_report.all_findings
        if entity in f.entities.values() or entity in f.entity_values("user")
    }
    assert flagged == set(), f"{entity} wrongly flagged by {flagged}"


def test_account_takeover_is_top_critical_cross_source_incident(
    sample_report: AnalysisReport,
) -> None:
    top = sample_report.incidents[0]
    assert top.severity is Severity.CRITICAL
    assert top.entities["src_ip"] == {"10.0.0.50"}
    assert top.source_types == {"web_access", "auth"}
    assert top.title.startswith("Account takeover")
    assert {f.rule.rule_id for f in top.findings} == {
        "AUTH-001",
        "AUTH-003",
        "AUTH-004",
        "WEB-001",
        "WEB-002",
    }


def test_multi_vector_attacker_correlated_across_files(sample_report: AnalysisReport) -> None:
    [incident] = [i for i in sample_report.incidents if i.entities["src_ip"] == {"203.0.113.5"}]
    assert incident.source_types == {"web_access", "auth"}
    assert "Multi-vector attack from a single source" in incident.escalations
    assert incident.severity >= Severity.HIGH


def test_incident_inventory(sample_report: AnalysisReport) -> None:
    assert sorted(next(iter(i.entities["src_ip"])) for i in sample_report.incidents) == [
        "10.0.0.50", "10.0.0.99", "172.16.0.20", "203.0.113.5",
    ]  # fmt: skip
    assert {f.rule.rule_id for f in sample_report.standalone_findings} == {"WEB-003", "PRIV-001"}


def test_syslog_year_inferred_so_timelines_align(sample_report: AnalysisReport) -> None:
    assert sample_report.syslog_year == 2025
    assert "webserver.log" in sample_report.syslog_year_origin


def test_malformed_line_reported_not_fatal(sample_report: AnalysisReport) -> None:
    web = next(s for s in sample_report.sources if s.path.endswith("webserver.log"))
    assert (web.lines_read, web.events, web.malformed) == (33, 32, 1)
    assert web.malformed_samples[0].line_number == 26
    assert web.status == "ok"


def test_file_order_does_not_change_results(
    run_analyzer: Callable[..., AnalysisReport],
) -> None:
    forward = run_analyzer(WEB_LOG, AUTH_LOG)
    backward = run_analyzer(AUTH_LOG, WEB_LOG)
    assert [i.incident_id for i in forward.incidents] == [i.incident_id for i in backward.incidents]


def test_single_file_still_works_without_correlation_partner(
    run_analyzer: Callable[..., AnalysisReport],
) -> None:
    report = run_analyzer(AUTH_LOG)
    assert ("AUTH-003", "10.0.0.50") in _findings(report)
    assert report.syslog_year_origin == "current year (assumed)"


def test_one_bad_file_does_not_abort_the_run(
    run_analyzer: Callable[..., AnalysisReport], tmp_path: Path
) -> None:
    report = run_analyzer(WEB_LOG, tmp_path / "missing.log", AUTH_LOG)
    statuses = {Path(s.path).name: s.status for s in report.sources}
    assert statuses == {"webserver.log": "ok", "missing.log": "failed", "auth.log": "ok"}
    assert report.incidents  # analysis of the good files still happened


def test_crashing_rule_is_isolated_and_reported(
    run_analyzer: Callable[..., AnalysisReport], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bug in one detector must not take down the run or the other rules."""

    def boom(self: SequenceDetector, event: object) -> None:
        raise RuntimeError("simulated rule bug")

    monkeypatch.setattr(SequenceDetector, "process", boom)
    report = run_analyzer(WEB_LOG, AUTH_LOG)
    assert any("AUTH-003" in e and "simulated rule bug" in e for e in report.engine_errors)
    rule_ids = {f.rule.rule_id for f in report.all_findings}
    assert "AUTH-003" not in rule_ids  # the broken rule is disabled...
    assert "AUTH-001" in rule_ids  # ...everything else still ran
