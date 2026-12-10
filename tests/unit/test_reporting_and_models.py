from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from log_analyzer.models import Confidence, Finding, LogEvent, Outcome, Severity
from log_analyzer.pipeline import AnalysisReport
from log_analyzer.reporting import RENDERERS, render_json, render_text, report_to_dict
from log_analyzer.textutil import decode_url, sanitize_for_terminal

from ..conftest import make_event, make_rule


class TestSeverityAndConfidence:
    @pytest.mark.parametrize("raw", ["high", "HIGH", " High "])
    def test_parse_is_lenient_on_case_and_whitespace(self, raw: str) -> None:
        assert Severity.parse(raw) is Severity.HIGH

    def test_parse_rejects_unknown(self) -> None:
        with pytest.raises(ValueError, match="allowed"):
            Severity.parse("urgent")
        with pytest.raises(ValueError, match="allowed"):
            Confidence.parse("sure")

    def test_bump_is_clamped(self) -> None:
        assert Severity.CRITICAL.bump() is Severity.CRITICAL
        assert Severity.INFO.bump(-1) is Severity.INFO
        assert Confidence.HIGH.bump() is Confidence.HIGH

    def test_ordering(self) -> None:
        assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO


class TestModels:
    def test_naive_timestamp_rejected(self) -> None:
        with pytest.raises(ValueError, match="timezone-aware"):
            LogEvent(datetime(2025, 1, 1), "web", "f", 1, "raw", "x")

    def test_finding_requires_events(self) -> None:
        with pytest.raises(ValueError, match="at least one event"):
            Finding.from_events(make_rule(), {}, [], 5)

    def test_finding_id_is_deterministic(self) -> None:
        def build() -> Finding:
            return Finding.from_events(make_rule(), {"src_ip": "1.1.1.1"}, [make_event(0)], 5)

        assert build().finding_id == build().finding_id
        other = Finding.from_events(make_rule("X"), {"src_ip": "1.1.1.1"}, [make_event(0)], 5)
        assert other.finding_id != build().finding_id

    def test_finding_tracks_span_sources_and_related_entities(self) -> None:
        finding = Finding.from_events(
            make_rule(),
            {"src_ip": "1.1.1.1"},
            [make_event(5, user="a"), make_event(1, source_type="auth", user="b")],
            5,
        )
        assert (finding.first_seen.second, finding.last_seen.second) == (1, 5)
        assert finding.source_types == {"web_access", "auth"}
        assert finding.entity_values("user") == {"a", "b"}

    def test_get_resolves_outcome_enum_to_value(self) -> None:
        assert make_event(outcome=Outcome.FAILURE).get("outcome") == "failure"


class TestTextUtil:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("/a%20b", "/a b"),
            ("/%2e%2e/etc", "/../etc"),
            ("/%252e%252e/", "/../"),  # double-encoded
            ("..%5c..%5cwin.ini", "../../win.ini"),  # backslash normalized
            ("/plain", "/plain"),
        ],
    )
    def test_decode_url(self, raw: str, expected: str) -> None:
        assert decode_url(raw) == expected

    def test_decode_is_bounded(self) -> None:
        deep = "%" + "25" * 10 + "2e"  # 10 levels of encoding
        assert decode_url(deep) != "."  # stops after MAX_DECODE_ROUNDS instead of looping

    def test_sanitize_escapes_ansi_and_controls(self) -> None:
        assert sanitize_for_terminal("a\x1b[2Jb\x07c\td") == "a\\x1b[2Jb\\x07c\td"

    def test_sanitize_truncates(self) -> None:
        assert sanitize_for_terminal("abcdefghij", 6) == "abc..."


class TestRenderers:
    def test_registry(self) -> None:
        assert set(RENDERERS) == {"text", "json"}

    def test_json_is_valid_versioned_and_complete(self, sample_report: AnalysisReport) -> None:
        data = json.loads(render_json(sample_report))
        assert data["schema_version"] == "1.0"
        assert data["summary"]["incidents"] == len(sample_report.incidents)
        incident = data["incidents"][0]
        for key in ("id", "title", "severity", "kill_chain", "entities", "findings"):
            assert key in incident
        finding = incident["findings"][0]
        for key in ("rule_id", "mitre", "evidence", "recommendation", "first_seen"):
            assert key in finding
        assert {s["path"].replace("\\", "/").split("/")[-1] for s in data["sources"]} == {
            "webserver.log",
            "auth.log",
        }

    def test_json_min_severity_filter(self, sample_report: AnalysisReport) -> None:
        data = report_to_dict(sample_report, Severity.CRITICAL)
        assert all(i["severity"] == "critical" for i in data["incidents"])
        assert data["findings"] == []

    def test_json_output_is_deterministic(self, sample_report: AnalysisReport) -> None:
        def stable(text: str) -> dict[str, object]:
            data = json.loads(text)
            data.pop("generated_at")
            data.pop("duration_seconds")
            return data

        assert stable(render_json(sample_report)) == stable(render_json(sample_report))

    def test_text_contains_actionable_sections(self, sample_report: AnalysisReport) -> None:
        text = render_text(sample_report)
        for section in ("INCIDENTS", "STANDALONE FINDINGS", "DATA QUALITY", "Recommended actions"):
            assert section in text
        assert "line 26" in text  # malformed line surfaced to the analyst

    def test_text_empty_report(self) -> None:
        report = AnalysisReport(
            tool_version="x", generated_at=datetime.now(UTC), config_source="c",
            syslog_year=2025, syslog_year_origin="test", sources=[], incidents=[],
            standalone_findings=[], rules_evaluated=[], duration_seconds=0.0,
        )  # fmt: skip
        assert "No findings" in render_text(report)

    def test_verbose_text_shows_all_evidence(self, sample_report: AnalysisReport) -> None:
        assert len(render_text(sample_report, verbose=True)) > len(render_text(sample_report))
