"""Shared fixtures and builders.

Builders (``make_event``, ``make_rule``) keep tests focused on the behaviour
under test instead of on constructing domain objects - and mean a model change
touches one helper, not 200 tests.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from log_analyzer.config import AppConfig, load_config
from log_analyzer.models import Confidence, LogEvent, MitreRef, Outcome, RuleMetadata, Severity
from log_analyzer.pipeline import AnalysisReport, Analyzer

FIXTURES = Path(__file__).parent / "fixtures"
WEB_LOG = FIXTURES / "webserver.log"
AUTH_LOG = FIXTURES / "auth.log"
T0 = datetime(2025, 7, 3, 10, 0, 0, tzinfo=UTC)


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def make_event(
    seconds: float = 0,
    *,
    action: str = "http_request",
    outcome: Outcome = Outcome.UNKNOWN,
    src_ip: str | None = "10.0.0.1",
    user: str | None = None,
    source_type: str = "web_access",
    line: int = 1,
    raw: str = "raw line",
    **attributes: Any,
) -> LogEvent:
    return LogEvent(
        timestamp=at(seconds),
        source_type=source_type,
        source_file="test.log",
        line_number=line,
        raw=raw,
        action=action,
        outcome=outcome,
        src_ip=src_ip,
        user=user,
        attributes=attributes,
    )


def make_rule(
    rule_id: str = "TEST-001",
    *,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.HIGH,
    tags: tuple[str, ...] = (),
    tactic: str | None = "Credential Access",
) -> RuleMetadata:
    return RuleMetadata(
        rule_id=rule_id,
        title=f"Rule {rule_id}",
        description="test rule",
        severity=severity,
        confidence=confidence,
        category="test",
        tags=tags,
        mitre=MitreRef(tactic, "T0000") if tactic else None,
        recommendation=f"do something about {rule_id}",
    )


@pytest.fixture(scope="session")
def default_config() -> AppConfig:
    return load_config()


@pytest.fixture
def run_analyzer(default_config: AppConfig) -> Callable[..., AnalysisReport]:
    def _run(*paths: Path, config: AppConfig | None = None) -> AnalysisReport:
        fixed_clock = lambda: datetime(2026, 1, 1, tzinfo=UTC)  # noqa: E731
        return Analyzer(config or default_config, clock=fixed_clock).run(list(paths))

    return _run


@pytest.fixture(scope="session")
def sample_report(default_config: AppConfig) -> AnalysisReport:
    return Analyzer(default_config).run([WEB_LOG, AUTH_LOG])


@pytest.fixture
def write_log(tmp_path: Path) -> Callable[[str, str | bytes], Path]:
    def _write(name: str, content: str | bytes) -> Path:
        path = tmp_path / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8", newline="\n")
        return path

    return _write
