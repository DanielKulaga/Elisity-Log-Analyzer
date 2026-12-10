"""Adversarial input: the logs we analyze are written by the attacker.

Threat model for the analyzer itself:
* parser crash / DoS via crafted lines           -> fuzzing, oversized lines
* regex DoS (catastrophic backtracking)          -> time-boxed pathological inputs
* terminal injection through the report          -> ANSI escape sanitization
* detection evasion through encoding             -> encoded payload variants
* code execution through config                  -> YAML safe_load
"""

from __future__ import annotations

import contextlib
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from log_analyzer.config import load_config
from log_analyzer.errors import ConfigError, ParseError
from log_analyzer.parsers import AuthSyslogParser, ParserContext, WebAccessLogParser
from log_analyzer.pipeline import AnalysisReport, Analyzer
from log_analyzer.reporting import render_json, render_text

pytestmark = pytest.mark.security
CONTEXT = ParserContext(default_year=2025)
WEB_PREFIX = '6.6.6.6 - - [03/Jul/2025:10:00:00 +0000] "'
WEB_SUFFIX = '" 200 1'
WriteLog = Callable[[str, str | bytes], Path]


# --------------------------------------------------------------------------- fuzzing
@settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.text(max_size=400))
def test_web_parser_only_ever_raises_parse_error(line: str) -> None:
    with contextlib.suppress(ParseError):
        WebAccessLogParser(CONTEXT).parse(line, source_file="f", line_number=1)


@settings(max_examples=400, deadline=None)
@given(st.text(max_size=400))
def test_auth_parser_only_ever_raises_parse_error(line: str) -> None:
    with contextlib.suppress(ParseError):
        AuthSyslogParser(CONTEXT).parse(line, source_file="f", line_number=1)


@settings(max_examples=200, deadline=None)
@given(st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=300))
def test_structurally_valid_web_line_with_arbitrary_request_never_crashes(request: str) -> None:
    request = request.replace('"', "").replace("\\", "")
    event = WebAccessLogParser(CONTEXT).parse(
        WEB_PREFIX + request + WEB_SUFFIX, source_file="f", line_number=1
    )
    assert event.get("status") == 200


# --------------------------------------------------------------------------- ReDoS
PATHOLOGICAL = [
    "GET /" + "union " * 5000 + "x HTTP/1.1",
    "GET /" + "'" * 20000 + " HTTP/1.1",
    "GET /" + "../" * 5000 + " HTTP/1.1",
    "GET /" + "%25" * 5000 + " HTTP/1.1",
    "GET /" + "a" * 20000 + "' or '" + " HTTP/1.1",
]


@pytest.mark.parametrize("request_line", PATHOLOGICAL, ids=lambda s: s[:15])
def test_default_rules_resist_regex_dos(write_log: WriteLog, request_line: str) -> None:
    path = write_log("evil.log", WEB_PREFIX + request_line + WEB_SUFFIX + "\n")
    started = time.perf_counter()
    Analyzer(load_config()).run([path])
    assert time.perf_counter() - started < 2.0


def test_sudo_command_pathological_input_is_fast(write_log: WriteLog) -> None:
    command = "curl " + "x" * 50_000 + " -e " * 2000
    path = write_log(
        "auth.log",
        f"Jul  3 10:00:00 h sudo: eve : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND={command}\n",
    )
    started = time.perf_counter()
    Analyzer(load_config()).run([path])
    assert time.perf_counter() - started < 2.0


# --------------------------------------------------------------------------- input abuse
def test_huge_single_line_is_bounded_and_reported(write_log: WriteLog) -> None:
    good = WEB_PREFIX + "GET / HTTP/1.1" + WEB_SUFFIX + "\n"
    huge = WEB_PREFIX + "GET /" + "A" * 5_000_000 + " HTTP/1.1" + WEB_SUFFIX + "\n"
    config = load_config()

    def peak_of(path: Path) -> tuple[int, AnalysisReport]:
        tracemalloc.start()
        report = Analyzer(config).run([path])
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return peak, report

    control_peak, _ = peak_of(write_log("control.log", good * 5))
    huge_peak, report = peak_of(write_log("big.log", good * 3 + huge + good))
    source = report.sources[0]
    assert source.truncated == 1
    assert source.malformed == 1  # truncated line no longer matches the format: counted, not fatal
    assert source.events == 4  # the line *after* the monster is still read correctly
    # Never materialized the 5 MB line: overhead vs. control stays far below its size.
    assert huge_peak - control_peak < 1_000_000


def test_file_that_is_only_one_huge_line_fails_detection_cleanly(write_log: WriteLog) -> None:
    path = write_log("big.log", "A" * 3_000_000 + "\n")
    report = Analyzer(load_config()).run([path])
    assert report.sources[0].status == "failed"
    assert "unrecognized" in (report.sources[0].error or "")


def test_nul_bytes_mid_file_do_not_crash(write_log: WriteLog) -> None:
    good = '1.1.1.1 - - [03/Jul/2025:10:00:00 +0000] "GET / HTTP/1.1" 200 1\n'
    path = write_log("mixed.log", (good * 1000).encode() + b"\x00\x00garbage\x00\n" + good.encode())
    report = Analyzer(load_config()).run([path])
    assert report.sources[0].events == 1001
    assert report.sources[0].malformed == 1


# --------------------------------------------------------------------------- output injection
ANSI_PAYLOAD = "\x1b[2J\x1b[1;1H\x1b]8;;http://evil\x07click\x1b]8;;\x07"


def _report_with_payload(write_log: WriteLog) -> AnalysisReport:
    line = f"{WEB_PREFIX}GET /search?q=' UNION SELECT {ANSI_PAYLOAD} HTTP/1.1{WEB_SUFFIX}\n"
    return Analyzer(load_config()).run([write_log("inj.log", line)])


def test_text_report_neutralizes_terminal_escape_sequences(write_log: WriteLog) -> None:
    text = render_text(_report_with_payload(write_log), verbose=True)
    assert "\x1b" not in text
    assert "\x07" not in text
    assert "\\x1b[2J" in text  # visible to the analyst, inert to the terminal


def test_json_report_escapes_control_characters(write_log: WriteLog) -> None:
    rendered = render_json(_report_with_payload(write_log))
    assert "\x1b" not in rendered
    assert "\\u001b" in rendered


# --------------------------------------------------------------------------- evasion
@pytest.mark.parametrize(
    "target",
    [
        "/admin/../../../etc/passwd",
        "/%2e%2e/%2e%2e/etc/passwd",
        "/%252e%252e/%252e%252e/etc/passwd",  # double-encoded
        "/..%5c..%5cwindows/win.ini",  # backslash variant
        "/static/..%2f..%2f..%2fetc/hosts",
    ],
)
def test_encoded_traversal_variants_detected(write_log: WriteLog, target: str) -> None:
    path = write_log("t.log", f"{WEB_PREFIX}GET {target} HTTP/1.1{WEB_SUFFIX}\n")
    rule_ids = {f.rule.rule_id for f in Analyzer(load_config()).run([path]).all_findings}
    assert "WEB-004" in rule_ids


@pytest.mark.parametrize(
    "query",
    [
        "q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
        "q=1'+UnIoN+aLl+SeLeCt+1,2",
        "id=1 AND SLEEP(5)",
        "id=1' OR '1'='1",
        "q=x' --",
    ],
)
def test_sqli_variants_detected(write_log: WriteLog, query: str) -> None:
    path = write_log("s.log", f"{WEB_PREFIX}GET /search?{query} HTTP/1.1{WEB_SUFFIX}\n")
    rule_ids = {f.rule.rule_id for f in Analyzer(load_config()).run([path]).all_findings}
    assert "WEB-003" in rule_ids


@pytest.mark.parametrize(
    "query", ["q=O'Brien", "q=rock+%26+roll", "q=select+a+laptop", "q=union+station", "q=it's"]
)
def test_sqli_benign_lookalikes_not_flagged(write_log: WriteLog, query: str) -> None:
    path = write_log("s.log", f"{WEB_PREFIX}GET /search?{query} HTTP/1.1{WEB_SUFFIX}\n")
    rule_ids = {f.rule.rule_id for f in Analyzer(load_config()).run([path]).all_findings}
    assert "WEB-003" not in rule_ids


# --------------------------------------------------------------------------- config
def test_yaml_object_construction_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "evil.yaml"
    path.write_text("rules: !!python/object/apply:os.system ['echo pwned']\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(path)


def test_oversized_config_rejected(tmp_path: Path) -> None:
    path = tmp_path / "huge.yaml"
    path.write_bytes(b"#" * (5 * 1024 * 1024 + 1))
    with pytest.raises(ConfigError, match="larger than"):
        load_config(path)
