"""CLI contract: exit codes, stdout/stderr separation, options, failure scenarios."""

from __future__ import annotations

import gzip
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from log_analyzer.cli import ExitCode, main

from ..conftest import AUTH_LOG, WEB_LOG

pytestmark = pytest.mark.integration
SAMPLES = [str(WEB_LOG), str(AUTH_LOG)]


def run_cli(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = main(list(args))
    out, err = capsys.readouterr()
    return code, out, err


class TestHappyPath:
    def test_text_report_default(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, out, err = run_cli(capsys, *SAMPLES)
        assert code == ExitCode.OK
        assert "Account takeover" in out
        assert err == ""  # nothing on stderr at default verbosity for a clean run

    def test_json_report_is_pure_json_on_stdout(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, out, _ = run_cli(capsys, *SAMPLES, "--format", "json", "-v")
        assert code == ExitCode.OK
        assert json.loads(out)["summary"]["incidents"] == 4  # logs went to stderr, not stdout

    @pytest.mark.parametrize(
        ("level", "expected"),
        [("critical", ExitCode.FINDINGS), ("high", ExitCode.FINDINGS), ("none", ExitCode.OK)],
    )
    def test_fail_on_gate(
        self, capsys: pytest.CaptureFixture[str], level: str, expected: ExitCode
    ) -> None:
        code, _, _ = run_cli(capsys, *SAMPLES, "--fail-on", level)
        assert code == expected

    def test_fail_on_respects_disabled_rules(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, _, _ = run_cli(
            capsys, str(WEB_LOG), "--fail-on", "critical",
            "--disable-rule", "WEB-002", "--disable-rule", "PRIV-001",
        )  # fmt: skip
        assert code == ExitCode.OK

    def test_min_severity_filters_output(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, out, _ = run_cli(capsys, *SAMPLES, "--format", "json", "--min-severity", "critical")
        data = json.loads(out)
        assert data["summary"]["incidents"] == 1
        assert data["findings"] == []

    def test_output_file_written_atomically(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        target = tmp_path / "report.json"
        code, out, _ = run_cli(capsys, *SAMPLES, "-f", "json", "-o", str(target))
        assert code == ExitCode.OK
        assert out == ""
        assert json.loads(target.read_text(encoding="utf-8"))["schema_version"] == "1.0"
        assert list(tmp_path.iterdir()) == [target]  # no temp files left behind

    def test_gzip_input(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        gz = tmp_path / "auth.log.1.gz"
        gz.write_bytes(gzip.compress(AUTH_LOG.read_bytes()))
        code, out, _ = run_cli(capsys, str(WEB_LOG), str(gz))
        assert code == ExitCode.OK
        assert "AUTH-003" in out

    def test_explicit_year_and_offset(self, capsys: pytest.CaptureFixture[str]) -> None:
        _, out, _ = run_cli(capsys, str(AUTH_LOG), "-f", "json", "--year", "2020",
                            "--syslog-utc-offset", "+02:00")  # fmt: skip
        data = json.loads(out)
        assert data["syslog_year"] == {"value": 2020, "origin": "--year option"}
        first = (
            data["incidents"][0]["first_seen"]
            if data["incidents"]
            else data["findings"][0]["first_seen"]
        )
        assert first.startswith("2020-07-03T08:00")

    def test_forced_type(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, out, _ = run_cli(capsys, str(WEB_LOG), "--type", "auth_syslog", "-f", "json")
        data = json.loads(out)
        assert data["sources"][0]["malformed"] == 33  # every line rejected by the wrong parser
        assert data["sources"][0]["status"] == "degraded"
        assert code == ExitCode.OK

    def test_list_rules(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, out, _ = run_cli(capsys, "--list-rules")
        assert code == ExitCode.OK
        assert "AUTH-003" in out
        assert "WEB-003" in out

    def test_validate_config(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, out, _ = run_cli(capsys, "--validate-config")
        assert code == ExitCode.OK
        assert out.startswith("OK:")

    def test_module_entrypoint(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "log_analyzer", "--version"],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        assert result.returncode == 0
        assert "log-analyzer" in result.stdout


class TestFailureScenarios:
    def test_no_files(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as excinfo:
            main([])
        assert excinfo.value.code == ExitCode.USAGE

    def test_missing_file_only(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        code, out, err = run_cli(capsys, str(tmp_path / "nope.log"))
        assert code == ExitCode.INPUT
        assert "file not found" in err
        assert "DATA QUALITY" in out  # report still explains what happened

    def test_directory_input(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        code, _, err = run_cli(capsys, str(tmp_path))
        assert code == ExitCode.INPUT
        assert "is a directory" in err

    def test_unknown_format(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        path = tmp_path / "x.log"
        path.write_text("hello\nworld\n", encoding="utf-8")
        code, _, err = run_cli(capsys, str(path))
        assert code == ExitCode.INPUT
        assert "unrecognized log format" in err

    def test_empty_file_is_not_an_error(
        self, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        path = tmp_path / "empty.log"
        path.write_text("", encoding="utf-8")
        code, out, _ = run_cli(capsys, str(path))
        assert code == ExitCode.OK
        assert "file is empty" in out

    def test_strict_fails_on_malformed_lines(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, _, _ = run_cli(capsys, *SAMPLES, "--strict")
        assert code == ExitCode.INPUT

    def test_strict_passes_on_clean_input(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, _, _ = run_cli(capsys, str(AUTH_LOG), "--strict")
        assert code == ExitCode.OK

    def test_invalid_config(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        path = tmp_path / "rules.yaml"
        path.write_text(yaml.safe_dump({"version": 1, "rules": [{"id": "X", "type": "nope"}]}))
        code, out, err = run_cli(capsys, *SAMPLES, "--config", str(path))
        assert code == ExitCode.USAGE
        assert out == ""
        assert "rules[0](X).type" in err
        assert "rules[0](X).title" in err  # all problems reported together

    def test_disable_unknown_rule(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, _, err = run_cli(capsys, *SAMPLES, "--disable-rule", "NOPE-1")
        assert code == ExitCode.USAGE
        assert "NOPE-1" in err

    @pytest.mark.parametrize(
        "args",
        [["--year", "abc"], ["--year", "1900"], ["--syslog-utc-offset", "2h"],
         ["--min-severity", "urgent"], ["--format", "xml"], ["--type", "cef"]],
    )  # fmt: skip
    def test_invalid_arguments(self, args: list[str], capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as excinfo:
            main([*SAMPLES, *args])
        assert excinfo.value.code == ExitCode.USAGE

    def test_unwritable_output(self, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        code, _, err = run_cli(capsys, *SAMPLES, "-o", str(tmp_path / "missing-dir" / "r.txt"))
        assert code == ExitCode.INPUT
        assert "I/O error" in err
