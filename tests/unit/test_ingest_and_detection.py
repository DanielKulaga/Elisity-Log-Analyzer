"""Line reader (bounded, encoding-tolerant, gzip) and format auto-detection."""

from __future__ import annotations

import gzip
from collections.abc import Callable
from pathlib import Path

import pytest

from log_analyzer.errors import InputError
from log_analyzer.ingest import iter_lines, read_sample
from log_analyzer.parsers import (
    AuthSyslogParser,
    WebAccessLogParser,
    detect_format,
    get_parser_class,
)

from ..conftest import AUTH_LOG, WEB_LOG

WriteLog = Callable[[str, str | bytes], Path]


class TestIterLines:
    def test_numbers_lines_from_one_and_strips_newlines(self, write_log: WriteLog) -> None:
        path = write_log("a.log", "first\r\nsecond\nthird")
        lines = list(iter_lines(path, 100))
        assert [(raw.number, raw.text) for raw in lines] == [
            (1, "first"),
            (2, "second"),
            (3, "third"),
        ]

    def test_invalid_utf8_is_replaced_not_fatal(self, write_log: WriteLog) -> None:
        path = write_log("a.log", b"ok\n\xff\xfe broken\n")
        assert [raw.text for raw in iter_lines(path, 100)][1].endswith(" broken")

    def test_oversized_line_is_truncated_and_rest_drained(self, write_log: WriteLog) -> None:
        path = write_log("a.log", "x" * 1000 + "\nnext\n")
        lines = list(iter_lines(path, 64))
        assert lines[0].truncated is True
        assert len(lines[0].text) == 64
        assert (lines[1].text, lines[1].truncated, lines[1].number) == ("next", False, 2)

    def test_line_exactly_at_limit_is_not_truncated(self, write_log: WriteLog) -> None:
        path = write_log("a.log", "y" * 64 + "\n")
        assert next(iter(iter_lines(path, 64))).truncated is False

    def test_reads_gzip_transparently(self, tmp_path: Path) -> None:
        path = tmp_path / "auth.log.1.gz"
        path.write_bytes(gzip.compress(AUTH_LOG.read_bytes()))
        assert len(list(iter_lines(path, 8192))) == 12

    def test_gzip_detected_by_magic_not_extension(self, tmp_path: Path) -> None:
        path = tmp_path / "rotated.log"
        path.write_bytes(gzip.compress(b"hello\n"))
        assert [r.text for r in iter_lines(path, 100)] == ["hello"]

    @pytest.mark.parametrize(
        ("setup", "message"),
        [
            (lambda p: p / "missing.log", "file not found"),
            (lambda p: p, "is a directory"),
        ],
    )
    def test_unusable_paths(
        self, tmp_path: Path, setup: Callable[[Path], Path], message: str
    ) -> None:
        with pytest.raises(InputError, match=message):
            list(iter_lines(setup(tmp_path), 100))

    def test_binary_file_is_rejected(self, write_log: WriteLog) -> None:
        path = write_log("wtmp", b"\x00\x01\x02binary\x00" * 10)
        with pytest.raises(InputError, match="binary"):
            list(iter_lines(path, 100))

    def test_corrupt_gzip_raises_input_error(self, tmp_path: Path) -> None:
        path = tmp_path / "bad.gz"
        path.write_bytes(gzip.compress(b"line\n" * 1000)[:40])
        with pytest.raises(InputError):
            list(iter_lines(path, 100))

    def test_read_sample_limits_lines(self, write_log: WriteLog) -> None:
        path = write_log("a.log", "\n".join(str(i) for i in range(100)))
        assert read_sample(path, 5, 100) == ["0", "1", "2", "3", "4"]


class TestFormatDetection:
    def test_detects_sample_files(self) -> None:
        assert detect_format(read_sample(WEB_LOG, 50, 8192)) is WebAccessLogParser
        assert detect_format(read_sample(AUTH_LOG, 50, 8192)) is AuthSyslogParser

    def test_malformed_first_line_does_not_derail_detection(self) -> None:
        lines = ["[MALFORMED ENTRY", *read_sample(WEB_LOG, 5, 8192)]
        assert detect_format(lines) is WebAccessLogParser

    @pytest.mark.parametrize("lines", [[], ["", "   "], ["random", "text", "here"]])
    def test_unrecognized_returns_none(self, lines: list[str]) -> None:
        assert detect_format(lines) is None

    def test_mostly_garbage_below_threshold_returns_none(self) -> None:
        web = read_sample(WEB_LOG, 1, 8192)
        assert detect_format(web + ["junk"] * 3) is None

    def test_get_parser_class_unknown(self) -> None:
        with pytest.raises(ValueError, match="unknown log format"):
            get_parser_class("cef")
