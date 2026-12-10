from __future__ import annotations

from datetime import UTC, datetime

import pytest

from log_analyzer.errors import ParseError
from log_analyzer.models import Outcome
from log_analyzer.parsers import ParserContext, WebAccessLogParser
from log_analyzer.parsers.web_access import parse_clf_timestamp


@pytest.fixture
def parser() -> WebAccessLogParser:
    return WebAccessLogParser(ParserContext(default_year=2025))


def parse(parser: WebAccessLogParser, line: str):  # type: ignore[no-untyped-def]
    return parser.parse(line, source_file="web.log", line_number=7)


class TestHappyPath:
    def test_parses_all_common_log_format_fields(self, parser: WebAccessLogParser) -> None:
        event = parse(
            parser, '10.0.0.50 - - [03/Jul/2025:10:00:03 +0000] "POST /login HTTP/1.1" 401 54'
        )
        assert event.src_ip == "10.0.0.50"
        assert event.timestamp == datetime(2025, 7, 3, 10, 0, 3, tzinfo=UTC)
        assert event.action == "http_request"
        assert event.outcome is Outcome.FAILURE
        assert event.get("method") == "POST"
        assert event.get("path") == "/login"
        assert event.get("status") == 401
        assert event.get("bytes") == 54
        assert event.get("protocol") == "HTTP/1.1"
        assert event.line_number == 7
        assert event.source_type == "web_access"

    def test_parses_combined_log_format_referer_and_agent(self, parser: WebAccessLogParser) -> None:
        event = parse(
            parser,
            '1.2.3.4 - bob [03/Jul/2025:10:00:03 +0000] "GET / HTTP/1.1" 200 5 '
            '"https://ref.example/" "curl/8.0"',
        )
        assert event.get("referer") == "https://ref.example/"
        assert event.get("user_agent") == "curl/8.0"
        assert event.user == "bob"

    @pytest.mark.parametrize(
        ("status", "outcome"),
        [(200, Outcome.SUCCESS), (302, Outcome.SUCCESS), (399, Outcome.SUCCESS),
         (400, Outcome.FAILURE), (404, Outcome.FAILURE), (500, Outcome.FAILURE)],
    )  # fmt: skip
    def test_outcome_boundary_is_400(
        self, parser: WebAccessLogParser, status: int, outcome: Outcome
    ) -> None:
        event = parse(
            parser, f'1.1.1.1 - - [03/Jul/2025:10:00:03 +0000] "GET / HTTP/1.1" {status} 0'
        )
        assert event.outcome is outcome

    def test_dash_size_becomes_none(self, parser: WebAccessLogParser) -> None:
        event = parse(parser, '1.1.1.1 - - [03/Jul/2025:10:00:03 +0000] "GET / HTTP/1.1" 304 -')
        assert event.get("bytes") is None

    def test_timezone_offset_normalized_to_utc(self, parser: WebAccessLogParser) -> None:
        event = parse(parser, '1.1.1.1 - - [03/Jul/2025:12:00:00 +0200] "GET / HTTP/1.1" 200 1')
        assert event.timestamp == datetime(2025, 7, 3, 10, 0, 0, tzinfo=UTC)

    def test_ipv6_source(self, parser: WebAccessLogParser) -> None:
        event = parse(parser, '2001:db8::1 - - [03/Jul/2025:10:00:00 +0000] "GET / HTTP/1.1" 200 1')
        assert event.src_ip == "2001:db8::1"


class TestTrickyRequests:
    def test_unencoded_spaces_in_target_from_sample(self, parser: WebAccessLogParser) -> None:
        """Regression: the provided SQLi lines contain raw spaces in the URL."""
        event = parse(
            parser,
            "10.0.0.88 - - [03/Jul/2025:10:00:14 +0000] "
            '"GET /search?q=\' UNION SELECT * FROM users-- HTTP/1.1" 200 54',
        )
        assert event.get("method") == "GET"
        assert event.get("target") == "/search?q=' UNION SELECT * FROM users--"
        assert event.get("path") == "/search"
        assert event.get("protocol") == "HTTP/1.1"

    def test_escaped_quote_inside_request(self, parser: WebAccessLogParser) -> None:
        event = parse(
            parser, r'1.1.1.1 - - [03/Jul/2025:10:00:00 +0000] "GET /a\"b HTTP/1.1" 200 1'
        )
        assert event.get("target") == '/a"b'

    def test_url_encoded_traversal_is_decoded(self, parser: WebAccessLogParser) -> None:
        event = parse(
            parser,
            '1.1.1.1 - - [03/Jul/2025:10:00:00 +0000] "GET /%252e%252e/%2e%2e/etc/passwd HTTP/1.1" 400 0',
        )
        assert event.get("target_decoded") == "/../../etc/passwd"

    @pytest.mark.parametrize("request_field", ["-", "\\x16\\x03\\x01", "GARBAGE", ""])
    def test_non_http_request_kept_and_flagged(
        self, parser: WebAccessLogParser, request_field: str
    ) -> None:
        event = parse(parser, f'1.1.1.1 - - [03/Jul/2025:10:00:00 +0000] "{request_field}" 400 0')
        assert event.get("request_malformed") is True
        assert event.get("method") is None


class TestMalformed:
    @pytest.mark.parametrize(
        "line",
        [
            "[MALFORMED ENTRY - system restart",
            "",
            "just some text",
            '1.1.1.1 - - [03/Jul/2025:10:00:00 +0000] "GET / HTTP/1.1" 2000 1',  # 4-digit status
            '1.1.1.1 - - [03/Jul/2025:10:00:00 +0000] "GET / HTTP/1.1" 200',  # missing size
            '1.1.1.1 - - 03/Jul/2025:10:00:00 +0000 "GET / HTTP/1.1" 200 1',  # no brackets
        ],
    )
    def test_rejects_structurally_invalid_lines(
        self, parser: WebAccessLogParser, line: str
    ) -> None:
        with pytest.raises(ParseError):
            parse(parser, line)

    @pytest.mark.parametrize(
        "timestamp",
        ["31/Feb/2025:10:00:00 +0000", "03/Foo/2025:10:00:00 +0000", "03/Jul/2025:25:00:00 +0000",
         "03/Jul/2025:10:00:00"],
    )  # fmt: skip
    def test_rejects_invalid_timestamps(self, timestamp: str) -> None:
        with pytest.raises(ParseError):
            parse_clf_timestamp(timestamp)


def test_month_parsing_is_locale_independent() -> None:
    # strptime('%b') depends on LC_TIME; our table does not. Case-insensitive too.
    assert parse_clf_timestamp("03/JUL/2025:10:00:00 +0000").month == 7


def test_sniff_year() -> None:
    assert (
        WebAccessLogParser.sniff_year(
            '1.1.1.1 - - [03/Jul/2024:10:00:00 +0000] "GET / HTTP/1.1" 200 1'
        )
        == 2024
    )
    assert WebAccessLogParser.sniff_year("nope") is None
