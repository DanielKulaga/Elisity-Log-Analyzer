"""Parser registry and format auto-detection.

Adding a new log format = one new ``LogParser`` subclass + one line in
``PARSERS``. Nothing else in the pipeline changes (Open/Closed principle).
"""

from __future__ import annotations

from collections.abc import Sequence

from log_analyzer.parsers.auth_syslog import AuthSyslogParser
from log_analyzer.parsers.base import LogParser, ParserContext
from log_analyzer.parsers.web_access import WebAccessLogParser

PARSERS: dict[str, type[LogParser]] = {
    WebAccessLogParser.format_name: WebAccessLogParser,
    AuthSyslogParser.format_name: AuthSyslogParser,
}

#: Minimum share of sampled lines a parser must recognize to be selected.
MIN_SNIFF_RATIO = 0.5


def get_parser_class(format_name: str) -> type[LogParser]:
    try:
        return PARSERS[format_name]
    except KeyError:
        known = ", ".join(sorted(PARSERS))
        raise ValueError(f"unknown log format {format_name!r} (known: {known})") from None


def detect_format(sample_lines: Sequence[str]) -> type[LogParser] | None:
    """Pick the parser recognizing the largest share of non-empty sample lines.

    Ratio-based (not "first line wins") so a malformed first line - like the
    ``[MALFORMED ENTRY`` in the sample - does not derail detection.
    """
    lines = [line for line in sample_lines if line.strip()]
    if not lines:
        return None
    best: type[LogParser] | None = None
    best_ratio = 0.0
    for parser_cls in PARSERS.values():
        ratio = sum(1 for line in lines if parser_cls.sniff(line)) / len(lines)
        if ratio > best_ratio:
            best, best_ratio = parser_cls, ratio
    return best if best_ratio >= MIN_SNIFF_RATIO else None


__all__ = [
    "PARSERS",
    "AuthSyslogParser",
    "LogParser",
    "ParserContext",
    "WebAccessLogParser",
    "detect_format",
    "get_parser_class",
]
