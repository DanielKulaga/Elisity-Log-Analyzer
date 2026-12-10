"""Parser contract.

A parser turns *one line* into *one* :class:`LogEvent` or raises
:class:`ParseError`. Parsers are stateful per file (e.g. syslog year rollover),
so the registry creates a fresh instance for every input file.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar

from log_analyzer.models import LogEvent


@dataclass(frozen=True, slots=True)
class ParserContext:
    """Cross-file knowledge a parser may need.

    ``default_year``: traditional syslog has no year; it is inferred from other
    sources (or ``--year``) so that auth and web events land on the same timeline.
    ``utc_offset_minutes``: syslog has no timezone either.
    """

    default_year: int
    utc_offset_minutes: int = 0


class LogParser(ABC):
    #: Stable identifier used in config, CLI (``--type``) and reports.
    format_name: ClassVar[str]
    #: Logical source category placed on every event (``web_access``, ``auth``).
    source_type: ClassVar[str]

    def __init__(self, context: ParserContext) -> None:
        self.context = context

    @classmethod
    @abstractmethod
    def sniff(cls, line: str) -> bool:
        """Cheap structural check used for format auto-detection."""

    @classmethod
    def sniff_year(cls, line: str) -> int | None:
        """Return the year encoded in ``line`` if the format carries one."""
        return None

    @abstractmethod
    def parse(self, line: str, *, source_file: str, line_number: int) -> LogEvent:
        """Parse a single (already newline-stripped) line or raise ``ParseError``."""
