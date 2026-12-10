"""Exception hierarchy.

Every error the tool raises deliberately derives from :class:`AnalyzerError` so
the CLI can map *expected* failures to clean messages and exit codes, while
genuinely unexpected exceptions still surface with a traceback (in verbose mode).
"""

from __future__ import annotations


class AnalyzerError(Exception):
    """Base class for all expected, user-facing errors."""


class ConfigError(AnalyzerError):
    """The rule/configuration file is missing, unparsable or semantically invalid.

    Carries a list of individual problems so users can fix them all in one pass
    instead of playing whack-a-mole with one error per run.
    """

    def __init__(self, problems: list[str] | str) -> None:
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


class InputError(AnalyzerError):
    """An input file cannot be used (missing, directory, unreadable, binary...)."""


class ParseError(Exception):
    """A single log line could not be parsed.

    Deliberately *not* an :class:`AnalyzerError`: a malformed line is an
    expected data-quality event that is counted and reported, never fatal.
    """

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)
