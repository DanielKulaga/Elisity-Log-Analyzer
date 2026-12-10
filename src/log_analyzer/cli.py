"""Command-line interface.

Contract (stable, documented, tested):

* Report -> stdout (or ``--output``); diagnostics -> stderr. Piping JSON into
  ``jq`` must never be corrupted by a log message.
* Exit codes::

      0  analysis completed; nothing at/above --fail-on
      1  analysis completed; findings at/above --fail-on   (CI / automation gate)
      2  usage or configuration error
      3  input error: no usable input, or --strict and data-quality issues
    130  interrupted (Ctrl+C)
"""

from __future__ import annotations

import argparse
import logging
import os
import re
import sys
import tempfile
from collections.abc import Sequence
from enum import IntEnum
from pathlib import Path

from log_analyzer import __version__
from log_analyzer.config import AppConfig, RuntimeOptions, load_config
from log_analyzer.errors import AnalyzerError, ConfigError, InputError
from log_analyzer.models import Severity
from log_analyzer.parsers import PARSERS
from log_analyzer.pipeline import STATUS_OK, AnalysisReport, Analyzer
from log_analyzer.reporting import RENDERERS

logger = logging.getLogger("log_analyzer")

_OFFSET_RE = re.compile(r"^(?P<sign>[+-])(?P<h>\d{2}):?(?P<m>\d{2})$")


class ExitCode(IntEnum):
    OK = 0
    FINDINGS = 1
    USAGE = 2
    INPUT = 3
    INTERRUPTED = 130


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _fail_on(value: str) -> Severity | None:
    return None if value.lower() == "none" else _severity(value)


def _utc_offset(value: str) -> int:
    match = _OFFSET_RE.match(value.strip())
    if not match or int(match["h"]) > 14 or int(match["m"]) > 59:
        raise argparse.ArgumentTypeError(f"invalid UTC offset {value!r} (expected e.g. +02:00)")
    minutes = int(match["h"]) * 60 + int(match["m"])
    return -minutes if match["sign"] == "-" else minutes


def _year(value: str) -> int:
    try:
        year = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid year {value!r}") from None
    if not 1970 <= year <= 9999:
        raise argparse.ArgumentTypeError("year must be between 1970 and 9999")
    return year


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-analyzer",
        description="Detect and correlate security incidents across web and auth logs.",
        epilog="Example: log-analyzer webserver.log auth.log --format json --fail-on high",
    )
    parser.add_argument("files", nargs="*", type=Path, help="log files to analyze (.gz supported)")
    parser.add_argument("-c", "--config", type=Path, help="rule file (default: built-in rules)")
    parser.add_argument("-f", "--format", choices=sorted(RENDERERS), default="text")
    parser.add_argument("-o", "--output", type=Path, help="write report to file instead of stdout")
    parser.add_argument(
        "--min-severity", type=_severity, default=Severity.INFO, metavar="LEVEL",
        help="hide results below LEVEL (info|low|medium|high|critical)",
    )  # fmt: skip
    parser.add_argument(
        "--fail-on", type=_fail_on, default=None, metavar="LEVEL",
        help="exit 1 if any incident/finding >= LEVEL (default: none)",
    )  # fmt: skip
    parser.add_argument(
        "--type", dest="forced_format", choices=sorted(PARSERS),
        help="force the input format instead of auto-detection",
    )  # fmt: skip
    parser.add_argument("--year", type=_year, help="year for syslog timestamps (default: inferred)")
    parser.add_argument(
        "--syslog-utc-offset", type=_utc_offset, default=0, metavar="+HH:MM",
        help="timezone of syslog timestamps (default: +00:00)",
    )  # fmt: skip
    parser.add_argument(
        "--disable-rule", action="append", default=[], metavar="RULE_ID",
        help="disable a rule (repeatable)",
    )  # fmt: skip
    parser.add_argument(
        "--strict", action="store_true",
        help="exit 3 on any data-quality issue (malformed lines, failed files)",
    )  # fmt: skip
    parser.add_argument("--list-rules", action="store_true", help="list rules and exit")
    parser.add_argument("--validate-config", action="store_true", help="validate config and exit")
    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument("-v", "--verbose", action="count", default=0, help="more diagnostics")
    verbosity.add_argument("-q", "--quiet", action="store_true", help="errors only")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _configure_logging(verbose: int, quiet: bool) -> None:
    level = (
        logging.ERROR if quiet else (logging.WARNING, logging.INFO, logging.DEBUG)[min(verbose, 2)]
    )
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logger.handlers[:] = [handler]
    logger.setLevel(level)
    logger.propagate = False


def _list_rules(config: AppConfig) -> str:
    rows = [f"{'ID':10} {'TYPE':10} {'SEVERITY':9} {'ENABLED':8} TITLE"]
    for rule in config.rules:
        meta = rule.metadata
        rows.append(
            f"{meta.rule_id:10} {rule.type:10} {meta.severity!s:9} "
            f"{'yes' if rule.enabled else 'no':8} {meta.title}"
        )
    return "\n".join(rows) + "\n"


def _write_output(text: str, destination: Path | None) -> None:
    if destination is None:
        sys.stdout.write(text)
        sys.stdout.flush()
        return
    # Atomic write: a crash never leaves a half-written report that a downstream job ingests.
    directory = destination.resolve().parent
    fd, tmp_name = tempfile.mkstemp(dir=directory, prefix=f".{destination.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        Path(tmp_name).replace(destination)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _exit_code(report: AnalysisReport, args: argparse.Namespace) -> ExitCode:
    if report.sources and report.usable_sources == 0:
        return ExitCode.INPUT
    if args.strict and (
        any(s.status != STATUS_OK or s.malformed for s in report.sources) or report.engine_errors
    ):
        return ExitCode.INPUT
    threshold: Severity | None = args.fail_on
    if threshold is not None:
        worst = [i.severity for i in report.incidents] + [
            f.severity for f in report.standalone_findings
        ]
        if any(sev >= threshold for sev in worst):
            return ExitCode.FINDINGS
    return ExitCode.OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose, args.quiet)

    try:
        config = load_config(args.config)
        if args.validate_config:
            config.build_detectors(args.disable_rule)
            sys.stdout.write(f"OK: {len(config.rules)} rule(s) valid in {config.source}\n")
            return ExitCode.OK
        if args.list_rules:
            sys.stdout.write(_list_rules(config))
            return ExitCode.OK
        if not args.files:
            parser.error("at least one log file is required")

        options = RuntimeOptions(
            year=args.year,
            utc_offset_minutes=args.syslog_utc_offset,
            forced_format=args.forced_format,
            disabled_rules=list(args.disable_rule),
            strict=args.strict,
        )
        report = Analyzer(config, options).run(args.files)
        rendered = RENDERERS[args.format](report, args.min_severity, args.verbose > 0)
        _write_output(rendered, args.output)
        return _exit_code(report, args)
    except ConfigError as exc:
        for problem in exc.problems:
            logger.error("config: %s", problem)
        return ExitCode.USAGE
    except InputError as exc:
        logger.error("%s", exc)
        return ExitCode.INPUT
    except AnalyzerError as exc:  # pragma: no cover - future subclasses
        logger.error("%s", exc)
        return ExitCode.USAGE
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return ExitCode.INPUT
    except KeyboardInterrupt:
        logger.error("interrupted")
        return ExitCode.INTERRUPTED


def entrypoint() -> None:  # pragma: no cover - thin wrapper
    sys.exit(main())
