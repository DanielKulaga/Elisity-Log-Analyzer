"""Analysis pipeline: ingest -> parse -> detect -> correlate -> report model.

Data flow::

    file A --iter_lines--> parser A --\\
                                       heapq.merge(by timestamp) --> detectors --> findings
    file B --iter_lines--> parser B --/                                              |
                                                                      correlation engine
                                                                                     |
                                                                             AnalysisReport

Key properties
--------------
* **Streaming end-to-end.** Each file is a generator; ``heapq.merge`` keeps one
  pending event per file. Memory is O(files + detector state), not O(lines).
* **Fault isolation.** A missing/binary/unreadable file, or a detector that
  crashes on a weird event, is recorded in the report and the run continues.
  Partial results with an explicit data-quality section beat no results.
* **One timeline.** Syslog has no year; it is inferred from year-bearing sources
  so cross-file correlation works without the user knowing about the problem.
"""

from __future__ import annotations

import heapq
import logging
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from log_analyzer import __version__
from log_analyzer.config import AppConfig, RuntimeOptions
from log_analyzer.correlation import CorrelationEngine
from log_analyzer.detectors import Detector
from log_analyzer.errors import InputError, ParseError
from log_analyzer.ingest import iter_lines, read_sample
from log_analyzer.models import Finding, Incident, LogEvent
from log_analyzer.parsers import LogParser, ParserContext, detect_format, get_parser_class

logger = logging.getLogger(__name__)

STATUS_OK = "ok"
STATUS_DEGRADED = "degraded"
STATUS_FAILED = "failed"


@dataclass(frozen=True, slots=True)
class MalformedSample:
    line_number: int
    reason: str
    excerpt: str


@dataclass(slots=True)
class SourceReport:
    """Per-input data-quality record (as important as the findings themselves)."""

    path: str
    format: str | None = None
    status: str = STATUS_OK
    lines_read: int = 0
    blank_lines: int = 0
    events: int = 0
    malformed: int = 0
    truncated: int = 0
    malformed_samples: list[MalformedSample] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def malformed_ratio(self) -> float:
        considered = self.lines_read - self.blank_lines
        return self.malformed / considered if considered else 0.0


@dataclass(slots=True)
class AnalysisReport:
    tool_version: str
    generated_at: datetime
    config_source: str
    syslog_year: int
    syslog_year_origin: str
    sources: list[SourceReport]
    incidents: list[Incident]
    standalone_findings: list[Finding]
    rules_evaluated: list[str]
    duration_seconds: float
    engine_errors: list[str] = field(default_factory=list)
    state_evictions: dict[str, int] = field(default_factory=dict)

    @property
    def all_findings(self) -> list[Finding]:
        return [f for i in self.incidents for f in i.findings] + list(self.standalone_findings)

    @property
    def total_events(self) -> int:
        return sum(s.events for s in self.sources)

    @property
    def usable_sources(self) -> int:
        return sum(1 for s in self.sources if s.status != STATUS_FAILED)


@dataclass(slots=True)
class _SourcePlan:
    path: Path
    report: SourceReport
    parser_cls: type[LogParser] | None = None
    sample: list[str] = field(default_factory=list)


class Analyzer:
    def __init__(
        self,
        config: AppConfig,
        options: RuntimeOptions | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.config = config
        self.options = options or RuntimeOptions()
        self._clock = clock

    # ------------------------------------------------------------------ public
    def run(self, paths: Sequence[Path]) -> AnalysisReport:
        started = time.perf_counter()
        detectors = self.config.build_detectors(self.options.disabled_rules)
        plans = [self._plan(path) for path in paths]
        year, origin = self._resolve_year(plans)
        context = ParserContext(
            default_year=year, utc_offset_minutes=self.options.utc_offset_minutes
        )

        streams = [self._stream(plan, context) for plan in plans if plan.parser_cls is not None]
        engine_errors: list[str] = []
        active = list(detectors)
        for event in heapq.merge(*streams, key=lambda e: e.timestamp):
            active = self._dispatch(event, active, engine_errors)

        findings: list[Finding] = []
        for detector in active:
            findings.extend(detector.finalize())
        result = CorrelationEngine(self.config.correlation).correlate(findings)

        return AnalysisReport(
            tool_version=__version__,
            generated_at=self._clock(),
            config_source=self.config.source,
            syslog_year=year,
            syslog_year_origin=origin,
            sources=[plan.report for plan in plans],
            incidents=result.incidents,
            standalone_findings=result.standalone,
            rules_evaluated=[d.rule.rule_id for d in detectors],
            duration_seconds=time.perf_counter() - started,
            engine_errors=engine_errors,
            state_evictions={
                d.rule.rule_id: d.state_evictions for d in detectors if d.state_evictions
            },
        )

    # ------------------------------------------------------------------ stages
    @staticmethod
    def _dispatch(event: LogEvent, detectors: list[Detector], errors: list[str]) -> list[Detector]:
        failed: list[Detector] = []
        for detector in detectors:
            try:
                detector.process(event)
            except Exception as exc:
                message = (
                    f"rule {detector.rule.rule_id} disabled after error on "
                    f"{event.source_file}:{event.line_number}: {type(exc).__name__}: {exc}"
                )
                logger.exception(message)
                errors.append(message)
                failed.append(detector)
        return [d for d in detectors if d not in failed] if failed else detectors

    def _plan(self, path: Path) -> _SourcePlan:
        plan = _SourcePlan(path=path, report=SourceReport(path=str(path)))
        settings = self.config.settings
        try:
            plan.sample = read_sample(path, settings.sniff_lines, settings.max_line_length)
        except InputError as exc:
            return self._fail(plan, str(exc))

        if self.options.forced_format:
            plan.parser_cls = get_parser_class(self.options.forced_format)
        else:
            plan.parser_cls = detect_format(plan.sample)
            if plan.parser_cls is None:
                if not any(line.strip() for line in plan.sample):
                    plan.report.status = STATUS_OK
                    plan.report.warnings.append("file is empty")
                    logger.warning("%s: file is empty", path)
                    return plan
                return self._fail(plan, "unrecognized log format (use --type to force one)")
        plan.report.format = plan.parser_cls.format_name
        logger.info("%s: detected format %s", path, plan.report.format)
        return plan

    @staticmethod
    def _fail(plan: _SourcePlan, message: str) -> _SourcePlan:
        plan.report.status = STATUS_FAILED
        plan.report.error = message
        plan.parser_cls = None
        logger.error("%s", message)
        return plan

    def _resolve_year(self, plans: Sequence[_SourcePlan]) -> tuple[int, str]:
        if self.options.year is not None:
            return self.options.year, "--year option"
        for plan in plans:
            if plan.parser_cls is None:
                continue
            for line in plan.sample:
                year = plan.parser_cls.sniff_year(line)
                if year is not None:
                    return year, f"inferred from {plan.path.name}"
        year = self._clock().year
        needs_year = any(
            p.parser_cls is not None and p.parser_cls.format_name == "auth_syslog" for p in plans
        )
        if needs_year:
            logger.warning(
                "syslog timestamps carry no year; assuming %s (override with --year)", year
            )
        return year, "current year (assumed)"

    def _stream(self, plan: _SourcePlan, context: ParserContext) -> Iterator[LogEvent]:
        assert plan.parser_cls is not None
        parser = plan.parser_cls(context)
        report = plan.report
        settings = self.config.settings
        source_file = str(plan.path)
        try:
            for raw in iter_lines(plan.path, settings.max_line_length):
                report.lines_read += 1
                if not raw.text.strip():
                    report.blank_lines += 1
                    continue
                if raw.truncated:
                    report.truncated += 1
                try:
                    event = parser.parse(raw.text, source_file=source_file, line_number=raw.number)
                except ParseError as exc:
                    report.malformed += 1
                    if len(report.malformed_samples) < settings.malformed_sample_size:
                        report.malformed_samples.append(
                            MalformedSample(raw.number, exc.reason, raw.text[:200])
                        )
                    logger.debug("%s:%d malformed: %s", source_file, raw.number, exc.reason)
                    continue
                report.events += 1
                yield event
        except InputError as exc:
            report.status = STATUS_DEGRADED if report.events else STATUS_FAILED
            report.error = str(exc)
            logger.error("%s", exc)
            return
        self._assess_quality(report)

    def _assess_quality(self, report: SourceReport) -> None:
        if report.malformed:
            report.warnings.append(f"{report.malformed} malformed line(s) skipped")
        if report.truncated:
            report.warnings.append(
                f"{report.truncated} line(s) exceeded {self.config.settings.max_line_length} bytes "
                "and were truncated"
            )
        if report.malformed_ratio > self.config.settings.max_malformed_ratio:
            report.status = STATUS_DEGRADED
            report.warnings.append(
                f"{report.malformed_ratio:.0%} of lines malformed - wrong format or corrupted file?"
            )
