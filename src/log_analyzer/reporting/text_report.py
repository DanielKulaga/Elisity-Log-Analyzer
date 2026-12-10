"""Human-readable report for analysts / on-call engineers.

Layout is ordered by what a responder needs first: *what is the worst thing,
who is involved, what do I do* - then supporting detail, then data quality
(so nobody trusts a clean report produced from a file that failed to parse).

Every string that originates from log content passes through
``sanitize_for_terminal`` - log lines are attacker-controlled and can embed ANSI
escape sequences that rewrite the analyst's terminal.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import PurePath

from log_analyzer.correlation import kill_chain
from log_analyzer.models import Finding, Incident, Severity
from log_analyzer.pipeline import STATUS_OK, AnalysisReport
from log_analyzer.textutil import sanitize_for_terminal

WIDTH = 100
EXCERPT_LENGTH = 140


def _s(value: object, max_length: int | None = None) -> str:
    return sanitize_for_terminal(str(value), max_length)


def _ts(finding_or_incident: Finding | Incident) -> str:
    start = finding_or_incident.first_seen.strftime("%Y-%m-%d %H:%M:%S")
    end = finding_or_incident.last_seen.strftime("%H:%M:%S")
    return f"{start} -> {end} UTC"


def _entities(mapping: dict[str, set[str]]) -> str:
    parts = []
    for key in sorted(mapping):
        values = sorted(mapping[key])
        shown = ", ".join(values[:5]) + (f" (+{len(values) - 5})" if len(values) > 5 else "")
        parts.append(f"{key}={shown}")
    return _s("  ".join(parts)) or "-"


def _details(finding: Finding) -> Iterable[str]:
    details = finding.details
    if "matched_patterns" in details:
        yield "patterns: " + ", ".join(details["matched_patterns"])
    if "distinct_values" in details:
        yield f"distinct {details.get('metric', '').replace('distinct ', '')}: " + ", ".join(
            details["distinct_values"]
        )
    if "failures_before_success" in details:
        yield f"{details['failures_before_success']} failures before success"
    for name, values in sorted(details.get("observed", {}).items()):
        yield f"{name}: " + ", ".join(str(v) for v in values)


def _render_finding(finding: Finding, indent: str, lines: list[str], *, verbose: bool) -> None:
    mitre = f"  [{finding.rule.mitre.technique}]" if finding.rule.mitre else ""
    lines.append(
        f"{indent}[{str(finding.severity).upper():8}] {finding.rule.rule_id}  "
        f"{_s(finding.rule.title)}{mitre}"
    )
    sub = indent + "    "
    lines.append(
        f"{sub}{_ts(finding)}  events={finding.event_count}  confidence={finding.confidence}  "
        f"entity={_entities({k: {v} for k, v in finding.entities.items()})}"
    )
    for detail in _details(finding):
        lines.append(f"{sub}{_s(detail, WIDTH)}")
    evidence = finding.evidence if verbose else finding.evidence[:3]
    for ref in evidence:
        name = PurePath(ref.source_file).name
        lines.append(f"{sub}> {_s(name)}:{ref.line_number}  {_s(ref.excerpt, EXCERPT_LENGTH)}")
    hidden = len(finding.evidence) - len(evidence)
    if hidden > 0 or finding.event_count > len(finding.evidence):
        lines.append(f"{sub}  ... {finding.event_count - len(evidence)} more event(s)")


def _rule(title: str) -> list[str]:
    return ["-" * WIDTH, f" {title}", "-" * WIDTH]


def _header(
    report: AnalysisReport, incidents: list[Incident], standalone: list[Finding], floor: Severity
) -> list[str]:
    bar = "=" * WIDTH
    counts: dict[Severity, int] = dict.fromkeys(Severity, 0)
    for incident in incidents:
        counts[incident.severity] += 1
    for finding in standalone:
        counts[finding.severity] += 1
    summary = "  ".join(f"{s.name}: {counts[s]}" for s in reversed(Severity) if s >= floor)
    lines = [
        bar,
        " SECURITY LOG ANALYSIS REPORT",
        bar,
        f" Inputs: {len(report.sources)} file(s), {report.total_events} events analyzed, "
        f"{len(report.rules_evaluated)} rules, {report.duration_seconds:.3f}s",
        f" Syslog year: {report.syslog_year} ({report.syslog_year_origin})",
        f" Result: {len(incidents)} incident(s), {len(standalone)} standalone finding(s)",
        f" By severity: {summary}",
        "",
    ]
    if not incidents and not standalone:
        lines += [" No findings at or above the selected severity.", ""]
    return lines


def _incident_section(incidents: list[Incident], *, verbose: bool) -> list[str]:
    lines = _rule("INCIDENTS (correlated findings, highest priority first)")
    for number, incident in enumerate(incidents, 1):
        lines += [
            "",
            f" #{number} [{str(incident.severity).upper()}] {_s(incident.title)}  "
            f"({incident.incident_id}, confidence: {incident.confidence})",
            f"     When:       {_ts(incident)}",
            f"     Entities:   {_entities(incident.entities)}",
            f"     Sources:    {', '.join(sorted(incident.source_types))}",
            f"     Kill chain: {' -> '.join(kill_chain(incident)) or '-'}",
        ]
        if len(incident.escalations) > 1:
            lines.append(f"     Also:       {'; '.join(incident.escalations[1:])}")
        lines.append("     Timeline:")
        for finding in incident.timeline:
            _render_finding(finding, "       ", lines, verbose=verbose)
        lines.append("     Recommended actions:")
        seen: set[str] = set()
        for finding in sorted(incident.findings, key=lambda f: -f.severity):
            rec = finding.rule.recommendation
            if rec and rec not in seen:
                seen.add(rec)
                lines.append(f"       - {_s(rec)}")
    lines.append("")
    return lines


def _standalone_section(findings: list[Finding], *, verbose: bool) -> list[str]:
    lines = _rule("STANDALONE FINDINGS")
    for finding in findings:
        lines.append("")
        _render_finding(finding, " ", lines, verbose=verbose)
        if finding.rule.recommendation:
            lines.append(f"     Action: {_s(finding.rule.recommendation)}")
    lines.append("")
    return lines


def _quality_section(report: AnalysisReport) -> list[str]:
    lines = _rule("DATA QUALITY")
    for source in report.sources:
        flag = "OK " if source.status == STATUS_OK else source.status.upper()
        lines.append(
            f" [{flag}] {_s(source.path)}  format={source.format or '-'}  "
            f"lines={source.lines_read}  events={source.events}  "
            f"malformed={source.malformed}  truncated={source.truncated}"
        )
        if source.error:
            lines.append(f"        error: {_s(source.error)}")
        lines += [f"        warning: {_s(w)}" for w in source.warnings]
        lines += [
            f"        line {m.line_number}: {_s(m.reason)} | {_s(m.excerpt, 80)}"
            for m in source.malformed_samples
        ]
    lines += [f" [ENGINE] {_s(error)}" for error in report.engine_errors]
    lines += [
        f" [CAPACITY] {rule_id}: {count} tracked key(s) evicted - raise max_tracked_keys"
        for rule_id, count in sorted(report.state_evictions.items())
    ]
    return lines


def render_text(
    report: AnalysisReport, min_severity: Severity = Severity.INFO, *, verbose: bool = False
) -> str:
    incidents = [i for i in report.incidents if i.severity >= min_severity]
    standalone = [f for f in report.standalone_findings if f.severity >= min_severity]
    lines = _header(report, incidents, standalone, min_severity)
    if incidents:
        lines += _incident_section(incidents, verbose=verbose)
    if standalone:
        lines += _standalone_section(standalone, verbose=verbose)
    lines += _quality_section(report)
    lines.append("=" * WIDTH)
    return "\n".join(lines) + "\n"
