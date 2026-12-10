"""Machine-readable JSON report (for SIEM ingestion, CI gates, diffing).

The structure is versioned (``schema_version``) and deterministic: identical
input produces byte-identical output apart from ``generated_at`` and
``duration_seconds`` - which makes golden-file testing and diffing runs possible.
"""

from __future__ import annotations

import json
from typing import Any

from log_analyzer.correlation import kill_chain
from log_analyzer.models import Finding, Incident, Severity
from log_analyzer.pipeline import AnalysisReport

SCHEMA_VERSION = "1.0"


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    rule = finding.rule
    return {
        "id": finding.finding_id,
        "rule_id": rule.rule_id,
        "title": rule.title,
        "description": rule.description,
        "category": rule.category,
        "severity": str(finding.severity),
        "confidence": str(finding.confidence),
        "tags": list(rule.tags),
        "mitre": (
            {
                "tactic": rule.mitre.tactic,
                "technique": rule.mitre.technique,
                "name": rule.mitre.name,
            }
            if rule.mitre
            else None
        ),
        "entities": dict(sorted(finding.entities.items())),
        "related": {k: sorted(v) for k, v in sorted(finding.related.items())},
        "first_seen": finding.first_seen.isoformat(),
        "last_seen": finding.last_seen.isoformat(),
        "event_count": finding.event_count,
        "source_types": sorted(finding.source_types),
        "details": finding.details,
        "recommendation": rule.recommendation,
        "evidence": [
            {
                "file": e.source_file,
                "line": e.line_number,
                "timestamp": e.timestamp.isoformat(),
                "raw": e.excerpt,
            }
            for e in finding.evidence
        ],
    }


def incident_to_dict(incident: Incident) -> dict[str, Any]:
    return {
        "id": incident.incident_id,
        "title": incident.title,
        "severity": str(incident.severity),
        "confidence": str(incident.confidence),
        "first_seen": incident.first_seen.isoformat(),
        "last_seen": incident.last_seen.isoformat(),
        "entities": {k: sorted(v) for k, v in sorted(incident.entities.items())},
        "source_types": sorted(incident.source_types),
        "kill_chain": kill_chain(incident),
        "escalations": list(incident.escalations),
        "findings": [finding_to_dict(f) for f in incident.timeline],
    }


def report_to_dict(
    report: AnalysisReport, min_severity: Severity = Severity.INFO
) -> dict[str, Any]:
    incidents = [i for i in report.incidents if i.severity >= min_severity]
    standalone = [f for f in report.standalone_findings if f.severity >= min_severity]
    by_severity: dict[str, int] = {str(s): 0 for s in reversed(Severity)}
    for incident in incidents:
        by_severity[str(incident.severity)] += 1
    for finding in standalone:
        by_severity[str(finding.severity)] += 1
    return {
        "schema_version": SCHEMA_VERSION,
        "tool_version": report.tool_version,
        "generated_at": report.generated_at.isoformat(),
        "duration_seconds": round(report.duration_seconds, 4),
        "config_source": report.config_source,
        "syslog_year": {"value": report.syslog_year, "origin": report.syslog_year_origin},
        "summary": {
            "incidents": len(incidents),
            "standalone_findings": len(standalone),
            "by_severity": by_severity,
            "events_analyzed": report.total_events,
            "rules_evaluated": len(report.rules_evaluated),
        },
        "incidents": [incident_to_dict(i) for i in incidents],
        "findings": [finding_to_dict(f) for f in standalone],
        "sources": [
            {
                "path": s.path,
                "format": s.format,
                "status": s.status,
                "lines_read": s.lines_read,
                "events": s.events,
                "malformed": s.malformed,
                "truncated": s.truncated,
                "malformed_samples": [
                    {"line": m.line_number, "reason": m.reason, "raw": m.excerpt}
                    for m in s.malformed_samples
                ],
                "warnings": list(s.warnings),
                "error": s.error,
            }
            for s in report.sources
        ],
        "engine_errors": list(report.engine_errors),
        "state_evictions": dict(report.state_evictions),
    }


def render_json(report: AnalysisReport, min_severity: Severity = Severity.INFO) -> str:
    # ensure_ascii=True: control characters from logs are always escaped in JSON output.
    return json.dumps(
        report_to_dict(report, min_severity), indent=2, ensure_ascii=True, default=str
    )
