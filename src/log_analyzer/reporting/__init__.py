"""Report renderers. Add a format = add a function + one registry entry."""

from __future__ import annotations

from collections.abc import Callable

from log_analyzer.models import Severity
from log_analyzer.pipeline import AnalysisReport
from log_analyzer.reporting.json_report import render_json, report_to_dict
from log_analyzer.reporting.text_report import render_text

Renderer = Callable[[AnalysisReport, Severity, bool], str]


def _text(report: AnalysisReport, min_severity: Severity, verbose: bool) -> str:
    return render_text(report, min_severity, verbose=verbose)


def _json(report: AnalysisReport, min_severity: Severity, verbose: bool) -> str:
    return render_json(report, min_severity)


RENDERERS: dict[str, Renderer] = {"text": _text, "json": _json}

__all__ = ["RENDERERS", "Renderer", "render_json", "render_text", "report_to_dict"]
