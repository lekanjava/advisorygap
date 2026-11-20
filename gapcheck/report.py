"""Renders a GapReport as Markdown or HTML."""
from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .match import GapReport, Status

_TEMPLATES_DIR = Path(__file__).parent / "templates"
_STATUS_ORDER = {
    Status.NOT_COVERED: 0,
    Status.RULE_NO_LOG: 1,
    Status.RULE_LOW_QUALITY_LOG: 2,
    Status.COVERED: 3,
}


def _biggest_gaps(report: GapReport, limit: int = 10) -> list:
    ranked = sorted(
        (r for r in report.results if r.status != Status.COVERED),
        key=lambda r: _STATUS_ORDER[r.status],
    )
    return ranked[:limit]


def _env(autoescape: bool) -> Environment:
    return Environment(
        loader=FileSystemLoader(_TEMPLATES_DIR),
        autoescape=select_autoescape() if autoescape else False,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render_markdown(report: GapReport) -> str:
    template = _env(autoescape=False).get_template("report.md.j2")
    return template.render(report=report, gaps=_biggest_gaps(report))


def render_html(report: GapReport) -> str:
    template = _env(autoescape=True).get_template("report.html.j2")
    return template.render(report=report, gaps=_biggest_gaps(report))
