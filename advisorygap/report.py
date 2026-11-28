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


_MAX_RULE_TITLES = 5


def _title_list(rules: list) -> str:
    titles = [r.title for r in rules]
    shown = ", ".join(titles[:_MAX_RULE_TITLES])
    extra = len(titles) - _MAX_RULE_TITLES
    return f"{shown} and {extra} more" if extra > 0 else shown


def rules_text(result, logs_checked: bool) -> str:
    """The report's Rules cell for one technique.

    Rules only: the stable rules tagged with the technique. With a log file:
    only the rules that can fire with those logs, then how many others exist
    but need logs that aren't collected, and (for a gap) which logs those
    rules need most often."""
    parts = []
    usable = result.usable_rules if logs_checked else result.rules
    if usable:
        parts.append(_title_list(usable))
    unusable = len(result.rules) - len(usable)
    if logs_checked and unusable:
        noun = "rule" if unusable == 1 else "rules"
        parts.append(f"{unusable} {noun} whose logs aren't collected")
    if result.logs_needed:
        needed = ", ".join(f"{src} ({n})" for src, n in result.logs_needed)
        parts.append(f"would fire with: {needed}")
    if result.experimental_rules:
        parts.append(f"+{len(result.experimental_rules)} experimental")
    return "; ".join(parts) or "-"


def _env(autoescape: bool) -> Environment:
    return Environment(
        loader=FileSystemLoader(_TEMPLATES_DIR),
        autoescape=select_autoescape() if autoescape else False,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render_markdown(report: GapReport) -> str:
    template = _env(autoescape=False).get_template("report.md.j2")
    return template.render(report=report, gaps=_biggest_gaps(report), rules_text=rules_text)


def render_html(report: GapReport) -> str:
    template = _env(autoescape=True).get_template("report.html.j2")
    return template.render(report=report, gaps=_biggest_gaps(report), rules_text=rules_text)
