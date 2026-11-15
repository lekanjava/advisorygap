"""Command-line entry point.

    gapcheck --advisory advisories/aa24-038a.yaml --rules ./sigma/rules \
             --logs examples/logs-small-org.yaml --out report.html
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .advisory import AdvisoryError, load_advisory
from .attack_data import load_attack_data
from .logs import load_log_sources
from .match import run_match
from .report import render_html, render_markdown
from .sigma_reader import read_rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gapcheck", description="Detection-gap checker")
    parser.add_argument("--advisory", required=True, help="path to the advisory YAML file")
    parser.add_argument("--rules", required=True, help="path to a folder of Sigma rules")
    parser.add_argument("--logs", help="path to a log-source YAML file (optional)")
    parser.add_argument(
        "--attack-data",
        help="path to MITRE's enterprise-attack.json, used to validate the advisory "
        "(see scripts/fetch_attack_data.py)",
    )
    parser.add_argument("--out", required=True, help="output report path (.md or .html)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    attack_techniques = None
    if args.attack_data:
        attack_techniques = load_attack_data(args.attack_data)

    try:
        advisory = load_advisory(args.advisory, attack_techniques)
    except AdvisoryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    rules = read_rules(args.rules)
    log_sources = load_log_sources(args.logs) if args.logs else None

    report = run_match(advisory, rules, log_sources)

    out_path = Path(args.out)
    rendered = render_markdown(report) if out_path.suffix == ".md" else render_html(report)
    out_path.write_text(rendered)

    mode = f"logs: {args.logs}" if args.logs else "rules only"
    print(
        f"{advisory.id}: {report.covered_count}/{report.total_count} techniques covered "
        f"({report.score:.0%}) [{mode}] -> {out_path}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
