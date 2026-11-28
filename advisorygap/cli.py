"""Command-line entry point.

    advisorygap --advisory advisories/aa24-038a.yaml --rules ./sigma/rules \
             --logs examples/logs-small-org.yaml --out report.html

    advisorygap --advisory advisories/aa24-038a.yaml --rules ./detection-rules/rules \
             --rules-format elastic --out report.html

    advisorygap --advisory advisories/aa24-038a.yaml --rules ./sigma/rules \
             --out report.html --navigator-layer report.layer.json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .advisory import AdvisoryError, load_advisory
from .attack_data import load_attack_data
from .elastic_reader import read_rules as read_elastic_rules
from .logs import load_log_sources
from .match import run_match
from .navigator import write_layer
from .report import render_html, render_markdown
from .sigma_reader import read_rules as read_sigma_rules
from .splunk_reader import read_rules as read_splunk_rules

READERS = {
    "sigma": read_sigma_rules,
    "elastic": read_elastic_rules,
    "splunk": read_splunk_rules,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="advisorygap", description="Detection-gap checker")
    parser.add_argument("--advisory", required=True, help="path to the advisory YAML file")
    parser.add_argument("--rules", required=True, help="path to a folder of detection rules")
    parser.add_argument(
        "--rules-format",
        choices=sorted(READERS),
        default="sigma",
        help="rule format in --rules: sigma (default), elastic, or splunk",
    )
    parser.add_argument(
        "--logs",
        help="path to a log-source YAML file in Sigma's words (optional; the same file "
        "works with every --rules-format)",
    )
    parser.add_argument(
        "--min-device-completeness",
        type=int,
        choices=range(6),
        default=0,
        help="minimum device_completeness (0-5, DeTT&CT's scale) a log source needs to "
        "count as covered rather than rule_low_quality_log; default 0 means any "
        "collected log source counts, regardless of its rating. No effect without --logs.",
    )
    parser.add_argument(
        "--attack-data",
        help="path to MITRE's enterprise-attack.json, used to validate the advisory "
        "(see scripts/fetch_attack_data.py)",
    )
    parser.add_argument("--out", required=True, help="output report path (.md or .html)")
    parser.add_argument(
        "--navigator-layer",
        help="also write an ATT&CK Navigator layer JSON file to this path (optional)",
    )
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

    rules = READERS[args.rules_format](args.rules)
    log_sources = load_log_sources(args.logs) if args.logs else None

    report = run_match(advisory, rules, log_sources, min_device_completeness=args.min_device_completeness)

    out_path = Path(args.out)
    rendered = render_markdown(report) if out_path.suffix == ".md" else render_html(report)
    out_path.write_text(rendered)

    mode = f"logs: {args.logs}" if args.logs else "rules only"
    print(
        f"{advisory.id}: {report.covered_count}/{report.total_count} techniques covered "
        f"({report.score:.0%}) [{mode}] -> {out_path}"
    )

    if args.navigator_layer:
        write_layer(report, args.navigator_layer)
        print(f"navigator layer -> {args.navigator_layer}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
