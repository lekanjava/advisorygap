"""Reads Elastic detection rules (elastic/detection-rules format: TOML files
with a [metadata] table and a [rule] table) and extracts their ATT&CK
mapping and log source.

Uses the standard library's `tomllib`, so no new dependency - Python 3.11+
(this project's minimum) ships it. We only read rule metadata here; we never
evaluate `rule.query` against actual log data.

Elastic has no product/category/service triple like Sigma's. The closest
analog is `rule.index`, the list of index patterns the rule queries - every
pattern in that list is treated as an acceptable "category" value (see
advisorygap/rules.py on why this is a set, not a single value). "product" is
fixed to "elastic" so a log-source file can select Elastic rules at all;
there's no natural third axis, so "service" is always empty. Those native
axes are kept for reference; matching against a log-source file uses
`requirements`, the rule's data sources translated into Sigma's words by
advisorygap/datasource_map.py, so the same log-source file works for all
three formats.

Maturity (`metadata.maturity`) is mapped onto this project's three-way
status the same way Sigma's is: "deprecated" rules are dropped; "production"
is "stable"; anything else ("development", "experimental", "beta") is
treated as "experimental" - a simplification of Elastic's own maturity
levels onto this tool's narrower vocabulary, not an upstream guarantee.
"""
from __future__ import annotations

import tomllib
from pathlib import Path

from .datasource_map import elastic_requirements
from .rules import DetectionRule, rollup_subtechniques


def _technique_ids(rule_table: dict) -> frozenset[str]:
    techniques: set[str] = set()
    for threat in rule_table.get("threat", []):
        for technique in threat.get("technique", []):
            tid = technique.get("id")
            if tid:
                techniques.add(tid.upper())
            for sub in technique.get("subtechnique", []):
                sid = sub.get("id")
                if sid:
                    techniques.add(sid.upper())
    return rollup_subtechniques(techniques)


def _status_name(maturity: str | None) -> str:
    if maturity == "deprecated":
        return "deprecated"
    if maturity == "production":
        return "stable"
    return "experimental"


def read_rules(rules_dir: str | Path) -> list[DetectionRule]:
    """Read every Elastic rule under `rules_dir`, skipping deprecated rules
    and files that fail to parse."""
    rules_dir = Path(rules_dir)
    paths = sorted(rules_dir.rglob("*.toml"))

    rules: list[DetectionRule] = []
    for path in paths:
        try:
            data = tomllib.loads(path.read_text())
        except tomllib.TOMLDecodeError:
            continue

        rule_table = data.get("rule")
        if not rule_table:
            continue

        maturity = data.get("metadata", {}).get("maturity")
        status = _status_name(maturity)
        if status == "deprecated":
            continue

        index = [p for p in rule_table.get("index", []) if p]
        rules.append(
            DetectionRule(
                rule_id=rule_table.get("rule_id") or path.stem,
                title=rule_table.get("name") or path.stem,
                path=str(path),
                status=status,
                source_format="elastic",
                techniques=_technique_ids(rule_table),
                logsource_products=frozenset({"elastic"}),
                logsource_categories=frozenset(index),
                logsource_services=frozenset(),
                requirements=elastic_requirements(rule_table),
            )
        )
    return rules
