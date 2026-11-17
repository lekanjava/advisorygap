"""Reads Sigma detection rules and extracts their ATT&CK tags and log source.

Uses pySigma to parse each rule file properly (status, tags, logsource)
rather than hand-rolling YAML parsing. We only read rule metadata here; we
never evaluate rule logic against actual log data.
"""
from __future__ import annotations

import re
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError

from .rules import DetectionRule, rollup_subtechniques

TECHNIQUE_RE = re.compile(r"^t\d{4}(\.\d{3})?$", re.IGNORECASE)


def _technique_ids(rule) -> frozenset[str]:
    techniques: set[str] = set()
    for tag in rule.tags or []:
        if tag.namespace.lower() == "attack" and TECHNIQUE_RE.match(tag.name):
            techniques.add(tag.name.upper())
    return rollup_subtechniques(techniques)


def _status_name(rule) -> str:
    return rule.status.name.lower() if rule.status is not None else "stable"


def read_rules(rules_dir: str | Path) -> list[DetectionRule]:
    """Read every Sigma rule under `rules_dir`, skipping deprecated rules and
    files that fail to parse."""
    rules_dir = Path(rules_dir)
    paths = sorted(set(rules_dir.rglob("*.yml")) | set(rules_dir.rglob("*.yaml")))

    rules: list[DetectionRule] = []
    for path in paths:
        try:
            collection = SigmaCollection.from_yaml(path.read_text())
        except SigmaError:
            continue

        for rule in collection.rules:
            status = _status_name(rule)
            if status == "deprecated":
                continue

            logsource = rule.logsource
            rules.append(
                DetectionRule(
                    rule_id=str(rule.id) if rule.id else path.stem,
                    title=str(rule.title) if rule.title else path.stem,
                    path=str(path),
                    status=status,
                    source_format="sigma",
                    techniques=_technique_ids(rule),
                    logsource_products=frozenset({logsource.product} - {None}),
                    logsource_categories=frozenset({logsource.category} - {None}),
                    logsource_services=frozenset({logsource.service} - {None}),
                )
            )
    return rules
