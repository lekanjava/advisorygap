"""Reads Sigma detection rules and extracts their ATT&CK tags and log source.

Uses pySigma to parse each rule file properly (status, tags, logsource)
rather than hand-rolling YAML parsing. We only read rule metadata here; we
never evaluate rule logic against actual log data.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError

TECHNIQUE_RE = re.compile(r"^t\d{4}(\.\d{3})?$", re.IGNORECASE)


@dataclass(frozen=True)
class SigmaRule:
    rule_id: str
    title: str
    path: str
    status: str
    techniques: frozenset[str]
    logsource_product: str | None
    logsource_category: str | None
    logsource_service: str | None

    @property
    def is_experimental(self) -> bool:
        return self.status == "experimental"


def _technique_ids(rule) -> set[str]:
    """ATT&CK technique IDs tagged on a rule, with sub-techniques rolled up
    to also count for their parent technique."""
    techniques: set[str] = set()
    for tag in rule.tags or []:
        if tag.namespace.lower() == "attack" and TECHNIQUE_RE.match(tag.name):
            techniques.add(tag.name.upper())
    for tid in list(techniques):
        if "." in tid:
            techniques.add(tid.split(".")[0])
    return techniques


def _status_name(rule) -> str:
    return rule.status.name.lower() if rule.status is not None else "stable"


def read_rules(rules_dir: str | Path) -> list[SigmaRule]:
    """Read every Sigma rule under `rules_dir`, skipping deprecated rules and
    files that fail to parse."""
    rules_dir = Path(rules_dir)
    paths = sorted(set(rules_dir.rglob("*.yml")) | set(rules_dir.rglob("*.yaml")))

    rules: list[SigmaRule] = []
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
                SigmaRule(
                    rule_id=str(rule.id) if rule.id else path.stem,
                    title=str(rule.title) if rule.title else path.stem,
                    path=str(path),
                    status=status,
                    techniques=frozenset(_technique_ids(rule)),
                    logsource_product=logsource.product,
                    logsource_category=logsource.category,
                    logsource_service=logsource.service,
                )
            )
    return rules
