"""Reads Splunk detection rules (splunk/security_content format: flat YAML
files, one per detection) and extracts their ATT&CK mapping and log source.

Confirmed against a real file from that repo (detections/endpoint/*.yml):
top-level keys `name`, `id`, `status`, `type`, `mitre_attack_id` (a flat list
of technique IDs, which may name only a sub-technique with no separate entry
for its parent - rolled up the same way Sigma's tags are), `data_source` (a
list of named sources, e.g. "Sysmon EventID 1"), `product` (a list, e.g.
"Splunk Enterprise Security"), and `category` (e.g. "endpoint").

Mapped onto this project's product/category/service axes (see
advisorygap/rules.py for why each is a set):
  - products:   `product`      (e.g. {"Splunk Enterprise", "Splunk Cloud"})
  - categories: `data_source`  (e.g. {"Sysmon EventID 1"})
  - services:   `category`     (e.g. {"endpoint"}) - Splunk's own top-level
                `category` field is the closest thing it has to a third,
                coarser axis distinct from the specific named data sources.

Those native axes are kept for reference; matching against a log-source
file uses `requirements`, the rule's data sources translated into Sigma's
words by advisorygap/datasource_map.py, so the same log-source file works for
all three formats.

`status` is mapped the same way Sigma's and Elastic's are: "deprecated" is
dropped, "production" is "stable", anything else is "experimental" - only
"production" has been confirmed from a real file; this is this project's
own simplification, not a guarantee of Splunk's full status vocabulary.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from .datasource_map import splunk_requirements
from .rules import DetectionRule, rollup_subtechniques


def _status_name(status: str | None) -> str:
    if status == "deprecated":
        return "deprecated"
    if status == "production":
        return "stable"
    return "experimental"


def read_rules(rules_dir: str | Path) -> list[DetectionRule]:
    """Read every Splunk detection under `rules_dir`, skipping deprecated
    rules and files that fail to parse."""
    rules_dir = Path(rules_dir)
    paths = sorted(set(rules_dir.rglob("*.yml")) | set(rules_dir.rglob("*.yaml")))

    rules: list[DetectionRule] = []
    for path in paths:
        try:
            data = yaml.safe_load(path.read_text())
        except yaml.YAMLError:
            continue
        if not isinstance(data, dict) or "name" not in data:
            continue

        status = _status_name(data.get("status"))
        if status == "deprecated":
            continue

        techniques = {tid.upper() for tid in (data.get("mitre_attack_id") or []) if tid}
        category = data.get("category")
        rules.append(
            DetectionRule(
                rule_id=str(data.get("id") or path.stem),
                title=str(data.get("name") or path.stem),
                path=str(path),
                status=status,
                source_format="splunk",
                techniques=rollup_subtechniques(techniques),
                logsource_products=frozenset(data.get("product") or []),
                logsource_categories=frozenset(data.get("data_source") or []),
                logsource_services=frozenset({category} if category else set()),
                requirements=splunk_requirements(list(data.get("data_source") or [])),
            )
        )
    return rules
