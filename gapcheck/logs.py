"""Loads the log-source file: which log sources an organisation collects.

One entry is one product/category/service triple, in whichever rule
ecosystem's own vocabulary applies (Sigma's lowercase words for Sigma rules -
e.g. windows / process_creation; Elastic's literal index patterns for
Elastic rules; Splunk's literal product/data_source strings for Splunk
rules). A rule can offer more than one acceptable value per axis (e.g. an
Elastic rule's several index patterns), so a log source "has" a rule's data
if its own single value is *one of* the rule's - see gapcheck/rules.py.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

if TYPE_CHECKING:
    from .rules import DetectionRule


@dataclass(frozen=True)
class LogSource:
    product: str | None = None
    category: str | None = None
    service: str | None = None

    def matches(self, rule: "DetectionRule") -> bool:
        """A log source "has" a rule's data only if every field the log
        source specifies is also one the rule needs. An unset field on the
        log source side is a wildcard."""
        return (
            (self.product is None or self.product in rule.logsource_products)
            and (self.category is None or self.category in rule.logsource_categories)
            and (self.service is None or self.service in rule.logsource_services)
        )


def load_log_sources(path: str | Path) -> list[LogSource]:
    raw = yaml.safe_load(Path(path).read_text()) or {}
    return [
        LogSource(
            product=entry.get("product"),
            category=entry.get("category"),
            service=entry.get("service"),
        )
        for entry in raw.get("sources", [])
    ]


def rule_log_available(rule: "DetectionRule", log_sources: list[LogSource]) -> bool:
    return any(source.matches(rule) for source in log_sources)
