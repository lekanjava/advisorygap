"""Loads the log-source file: which log sources an organisation collects.

Kept deliberately short, using Sigma's own product/category/service words
(e.g. windows / process_creation, windows / ps_script, linux / auditd) so it
lines up directly with a Sigma rule's logsource block.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

if TYPE_CHECKING:
    from .sigma_reader import SigmaRule


@dataclass(frozen=True)
class LogSource:
    product: str | None = None
    category: str | None = None
    service: str | None = None

    def matches(self, rule: "SigmaRule") -> bool:
        """A log source "has" a rule's data only if every field the log
        source specifies is also what the rule needs. An unset field on the
        log source side is a wildcard."""
        return (
            (self.product is None or self.product == rule.logsource_product)
            and (self.category is None or self.category == rule.logsource_category)
            and (self.service is None or self.service == rule.logsource_service)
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


def rule_log_available(rule: "SigmaRule", log_sources: list[LogSource]) -> bool:
    return any(source.matches(rule) for source in log_sources)
