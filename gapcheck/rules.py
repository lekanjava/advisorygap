"""The common detection-rule shape every format reader produces.

Sigma, Elastic, and Splunk each describe a rule's log source differently -
Sigma has one product/category/service triple; Elastic has a list of index
patterns; Splunk has a list of named data sources. Rather than pick one
rule's-eye vocabulary as the standard, each axis here is a *set* of values
the rule could be satisfied by, and a log source "has" a rule's data if the
log source's own value (set by the org, one value per axis) appears in that
set. For Sigma this collapses back to the single value it always had.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    title: str
    path: str
    status: str  # "stable" | "experimental" | "deprecated"
    source_format: str  # "sigma" | "elastic" | "splunk"
    techniques: frozenset[str]
    logsource_products: frozenset[str]
    logsource_categories: frozenset[str]
    logsource_services: frozenset[str]

    @property
    def is_experimental(self) -> bool:
        return self.status == "experimental"


def rollup_subtechniques(technique_ids: set[str]) -> frozenset[str]:
    """A sub-technique (T1003.001) also counts for its parent (T1003),
    because an advisory may name only the parent."""
    rolled = set(technique_ids)
    for tid in list(rolled):
        if "." in tid:
            rolled.add(tid.split(".")[0])
    return frozenset(rolled)
