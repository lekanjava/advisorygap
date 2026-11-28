"""Loads the log-source file: which log sources an organisation collects.

One entry is one product/category/service triple, in whichever rule
ecosystem's own vocabulary applies (Sigma's lowercase words for Sigma rules -
e.g. windows / process_creation; Elastic's literal index patterns for
Elastic rules; Splunk's literal product/data_source strings for Splunk
rules). A rule can offer more than one acceptable value per axis (e.g. an
Elastic rule's several index patterns), so a log source "has" a rule's data
if its own single value is *one of* the rule's - see advisorygap/rules.py.

An entry can optionally carry a `device_completeness` score, 0-5, using
DeTT&CT's own scale and wording for that one dimension of its five-dimension
data-source quality score
(https://github.com/rabobank-cdc/DeTTECT/wiki/Data-quality-scoring):

  0  None       do not know / not documented / not applicable
  1  Poor       available from 1-25% of devices
  2  Fair       available from 26-50% of devices
  3  Good       available from 51-75% of devices
  4  Very good  available from 76-99% of devices
  5  Excellent  available for 100% of devices

This is deliberately one of DeTT&CT's five dimensions, not all of them -
data field completeness, timeliness, consistency, and retention still aren't
tracked here at all (see docs/comparison.md). An entry that omits this field
is treated as fully available (score 5), so files written before this field
existed behave exactly as they did before.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

if TYPE_CHECKING:
    from .rules import DetectionRule, SigmaLogSource

_FULL_COMPLETENESS = 5


@dataclass(frozen=True)
class LogSource:
    product: str | None = None
    category: str | None = None
    service: str | None = None
    device_completeness: int | None = None

    def matches(self, rule: "DetectionRule") -> bool:
        """A log source "has" a rule's data only if every field the log
        source specifies is also one the rule needs. An unset field on the
        log source side is a wildcard."""
        return (
            (self.product is None or self.product in rule.logsource_products)
            and (self.category is None or self.category in rule.logsource_categories)
            and (self.service is None or self.service in rule.logsource_services)
        )

    def matches_sigma(self, needed: "SigmaLogSource") -> bool:
        """Same rule as `matches`, for one (product, category, service) log
        source in Sigma's words: every field this log source specifies must
        equal the needed one. An unset field on the log source side is a
        wildcard; a field the log source sets but the need leaves unset
        does not match."""
        product, category, service = needed
        return (
            (self.product is None or self.product == product)
            and (self.category is None or self.category == category)
            and (self.service is None or self.service == service)
        )

    @property
    def completeness(self) -> int:
        return self.device_completeness if self.device_completeness is not None else _FULL_COMPLETENESS


def load_log_sources(path: str | Path) -> list[LogSource]:
    raw = yaml.safe_load(Path(path).read_text()) or {}
    sources = []
    for entry in raw.get("sources", []):
        completeness = entry.get("device_completeness")
        if completeness is not None and not (0 <= completeness <= 5):
            raise ValueError(
                f"{path}: device_completeness must be 0-5, got {completeness!r}"
            )
        sources.append(
            LogSource(
                product=entry.get("product"),
                category=entry.get("category"),
                service=entry.get("service"),
                device_completeness=completeness,
            )
        )
    return sources


def rule_log_quality(rule: "DetectionRule", log_sources: list[LogSource]) -> int | None:
    """The best device_completeness score among log sources that match this
    rule, or None if no log source matches it at all.

    For a rule with `requirements` (Elastic, Splunk): each alternative is
    met only if every log source it needs is collected, and its quality is
    the lowest of those sources' scores (a chain is as good as its weakest
    link). The rule's quality is the best alternative's."""
    if rule.requirements is not None:
        best: int | None = None
        for alternative in rule.requirements:
            scores = []
            for needed in alternative:
                matching = [s.completeness for s in log_sources if s.matches_sigma(needed)]
                if not matching:
                    break
                scores.append(max(matching))
            else:
                if scores and (best is None or min(scores) > best):
                    best = min(scores)
        return best
    matching = [source.completeness for source in log_sources if source.matches(rule)]
    return max(matching) if matching else None


def rule_log_available(rule: "DetectionRule", log_sources: list[LogSource]) -> bool:
    return rule_log_quality(rule, log_sources) is not None
