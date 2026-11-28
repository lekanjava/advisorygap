"""Matches advisory techniques against Sigma rules and, optionally, collected logs.

Four statuses per technique:
  covered              - a stable rule exists and (if a log file was given)
                         its log source is collected, at or above
                         min_device_completeness
  rule_low_quality_log - a stable rule exists and its log source is
                         collected, but below min_device_completeness
  rule_no_log          - a stable rule exists, but none of its log sources
                         are collected at all
  not_covered          - no stable rule exists at all

If no log-source file is given, a technique is covered as soon as a rule
exists for it (rules-only mode) - rule_no_log and rule_low_quality_log
cannot occur. If a log-source file is given but min_device_completeness is
left at its default (0), rule_low_quality_log cannot occur either - any
collected log source counts, regardless of its device_completeness score
(advisorygap/logs.py), which is this module's old, pre-grading behaviour.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .advisory import Advisory, AdvisoryTechnique
from .logs import LogSource, rule_log_quality
from .rules import DetectionRule


class Status(str, Enum):
    COVERED = "covered"
    RULE_LOW_QUALITY_LOG = "rule_low_quality_log"
    RULE_NO_LOG = "rule_no_log"
    NOT_COVERED = "not_covered"


@dataclass(frozen=True)
class TechniqueResult:
    technique: AdvisoryTechnique
    status: Status
    rules: list[DetectionRule]
    experimental_rules: list[DetectionRule]


@dataclass(frozen=True)
class GapReport:
    advisory: Advisory
    results: list[TechniqueResult]
    logs_checked: bool

    @property
    def covered_count(self) -> int:
        return sum(1 for r in self.results if r.status == Status.COVERED)

    @property
    def total_count(self) -> int:
        return len(self.results)

    @property
    def score(self) -> float:
        return self.covered_count / self.total_count if self.total_count else 0.0


def _rules_for_technique(tid: str, rules: list[DetectionRule]) -> list[DetectionRule]:
    return [r for r in rules if tid in r.techniques]


def _best_log_quality(stable: list[DetectionRule], log_sources: list[LogSource]) -> int | None:
    qualities = [rule_log_quality(r, log_sources) for r in stable]
    qualities = [q for q in qualities if q is not None]
    return max(qualities) if qualities else None


def run_match(
    advisory: Advisory,
    rules: list[DetectionRule],
    log_sources: list[LogSource] | None = None,
    min_device_completeness: int = 0,
) -> GapReport:
    results = []
    for technique in advisory.techniques:
        matching = _rules_for_technique(technique.id, rules)
        stable = [r for r in matching if not r.is_experimental]
        experimental = [r for r in matching if r.is_experimental]

        if not stable:
            status = Status.NOT_COVERED
        elif log_sources is None:
            status = Status.COVERED
        else:
            quality = _best_log_quality(stable, log_sources)
            if quality is None:
                status = Status.RULE_NO_LOG
            elif quality >= min_device_completeness:
                status = Status.COVERED
            else:
                status = Status.RULE_LOW_QUALITY_LOG

        results.append(
            TechniqueResult(
                technique=technique,
                status=status,
                rules=stable,
                experimental_rules=experimental,
            )
        )

    return GapReport(advisory=advisory, results=results, logs_checked=log_sources is not None)
