from pathlib import Path

import pytest

from advisorygap.logs import LogSource, load_log_sources, rule_log_available, rule_log_quality
from advisorygap.rules import DetectionRule

FIXTURES = Path(__file__).parent / "fixtures"


def _rule(**logsource) -> DetectionRule:
    return DetectionRule(
        rule_id="r1",
        title="Test rule",
        path="r1.yml",
        status="stable",
        source_format="sigma",
        techniques=frozenset({"T1059"}),
        logsource_products=frozenset(logsource.get("products", set())),
        logsource_categories=frozenset(logsource.get("categories", set())),
        logsource_services=frozenset(logsource.get("services", set())),
    )


def test_unset_device_completeness_counts_as_full():
    rule = _rule(products={"windows"}, categories={"process_creation"})
    source = LogSource(product="windows", category="process_creation")
    assert rule_log_quality(rule, [source]) == 5
    assert rule_log_available(rule, [source]) is True


def test_device_completeness_is_the_best_matching_source():
    rule = _rule(products={"windows"}, categories={"process_creation", "ps_script"})
    sources = [
        LogSource(product="windows", category="process_creation", device_completeness=2),
        LogSource(product="windows", category="ps_script", device_completeness=4),
    ]
    assert rule_log_quality(rule, sources) == 4


def test_no_matching_source_returns_none():
    rule = _rule(products={"windows"}, categories={"process_creation"})
    source = LogSource(product="linux", category="auditd", device_completeness=5)
    assert rule_log_quality(rule, [source]) is None
    assert rule_log_available(rule, [source]) is False


def test_load_log_sources_reads_device_completeness(tmp_path):
    path = tmp_path / "logs.yaml"
    path.write_text(
        "sources:\n"
        "  - product: windows\n"
        "    category: process_creation\n"
        "    device_completeness: 3\n"
        "  - product: linux\n"
        "    category: auditd\n"
    )
    sources = load_log_sources(path)
    assert sources[0].device_completeness == 3
    assert sources[1].device_completeness is None
    assert sources[1].completeness == 5


def test_load_log_sources_rejects_out_of_range_completeness(tmp_path):
    path = tmp_path / "logs.yaml"
    path.write_text(
        "sources:\n"
        "  - product: windows\n"
        "    category: process_creation\n"
        "    device_completeness: 9\n"
    )
    with pytest.raises(ValueError, match="device_completeness"):
        load_log_sources(path)


def test_example_small_org_file_matches_sigma_shaped_rules():
    """Each entry in the shipped Sigma example file must match a rule shaped the
    way real SigmaHQ rules are (e.g. auditd is a `service`, not a `category`),
    or it silently matches nothing."""
    sources = load_log_sources(Path(__file__).parent.parent / "examples" / "logs-small-org.yaml")
    sigma_shaped = [
        _rule(products={"windows"}, categories={"process_creation"}),
        _rule(products={"windows"}, categories={"ps_script"}),
        _rule(products={"linux"}, services={"auditd"}),
    ]
    for rule in sigma_shaped:
        assert rule_log_available(rule, sources), rule
