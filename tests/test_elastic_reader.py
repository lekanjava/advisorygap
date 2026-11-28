from pathlib import Path

from advisorygap.elastic_reader import read_rules

FIXTURES = Path(__file__).parent / "fixtures" / "elastic_rules"


def test_reads_all_non_deprecated_rules():
    rules = read_rules(FIXTURES)
    # 5 fixture files, minus the one with maturity = "deprecated"
    assert len(rules) == 4
    titles = {r.title for r in rules}
    assert "Old Deprecated Rule" not in titles


def test_subtechnique_rolls_up_to_parent():
    rules = read_rules(FIXTURES)
    lsass_rule = next(r for r in rules if r.title == "LSASS Memory Access")
    assert lsass_rule.techniques == frozenset({"T1003", "T1003.001"})


def test_development_maturity_flagged_experimental():
    rules = read_rules(FIXTURES)
    web_shell = next(r for r in rules if "Web Shell" in r.title)
    assert web_shell.status == "experimental"
    assert web_shell.is_experimental
    assert web_shell.techniques == frozenset({"T1505.003", "T1505"})


def test_production_maturity_is_stable():
    rules = read_rules(FIXTURES)
    ps_rule = next(r for r in rules if r.title == "Suspicious PowerShell Execution")
    assert ps_rule.status == "stable"
    assert not ps_rule.is_experimental


def test_rule_without_threat_mapping_has_no_techniques():
    rules = read_rules(FIXTURES)
    generic_rule = next(r for r in rules if "Generic" in r.title)
    assert generic_rule.techniques == frozenset()


def test_index_patterns_captured_as_categories():
    rules = read_rules(FIXTURES)
    ps_rule = next(r for r in rules if r.title == "Suspicious PowerShell Execution")
    assert ps_rule.logsource_products == frozenset({"elastic"})
    assert ps_rule.logsource_categories == frozenset({"winlogbeat-*", "logs-windows.powershell*"})
    assert ps_rule.logsource_services == frozenset()
