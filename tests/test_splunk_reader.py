from pathlib import Path

from advisorygap.splunk_reader import read_rules

FIXTURES = Path(__file__).parent / "fixtures" / "splunk_rules"


def test_reads_all_non_deprecated_rules():
    rules = read_rules(FIXTURES)
    # 5 fixture files, minus the one with status: deprecated
    assert len(rules) == 4
    names = {r.title for r in rules}
    assert "Old Deprecated Detection" not in names


def test_subtechnique_present_alongside_parent():
    rules = read_rules(FIXTURES)
    lsass_rule = next(r for r in rules if r.title == "LSASS Memory Dump via ProcDump")
    assert lsass_rule.techniques == frozenset({"T1003", "T1003.001"})


def test_subtechnique_only_rolls_up_to_parent():
    rules = read_rules(FIXTURES)
    smb_rule = next(r for r in rules if "7zip" in r.title)
    # mitre_attack_id only names T1560.001; T1560 must still be added.
    assert smb_rule.techniques == frozenset({"T1560", "T1560.001"})


def test_experimental_status_flagged():
    rules = read_rules(FIXTURES)
    spray_rule = next(r for r in rules if "Failed Authentication" in r.title)
    assert spray_rule.status == "experimental"
    assert spray_rule.is_experimental


def test_production_status_is_stable():
    rules = read_rules(FIXTURES)
    lsass_rule = next(r for r in rules if r.title == "LSASS Memory Dump via ProcDump")
    assert lsass_rule.status == "stable"
    assert not lsass_rule.is_experimental


def test_rule_without_mitre_attack_id_has_no_techniques():
    rules = read_rules(FIXTURES)
    generic_rule = next(r for r in rules if "Generic" in r.title)
    assert generic_rule.techniques == frozenset()


def test_data_source_and_product_captured():
    rules = read_rules(FIXTURES)
    lsass_rule = next(r for r in rules if r.title == "LSASS Memory Dump via ProcDump")
    assert lsass_rule.logsource_products == frozenset({"Splunk Enterprise Security"})
    assert lsass_rule.logsource_categories == frozenset({"Sysmon EventID 10"})
    assert lsass_rule.logsource_services == frozenset({"endpoint"})
