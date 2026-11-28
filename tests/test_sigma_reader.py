from pathlib import Path

from advisorygap.sigma_reader import read_rules

FIXTURES = Path(__file__).parent / "fixtures" / "rules"


def test_reads_all_non_deprecated_rules():
    rules = read_rules(FIXTURES)
    # 10 fixture files, minus the one deprecated rule
    assert len(rules) == 9
    titles = {r.title for r in rules}
    assert "Old Command Interpreter Rule" not in titles


def test_subtechnique_rolls_up_to_parent():
    rules = read_rules(FIXTURES)
    lsass_rule = next(r for r in rules if r.title == "LSASS Memory Access for Credential Dumping")
    assert lsass_rule.techniques == frozenset({"T1003", "T1003.001"})


def test_combined_tags_normalized_and_deduped():
    rules = read_rules(FIXTURES)
    combo_rule = next(r for r in rules if r.title == "Encoded PowerShell Launched from cmd.exe")
    assert combo_rule.techniques == frozenset({"T1059", "T1059.001"})


def test_experimental_status_flagged():
    rules = read_rules(FIXTURES)
    ransom_rule = next(r for r in rules if "Ransomware" in r.title)
    assert ransom_rule.status == "experimental"
    assert ransom_rule.is_experimental


def test_rule_without_tags_has_no_techniques():
    rules = read_rules(FIXTURES)
    generic_rule = next(r for r in rules if r.title == "Generic Suspicious Login")
    assert generic_rule.techniques == frozenset()


def test_logsource_fields_captured():
    rules = read_rules(FIXTURES)
    ps_rule = next(r for r in rules if r.title == "Suspicious PowerShell Script Block")
    assert ps_rule.logsource_products == frozenset({"windows"})
    assert ps_rule.logsource_categories == frozenset({"ps_script"})
