import json
from pathlib import Path

from advisorygap.advisory import load_advisory
from advisorygap.logs import load_log_sources
from advisorygap.match import run_match
from advisorygap.navigator import build_layer, write_layer
from advisorygap.sigma_reader import read_rules

FIXTURES = Path(__file__).parent / "fixtures"


def _load():
    advisory = load_advisory(FIXTURES / "advisory_sample.yaml")
    rules = read_rules(FIXTURES / "rules")
    return advisory, rules


def test_layer_has_required_v4_5_fields():
    advisory, rules = _load()
    report = run_match(advisory, rules, log_sources=None)
    layer = build_layer(report)

    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["layer"] == "4.5"
    assert layer["versions"]["navigator"] >= "4.9.0"
    assert isinstance(layer["name"], str) and layer["name"]


def test_layer_colors_match_status_rules_only():
    advisory, rules = _load()
    report = run_match(advisory, rules, log_sources=None)
    layer = build_layer(report)

    by_id = {t["techniqueID"]: t["color"] for t in layer["techniques"]}
    # T1486 is NOT_COVERED in rules-only mode (only an experimental rule exists)
    covered_color = by_id["T1059"]
    not_covered_color = by_id["T1486"]
    assert covered_color != not_covered_color
    assert len(layer["techniques"]) == report.total_count


def test_layer_colors_distinguish_rule_no_log_with_logs():
    advisory, rules = _load()
    log_sources = load_log_sources(FIXTURES / "logs_small_org.yaml")
    report = run_match(advisory, rules, log_sources=log_sources)
    layer = build_layer(report)

    by_id = {t["techniqueID"]: t["color"] for t in layer["techniques"]}
    # T1021.002 is RULE_NO_LOG once logs are checked (see test_match.py)
    assert by_id["T1021.002"] != by_id["T1059"]
    assert by_id["T1021.002"] != by_id["T1486"]


def test_technique_entries_have_no_tactic_field():
    # advisorygap doesn't track which tactic a technique was invoked under;
    # omitting "tactic" makes Navigator apply the color under every tactic
    # column the technique appears in, which is what's wanted here.
    advisory, rules = _load()
    report = run_match(advisory, rules, log_sources=None)
    layer = build_layer(report)
    assert all("tactic" not in t for t in layer["techniques"])


def test_legend_has_one_entry_per_status():
    advisory, rules = _load()
    report = run_match(advisory, rules, log_sources=None)
    layer = build_layer(report)
    assert len(layer["legendItems"]) == 4
    labels = {item["label"] for item in layer["legendItems"]}
    assert "covered" in labels
    assert "not covered" in labels


def test_low_quality_log_status_gets_its_own_color():
    advisory, rules = _load()
    log_sources = load_log_sources(FIXTURES / "logs_small_org_graded.yaml")
    report = run_match(advisory, rules, log_sources=log_sources, min_device_completeness=3)
    layer = build_layer(report)
    by_id = {t["techniqueID"]: t["color"] for t in layer["techniques"]}
    assert by_id["T1003"] not in {by_id["T1059"], by_id["T1021.002"], by_id["T1486"]}


def test_write_layer_produces_valid_json_file(tmp_path):
    advisory, rules = _load()
    report = run_match(advisory, rules, log_sources=None)
    out = tmp_path / "layer.json"
    write_layer(report, out)

    data = json.loads(out.read_text())
    assert data["domain"] == "enterprise-attack"
    assert len(data["techniques"]) == report.total_count
