from pathlib import Path

from advisorygap.advisory import load_advisory
from advisorygap.cli import main
from advisorygap.match import run_match
from advisorygap.report import render_html, render_markdown
from advisorygap.sigma_reader import read_rules

FIXTURES = Path(__file__).parent / "fixtures"


def test_render_markdown_contains_score_and_techniques():
    advisory = load_advisory(FIXTURES / "advisory_sample.yaml")
    rules = read_rules(FIXTURES / "rules")
    report = run_match(advisory, rules, log_sources=None)
    text = render_markdown(report)
    assert "TEST-0001" in text
    assert "T1486" in text
    assert "4 / 5 techniques covered" in text


def test_render_html_escapes_and_contains_table():
    advisory = load_advisory(FIXTURES / "advisory_sample.yaml")
    rules = read_rules(FIXTURES / "rules")
    report = run_match(advisory, rules, log_sources=None)
    html = render_html(report)
    assert "<table>" in html
    assert "T1059.001" in html


def test_cli_writes_html_report(tmp_path):
    out = tmp_path / "report.html"
    rc = main([
        "--advisory", str(FIXTURES / "advisory_sample.yaml"),
        "--rules", str(FIXTURES / "rules"),
        "--logs", str(FIXTURES / "logs_small_org.yaml"),
        "--out", str(out),
    ])
    assert rc == 0
    assert out.exists()
    assert "rule_no_log" in out.read_text()


def test_cli_writes_markdown_report(tmp_path):
    out = tmp_path / "report.md"
    rc = main([
        "--advisory", str(FIXTURES / "advisory_sample.yaml"),
        "--rules", str(FIXTURES / "rules"),
        "--out", str(out),
    ])
    assert rc == 0
    assert "# Detection-gap report" in out.read_text()


def test_cli_writes_navigator_layer(tmp_path):
    out = tmp_path / "report.html"
    layer_out = tmp_path / "report.layer.json"
    rc = main([
        "--advisory", str(FIXTURES / "advisory_sample.yaml"),
        "--rules", str(FIXTURES / "rules"),
        "--out", str(out),
        "--navigator-layer", str(layer_out),
    ])
    assert rc == 0
    assert layer_out.exists()
    assert "enterprise-attack" in layer_out.read_text()


def test_cli_min_device_completeness_flags_low_quality_log(tmp_path):
    out = tmp_path / "report.md"
    rc = main([
        "--advisory", str(FIXTURES / "advisory_sample.yaml"),
        "--rules", str(FIXTURES / "rules"),
        "--logs", str(FIXTURES / "logs_small_org_graded.yaml"),
        "--min-device-completeness", "3",
        "--out", str(out),
    ])
    assert rc == 0
    assert "rule_low_quality_log" in out.read_text()


def test_cli_rejects_bad_advisory(tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("techniques:\n  - id: NOPE\n    name: Bad\n")
    out = tmp_path / "report.html"
    rc = main([
        "--advisory", str(bad),
        "--rules", str(FIXTURES / "rules"),
        "--out", str(out),
    ])
    assert rc == 1
    assert not out.exists()


def test_report_names_the_logs_a_gap_needs(tmp_path):
    out = tmp_path / "report.md"
    rc = main([
        "--advisory", str(FIXTURES / "advisory_sample.yaml"),
        "--rules", str(FIXTURES / "rules"),
        "--logs", str(FIXTURES / "logs_small_org.yaml"),
        "--out", str(out),
    ])
    assert rc == 0
    text = out.read_text()
    assert "2 rules whose logs aren't collected" in text
    assert "would fire with: windows / network_connection (1)" in text or \
        "would fire with: windows / registry_event (1)" in text
