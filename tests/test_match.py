"""The ten-tiny-rules / five-technique advisory test the build guide asked for,
with the expected result written out by hand.

Advisory techniques: T1059, T1059.001, T1003, T1021.002, T1486.

Rules (see tests/fixtures/rules/):
  01  T1059            stable       windows/process_creation
  02  T1059.001        stable       windows/ps_script
  03  T1003.001        stable       windows/process_creation  (rolls up to T1003)
  04  T1021.002        stable       windows/network_connection
  05  T1486            experimental windows/file_event
  06  T1059            deprecated   (excluded entirely)
  07  T1070.004        stable       (unrelated to the advisory)
  08  T1059 + T1059.001 stable      windows/process_creation
  09  (no tags)        stable
  10  T1021.002        stable       windows/registry_event

Log file collects only windows/process_creation and windows/ps_script.
"""
from pathlib import Path

from advisorygap.advisory import load_advisory
from advisorygap.logs import load_log_sources
from advisorygap.match import Status, run_match
from advisorygap.sigma_reader import read_rules

FIXTURES = Path(__file__).parent / "fixtures"


def _load():
    advisory = load_advisory(FIXTURES / "advisory_sample.yaml")
    rules = read_rules(FIXTURES / "rules")
    return advisory, rules


def test_rules_only_mode_no_log_file():
    advisory, rules = _load()
    report = run_match(advisory, rules, log_sources=None)
    statuses = {r.technique.id: r.status for r in report.results}

    assert statuses == {
        "T1059": Status.COVERED,
        "T1059.001": Status.COVERED,
        "T1003": Status.COVERED,
        "T1021.002": Status.COVERED,
        "T1486": Status.NOT_COVERED,  # only an experimental rule exists
    }
    assert report.covered_count == 4
    assert report.total_count == 5


def test_with_small_org_log_file():
    advisory, rules = _load()
    log_sources = load_log_sources(FIXTURES / "logs_small_org.yaml")
    report = run_match(advisory, rules, log_sources=log_sources)
    statuses = {r.technique.id: r.status for r in report.results}

    assert statuses == {
        "T1059": Status.COVERED,
        "T1059.001": Status.COVERED,
        "T1003": Status.COVERED,
        "T1021.002": Status.RULE_NO_LOG,  # rules exist, but only for logs this org lacks
        "T1486": Status.NOT_COVERED,
    }
    assert report.covered_count == 3
    assert report.total_count == 5


def test_deprecated_rule_excluded_from_matches():
    advisory, rules = _load()
    report = run_match(advisory, rules, log_sources=None)
    t1059 = next(r for r in report.results if r.technique.id == "T1059")
    titles = {r.title for r in t1059.rules}
    # rule01 (direct), rule02 (T1059.001 rolls up to parent), rule08 (both) -
    # but never the deprecated rule06, even though it's tagged T1059 too.
    assert "Old Command Interpreter Rule" not in titles
    assert len(t1059.rules) == 3


def test_unrelated_and_untagged_rules_never_match():
    advisory, rules = _load()
    report = run_match(advisory, rules, log_sources=None)
    all_matched_titles = {r.title for result in report.results for r in result.rules}
    assert "Log File Deletion" not in all_matched_titles
    assert "Generic Suspicious Login" not in all_matched_titles


def test_min_device_completeness_zero_matches_old_behaviour():
    # default min_device_completeness=0: any collected log source counts,
    # regardless of its device_completeness rating - the pre-grading behaviour.
    advisory, rules = _load()
    log_sources = load_log_sources(FIXTURES / "logs_small_org_graded.yaml")
    report = run_match(advisory, rules, log_sources=log_sources)
    statuses = {r.technique.id: r.status for r in report.results}
    assert statuses["T1003"] == Status.COVERED  # process_creation, completeness 2, but threshold is 0


def test_low_quality_log_below_threshold():
    advisory, rules = _load()
    log_sources = load_log_sources(FIXTURES / "logs_small_org_graded.yaml")
    report = run_match(advisory, rules, log_sources=log_sources, min_device_completeness=3)
    statuses = {r.technique.id: r.status for r in report.results}

    assert statuses == {
        # T1059 also matches rule02 (tagged T1059.001, rolled up to T1059 too), whose
        # ps_script source is rated 5 - so the rollup itself lifts T1059 to covered.
        "T1059": Status.COVERED,
        "T1059.001": Status.COVERED,  # rule02's ps_script, completeness 5 >= 3
        "T1003": Status.RULE_LOW_QUALITY_LOG,  # only matches via rule03's process_creation, completeness 2 < 3
        "T1021.002": Status.RULE_NO_LOG,  # no matching source at all
        "T1486": Status.NOT_COVERED,
    }
    assert report.covered_count == 2


def test_experimental_rule_tracked_but_not_counted():
    advisory, rules = _load()
    report = run_match(advisory, rules, log_sources=None)
    t1486 = next(r for r in report.results if r.technique.id == "T1486")
    assert t1486.status == Status.NOT_COVERED
    assert t1486.rules == []
    assert len(t1486.experimental_rules) == 1


def test_gap_lists_the_logs_its_rules_need():
    # T1021.002's two rules need windows/network_connection and windows/registry_event,
    # neither of which this org collects: the report should say so, one rule each.
    advisory, rules = _load()
    report = run_match(advisory, rules, load_log_sources(FIXTURES / "logs_small_org.yaml"))
    t1021 = next(r for r in report.results if r.technique.id == "T1021.002")
    assert t1021.usable_rules == []
    assert sorted(t1021.logs_needed) == [
        ("windows / network_connection", 1),
        ("windows / registry_event", 1),
    ]


def test_usable_rules_are_only_those_whose_logs_are_collected():
    # T1059's rules (01, 08) need windows/process_creation, which is collected;
    # a covered technique lists no "logs needed".
    advisory, rules = _load()
    report = run_match(advisory, rules, load_log_sources(FIXTURES / "logs_small_org.yaml"))
    t1059 = next(r for r in report.results if r.technique.id == "T1059")
    assert {r.rule_id for r in t1059.usable_rules} == {r.rule_id for r in t1059.rules}
    assert t1059.logs_needed == []


def test_rules_only_mode_lists_every_stable_rule_as_usable():
    advisory, rules = _load()
    report = run_match(advisory, rules)
    for result in report.results:
        assert result.usable_rules == result.rules
        assert result.logs_needed == []
