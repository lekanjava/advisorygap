"""Translating Elastic and Splunk data sources into Sigma's log-source words,
and matching them against one Sigma-words log-source file."""
from advisorygap.datasource_map import (
    elastic_requirements,
    splunk_requirements,
    splunk_source,
)
from advisorygap.logs import LogSource, rule_log_available, rule_log_quality
from advisorygap.rules import DetectionRule


def _rule(requirements) -> DetectionRule:
    return DetectionRule(
        rule_id="r",
        title="r",
        path="r",
        status="stable",
        source_format="splunk",
        techniques=frozenset({"T1059"}),
        logsource_products=frozenset(),
        logsource_categories=frozenset(),
        logsource_services=frozenset(),
        requirements=requirements,
    )


# --- Splunk --------------------------------------------------------------

def test_splunk_process_start_sources_all_map_to_process_creation():
    for name in ("Sysmon EventID 1", "Windows Event Log Security 4688", "CrowdStrike ProcessRollup2"):
        assert splunk_source(name) == ("windows", "process_creation", None), name


def test_splunk_windows_logs_map_to_sigma_services():
    assert splunk_source("Windows Event Log Security 4624") == ("windows", None, "security")
    assert splunk_source("Windows Event Log System 7045") == ("windows", None, "system")
    assert splunk_source("Windows Event Log Defender 1116") == ("windows", None, "windefend")
    assert splunk_source("Powershell Script Block Logging 4104") == ("windows", "ps_script", None)


def test_splunk_linux_sources():
    assert splunk_source("Sysmon for Linux EventID 1") == ("linux", "process_creation", None)
    assert splunk_source("Linux Auditd Execve") == ("linux", None, "auditd")
    assert splunk_source("Linux Secure") == ("linux", None, "auth")


def test_splunk_unknown_source_is_kept_as_its_own_product():
    assert splunk_source("Palo Alto Network Traffic") == ("palo_alto_network_traffic", None, None)


def test_splunk_and_means_both_are_needed():
    reqs = splunk_requirements(["Sysmon EventID 1 AND Sysmon EventID 3", "Windows Event Log Security 4688"])
    assert reqs == (
        (("windows", "process_creation", None), ("windows", "network_connection", None)),
        (("windows", "process_creation", None),),
    )


# --- Elastic -------------------------------------------------------------

def test_elastic_endpoint_process_rule():
    reqs = elastic_requirements({
        "tags": ["OS: Windows", "Data Source: Elastic Defend", "Data Source: Sysmon"],
        "query": 'process where host.os.type == "windows" and event.type == "start"',
        "index": ["logs-endpoint.events.process-*"],
    })
    assert reqs == ((("windows", "process_creation", None),),)


def test_elastic_sequence_needs_every_event_type():
    reqs = elastic_requirements({
        "tags": ["OS: Windows", "Data Source: Elastic Defend"],
        "query": "sequence by host.id [process where true] [network where true]",
    })
    assert reqs == ((("windows", "process_creation", None), ("windows", "network_connection", None)),)


def test_elastic_security_log_rule():
    reqs = elastic_requirements({
        "tags": ["OS: Windows", "Data Source: Windows Security Event Logs"],
        "query": 'authentication where event.code == "4625"',
    })
    assert reqs == ((("windows", None, "security"),),)


def test_elastic_powershell_and_auditd():
    assert elastic_requirements({"tags": ["OS: Windows", "Data Source: PowerShell Logs"], "query": ""}) == (
        (("windows", "ps_script", None),),
    )
    reqs = elastic_requirements({
        "tags": ["OS: Linux", "Data Source: Auditd Manager"],
        "query": 'process where host.os.type == "linux"',
    })
    assert (("linux", None, "auditd"),) in reqs
    assert (("linux", "process_creation", None),) in reqs


def test_elastic_index_in_esql_query():
    reqs = elastic_requirements({
        "tags": ["OS: Linux", "Domain: Endpoint"],
        "query": "FROM logs-system.auth-* | where event.action == \"ssh_login\"",
    })
    assert reqs == ((("linux", None, "auth"),),)


def test_elastic_ml_rule_with_no_event_type_maps_to_nothing():
    assert elastic_requirements({"tags": ["Data Source: Elastic Defend"], "query": ""}) == ()


# --- matching ------------------------------------------------------------

def test_any_alternative_is_enough():
    rule = _rule(((("windows", "process_creation", None),), (("windows", None, "security"),)))
    assert rule_log_available(rule, [LogSource(product="windows", service="security")])


def test_and_alternative_needs_every_part():
    rule = _rule(((("windows", "process_creation", None), ("windows", "network_connection", None)),))
    only_process = [LogSource(product="windows", category="process_creation")]
    both = only_process + [LogSource(product="windows", category="network_connection")]
    assert not rule_log_available(rule, only_process)
    assert rule_log_available(rule, both)


def test_and_alternative_quality_is_its_weakest_part():
    rule = _rule(((("windows", "process_creation", None), ("windows", "network_connection", None)),))
    sources = [
        LogSource(product="windows", category="process_creation", device_completeness=5),
        LogSource(product="windows", category="network_connection", device_completeness=2),
    ]
    assert rule_log_quality(rule, sources) == 2


def test_rule_with_no_mapped_source_never_matches():
    assert not rule_log_available(_rule(()), [LogSource(product="windows")])
