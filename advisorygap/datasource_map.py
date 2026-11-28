"""Translates Elastic and Splunk rules' data sources into Sigma's log-source
words, so one log-source file describes the same organisation for all three
rule formats.

Sigma rules name their log source as a (product, category, service) triple,
e.g. ("windows", "process_creation", None). Elastic and Splunk don't: Elastic
rules carry `Data Source:` and `OS:` tags plus a query that says which kind of
event it reads; Splunk rules carry named data sources like "Sysmon EventID 1".
This module maps both onto Sigma's triples, by hand-written tables below.

The output for one rule is a tuple of *alternatives*, any one of which is
enough. Each alternative is a tuple of triples that must *all* be collected.

Choices made here, all deliberate:

- Sigma's `process_creation` is sensor-agnostic (its rules are written to
  work on Sysmon Event 1 and on Windows Security 4688 alike), so every
  process-start source maps to it: Sysmon 1, Security 4688, CrowdStrike
  ProcessRollup2, Elastic Defend/Endgame/SentinelOne process events.
- Vendor-specific sources (a firewall vendor, a cloud provider, a SaaS app)
  map to a product named after the vendor, with no category. A generic
  `category: firewall` entry in a log-source file therefore matches only
  vendor-neutral firewall rules, in all three formats alike; list your
  firewall vendor's product name to count its vendor-specific rules.
- A source this module doesn't know maps to a product named after the source
  itself, so it is "known but not collected" rather than silently dropped.
- An Elastic rule with an endpoint data source but no recognisable event
  type gets no endpoint alternative, so it can never count as covered when a
  log file is given. In the rules tagged with this project's three
  advisories' techniques, these are machine-learning rules (they read a
  trained model's output, not a log source) and Elastic Endgame alert
  rules (they read another product's alerts).
"""
from __future__ import annotations

import re

from .rules import SigmaLogSource

# --- shared --------------------------------------------------------------

# Elastic event.category / EQL event type -> Sigma category.
EVENT_CATEGORY = {
    "process": "process_creation",
    "file": "file_event",
    "registry": "registry_event",
    "network": "network_connection",
    "library": "image_load",
    "driver": "driver_load",
    "api": "process_access",  # Elastic Defend API events, e.g. LSASS access
}

# Event types that, on Windows, live in the Security event log rather than a
# sensor's own stream.
SECURITY_LOG_EVENTS = {"authentication", "iam", "configuration", "session"}


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


# --- Splunk --------------------------------------------------------------

SYSMON_EVENT = {
    1: "process_creation",
    2: "file_change",
    3: "network_connection",
    5: "process_termination",
    6: "driver_load",
    7: "image_load",
    8: "create_remote_thread",
    9: "raw_access_thread",
    10: "process_access",
    11: "file_event",
    12: "registry_add",
    13: "registry_set",
    14: "registry_rename",
    15: "create_stream_hash",
    17: "pipe_created",
    18: "pipe_created",
    19: "wmi_event",
    20: "wmi_event",
    21: "wmi_event",
    22: "dns_query",
    23: "file_delete",
    25: "process_tampering",
    26: "file_delete",
    29: "file_executable_detected",
}

# Windows event-log channel (as Splunk names it) -> Sigma service.
WINDOWS_CHANNEL = {
    "Security": "security",
    "System": "system",
    "Application": "application",
    "Defender": "windefend",
}

# Named sources that don't follow one of the patterns handled in code.
SPLUNK_EXPLICIT: dict[str, SigmaLogSource] = {
    "Powershell Script Block Logging 4104": ("windows", "ps_script", None),
    "CrowdStrike ProcessRollup2": ("windows", "process_creation", None),
    "Cisco Isovalent Process Exec": ("linux", "process_creation", None),
    "Linux Secure": ("linux", None, "auth"),
    "Linux Messages Syslog": ("linux", None, "syslog"),
    "NTLM Operational 8004": ("windows", None, "ntlm"),
    "NTLM Operational 8005": ("windows", None, "ntlm"),
    "NTLM Operational 8006": ("windows", None, "ntlm"),
}

_SYSMON_RE = re.compile(r"^Sysmon EventID (\d+)$")
_SYSMON_LINUX_RE = re.compile(r"^Sysmon for Linux EventID (\d+)$")
_WINDOWS_LOG_RE = re.compile(r"^Windows Event Log (\w+) (\d+)$")


def splunk_source(name: str) -> SigmaLogSource:
    """One Splunk data_source name (no " AND ") -> a Sigma triple."""
    name = name.strip()
    if name in SPLUNK_EXPLICIT:
        return SPLUNK_EXPLICIT[name]
    if m := _SYSMON_RE.match(name):
        category = SYSMON_EVENT.get(int(m.group(1)))
        return ("windows", category, None) if category else ("windows", None, "sysmon")
    if m := _SYSMON_LINUX_RE.match(name):
        category = SYSMON_EVENT.get(int(m.group(1)))
        return ("linux", category, None) if category else ("linux", None, "sysmon")
    if m := _WINDOWS_LOG_RE.match(name):
        channel, event_id = m.group(1), int(m.group(2))
        if channel == "Security" and event_id == 4688:
            return ("windows", "process_creation", None)
        if channel in WINDOWS_CHANNEL:
            return ("windows", None, WINDOWS_CHANNEL[channel])
    if name.startswith("Linux Auditd"):
        return ("linux", None, "auditd")
    return (_slug(name), None, None)


def splunk_requirements(data_sources: list[str]) -> tuple[tuple[SigmaLogSource, ...], ...]:
    """A Splunk rule's `data_source` list: each entry is one alternative; an
    entry joined with " AND " needs every part."""
    alternatives = []
    for entry in data_sources:
        if not entry:
            continue
        parts = tuple(dict.fromkeys(splunk_source(p) for p in entry.split(" AND ")))
        if parts not in alternatives:
            alternatives.append(parts)
    return tuple(alternatives)


# --- Elastic -------------------------------------------------------------

# Data Source tags for sensors that record endpoint events (process, file,
# registry, network, library, driver) on the host they run on.
ELASTIC_ENDPOINT_TAGS = {
    "Elastic Defend",
    "Elastic Endgame",
    "Elastic Defend for Containers",
    "Sysmon",
    "Linux Sysmon Logs",
    "SentinelOne",
    "Crowdstrike",
    "Microsoft Defender XDR",
    "Auditd Manager",
    "Jamf Protect",
}

# Data Source tags for the Windows event logs themselves. A process-start
# rule on these reads Security 4688; anything else reads the Security log.
ELASTIC_WINDOWS_LOG_TAGS = {
    "Windows Security Event Logs",
    "Active Directory",
    "Windows",
    "Winlogbeat",
    "System",
}

# Elastic System-integration index patterns -> the OS log they read. Used
# when a rule names its index but carries no Data Source tag for it.
ELASTIC_INDEX_FIXED: dict[str, SigmaLogSource] = {
    "logs-system.auth": ("linux", None, "auth"),
    "logs-system.syslog": ("linux", None, "syslog"),
    "logs-system.security": ("windows", None, "security"),
    "logs-system.system": ("windows", None, "system"),
}

ELASTIC_FIXED: dict[str, SigmaLogSource] = {
    "PowerShell Logs": ("windows", "ps_script", None),
    "Windows System Event Logs": ("windows", None, "system"),
    "Windows Application Event Logs": ("windows", None, "application"),
}

_OS_TAGS = {"OS: Windows": "windows", "OS: Linux": "linux", "OS: macOS": "macos"}
_EQL_TYPE_RE = re.compile(r"\b(\w+) where\b")
_EVENT_CATEGORY_RE = re.compile(r"event\.category\s*(?:==|:|\bin\b)\s*(\([^)]*\)|\"?\w+)")
_INDEX_CATEGORY_RE = re.compile(
    r"logs-(?:endpoint\.events|cloud_defend)\.(process|file|registry|network|library|api)"
)
_WORD_RE = re.compile(r"\w+")
_HOST_OS_RE = re.compile(r"host\.os\.type\s*(?:==|:)\s*\"?(windows|linux|macos)")


def _elastic_event_types(query: str, index: list[str]) -> list[str]:
    found = _EQL_TYPE_RE.findall(query)
    for group in _EVENT_CATEGORY_RE.findall(query):
        found += _WORD_RE.findall(group)
    for text in [query, *index]:
        found += _INDEX_CATEGORY_RE.findall(text)
    known = EVENT_CATEGORY.keys() | SECURITY_LOG_EVENTS
    return list(dict.fromkeys(t for t in found if t in known))


def _elastic_oses(tags: list[str], query: str) -> list[str]:
    oses = [_OS_TAGS[t] for t in tags if t in _OS_TAGS]
    if not oses:
        oses = _HOST_OS_RE.findall(query)
    return list(dict.fromkeys(oses))


def elastic_requirements(rule_table: dict) -> tuple[tuple[SigmaLogSource, ...], ...]:
    tags = rule_table.get("tags", []) or []
    sources = [t.removeprefix("Data Source: ") for t in tags if t.startswith("Data Source: ")]
    query = rule_table.get("query", "") or ""
    index = rule_table.get("index", []) or []
    event_types = _elastic_event_types(query, index)
    oses = _elastic_oses(tags, query)
    is_sequence = query.lstrip().startswith("sequence")
    sensor_types = [t for t in event_types if t in EVENT_CATEGORY]

    alternatives: list[tuple[SigmaLogSource, ...]] = []

    def add(*needed: SigmaLogSource) -> None:
        alt = tuple(dict.fromkeys(needed))
        if alt and alt not in alternatives:
            alternatives.append(alt)

    # A rule with no Data Source tag but tagged "Domain: Endpoint" reads
    # endpoint events from whichever sensor the organisation runs.
    endpoint_domain = not sources and "Domain: Endpoint" in tags
    if endpoint_domain or any(s in ELASTIC_ENDPOINT_TAGS for s in sources):
        for os_name in oses:
            needed = [(os_name, EVENT_CATEGORY[t], None) for t in sensor_types]
            if is_sequence:
                add(*needed)
            else:
                for n in needed:
                    add(n)
        if "Auditd Manager" in sources and "linux" in oses:
            add(("linux", None, "auditd"))

    if any(s in ELASTIC_WINDOWS_LOG_TAGS for s in sources):
        if "process" in event_types:
            add(("windows", "process_creation", None))
        if not event_types or set(event_types) - {"process"}:
            add(("windows", None, "security"))

    # ES|QL rules name their index in the query ("FROM logs-system.auth-*")
    # rather than in rule.index, so look in both.
    for prefix, needed in ELASTIC_INDEX_FIXED.items():
        if any(p.startswith(prefix) for p in index) or prefix in query:
            if not (
                needed[2] == "security" and "process" in event_types
            ):
                add(needed)

    for s in sources:
        if s in ELASTIC_FIXED:
            add(ELASTIC_FIXED[s])
        elif s not in ELASTIC_ENDPOINT_TAGS and s not in ELASTIC_WINDOWS_LOG_TAGS:
            add((_slug(s), None, None))

    return tuple(alternatives)
