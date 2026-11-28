# Method and limits

## How matching works

1. An **advisory file** lists the ATT&CK techniques a specific advisory names, each
   with the page it was named on. This list is built by hand from the source document
   and is the tool's ground truth — it is not derived from the rules or from ATT&CK data.
2. Each **detection rule** - Sigma, [Elastic](https://github.com/elastic/detection-rules),
   or [Splunk](https://github.com/splunk/security_content) - is read into one common shape
   (`advisorygap/rules.py`'s `DetectionRule`): a `status`, a set of ATT&CK technique IDs, and
   three log-source axes (`product` / `category` / `service`). Rules considered deprecated
   in their own ecosystem are dropped entirely. Rules not yet considered fully mature
   (Sigma's `experimental`, Elastic's `development`/`beta`, anything Splunk's `status`
   isn't `production`) are kept but tracked separately — they never count toward a
   "covered" status, only toward "not covered, but something exists."
3. A rule tagged with a sub-technique (e.g. `T1003.001`) also counts toward its parent
   technique (`T1003`), because an advisory may name only the parent.
4. **Without a log-source file**, a technique is `covered` as soon as any non-deprecated,
   non-experimental rule tags it — this is a "rules exist" check, not a detection check.
5. **With a log-source file**, a technique is `covered` only if at least one matching
   rule's log source also appears in that file, at or above `--min-device-completeness`
   (default 0, see below). If a matching log source is collected but every matching rule's
   best log source is rated below that threshold, the technique is `rule_low_quality_log`.
   If rules exist but none of their log sources are collected at all, it is `rule_no_log`.
   If no rule exists at all, it is `not_covered`.

## Log-source quality grading

A log-source entry can optionally carry a `device_completeness` rating, 0-5, using
DeTT&CT's own scale for that one dimension of its five-dimension data-source quality
score (`advisorygap/logs.py`'s own docstring has the exact bands). `--min-device-completeness`
sets the threshold a matching log source must meet to count as `covered` rather than
`rule_low_quality_log`; the default, 0, means any collected source counts regardless of
its rating - the behaviour from before this field existed, unchanged. This models one of
DeTT&CT's five dimensions (device completeness); the other four - data field
completeness, timeliness, consistency, retention - still aren't tracked (see
`docs/comparison.md`).

## One log-source file for all three rule formats

A log-source file is written once, in Sigma's words (`product` / `category` /
`service`, for example `windows` / `process_creation`), and works unchanged with
`--rules-format sigma`, `elastic` or `splunk`.

Sigma rules already name their log source in those words. Elastic and Splunk rules
don't, so `advisorygap/datasource_map.py` translates their data sources first, by
hand-written tables:

- **Splunk**: each named `data_source` is mapped directly. For example
  `Sysmon EventID 1`, `Windows Event Log Security 4688` and `CrowdStrike
  ProcessRollup2` all become `windows` / `process_creation`;
  `Powershell Script Block Logging 4104` becomes `windows` / `ps_script`; any other
  Security event ID becomes `windows` / service `security`; `Linux Auditd *` becomes
  `linux` / service `auditd`. A data source written as `A AND B` needs both.
- **Elastic**: rules don't name a single log source, so the mapping combines three
  things each rule does carry: its `OS:` tags, its `Data Source:` tags, and the kind
  of event its query reads (`process where ...`, `event.category == "file"`,
  `FROM logs-endpoint.events.network-*`). An endpoint sensor (Elastic Defend,
  Sysmon, CrowdStrike, ...) reading process events on Windows becomes `windows` /
  `process_creation`; a `PowerShell Logs` rule becomes `windows` / `ps_script`. An
  EQL `sequence` of several event types needs all of them.
- **Vendor-specific sources** (a firewall vendor, a cloud provider, a SaaS app)
  become a product named after the vendor. A generic `category: firewall` entry
  therefore matches only vendor-neutral firewall rules, in all three formats alike.
- **Anything unrecognised** becomes a product named after the source itself, so it
  is "known but not collected" rather than silently dropped.

Each translated rule has a list of alternatives, any one of which is enough; each
alternative is one or more log sources that must all be collected. Of the stable
rules tagged with this project's three advisories' techniques, 31 of 1,343 Elastic
rules and 32 of 1,089 Splunk rules translate to nothing: the Elastic ones are
machine-learning and alert-forwarding rules (they read a model's output or another
product's alerts, not a log source), the Splunk ones have no `data_source` at all.
They count in a rules-only run but can never be `covered` once a log file is given.

The tables are a judgment call. They are written down in one module, with tests
(`tests/test_datasource_map.py`), so anyone can read, dispute or change them.

## Example organisations

Two log-source files ship in `examples/`, and `docs/results.md` runs both:

- `logs-minimal.yaml`: only what Windows, Linux and a firewall log by default.
  Windows Security, System and Application event logs; Linux auth and syslog;
  firewall logs.
- `logs-small-org.yaml`: the minimal organisation plus Windows process creation with
  command lines, PowerShell script block logging, and Linux auditd.

The difference between the two is exactly the logs that many small organisations
don't switch on, so comparing them shows how much of an advisory's rule coverage
depends on those logs.

## Navigator layer output

`--navigator-layer <path>` (see `advisorygap/navigator.py`) writes the same per-technique
status as an ATT&CK Navigator v4.5 layer JSON - a fixed color per status, no score or
gradient. See `docs/comparison.md` for the one simplification this makes (no `tactic`
field per technique) and why it doesn't change what the layer shows.

## Limits

- **A tag is a claim, not proof.** A rule's `attack.*` tags are the rule author's
  assertion of what the rule detects. They can be wrong, stale, or aspirational. This
  tool checks whether a tagged rule exists, not whether the rule actually fires on real
  attacker behavior.
- **Coverage is not detection.** A `covered` result means a rule exists and its log
  source is nominally collected. It does not mean the rule has been tested, tuned, or
  would survive contact with the attacker's actual tooling.
- **The log-source match is coarse.** It compares `product` / `category` / `service`
  strings, not event IDs, log *content* or *fields*. So `logs-minimal.yaml`'s Windows
  Security log counts for every rule that reads that log, including rules for events
  a default audit policy doesn't record; the minimal results are an upper bound. A log source being "collected" in the file
  does not guarantee the specific fields a rule's detection logic needs are present
  (e.g. command-line logging enabled on process-creation events).
- **The advisory file is hand-built.** Mistakes in transcription are possible; see each
  advisory file's own notes for any discrepancies found against MITRE's published
  Navigator layer for the same actor.
- **Validate against the ATT&CK version the advisory itself used, not always latest.**
  Technique IDs get revoked and merged between ATT&CK releases. AA24-038A states it used
  ATT&CK v14; validating its 67 techniques against the current data (v20.1) wrongly flags
  `T1070.001` ("Indicator Removal: Clear Windows Event Logs") as invalid, because it was
  revoked between v14 and v20 - even though it was a real, valid technique when the
  advisory was written and the advisory still names it. `scripts/fetch_attack_data.py
  --version 14.1` fetches the matching historical dataset for this reason.
