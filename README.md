# advisorygap

**Of the attacker techniques in a U.S. government security advisory, which can your
detection rules and your logs actually detect?**

`advisorygap` answers that question. You give it three things:

1. **An advisory**: the MITRE ATT&CK techniques a CISA joint advisory says the attacker
   used, each with the page where the advisory names it. Three are included.
2. **Your detection rules**: a folder of [Sigma](https://github.com/SigmaHQ/sigma),
   [Elastic](https://github.com/elastic/detection-rules) or
   [Splunk](https://github.com/splunk/security_content) rules.
3. **Your logs** (optional): a short file listing which log sources your organisation
   actually collects.

It marks every technique in the advisory with one of four statuses, gives a coverage
score, and writes a one-page report in Markdown or HTML.

Project site: <https://lekanjava.github.io/advisorygap/> · Licence: Apache 2.0 ·
Python 3.11+

---

## Contents

- [The four statuses](#the-four-statuses)
- [Why this tool exists](#why-this-tool-exists)
- [Results](#results)
- [Quick start](#quick-start)
- [Inputs](#inputs)
- [Output](#output)
- [Command reference](#command-reference)
- [The advisories](#the-advisories)
- [How matching works](#how-matching-works)
- [Reproducing the results](#reproducing-the-results)
- [Limits](#limits)
- [Project layout](#project-layout)
- [Tests](#tests)
- [Citing, security, licence](#citing-security-licence)

---

## The four statuses

| Status | Meaning |
|---|---|
| `covered` | A stable rule is tagged with this technique, and the log source it needs is collected. Without a log file: a stable rule exists. |
| `rule_no_log` | A rule exists, but none of its log sources are collected. **The rule can never fire.** |
| `rule_low_quality_log` | A rule exists and its log is collected, but on too few devices. Only appears if you set `--min-device-completeness`. |
| `not_covered` | No stable rule is tagged with this technique at all. |

The score is `covered` techniques out of all techniques the advisory names.

## Why this tool exists

Many security teams own rules that can never fire, because the logs those rules need
are not collected. A rule that watches process command lines is useless if process
creation isn't logged. The `rule_no_log` status exists to find exactly those.

Existing tools such as [DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) and
[ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) show coverage, but
they do not start from a government advisory or check rules against the logs a team
actually collects. `advisorygap` does both. DeTT&CT does several things `advisorygap`
doesn't, such as its five-part data-quality score; [`docs/comparison.md`](docs/comparison.md)
sets out the differences plainly.

## Results

Three public rule sets against three CISA joint advisories, each checked three ways:

- **Rules only**: does any stable rule exist for the technique?
- **Minimal organisation** ([`examples/logs-minimal.yaml`](examples/logs-minimal.yaml)):
  only what Windows, Linux and a firewall log by default. That is the Windows Security,
  System and Application event logs, Linux auth and syslog, and firewall logs.
- **Small organisation** ([`examples/logs-small-org.yaml`](examples/logs-small-org.yaml)):
  the minimal organisation plus three log sources many small organisations don't
  switch on. These are Windows process creation with command lines, PowerShell script
  block logging, and Linux auditd.

Techniques covered (rules only / minimal organisation / small organisation):

| Advisory | Actor | Techniques | SigmaHQ | Elastic | Splunk |
|---|---|---|---|---|---|
| [AA24-038A](#the-advisories) | Volt Typhoon (PRC) | 67 | 56 / 22 / 49 | 49 / 16 / 44 | 51 / 14 / 48 |
| [AA23-144A](#the-advisories) | Volt Typhoon (PRC), living off the land | 19 | 17 / 11 / 17 | 19 / 9 / 19 | 19 / 5 / 17 |
| [AA23-129A](#the-advisories) | Snake / Turla (Russia FSB) | 48 | 39 / 14 / 36 | 40 / 12 / 32 | 37 / 13 / 28 |

Rule sets: SigmaHQ `ddf1d4f` (2026-11-28, 3,164 rules), elastic/detection-rules
`519d983` (2026-11-27, 2,254 rules), splunk/security_content `b7a859c` (2026-11-27,
2,213 rules).

**What this shows.** The pattern is the same in all three rule sets and all three
advisories:

- **Public rules exist for most techniques.** Rules only, 73–100% of each advisory's
  techniques have at least one stable rule.
- **Many of those rules need logs a minimal organisation doesn't keep.** With only
  default logs, coverage falls to 21–58%. The living-off-the-land advisory, AA23-144A,
  shows it most clearly. Its techniques are mostly built-in admin tools (WMIC, PowerShell,
  the command prompt), so rules exist for 89–100% of them. But only 26–58% can fire
  without process-creation logs.
- **The three extra log sources recover almost all of it.** Adding process creation
  with command lines, PowerShell script logging and auditd brings coverage back to
  58–100%. What remains needs logs even the small organisation doesn't collect, for
  example Sysmon image-load events, mail or network-sensor logs, and cloud or SaaS
  audit logs.
- **Some techniques have no public rule at all, in any of the three sets.** Examples
  are encrypted and multi-stage command-and-control channels in AA23-129A, and
  infrastructure acquisition in AA24-038A. Mostly these happen outside the victim's
  network, where no log can see them.

[`docs/results.md`](docs/results.md) lists every technique behind these numbers: which
depend on the extra logs, which need logs the small organisation doesn't collect, and
which have no public rule. It is generated by a script from the real rule sets, not
typed by hand.

These are coverage numbers, not detection numbers: a rule being tagged with a technique
is its author's claim, not proof it works. See [Limits](#limits).

## Quick start

```sh
# 1. Install
git clone https://github.com/lekanjava/advisorygap.git
cd advisorygap
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 2. Get a rule set to check (SigmaHQ here; it isn't bundled)
git clone --depth 1 https://github.com/SigmaHQ/sigma.git ../sigma

# 3. Run it
advisorygap \
  --advisory advisories/aa24-038a.yaml \
  --rules ../sigma/rules \
  --logs examples/logs-small-org.yaml \
  --out report.html
```

It prints a one-line summary and writes the report:

```text
AA24-038A: 49/67 techniques covered (73%) [logs: examples/logs-small-org.yaml] -> report.html
```

Open `report.html` in a browser, or use `--out report.md` for Markdown.

To check Elastic or Splunk rules, clone
[elastic/detection-rules](https://github.com/elastic/detection-rules) or
[splunk/security_content](https://github.com/splunk/security_content) and add
`--rules-format elastic` or `--rules-format splunk`. The same log file works for all
three formats:

```sh
advisorygap --advisory advisories/aa23-144a.yaml \
  --rules ../detection-rules/rules --rules-format elastic \
  --logs examples/logs-minimal.yaml --out report.md
```

## Inputs

### 1. The advisory file

A YAML file in [`advisories/`](advisories/), copied by hand from the advisory's own
ATT&CK tables. It is the ground truth, so every entry carries the page it came from:

```yaml
id: AA24-038A
title: "PRC State-Sponsored Actors Compromise and Maintain Persistent Access to U.S. Critical Infrastructure"
source_url: "https://www.cisa.gov/sites/default/files/2024-02/aa24-038a-...pdf"
attack_version: "14"          # the ATT&CK version the advisory itself used
techniques:
  - id: T1003.003
    name: "OS Credential Dumping: NTDS"
    advisory_page: 41
    tactic: credential-access
    note: "Prioritizes extracting the Active Directory database file (NTDS.dit)."
```

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | ATT&CK technique or sub-technique ID. Checked to exist (and not be revoked) in the ATT&CK version the advisory used. |
| `name` | yes | The name as the advisory prints it. A test checks it matches ATT&CK's name for the ID. |
| `advisory_page` | yes | Page in the advisory PDF where it is named. |
| `tactic`, `note` | no | Context from the advisory. |
| `attack_name`, `label_note` | no | Only where the advisory prints a name that doesn't match its own ID: ATT&CK's real name, and why they differ. Three entries need this (see [The advisories](#the-advisories)). |

To add an advisory, copy one of the existing files and follow the same steps:
transcribe the advisory's own table by hand, cross-check it against another source,
and record every difference in the file rather than silently fixing it.

### 2. The rules

A folder of rules in one of three formats, selected with `--rules-format`:

| Format | Files | Technique tags read from | Status | Log source read from |
|---|---|---|---|---|
| `sigma` (default) | `*.yml` | `tags: attack.t1059.001` | `status` | `logsource` (product / category / service) |
| `elastic` | `*.toml` | `[[rule.threat.technique]]` | `metadata.maturity` | `OS:` and `Data Source:` tags, the event type the query reads |
| `splunk` | `*.yml` | `mitre_attack_id` | `status` | `data_source` |

For every format:

- **Deprecated rules are skipped.**
- **Experimental rules are kept but counted separately.** They never make a technique
  `covered`, but the report shows how many exist. This covers Sigma `experimental`,
  Elastic rules not in `production`, and Splunk rules not in `production`.
- **A sub-technique counts toward its parent.** A rule tagged `T1003.001` also counts
  for `T1003`, because advisories sometimes name only the parent.

### 3. The log-source file (optional)

A short YAML file listing what your organisation collects, in
[Sigma's log-source words](https://sigmahq.io/docs/basics/log-sources.html). It is
written once and works unchanged with all three rule formats:

```yaml
sources:
  - product: windows
    category: process_creation    # Sysmon Event 1, or Security 4688 with command lines
  - product: windows
    category: ps_script           # PowerShell script block logging (4104)
  - product: windows
    service: security             # the Windows Security event log
  - product: linux
    service: auditd
  - category: firewall
```

Each entry is a `product`, `category` and/or `service`. A field you leave out matches
anything. Common entries:

| You collect | Entry |
|---|---|
| Windows process creation with command lines (Sysmon 1 or Security 4688) | `product: windows`, `category: process_creation` |
| PowerShell script block logging | `product: windows`, `category: ps_script` |
| Windows Security / System / Application event logs | `product: windows`, `service: security` / `system` / `application` |
| Sysmon file, registry, network, image-load events | `product: windows`, `category: file_event` / `registry_set` / `network_connection` / `image_load` |
| Linux auditd | `product: linux`, `service: auditd` |
| Linux auth log, syslog | `product: linux`, `service: auth` / `syslog` |
| Firewall logs (vendor-neutral rules) | `category: firewall` |
| A specific firewall vendor's rules | add the vendor, e.g. `product: fortigate` |
| AWS CloudTrail | `product: aws`, `service: cloudtrail` |

Start from [`examples/logs-minimal.yaml`](examples/logs-minimal.yaml) or
[`examples/logs-small-org.yaml`](examples/logs-small-org.yaml) and edit it to match what
you actually have.

**Elastic and Splunk rules** don't use Sigma's words, so their data sources are
translated first, by hand-written tables in
[`advisorygap/datasource_map.py`](advisorygap/datasource_map.py). For example, Splunk's
`Sysmon EventID 1`, `Windows Event Log Security 4688` and `CrowdStrike ProcessRollup2`
all become `windows / process_creation`. See [`docs/method.md`](docs/method.md) for the
full rules.

**Optional quality rating.** An entry can carry `device_completeness: 0`–`5`: how many
of your devices send that log, on [DeTT&CT's own
scale](https://github.com/rabobank-cdc/DeTTECT/wiki/Data-quality-scoring) (1 = 1–25%,
5 = all). With `--min-device-completeness 3`, a technique whose only logs are rated
below 3 becomes `rule_low_quality_log` instead of `covered`. The default, 0, ignores
ratings.

## Output

The report (Markdown or HTML, chosen by the `--out` extension) has:

1. **The score**: techniques covered out of techniques named.
2. **A table of every technique**: its status, the rules that cover it, and the
   advisory page. With a log file, the rules column lists only rules that can fire
   with your logs, then how many others exist but need logs you don't collect. For
   a gap, it also lists which logs those rules need, most common first. For example
   (SigmaHQ, AA23-144A, minimal organisation):

   > T1505.003 · Web Shell · `rule_no_log` · 21 rules whose logs aren't collected;
   > would fire with: windows / process_creation (7), windows / file_event (4),
   > webserver (3)

   That last part is the practical answer: which log to switch on next.
3. **The biggest gaps first**: up to ten techniques, `not_covered` before
   `rule_no_log`.

With `--navigator-layer layer.json` it also writes an [ATT&CK
Navigator](https://mitre-attack.github.io/attack-navigator/) layer, colouring each
technique by status, to open alongside other layers.

## Command reference

```text
advisorygap --advisory FILE --rules DIR --out FILE [options]
```

| Option | Meaning |
|---|---|
| `--advisory FILE` | Advisory YAML file (required). |
| `--rules DIR` | Folder of detection rules, searched recursively (required). |
| `--rules-format {sigma,elastic,splunk}` | Rule format. Default `sigma`. |
| `--logs FILE` | Log-source YAML file. Leave out for a rules-only score. |
| `--min-device-completeness 0-5` | Minimum `device_completeness` for a log source to count. Default 0 (any). |
| `--attack-data FILE` | MITRE ATT&CK STIX bundle; if given, every technique ID is validated against it first. |
| `--out FILE` | Report path; `.md` for Markdown, `.html` for HTML (required). |
| `--navigator-layer FILE` | Also write an ATT&CK Navigator layer JSON. |

The exit code is 0 on success, and 1 if the advisory is invalid (for example an ID
that doesn't exist in `--attack-data`).

## The advisories

All three were copied by hand from the advisory's own ATT&CK appendix, with page
numbers, then cross-checked against a second source. Every difference is written into
the file's header comments, not silently resolved.

| File | Advisory | Actor | Techniques | ATT&CK version | Cross-checked against |
|---|---|---|---|---|---|
| [`aa24-038a.yaml`](advisories/aa24-038a.yaml) | [AA24-038A](https://www.cisa.gov/sites/default/files/2024-02/aa24-038a-jcsa-prc-state-sponsored-actors-compromise-us-critical-infrastructure_1.pdf) (Feb 2024): PRC actors keeping persistent access to U.S. critical infrastructure | Volt Typhoon | 67 | 14 | MITRE's [G1017 Navigator layer](https://attack.mitre.org/groups/G1017/G1017-enterprise-layer.json): 14 differences, documented |
| [`aa23-144a.yaml`](advisories/aa23-144a.yaml) | [AA23-144A](https://media.defense.gov/2023/May/24/2003229517/-1/-1/0/CSA_PRC_State_Sponsored_Cyber_Living_off_the_Land_v1.1.PDF) (May 2023): living off the land to evade detection | Volt Typhoon | 19 | 13 | CISA's own STIX feed for the advisory: 1 difference (T1070 vs T1564), documented |
| [`aa23-129a.yaml`](advisories/aa23-129a.yaml) | [AA23-129A](https://www.cisa.gov/sites/default/files/2023-05/aa23-129a_snake_malware_1.pdf) (May 2023): the Snake implant | Turla, Russia's FSB | 48 | 13 | The appendix lists 49; `T0840` is excluded because it is an ICS technique, not Enterprise |

Three entries print a name that doesn't match their own technique ID *in the advisory
PDF itself*. The ID is kept (it matches the advisory's text), and ATT&CK's real name is
recorded alongside:

- AA24-038A p.38: T1583.003 is printed as "Botnet". It is Virtual Private Server.
- AA23-129A p.46: T1547.006 is printed as "Dynamic Linker Hijacking". It is Kernel
  Modules and Extensions.
- AA23-129A p.46: T1560.003 is printed with only its parent's name.

## How matching works

1. Each rule's technique tags are upper-cased, and sub-techniques also count for
   their parent.
2. For each advisory technique, the tool lists every stable and experimental rule
   tagged with it.
3. **No log file:** the technique is `covered` if at least one stable rule exists.
4. **With a log file:** it is `covered` only if at least one stable rule's log source is
   in the file. An Elastic or Splunk rule can name several acceptable sources (any one
   will do), or a combination that must all be present (Splunk's
   `Sysmon EventID 1 AND Sysmon EventID 3`, or an Elastic EQL `sequence`).
5. If stable rules exist but none can fire, it is `rule_no_log`; if no stable rule
   exists, `not_covered`.

[`docs/method.md`](docs/method.md) has the full method, including the Elastic and Splunk
translation tables and what they leave out.

## Reproducing the results

```sh
# The three rule sets
git clone https://github.com/SigmaHQ/sigma.git ../rulesets/sigma
git clone https://github.com/elastic/detection-rules.git ../rulesets/detection-rules
git clone https://github.com/splunk/security_content.git ../rulesets/security_content

# To match the published run exactly, check out the commits listed under Results, e.g.
git -C ../rulesets/sigma checkout ddf1d4f

# Rebuild docs/results.md
python scripts/build_results_table.py \
  --sigma-rules   ../rulesets/sigma/rules \
  --elastic-rules ../rulesets/detection-rules/rules \
  --splunk-rules  ../rulesets/security_content/detections
```

The script records each rule set's commit in `docs/results.md`, so a later run against
newer rules shows which versions it used.

To validate advisory IDs against ATT&CK, fetch the version each advisory used:

```sh
python scripts/fetch_attack_data.py --version 14.1   # AA24-038A
python scripts/fetch_attack_data.py --version 13.1   # AA23-144A, AA23-129A
```

Validate against the version the advisory used, not the latest. Technique IDs get
revoked between releases: T1070.001, named in AA24-038A, was valid in v14 but is
revoked in current ATT&CK.

## Limits

- **A tag is a claim, not proof.** A rule tagged with a technique is its author's
  assertion. Tags can be wrong, stale or aspirational. `advisorygap` checks that a tagged
  rule exists, not that it works.
- **Coverage is not detection.** `covered` means a rule and its log source both exist.
  It doesn't mean the rule is tested, tuned, or would catch this attacker's tools.
- **The log match is coarse.** It compares log sources, not event IDs or fields. The
  Windows Security log counts for every rule that reads it, including rules for events a
  default audit policy doesn't record. So the minimal-organisation numbers are an upper
  bound.
- **The Elastic and Splunk translation is a judgment call.** It is written down in one
  module with tests, but a different table would give somewhat different numbers.
  31 of the 1,343 Elastic rules relevant to these advisories translate to no log
  source. They are mostly machine-learning and alert-forwarding rules, which read a
  model's output or another product's alerts rather than a log. They never count once a
  log file is given.
- **Firewall rules are mostly vendor-specific.** The generic `category: firewall`
  entry matches only vendor-neutral rules; list your vendor to count the rest.
- **The advisory files are hand-built.** Transcription mistakes are possible; each
  file documents what its cross-check found.

## Project layout

```text
advisories/          the three advisory files (hand-transcribed ground truth)
advisorygap/
  advisory.py        loads and validates an advisory file
  attack_data.py     loads MITRE ATT&CK STIX data for validation
  sigma_reader.py    reads Sigma rules (via pySigma)
  elastic_reader.py  reads Elastic TOML rules
  splunk_reader.py   reads Splunk YAML detections
  datasource_map.py  translates Elastic/Splunk data sources into Sigma's words
  rules.py           the common rule shape all three readers produce
  logs.py            loads the log-source file and matches rules against it
  match.py           the matching and the four statuses
  report.py          Markdown and HTML reports (templates/ holds the layouts)
  navigator.py       ATT&CK Navigator layer export
  cli.py             the command line
examples/            the minimal and small-organisation log-source files
scripts/             fetch ATT&CK data; rebuild docs/results.md
docs/                method, results, comparison, and the project website
tests/               unit tests and small made-up rules with hand-worked answers
```

## Tests

```sh
pytest
```

The core test is the guide's hand-worked example: ten tiny made-up rules and a
five-technique advisory, with the expected status of every technique written out by
hand ([`tests/test_match.py`](tests/test_match.py)). Other tests cover each reader, the
Elastic and Splunk translation, the report and command line, and the Navigator layer.

The tests that validate the real advisories against ATT&CK (every ID exists, every name
matches) need the ATT&CK data fetched first (see above). Without it they are skipped,
not failed.

## Citing, security, licence

- **Cite:** see [`CITATION.cff`](CITATION.cff), or GitHub's "Cite this repository"
  button.
- **Security:** see [`SECURITY.md`](SECURITY.md) to report a problem.
- **Changes:** see [`CHANGELOG.md`](CHANGELOG.md).
- **Licence:** Apache 2.0, see [`LICENSE`](LICENSE).
