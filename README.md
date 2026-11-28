# advisorygap

A detection-gap checker. It answers one question for a security team: of the attacker
techniques named in a security advisory, which can your rules and your logs actually
detect?

Given an advisory's ATT&CK techniques, a folder of detection rules, and (optionally) a
list of the log sources your organisation collects, `advisorygap` marks every technique:

- **covered** - a rule exists, and its log source is collected (or no log file was given)
- **rule_low_quality_log** - a rule exists, a log source is collected, but it's rated
  below the quality threshold you set (see `--min-device-completeness` below)
- **rule_no_log** - a rule exists, but none of its log sources are collected at all
- **not_covered** - no rule exists at all

The middle status is the point of the tool: plenty of organisations own rules that can
never fire because the logs they need aren't collected. Existing tools such as
[DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) and
[ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) show coverage, but
they do not start from a government advisory or check rules against the logs a team
actually collects. `advisorygap` does both. See [`docs/comparison.md`](docs/comparison.md)
for what DeTT&CT does that `advisorygap` doesn't.

Project site: <https://lekanjava.github.io/advisorygap/>

## Install

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Requires Python 3.11+. Dependencies: `pyyaml`, `pysigma`, `jinja2`; `pytest` for tests.

## Use

Point it at an advisory file, a folder of detection rules, and (optionally) a log-source
file:

```sh
advisorygap \
  --advisory advisories/aa24-038a.yaml \
  --rules /path/to/sigma/rules \
  --logs examples/logs-small-org.yaml \
  --out report.html
```

`--rules` defaults to Sigma; pass `--rules-format elastic` or `--rules-format splunk` to
read a folder of [elastic/detection-rules](https://github.com/elastic/detection-rules)
TOML files or [splunk/security_content](https://github.com/splunk/security_content) YAML
files instead, with `examples/logs-small-org-elastic.yaml` /
`examples/logs-small-org-splunk.yaml` as the matching log-source files. None of the three
real rule sets are vendored into this repo - clone whichever you want to check against.
Drop `--logs` to get a rules-only score (a technique counts as covered as soon as a rule
exists for it, regardless of logging). Output format is inferred from `--out`'s extension
(`.md` or `.html`).

Add `--min-device-completeness {0-5}` to grade, not just binary-check, each collected
log source - using DeTT&CT's own 0-5 "device completeness" scale (`device_completeness:`
in a log-source file entry, optional). The default, 0, reproduces the old binary
behaviour exactly: any collected source counts. Raise it and a source rated below the
threshold drops a technique to `rule_low_quality_log` instead of `covered`. This models
one of DeTT&CT's five data-source quality dimensions - see `docs/comparison.md` for
which four it still doesn't.

Add `--navigator-layer report.layer.json` to also write an
[ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) layer JSON file,
coloring each technique by its advisorygap status - open it in Navigator alongside (or
instead of) the Markdown/HTML report. See `docs/comparison.md` for how this relates to
a DeTT&CT-produced layer.

To validate an advisory file's technique IDs against real MITRE ATT&CK data, fetch the
ATT&CK version *that advisory itself states it used* (`attack_version` in the advisory
file) - not always latest, since technique IDs get revoked/merged between releases:

```sh
python scripts/fetch_attack_data.py --version 14.1   # aa24-038a.yaml used ATT&CK v14
advisorygap --advisory advisories/aa24-038a.yaml --rules ... --out report.html \
  --attack-data data/enterprise-attack-v14.1.json
```

`fetch_attack_data.py` works for any release, including ones from before ATT&CK's STIX
data repo started using git tags (v14.1 onward) - e.g. `--version 13.1` for
`aa23-144a.yaml`, which falls back to the versioned filename checked into that repo's
`master` branch instead of a tag.

## Advisories

- `advisories/aa24-038a.yaml` - [AA24-038A](https://www.cisa.gov/sites/default/files/2024-02/aa24-038a-jcsa-prc-state-sponsored-actors-compromise-us-critical-infrastructure_1.pdf),
  the February 2024 CISA/NSA/FBI joint advisory on PRC state-sponsored (Volt Typhoon)
  persistent access to U.S. critical infrastructure. 67 techniques, hand-transcribed from
  the advisory's own Appendix C table (Tables 5-17), with page numbers, and cross-checked
  against [MITRE's G1017 Navigator layer](https://attack.mitre.org/groups/G1017/G1017-enterprise-layer.json)
  for the same actor - see the file's header comment for the discrepancies that
  cross-check found, documented rather than silently merged away.
- `advisories/aa23-144a.yaml` - [AA23-144A](https://media.defense.gov/2023/May/24/2003229517/-1/-1/0/CSA_PRC_State_Sponsored_Cyber_Living_off_the_Land_v1.1.PDF),
  the May 2023 CISA/NSA/FBI joint advisory on the same actor (Volt Typhoon), an earlier and
  much narrower report than AA24-038A. 19 techniques, hand-transcribed from the advisory's
  own "Appendix: MITRE ATT&CK Techniques" (Table 2), with page numbers, and cross-checked
  against CISA's own companion STIX feed for this advisory - see the file's header comment
  for the one-technique discrepancy that cross-check found (T1070 vs. T1564).
- `advisories/aa23-129a.yaml` - [AA23-129A](https://www.cisa.gov/sites/default/files/2023-05/aa23-129a_snake_malware_1.pdf),
  the May 2023 CISA/NSA/FBI/international advisory on the Snake implant, attributed to
  Center 16 of Russia's FSB (Turla) - a different actor from the other two advisories here.
  48 techniques, hand-transcribed from the advisory's own "MITRE ATT&CK Techniques" appendix,
  with page numbers. The appendix's own first row, `T0840`, is deliberately excluded: it's
  an ATT&CK for ICS technique, not Enterprise, despite the advisory's claim just above the
  table to use "the MITRE ATT&CK for Enterprise framework" - see the file's header comment.

## Results: SigmaHQ vs. three advisories, two actors

Run against the real [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) rules repository
(3,164 rules, cloned 2026-11-16):

| Advisory | Actor | Techniques | Rules only | With `examples/logs-small-org.yaml` |
|---|---|---|---|---|
| `aa24-038a.yaml` | Volt Typhoon (PRC) | 67 | **56 / 67 (84%)** | **48 / 67 (72%)** |
| `aa23-144a.yaml` | Volt Typhoon (PRC) | 19 | **17 / 19 (89%)** | **16 / 19 (84%)** |
| `aa23-129a.yaml` | Snake / Turla (Russia FSB) | 48 | **39 / 48 (81%)** | **34 / 48 (71%)** |

**AA24-038A**: 8 techniques drop from *covered* to **rule_no_log** once a small
organisation's actual log collection is checked - a rule exists, but not for a log source
this org has. Four need cloud or SaaS audit logs the example file doesn't list
(`T1078.004`, `T1021.007`, `T1591`, `T1589`: AWS CloudTrail, Azure, Bitbucket). Three need
Windows Sysmon-style or Security-log sources beyond process creation and PowerShell
(`T1006` raw disk access, `T1027.002` image load, `T1010` the Security log). One,
`T1592`, has rules only for Linux process creation, which the example file doesn't list
(it lists Linux auditd). The log-source match is on exact Sigma strings, so a log file has
to use the same words the rules do: an earlier version of the example file listed auditd
as a `category` instead of a `service`, which silently matched nothing (fixed in v0.2.0).

**AA23-144A**: `T1070.001` (Clear Windows Event Logs) and `T1110.003` (Password Spraying)
have no matching rule at all in SigmaHQ, even on rules alone. `T1090.002` (External Proxy)
has rules, but none tagged for a log source this org collects, so it drops to
`rule_no_log` once logs are checked. `T1070.001` is `not_covered` in AA24-038A's rules-only
run too - the same real SigmaHQ gap shows up independently of which advisory names it.

**AA23-129A**: a different actor doesn't mean a different coverage picture. SigmaHQ's
score drops further here (81% to 71%) than for either Volt Typhoon advisory: 5 techniques
have rules only for log sources the example file doesn't list (`T1001`, `T1001.003`,
`T1014`, `T1027.002`, `T1559`). Separately, command-and-control techniques (`T1104`,
`T1132.002`, `T1573.001`, `T1573.002`) have no SigmaHQ rule at all - C2-protocol-level detections are generally weaker across
SigmaHQ than host-side ones, regardless of which actor an advisory is about.

## Results: three rule formats, three advisories

[`docs/results.md`](docs/results.md) is the full 3-advisory x 3-rule-format matrix (Sigma,
[elastic/detection-rules](https://github.com/elastic/detection-rules) - 2,226 non-deprecated
rules, and [splunk/security_content](https://github.com/splunk/security_content) - 2,201
non-deprecated detections, both cloned 2026-11-17), generated by
`scripts/build_results_table.py` rather than hand-transcribed, so it stays accurate as
those repos change. Two things stand out that a single-format result wouldn't show:

- **No format wins everywhere.** SigmaHQ scores highest on AA24-038A rules-only (84%,
  vs. Elastic's 73% and Splunk's 76%), but Elastic and Splunk both hit 100% on AA23-144A
  rules-only, where Sigma only reaches 89%. Coverage depends on which rule authors have
  gotten around to which techniques, not on the ecosystem being inherently more complete.
- **The with-logs drop isn't uniform either.** Elastic barely drops on any advisory (at
  most 4 points: 83% to 79% on AA23-129A), while Splunk drops hardest (77% to 58% on
  AA23-129A, 100% to 79% on AA23-144A) and Sigma sits in between (84% to 72% on
  AA24-038A, 81% to 71% on AA23-129A). This is sensitive to how
  representative each format's `examples/logs-small-org-*.yaml` file actually is of a real
  org, which is a property of the example file, not of advisorygap's matching logic.

See the file itself for the important caveat on why these numbers aren't a fair
cross-format "which SIEM is better" comparison.

## How it works, and its limits

See [`docs/method.md`](docs/method.md): how the matching and sub-technique rollup work,
and why a rule's ATT&CK tag is a claim and not proof of detection.

See [`docs/comparison.md`](docs/comparison.md) for how advisorygap relates to
[DeTT&CT](https://github.com/rabobank-cdc/DeTTECT) and
[ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) - written plainly
about what advisorygap doesn't do that DeTT&CT's own manual scoring model does.

## Tests

```sh
pytest
```

`tests/test_aa24_038a_advisory.py`, `tests/test_aa23_144a_advisory.py`, and
`tests/test_aa23_129a_advisory.py` validate the real advisories against ATT&CK data and
are skipped automatically unless the matching `data/enterprise-attack-v{14.1,13.1}.json`
files have been fetched (see above; both AA23-144A and AA23-129A validate against v13.1).

## License

Apache 2.0. See [`LICENSE`](LICENSE). See [`SECURITY.md`](SECURITY.md) to report a
vulnerability and [`CITATION.cff`](CITATION.cff) to cite this project.
