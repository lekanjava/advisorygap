# Changelog

## v0.2.0 - 2026-11-28

### Changed

- Renamed the project from `gapcheck` to `advisorygap` (Python package, CLI command,
  and GitHub repository), because the `gapcheck` name on PyPI is taken by an unrelated
  project. v0.1.0 was released under the old name.

### Fixed

- `examples/logs-small-org.yaml` listed Linux auditd as `category: auditd`; Sigma
  rules use `service: auditd`, so that entry matched no rule. Now `service: auditd`.
  SigmaHQ with-logs scores change: AA24-038A 47/67 (70%) to 48/67 (72%), AA23-129A
  32/48 (67%) to 34/48 (71%); AA23-144A unchanged. The v0.1.0 result below used the
  old file.

- Three advisory entries whose printed name doesn't match their own ID in the advisory
  PDF itself (AA24-038A p.38 T1583.003; AA23-129A p.46 T1547.006 and T1560.003) are now
  documented: the advisory's label is kept in `name`, ATT&CK's name is recorded in
  `attack_name`, with a `label_note`. Matching uses IDs, so no score changes.
  `tests/test_advisory_names.py` now checks every technique name against ATT&CK, so a
  mismatch can't pass silently.

### Added

- `advisories/aa23-144a.yaml`: 19 ATT&CK techniques hand-transcribed from CISA advisory
  AA23-144A's own appendix table (Table 2), with page numbers. Cross-checked against
  CISA's own companion STIX feed for this advisory; one discrepancy found (T1070 vs.
  T1564) and documented in the file rather than silently merged.
- `advisories/aa23-129a.yaml`: 48 ATT&CK techniques hand-transcribed from CISA advisory
  AA23-129A's own appendix ("Hunting Russian Intelligence 'Snake' Malware" - Center 16
  of Russia's FSB/Turla, a different actor from the other two advisories). The appendix's
  own 49th entry, T0840, is excluded and documented: it's an ATT&CK for ICS technique, not
  Enterprise.
- `tests/test_aa23_144a_advisory.py` and `tests/test_aa23_129a_advisory.py`: validate the
  two new advisories against ATT&CK v13.1 (the version both state they used).
- `scripts/fetch_attack_data.py` now also fetches pre-v14.1 ATT&CK releases, which
  predate the STIX data repo's use of git tags, by falling back to the versioned
  filename on that repo's `master` branch.
- `advisorygap/rules.py`: a common `DetectionRule` shape every reader produces, with each
  log-source axis as a *set* of acceptable values rather than one value, since Elastic
  and Splunk rules can each be satisfied by several log sources where a Sigma rule only
  ever has one. `advisorygap/logs.py`'s matching is now set-membership instead of equality
  (a no-op change in behaviour for existing Sigma rules and log files).
- `advisorygap/elastic_reader.py`: reads [elastic/detection-rules](https://github.com/elastic/detection-rules)
  TOML files (stdlib `tomllib`, no new dependency) - `metadata.maturity`, `rule.index`,
  and the `[[rule.threat]]` / `[[rule.threat.technique]]` / `[[rule.threat.technique.subtechnique]]`
  MITRE mapping.
- `advisorygap/splunk_reader.py`: reads [splunk/security_content](https://github.com/splunk/security_content)
  YAML detections - `status`, `mitre_attack_id`, `data_source`, `product`, `category`.
- `--rules-format {sigma,elastic,splunk}` CLI flag (default `sigma`) selects the reader.
- `examples/logs-small-org-elastic.yaml` and `examples/logs-small-org-splunk.yaml`: the
  most common log sources in each real rule set (checked 2026-11-17), in that format's
  own vocabulary - not a hand-guessed equivalent of the Sigma example file.
- `scripts/build_results_table.py` and `docs/results.md`: the full 3-advisory x
  3-rule-format results matrix, generated from the real rule sets rather than
  hand-transcribed, so it doesn't drift from them.
- `docs/comparison.md`: a written comparison against DeTT&CT and ATT&CK Navigator,
  checked against DeTT&CT's actual wiki (its detection/visibility/data-source-quality
  scoring scales) rather than written from memory - including what DeTT&CT does that
  advisorygap doesn't (its five-dimension data-source quality score; advisorygap's log check
  is binary, not graded).
- `advisorygap/navigator.py` and `--navigator-layer <path>`: writes an ATT&CK Navigator
  v4.5 layer JSON file alongside the report, coloring each technique by its advisorygap
  status (`covered` / `rule_no_log` / `not_covered`), checked against the real v4.5
  spec rather than written from memory. Each technique entry deliberately omits
  `tactic`, since advisorygap's advisory files don't record which tactic a technique was
  invoked under - documented in the module and in `docs/comparison.md`.
- Graded log-source quality: a log-source entry can carry an optional
  `device_completeness` rating (0-5), using DeTT&CT's own scale and percentage bands
  for that one dimension of its five-dimension data-source quality score (checked
  against DeTT&CT's actual wiki, not written from memory). New status
  `rule_low_quality_log` and `--min-device-completeness` flag (default 0, which
  reproduces the old binary collected/not-collected behaviour exactly, so no existing
  log file or result changes unless the flag is raised). Wired through `match.py`,
  both report templates, and `advisorygap/navigator.py`'s layer colors/legend. This
  narrows - not closes - the gap `docs/comparison.md` flagged against DeTT&CT: one of
  its five quality dimensions is now modeled, the other four (data field completeness,
  timeliness, consistency, retention) still aren't.

- Project website (GitHub Pages, served from `docs/`): `docs/index.md` (what it does,
  install, use, how to cite) linking the results page, method, and comparison.

### Results

Run against the real SigmaHQ, elastic/detection-rules, and splunk/security_content
rulesets (cloned 2026-11-16/17):

| Advisory | Actor | Sigma | Elastic | Splunk |
|---|---|---|---|---|
| AA24-038A | Volt Typhoon (PRC) | 56/67 (84%) | 49/67 (73%) | 51/67 (76%) |
| AA23-144A | Volt Typhoon (PRC) | 17/19 (89%) | 19/19 (100%) | 19/19 (100%) |
| AA23-129A | Snake / Turla (Russia FSB) | 39/48 (81%) | 40/48 (83%) | 37/48 (77%) |

(Rules-only scores; see `docs/results.md` for the with-logs numbers too, and the README's
Results sections for the full discussion - no rule format wins on every advisory.)

## v0.1.0 - 2026-11-16

First release.

### Added

- Advisory file format and loader, validating technique IDs against a given MITRE ATT&CK
  STIX bundle (`advisorygap/advisory.py`, `advisorygap/attack_data.py`).
- `advisories/aa24-038a.yaml`: 67 ATT&CK techniques hand-transcribed from CISA advisory
  AA24-038A's own Appendix C table (Tables 5-17), with page numbers. Cross-checked against
  MITRE's G1017 (Volt Typhoon) Navigator layer; 14 discrepancies found and documented in
  the file rather than silently merged.
- Sigma rule reader built on pySigma: extracts ATT&CK tags, status, and log source from
  a folder of rules; drops deprecated rules; tracks experimental rules separately;
  sub-techniques roll up to their parent technique (`advisorygap/sigma_reader.py`).
- Log-source file format and matcher, comparing a rule's `product`/`category`/`service`
  against what an organisation says it collects (`advisorygap/logs.py`).
- Three-status matching engine - `covered`, `rule_no_log`, `not_covered`
  (`advisorygap/match.py`).
- Markdown and HTML report generation (`advisorygap/report.py`).
- `advisorygap` CLI: `advisorygap --advisory ... --rules ... [--logs ...] --out ...`
  (`advisorygap/cli.py`).
- `scripts/fetch_attack_data.py`: downloads a MITRE ATT&CK STIX bundle, any version.
- 26 tests, including a ten-rule/five-technique hand-worked example and validation of
  the real AA24-038A advisory against ATT&CK v14.1 (the version the advisory itself used).

### Results

Run against the real [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) ruleset
(3,164 rules) and AA24-038A's 67 techniques: 56/67 (84%) covered on rules alone,
dropping to 47/67 (70%) once checked against `examples/logs-small-org.yaml`. See
the README's Results section for what's behind the drop.

### Known gaps for v0.2

- Sigma only; Elastic and Splunk rule readers not yet implemented.
- Single advisory; AA23-144A and a third, different-actor advisory not yet added.
- No results page or GitHub Pages site yet.
- No written comparison against DeTT&CT or ATT&CK Navigator yet.
