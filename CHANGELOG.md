# Changelog

## v0.2.0 - 2026-11-28

### Changed

- Renamed the project from `gapcheck` to `advisorygap` (Python package, CLI command,
  and GitHub repository), because the `gapcheck` name on PyPI is taken by an unrelated
  project. v0.1.0 was released under the old name.

### Fixed

- `examples/logs-small-org.yaml` listed Linux auditd as `category: auditd`; Sigma
  rules use `service: auditd`, so that entry matched no rule. Now `service: auditd`.
  With the file as it then was, SigmaHQ with-logs scores changed: AA24-038A 47/67
  (70%) to 48/67 (72%), AA23-129A 32/48 (67%) to 34/48 (71%). The v0.1.0 result below
  used the old file. (The file was then rewritten; see "One log-source file" below.)

- Three advisory entries whose printed name doesn't match their own ID in the advisory
  PDF itself (AA24-038A p.38 T1583.003; AA23-129A p.46 T1547.006 and T1560.003) are now
  documented: the advisory's label is kept in `name`, ATT&CK's name is recorded in
  `attack_name`, with a `label_note`. Matching uses IDs, so no score changes.
  `tests/test_advisory_names.py` now checks every technique name against ATT&CK, so a
  mismatch can't pass silently.

### Added

- One log-source file for all three rule formats. `advisorygap/datasource_map.py`
  translates Elastic and Splunk rules' data sources into Sigma's log-source words by
  hand-written tables (Splunk: each named `data_source`; Elastic: `OS:` and
  `Data Source:` tags plus the event type the query reads), so a single log-source
  file describes the same organisation whichever rule set is checked. This is the
  build guide's "map their data sources by hand". `DetectionRule.requirements` holds
  the result as alternatives of all-required log sources, so Splunk's
  `A AND B` and Elastic's EQL sequences need every part. Tests in
  `tests/test_datasource_map.py`.
- Report: with a log file, the Rules column now lists only the rules that can fire
  with those logs (up to five names, then a count), plus how many other rules exist but
  need logs that aren't collected. For a gap, it names the logs those rules need most
  often ("would fire with: windows / process_creation (7), ..."), so the report says
  which log to collect next. Previously it listed every tagged rule, including ones
  that could never fire for that organisation.
- `examples/logs-minimal.yaml`: a minimal organisation with only default logs
  (Windows Security, System and Application; Linux auth and syslog; firewall).
- `examples/logs-small-org.yaml` rewritten as the minimal organisation plus the three
  log sources the build guide names: Windows process creation with command lines,
  PowerShell script block logging, Linux auditd. It now also includes firewall logs,
  as the build guide's example does.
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
- `scripts/build_results_table.py` and `docs/results.md`: three advisories x three rule
  sets x three checks (rules only, minimal organisation, small organisation),
  generated from the real rule sets rather than hand-transcribed, with each rule set's
  commit recorded. Also lists which techniques depend on the small organisation's extra
  logs, which need logs it doesn't collect, and which have no public rule at all.
  (During v0.2 development, per-format example files
  `logs-small-org-{elastic,splunk}.yaml` were used instead; they described different
  organisations and were removed.)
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

Run against SigmaHQ `ddf1d4f` (2026-11-28), elastic/detection-rules `519d983`
(2026-11-27) and splunk/security_content `b7a859c` (2026-11-27). Techniques covered
with rules only / minimal organisation / small organisation:

| Advisory | Actor | SigmaHQ | Elastic | Splunk |
|---|---|---|---|---|
| AA24-038A | Volt Typhoon (PRC) | 56 / 22 / 49 of 67 | 49 / 16 / 44 of 67 | 51 / 14 / 48 of 67 |
| AA23-144A | Volt Typhoon (PRC) | 17 / 11 / 17 of 19 | 19 / 9 / 19 of 19 | 19 / 5 / 17 of 19 |
| AA23-129A | Snake / Turla (Russia FSB) | 39 / 14 / 36 of 48 | 40 / 12 / 32 of 48 | 37 / 13 / 28 of 48 |

See `docs/results.md` for the technique-level lists.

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
