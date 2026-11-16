# Changelog

## Unreleased (v0.2 in progress)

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

### Results

Run against the real SigmaHQ ruleset:

| Advisory | Actor | Rules only | With logs |
|---|---|---|---|
| AA23-144A | Volt Typhoon (PRC) | 17/19 (89%) | 16/19 (84%) |
| AA23-129A | Snake / Turla (Russia FSB) | 39/48 (81%) | 32/48 (67%) |

See the README's Results section for all three advisories side by side.

## v0.1.0 - 2026-11-16

First release.

### Added

- Advisory file format and loader, validating technique IDs against a given MITRE ATT&CK
  STIX bundle (`gapcheck/advisory.py`, `gapcheck/attack_data.py`).
- `advisories/aa24-038a.yaml`: 67 ATT&CK techniques hand-transcribed from CISA advisory
  AA24-038A's own Appendix C table (Tables 5-17), with page numbers. Cross-checked against
  MITRE's G1017 (Volt Typhoon) Navigator layer; 14 discrepancies found and documented in
  the file rather than silently merged.
- Sigma rule reader built on pySigma: extracts ATT&CK tags, status, and log source from
  a folder of rules; drops deprecated rules; tracks experimental rules separately;
  sub-techniques roll up to their parent technique (`gapcheck/sigma_reader.py`).
- Log-source file format and matcher, comparing a rule's `product`/`category`/`service`
  against what an organisation says it collects (`gapcheck/logs.py`).
- Three-status matching engine - `covered`, `rule_no_log`, `not_covered`
  (`gapcheck/match.py`).
- Markdown and HTML report generation (`gapcheck/report.py`).
- `gapcheck` CLI: `gapcheck --advisory ... --rules ... [--logs ...] --out ...`
  (`gapcheck/cli.py`).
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
