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

## Log source, per rule format

Sigma's `logsource` is a clean single product/category/service triple, so this was
originally a single-value match. Elastic (a list of index patterns in `rule.index`) and
Splunk (a list of named sources in `data_source`) don't have that - a rule can be
satisfied by *any one of several* log sources. Each `DetectionRule` axis is therefore a
**set** of acceptable values, and a log source "has" a rule's data if the org's own single
value for that axis is a member of the rule's set (`advisorygap/logs.py`). For Sigma this
collapses back to exactly the old single-value behaviour. Each reader's mapping onto the
three axes is a judgment call, documented in that reader's own docstring:
`advisorygap/sigma_reader.py`, `advisorygap/elastic_reader.py`, `advisorygap/splunk_reader.py`.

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
  strings, not log *content* or *fields*. A log source being "collected" in the file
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
