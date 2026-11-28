# advisorygap vs. DeTT&CT and ATT&CK Navigator

Both tools pre-date this project by years and solve related but different problems.
This is where advisorygap sits relative to them, written honestly about what advisorygap
doesn't do rather than claiming to replace either.

## What each tool actually is

**[ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator)** is a
visualization tool, nothing more. Its own README says it plainly: "The Navigator
doesn't care - it just allows you to manipulate the cells in the matrix (color coding,
adding a comment, assigning a numerical value, etc.)." It renders a JSON "layer" file -
one score or color per technique - and layers can be "generated programmatically and
then visualized via the Navigator." Navigator has no scoring logic of its own; it is
the display layer for whatever produced the scores.

**[DeTT&CT](https://github.com/rabobank-cdc/DeTTECT)** (NCSC-NL / Rabobank) is a
YAML-based administration framework for an analyst's own judgment about detection and
visibility, built around two numeric scales an analyst assigns by hand, per technique:

- **Detection score**, -1 to 5: -1 None, 0 Forensics/context, 1 Basic, 2 Fair, 3 Good,
  4 Very good, 5 Excellent - with separate guidance on timing, coverage, bypass
  potential, and false positive/negative rates for each level.
- **Visibility score**, 0-4: 0 None, 1 Minimal, 2 Medium, 3 Good, 4 Excellent.

It also has a **data-source quality score**: five dimensions (device completeness,
data field completeness, timeliness, consistency, retention), each scored 0-5
independently, with the scoring guidance written out as percentage/timing bands (e.g.
device completeness 1 = "available from 1-25% of devices", 5 = "100%"). DeTT&CT's own
docs describe entering these into YAML files and tell the analyst to "use the score
that fits best" - this is a framework for recording and visualizing a human's
assessment, not for computing one. (A separate third-party tool, Dettectinator, can
populate DeTT&CT's YAML from a SIEM/EDR automatically - but that's outside DeTT&CT
itself.) DeTT&CT can also score across just a threat group's technique subset
(`dettect.py g`, with a custom group YAML), producing a Navigator layer scoped to that
group rather than the whole matrix.

## Where advisorygap differs

**advisorygap's status is computed, not judged.** `covered` / `rule_no_log` /
`not_covered` comes directly from parsing real rule files (Sigma, Elastic, Splunk) and
a log-source file - no analyst decides a number. Re-running it after a rule-set update
or a new advisory costs nothing; a DeTT&CT YAML file has to be hand-maintained by
whoever's tracking it.

**advisorygap's advisory is the specific unit, with provenance.** Each advisory file
traces every technique back to a page number in a named source document (see
`advisories/aa24-038a.yaml`'s header comments for what that provenance caught: real
discrepancies against MITRE's own published layer for the same actor). DeTT&CT's group
scoping is the closer analog to this, but it isn't built around a specific report the
way advisorygap's advisory files are - it maps to "techniques used by this threat actor"
in general, not "techniques this specific advisory named, on this specific page."

**advisorygap's log check is narrower than DeTT&CT's, and four-fifths of that is still a
real limitation.** DeTT&CT's five-dimension data-source quality score covers device
completeness, data field completeness, timeliness, consistency, and retention. advisorygap
now models exactly one of those - `device_completeness`, 0-5, using DeTT&CT's own
percentage bands for the scale (`advisorygap/logs.py`), surfaced as a `rule_low_quality_log`
status when a collected source is rated below `--min-device-completeness`. The other
four dimensions - whether the right fields are present, how fresh the data is, how
consistent collection is, how long it's retained - still aren't tracked at all. A log
source at 20% device coverage and one at 100% are now distinguishable if rated; whether
the right *fields* are present on either one is not (see `docs/method.md`'s own limits
section on this).

## What advisorygap adds that neither of them does

Neither DeTT&CT nor Navigator reads an actual rule file. DeTT&CT's detection score is
an analyst's opinion about detection quality; advisorygap's `not_covered` status is a
factual claim about whether a rule tagged with that technique exists in a given rule
set at all, checkable by anyone who clones the same rule repo. That's a narrower
question than DeTT&CT's detection score asks, but it's one advisorygap can answer without
anyone's judgment call, and re-answer automatically as the rule set and advisory list
both grow - which is how `docs/results.md` was built: generated from real rule sets by
`scripts/build_results_table.py`, not hand-scored.

## Navigator layer export

`--navigator-layer <path>` writes a Navigator-compatible layer JSON file alongside the
report: `covered`/`rule_no_log`/`not_covered` as three fixed colors, no score or
gradient (`advisorygap/navigator.py`), per the
[v4.5 layer spec](https://github.com/mitre-attack/attack-navigator/blob/main/layers/spec/v4.5/layerformat.md).
A advisorygap result can be opened and annotated further in the same Navigator a DeTT&CT
user already has open - the natural interchange point between the two tools.

One deliberate simplification: each technique entry omits `tactic`. advisorygap's advisory
files record that a technique was named, not which tactic it was invoked under for that
specific mention, and the v4.5 spec states that when `tactic` is absent "the annotations
for the technique will appear under every tactic the technique belongs to" - so the
color still shows up correctly everywhere that technique appears on the matrix, just
without picking one tactic column over another.
