# advisorygap

`advisorygap` answers one question for a security team: of the attacker techniques named
in a U.S. government security advisory, which can my detection rules and my logs actually
detect? You give it the advisory's ATT&CK techniques, a folder of detection rules (Sigma,
Elastic or Splunk), and optionally a short list of the log sources your organisation
collects. It marks every technique:

- **covered**: a rule exists and its log source is collected
- **rule_no_log**: a rule exists, but its log source is not collected
- **not_covered**: no rule exists

It then writes a coverage score and a one-page report in Markdown or HTML. The middle
status is the point: many teams own rules that can never fire because the logs they need
are not collected. Existing tools such as DeTT&CT and ATT&CK Navigator show coverage, but
they do not start from a government advisory or check rules against the logs a team
actually collects. See the [comparison](comparison.md) for what DeTT&CT does that
`advisorygap` doesn't.

Source code: <https://github.com/lekanjava/advisorygap> (Apache 2.0).

## Results

Three public rule sets against three CISA joint advisories, with and without a
small-organisation log file:

| Advisory | Actor | Sigma | Elastic | Splunk |
|---|---|---|---|---|
| AA24-038A | Volt Typhoon (PRC) | 56/67 → 48/67 | 49/67 → 48/67 | 51/67 → 46/67 |
| AA23-144A | Volt Typhoon (PRC) | 17/19 → 16/19 | 19/19 → 19/19 | 19/19 → 15/19 |
| AA23-129A | Snake / Turla (Russia FSB) | 39/48 → 34/48 | 40/48 → 38/48 | 37/48 → 28/48 |

Each cell is rules only → with small-organisation logs. Read the
[full results page](results.md) before comparing across columns: each rule set's log file
was built from that rule set's own vocabulary, so the columns are not a verdict on which
SIEM is better.

## Install

Requires Python 3.11 or later.

```sh
git clone https://github.com/lekanjava/advisorygap.git
cd advisorygap
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Use

Clone the rule set you want to check, for example
[SigmaHQ](https://github.com/SigmaHQ/sigma), then:

```sh
advisorygap \
  --advisory advisories/aa24-038a.yaml \
  --rules ../sigma/rules \
  --logs examples/logs-small-org.yaml \
  --out report.html
```

- Leave out `--logs` for a rules-only score.
- Use `--rules-format elastic` or `--rules-format splunk` for
  [elastic/detection-rules](https://github.com/elastic/detection-rules) or
  [splunk/security_content](https://github.com/splunk/security_content), with
  `examples/logs-small-org-elastic.yaml` or `examples/logs-small-org-splunk.yaml`.
- Add `--navigator-layer report.layer.json` to also write an ATT&CK Navigator layer.
- Add `--min-device-completeness 3` (0 to 5) to grade log sources, not just check them.

To describe your own organisation, copy `examples/logs-small-org.yaml` and list the log
sources you actually collect, using Sigma's own words (for example `windows /
process_creation`, `windows / ps_script`, `linux / auditd`).

## Method and limits

The [method page](method.md) explains how matching works and its limits. In short: a
rule's ATT&CK tag is its author's claim, not proof the rule works; tags can be wrong; and
coverage is not detection.

## How to cite

If you use `advisorygap`, please cite it using the repository's
[`CITATION.cff`](https://github.com/lekanjava/advisorygap/blob/main/CITATION.cff)
(GitHub's "Cite this repository" button gives APA and BibTeX).

```bibtex
@software{akande_advisorygap,
  author  = {Akande, Olamilekan Jamiu},
  title   = {advisorygap: a detection-gap checker for security advisories},
  version = {0.2.0},
  year    = {2026},
  license = {Apache-2.0},
  url     = {https://github.com/lekanjava/advisorygap}
}
```
