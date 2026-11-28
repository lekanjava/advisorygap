# Security policy

advisorygap reads local YAML/JSON files and rule folders you point it at; it does not
execute rule logic or make network calls on its own. If you find a vulnerability
(e.g. unsafe YAML loading, path traversal through a crafted rule/advisory file), please
report it privately rather than opening a public issue.

Open a [GitHub security advisory](../../security/advisories/new) on this repository, or
email the maintainer listed in `CITATION.cff`. Please include:

- the version or commit you tested,
- the input file(s) or minimal reproduction needed,
- what you expected vs. what happened.

We'll acknowledge reports within a few days and credit reporters in the release notes
unless asked not to.
