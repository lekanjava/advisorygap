"""Every technique's name in an advisory file must match ATT&CK's own name for
that ID, in the ATT&CK version the advisory used, so a wrong ID can't hide
behind a right-looking name.

Where the advisory itself prints a name that doesn't match its own ID, the
file keeps the advisory's label in `name`, records ATT&CK's name in
`attack_name`, and explains it in `label_note`. This test then checks
`attack_name` instead. That way a difference is always written down, never
silently accepted.

Skipped for any advisory whose ATT&CK data file hasn't been fetched (see
scripts/fetch_attack_data.py).
"""
from pathlib import Path

import pytest
import yaml

from advisorygap.attack_data import load_attack_data

ROOT = Path(__file__).parent.parent

ADVISORIES = [
    ("aa24-038a.yaml", "14.1"),
    ("aa23-144a.yaml", "13.1"),
    ("aa23-129a.yaml", "13.1"),
]


def _accepted_names(tid: str, techniques) -> set[str]:
    tech = techniques[tid]
    names = {tech.name.lower()}
    if tech.parent_id:
        names.add(f"{techniques[tech.parent_id].name}: {tech.name}".lower())
    return names


@pytest.mark.parametrize("advisory_file,attack_version", ADVISORIES)
def test_technique_names_match_attack(advisory_file, attack_version):
    attack_path = ROOT / "data" / f"enterprise-attack-v{attack_version}.json"
    if not attack_path.exists():
        pytest.skip(f"{attack_path} not present")
    techniques = load_attack_data(attack_path)
    entries = yaml.safe_load((ROOT / "advisories" / advisory_file).read_text())["techniques"]

    mismatches = []
    for entry in entries:
        tid = entry["id"].upper()
        checked = entry.get("attack_name", entry["name"])
        if "attack_name" in entry:
            assert entry.get("label_note"), f"{tid}: attack_name given without a label_note"
        if checked.strip().lower() not in _accepted_names(tid, techniques):
            mismatches.append((tid, checked, sorted(_accepted_names(tid, techniques))))
    assert not mismatches, mismatches
