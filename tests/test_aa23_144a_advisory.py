"""Validates the real AA23-144A advisory file against the ATT&CK version it
states it used (v13.1), per the build guide's instruction to "write a test
that fails if any ID in the file is not a valid technique."

Requires data/enterprise-attack-v13.1.json, fetched with:
    python scripts/fetch_attack_data.py --version 13.1
Skipped if that file isn't present, since data/ is gitignored.
"""
from pathlib import Path

import pytest

from advisorygap.advisory import load_advisory
from advisorygap.attack_data import load_attack_data

ADVISORY = Path(__file__).parent.parent / "advisories" / "aa23-144a.yaml"
ATTACK_DATA = Path(__file__).parent.parent / "data" / "enterprise-attack-v13.1.json"

pytestmark = pytest.mark.skipif(
    not ATTACK_DATA.exists(),
    reason=f"{ATTACK_DATA} not present; run: python scripts/fetch_attack_data.py --version 13.1",
)


def test_aa23_144a_has_19_techniques_from_appendix_table_2():
    advisory = load_advisory(ADVISORY)
    assert advisory.id == "AA23-144A"
    assert len(advisory.techniques) == 19


def test_aa23_144a_techniques_validate_against_attack_v13_1():
    attack_techniques = load_attack_data(ATTACK_DATA)
    advisory = load_advisory(ADVISORY, attack_techniques)
    assert len(advisory.techniques) == 19


def test_aa23_144a_every_technique_has_a_page_number():
    advisory = load_advisory(ADVISORY)
    for technique in advisory.techniques:
        assert technique.advisory_page is not None, technique.id
        assert 23 <= technique.advisory_page <= 24
