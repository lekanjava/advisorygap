"""Validates the real AA24-038A advisory file against the ATT&CK version it
states it used (v14.1), per the build guide's instruction to "write a test
that fails if any ID in the file is not a valid technique."

Requires data/enterprise-attack-v14.1.json, fetched with:
    python scripts/fetch_attack_data.py --version 14.1
Skipped if that file isn't present, since data/ is gitignored.
"""
from pathlib import Path

import pytest

from advisorygap.advisory import load_advisory
from advisorygap.attack_data import load_attack_data

ADVISORY = Path(__file__).parent.parent / "advisories" / "aa24-038a.yaml"
ATTACK_DATA = Path(__file__).parent.parent / "data" / "enterprise-attack-v14.1.json"

pytestmark = pytest.mark.skipif(
    not ATTACK_DATA.exists(),
    reason=f"{ATTACK_DATA} not present; run: python scripts/fetch_attack_data.py --version 14.1",
)


def test_aa24_038a_has_67_techniques_from_appendix_c():
    advisory = load_advisory(ADVISORY)
    assert advisory.id == "AA24-038A"
    assert len(advisory.techniques) == 67


def test_aa24_038a_techniques_validate_against_attack_v14_1():
    attack_techniques = load_attack_data(ATTACK_DATA)
    # Validating against v14.1 (what the advisory itself states it used) matters:
    # some of these IDs are revoked in later ATT&CK releases (e.g. T1070.001 was
    # merged/revoked by v20), which would make load_advisory wrongly fail a real,
    # then-valid ID if checked against latest instead of the advisory's own version.
    advisory = load_advisory(ADVISORY, attack_techniques)
    assert len(advisory.techniques) == 67


def test_aa24_038a_every_technique_has_a_page_number():
    advisory = load_advisory(ADVISORY)
    for technique in advisory.techniques:
        assert technique.advisory_page is not None, technique.id
        assert 37 <= technique.advisory_page <= 45
