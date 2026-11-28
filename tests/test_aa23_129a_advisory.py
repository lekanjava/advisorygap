"""Validates the real AA23-129A advisory file against the ATT&CK version it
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

ADVISORY = Path(__file__).parent.parent / "advisories" / "aa23-129a.yaml"
ATTACK_DATA = Path(__file__).parent.parent / "data" / "enterprise-attack-v13.1.json"

pytestmark = pytest.mark.skipif(
    not ATTACK_DATA.exists(),
    reason=f"{ATTACK_DATA} not present; run: python scripts/fetch_attack_data.py --version 13.1",
)


def test_aa23_129a_has_48_techniques_from_the_appendix():
    # The appendix table itself has 49 rows; T0840 is excluded here because it's an
    # ATT&CK for ICS technique, not Enterprise - see the advisory file's header comment.
    advisory = load_advisory(ADVISORY)
    assert advisory.id == "AA23-129A"
    assert len(advisory.techniques) == 48


def test_aa23_129a_techniques_validate_against_attack_v13_1():
    attack_techniques = load_attack_data(ATTACK_DATA)
    advisory = load_advisory(ADVISORY, attack_techniques)
    assert len(advisory.techniques) == 48


def test_aa23_129a_every_technique_has_a_page_number():
    advisory = load_advisory(ADVISORY)
    for technique in advisory.techniques:
        assert technique.advisory_page is not None, technique.id
        assert 43 <= technique.advisory_page <= 47
