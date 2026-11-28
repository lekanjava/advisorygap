from pathlib import Path

import pytest

from advisorygap.advisory import AdvisoryError, load_advisory
from advisorygap.attack_data import load_attack_data

FIXTURES = Path(__file__).parent / "fixtures"


def test_load_advisory_without_attack_data():
    advisory = load_advisory(FIXTURES / "advisory_sample.yaml")
    assert advisory.id == "TEST-0001"
    assert len(advisory.techniques) == 5
    assert {t.id for t in advisory.techniques} == {
        "T1059", "T1059.001", "T1003", "T1021.002", "T1486",
    }
    first = advisory.techniques[0]
    assert first.id == "T1059"
    assert first.advisory_page == 3


def test_load_advisory_validates_against_attack_data():
    attack_techniques = load_attack_data(FIXTURES / "attack_sample.json")
    advisory = load_advisory(FIXTURES / "advisory_sample.yaml", attack_techniques)
    assert len(advisory.techniques) == 5


def test_unknown_technique_id_rejected(tmp_path):
    attack_techniques = load_attack_data(FIXTURES / "attack_sample.json")
    bad = tmp_path / "bad.yaml"
    bad.write_text("techniques:\n  - id: T9999\n    name: Not Real\n")
    with pytest.raises(AdvisoryError):
        load_advisory(bad, attack_techniques)


def test_revoked_technique_id_rejected(tmp_path):
    attack_techniques = load_attack_data(FIXTURES / "attack_sample.json")
    bad = tmp_path / "bad.yaml"
    bad.write_text("techniques:\n  - id: T1999\n    name: Retired Technique\n")
    with pytest.raises(AdvisoryError):
        load_advisory(bad, attack_techniques)


def test_malformed_technique_id_rejected(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("techniques:\n  - id: not-a-technique\n    name: Bad\n")
    with pytest.raises(AdvisoryError):
        load_advisory(bad)


def test_duplicate_technique_id_rejected(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "techniques:\n"
        "  - id: T1059\n    name: A\n"
        "  - id: T1059\n    name: A again\n"
    )
    with pytest.raises(AdvisoryError):
        load_advisory(bad)


def test_empty_techniques_list_rejected(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("techniques: []\n")
    with pytest.raises(AdvisoryError):
        load_advisory(bad)
