"""Loads and validates a advisorygap advisory file.

An advisory file is the hand-built ground truth: every ATT&CK technique a
given advisory names, with the page it was named on.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from .attack_data import Technique

TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


class AdvisoryError(ValueError):
    pass


@dataclass(frozen=True)
class AdvisoryTechnique:
    id: str
    name: str
    advisory_page: int | None
    note: str | None


@dataclass(frozen=True)
class Advisory:
    id: str
    title: str
    source_url: str | None
    techniques: list[AdvisoryTechnique]


def load_advisory(
    path: str | Path,
    attack_techniques: dict[str, Technique] | None = None,
) -> Advisory:
    """Load an advisory YAML file.

    If `attack_techniques` is given (from attack_data.load_attack_data), every
    technique ID in the file is checked against it and must exist and not be
    revoked or deprecated.
    """
    path = Path(path)
    raw = yaml.safe_load(path.read_text())
    if not raw or "techniques" not in raw:
        raise AdvisoryError(f"{path}: missing required 'techniques' list")

    techniques: list[AdvisoryTechnique] = []
    seen: set[str] = set()
    for entry in raw["techniques"]:
        tid = str(entry.get("id", "")).strip().upper()
        if not TECHNIQUE_ID_RE.match(tid):
            raise AdvisoryError(f"{path}: '{tid}' is not a valid ATT&CK technique ID")
        if tid in seen:
            raise AdvisoryError(f"{path}: '{tid}' is listed more than once")
        if attack_techniques is not None:
            technique = attack_techniques.get(tid)
            if technique is None:
                raise AdvisoryError(f"{path}: '{tid}' is not in the loaded ATT&CK data")
            if technique.revoked or technique.deprecated:
                raise AdvisoryError(f"{path}: '{tid}' is revoked or deprecated in ATT&CK")
        seen.add(tid)
        techniques.append(
            AdvisoryTechnique(
                id=tid,
                name=entry.get("name", ""),
                advisory_page=entry.get("advisory_page"),
                note=entry.get("note"),
            )
        )

    if not techniques:
        raise AdvisoryError(f"{path}: 'techniques' list is empty")

    return Advisory(
        id=raw.get("id", path.stem),
        title=raw.get("title", ""),
        source_url=raw.get("source_url"),
        techniques=techniques,
    )
