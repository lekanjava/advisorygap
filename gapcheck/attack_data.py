"""Loads MITRE ATT&CK Enterprise technique IDs from a local STIX bundle.

Used only to validate that the technique IDs in an advisory file are real,
current ATT&CK techniques (not typos, not revoked IDs).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    parent_id: str | None
    revoked: bool
    deprecated: bool


def load_attack_data(path: str | Path) -> dict[str, Technique]:
    """Parse an ATT&CK Enterprise STIX bundle into {technique_id: Technique}."""
    data = json.loads(Path(path).read_text())
    techniques: dict[str, Technique] = {}
    for obj in data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        ext_id = _external_id(obj)
        if ext_id is None:
            continue
        is_sub = bool(obj.get("x_mitre_is_subtechnique", False))
        parent_id = ext_id.rsplit(".", 1)[0] if is_sub else None
        techniques[ext_id] = Technique(
            id=ext_id,
            name=obj.get("name", ""),
            parent_id=parent_id,
            revoked=bool(obj.get("revoked", False)),
            deprecated=bool(obj.get("x_mitre_deprecated", False)),
        )
    return techniques


def _external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None
