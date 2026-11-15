#!/usr/bin/env python3
"""Downloads a MITRE ATT&CK Enterprise STIX bundle to data/.

Source: MITRE's attack-stix-data repository (https://github.com/mitre-attack/attack-stix-data).

Validate each advisory file against the ATT&CK version *that advisory itself used*
(stated in the advisory file's `attack_version` field), not always latest - technique
IDs get revoked and merged between releases, so validating against the wrong version
can wrongly flag a real, then-valid ID. Running this with no --version gets you latest,
which is the right choice for a *new* advisory you are transcribing today.

Usage:
    python scripts/fetch_attack_data.py [--version VERSION] [--out PATH]
"""
from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

RAW_BASE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data"
DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def fetch(version: str | None, out: Path | None) -> None:
    ref = f"v{version}" if version else "master"
    url = f"{RAW_BASE}/{ref}/enterprise-attack/enterprise-attack.json"
    print(f"fetching {url}")
    with urllib.request.urlopen(url) as resp:  # noqa: S310 - fixed, trusted host
        data = json.load(resp)

    dest = out or DATA_DIR / (f"enterprise-attack-v{version}.json" if version else "enterprise-attack.json")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(data))

    attack_version = None
    for obj in data.get("objects", []):
        if obj.get("type") == "x-mitre-collection":
            attack_version = obj.get("x_mitre_version")
            break
    print(f"saved {dest} (ATT&CK Enterprise version: {attack_version or 'unknown'})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", help="ATT&CK release tag, e.g. 15.1 (default: latest/master)")
    parser.add_argument("--out", type=Path, help="destination path (default: data/enterprise-attack[-vVERSION].json)")
    args = parser.parse_args()
    fetch(args.version, args.out)
