#!/usr/bin/env python3
"""Vérifie que ``fuzz/Cargo.lock`` teste les mêmes versions que le ``Cargo.lock`` racine.

Pour tout paquet présent dans les deux fichiers, chaque version côté fuzz doit exister côté racine.
Les écarts sont signalés en ``::warning::`` ; avec ``--strict``, le script sort en 1.
Bibliothèque standard uniquement.
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path


def versions(lock: Path) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    with lock.open("rb") as f:
        for package in tomllib.load(f)["package"]:
            out.setdefault(package["name"], set()).add(package["version"])
    return out


def main(argv: list[str]) -> int:
    fuzz_dir = Path(__file__).resolve().parent
    root = versions(fuzz_dir.parent / "Cargo.lock")
    fuzz = versions(fuzz_dir / "Cargo.lock")
    gaps = [
        f"{name} {version} (racine : {', '.join(sorted(root[name]))})"
        for name in sorted(fuzz.keys() & root.keys())
        for version in sorted(fuzz[name] - root[name])
    ]
    for gap in gaps:
        print(f"::warning::fuzz/Cargo.lock s'écarte de Cargo.lock : {gap}")
    if not gaps:
        print("fuzz/Cargo.lock : mêmes versions que Cargo.lock")
    return 1 if gaps and "--strict" in argv[1:] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
