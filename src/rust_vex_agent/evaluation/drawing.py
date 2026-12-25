"""Tire au hasard les avis des cas `test`. La règle est dans `dataset/drawing-rules.md`.

Le hasard doit pouvoir être refait à l'identique par n'importe qui. On trie donc les avis selon une
empreinte SHA-256, qui ne change jamais. Le mélange du module `random`, lui, n'est pas garanti d'une
version de Python à l'autre.
"""

import hashlib
from collections.abc import Collection, Iterable
from pathlib import Path

from rust_vex_agent.tools.advisory import Advisory, parse_advisory

# Ces avis ne décrivent pas une faille à chercher dans le code (voir `dataset/labeling-rules.md`).
_NOT_A_FLAW = ("unmaintained", "notice")


def load_advisories(database: Path) -> list[Advisory]:
    paths = sorted((database / "crates").glob("*/RUSTSEC-*.md"))
    if not paths:
        raise FileNotFoundError(f"aucun avis dans {database} : lancer `prepare` d'abord")
    return [parse_advisory(path.read_text(encoding="utf-8")) for path in paths]


def draw_advisories(
    advisories: Iterable[Advisory], *, seed: str, used_packages: Collection[str] = ()
) -> list[Advisory]:
    """Les avis éligibles dans l'ordre du tirage, un seul par bibliothèque."""
    eligible = (
        item for item in advisories if _is_eligible(item) and item.package not in used_packages
    )
    first_by_package: dict[str, Advisory] = {}
    for item in sorted(eligible, key=lambda item: _rank(seed, item)):
        first_by_package.setdefault(item.package, item)
    return list(first_by_package.values())  # un dictionnaire garde l'ordre d'insertion


def _is_eligible(advisory: Advisory) -> bool:
    return (
        bool(advisory.patched)
        and advisory.withdrawn is None
        and advisory.informational not in _NOT_A_FLAW
    )


def _rank(seed: str, advisory: Advisory) -> str:
    return hashlib.sha256(f"{seed}:{advisory.id}".encode()).hexdigest()
