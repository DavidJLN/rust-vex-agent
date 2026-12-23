"""Compare des versions Rust avec les contraintes des avis RustSec (`>= 1.5.5`, `^0.5.1`...).

Les règles suivent celles de `cargo audit` (fichier `rustsec/src/osv/unaffected_range.rs` du dépôt
rustsec/rustsec), pour répondre comme lui. Elles diffèrent de celles des dépendances dans Cargo sur
un point : une préversion comme `2.0.0-beta.1` est comparée à sa place dans l'ordre des versions,
alors que Cargo l'ignore si on ne la demande pas.
"""

import re
from dataclasses import dataclass, field, replace
from functools import total_ordering

# `[0-9]` et non `\d`, qui accepte aussi les chiffres d'autres écritures.
_NUMBER = r"(0|[1-9][0-9]*)"
_SUFFIX = r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z.-]+))?"
_VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}{_SUFFIX}")
# Dans une contrainte, la version peut être incomplète (`< 0.3`), mais alors sans préversion.
_COMPARATOR = re.compile(
    rf"(>=|<=|>|<|=|\^|~)?\s*{_NUMBER}(?:\.{_NUMBER}(?:\.{_NUMBER}{_SUFFIX})?)?"
)


class VersionError(ValueError):
    """Une version ou une contrainte qu'on ne sait pas lire."""


@total_ordering
@dataclass(frozen=True, eq=False)
class Version:
    major: int
    minor: int
    patch: int
    pre: str = ""  # la préversion, par exemple `beta.1`
    build: str = ""  # une précision après `+`, sans effet sur l'ordre des versions

    @classmethod
    def parse(cls, text: str) -> "Version":
        match = _VERSION.fullmatch(text)
        if not match:
            raise VersionError(f"version illisible : {text!r}")
        major, minor, patch, pre, build = match.groups()
        return cls(int(major), int(minor), int(patch), pre or "", build or "")

    def __str__(self) -> str:
        text = f"{self.major}.{self.minor}.{self.patch}"
        if self.pre:
            text += f"-{self.pre}"
        if self.build:
            text += f"+{self.build}"
        return text

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Version) and self._key() == other._key()

    def __lt__(self, other: "Version") -> bool:
        return self._key() < other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def _key(self) -> tuple[object, ...]:
        # Une version finale vient après ses préversions, d'où `not self.pre` (False < True).
        # Entre préversions, un nombre se compare comme un nombre (2 < 11) et vient avant un mot.
        parts = tuple(
            (0, int(part), "") if part.isdigit() else (1, 0, part)
            for part in self.pre.split(".")
            if part
        )
        return (self.major, self.minor, self.patch, not self.pre, parts)


@dataclass(frozen=True)
class Requirement:
    """Une contrainte, ramenée à un intervalle. `None` veut dire « sans limite »."""

    lower: Version | None = None
    lower_included: bool = True
    upper: Version | None = None
    upper_included: bool = False
    text: str = field(default="", compare=False)  # la contrainte telle qu'elle est écrite

    @classmethod
    def parse(cls, text: str) -> "Requirement":
        return replace(cls._parse(text), text=text)

    @classmethod
    def _parse(cls, text: str) -> "Requirement":
        if text.strip() == "*":
            return cls()
        parts = [_parse_comparator(part.strip(), text) for part in text.split(",")]
        if len(parts) == 1:
            return parts[0]
        # `>= 1.0, < 2.0` : une limite basse et une limite haute. Toute autre combinaison est
        # refusée, comme dans `cargo audit`.
        lowers = [part for part in parts if part.lower]
        uppers = [part for part in parts if part.upper]
        if len(parts) != 2 or len(lowers) != 1 or len(uppers) != 1:
            raise VersionError(f"contrainte non gérée : {text!r}")
        return cls(
            lowers[0].lower, lowers[0].lower_included, uppers[0].upper, uppers[0].upper_included
        )

    def matches(self, version: Version) -> bool:
        if self.lower and (
            version < self.lower or (version == self.lower and not self.lower_included)
        ):
            return False
        return not self.upper or (
            version < self.upper or (version == self.upper and self.upper_included)
        )


def _parse_comparator(part: str, whole: str) -> Requirement:
    match = _COMPARATOR.fullmatch(part)
    if not match:
        raise VersionError(f"contrainte illisible : {whole!r}")
    operator, major, minor, patch, pre, _build = match.groups()
    version = Version(int(major), int(minor or 0), int(patch or 0), pre or "")

    match operator:
        case ">=" | ">":
            return Requirement(lower=version, lower_included=operator == ">=")
        case "<=" | "<":
            return Requirement(upper=version, upper_included=operator == "<=")
        case "=":
            return Requirement(version, True, version, True)
        case "~":
            limit = (version.major, version.minor + 1, 0) if minor else (version.major + 1, 0, 0)
        case _:  # `^`, ou aucun opérateur : même sens
            limit = _caret_limit(version, has_minor=minor is not None, has_patch=patch is not None)
    # `-0` est la plus petite préversion possible : sans elle, `^1.0.0` accepterait `2.0.0-alpha`.
    return Requirement(lower=version, upper=Version(*limit, pre="0"))


def _caret_limit(version: Version, *, has_minor: bool, has_patch: bool) -> tuple[int, int, int]:
    """La première version incompatible : on augmente le premier nombre non nul."""
    if version.major > 0 or not has_minor:
        return (version.major + 1, 0, 0)
    if version.minor > 0 or not has_patch:
        return (0, version.minor + 1, 0)
    return (0, 0, version.patch + 1)
