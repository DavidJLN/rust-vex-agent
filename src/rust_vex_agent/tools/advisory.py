"""Lit un avis RustSec : un en-tête TOML, puis une description en Markdown.

Format : https://github.com/rustsec/advisory-db#advisory-format

Le texte d'un avis est une donnée non fiable. Il est rendu tel quel, et rien ici ne l'interprète.
"""

import re
import tomllib
from dataclasses import dataclass
from datetime import date
from typing import Any

from rust_vex_agent.tools.versions import Requirement, Version, VersionError

# L'en-tête est le bloc qui ouvre le fichier. La description peut contenir d'autres blocs TOML.
_FRONT_MATTER = re.compile(r"\s*```toml\r?\n(.*?)\r?\n```[ \t]*(?:\r?\n|$)(.*)", re.DOTALL)
_TITLE = re.compile(r"^#[ \t]+(.+)$", re.MULTILINE)


class AdvisoryError(ValueError):
    """Un avis qui ne suit pas le format RustSec."""


@dataclass(frozen=True)
class VulnerableFunction:
    path: str
    versions: tuple[Requirement, ...]


@dataclass(frozen=True)
class Advisory:
    id: str
    package: str
    title: str
    description: str
    url: str | None
    license: str
    aliases: tuple[str, ...]
    categories: tuple[str, ...]
    informational: str | None
    withdrawn: date | None
    patched: tuple[Requirement, ...]
    unaffected: tuple[Requirement, ...]
    functions: tuple[VulnerableFunction, ...]
    os: tuple[str, ...]
    arch: tuple[str, ...]

    def affects(self, version: Version) -> bool:
        """Un avis liste les versions saines : toutes les autres sont touchées."""
        return not any(safe.matches(version) for safe in self.patched + self.unaffected)

    def functions_in(self, version: Version) -> tuple[str, ...]:
        """Les fonctions vulnérables dans cette version : elles peuvent changer de nom."""
        return tuple(
            function.path
            for function in self.functions
            if any(requirement.matches(version) for requirement in function.versions)
        )


def parse_advisory(text: str) -> Advisory:
    match = _FRONT_MATTER.match(text)
    if not match:
        raise AdvisoryError("en-tête TOML absent")
    header, description = match.groups()
    try:
        data = tomllib.loads(header)
        return _read(data, description.strip())
    except (tomllib.TOMLDecodeError, VersionError) as error:
        raise AdvisoryError(str(error)) from error


def _read(data: dict[str, Any], description: str) -> Advisory:
    advisory = _table(data, "advisory")
    affected = _table(data, "affected") if "affected" in data else {}
    versions = _table(data, "versions")
    functions = _table(affected, "functions") if "functions" in affected else {}
    title = _TITLE.search(description)
    withdrawn = _text(advisory, "withdrawn")
    return Advisory(
        id=_required_text(advisory, "id"),
        package=_required_text(advisory, "package"),
        title=title[1].strip() if title else "",
        description=description,
        url=_text(advisory, "url"),
        license=_text(advisory, "license") or "CC0-1.0",
        aliases=_texts(advisory, "aliases"),
        categories=_texts(advisory, "categories"),
        informational=_text(advisory, "informational"),
        withdrawn=_date(withdrawn) if withdrawn else None,
        # Obligatoire : sans ce champ, on ne saurait pas distinguer « aucun correctif » d'un oubli.
        patched=_requirements(versions, "patched", required=True),
        unaffected=_requirements(versions, "unaffected"),
        functions=tuple(
            VulnerableFunction(path, _requirements(functions, path)) for path in functions
        ),
        os=_texts(affected, "os"),
        arch=_texts(affected, "arch"),
    )


def _table(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    if not isinstance(value, dict):
        raise AdvisoryError(f"table [{key}] absente ou invalide")
    return value


def _text(table: dict[str, Any], key: str) -> str | None:
    value = table.get(key)
    if value is not None and not isinstance(value, str):
        raise AdvisoryError(f"{key} : doit être un texte")
    return value


def _required_text(table: dict[str, Any], key: str) -> str:
    value = _text(table, key)
    if not value:
        raise AdvisoryError(f"{key} : champ obligatoire absent")
    return value


def _texts(table: dict[str, Any], key: str) -> tuple[str, ...]:
    values = table.get(key, [])
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise AdvisoryError(f"{key} : doit être une liste de textes")
    return tuple(values)


def _requirements(
    table: dict[str, Any], key: str, *, required: bool = False
) -> tuple[Requirement, ...]:
    if required and key not in table:
        raise AdvisoryError(f"{key} : champ obligatoire absent")
    return tuple(Requirement.parse(text) for text in _texts(table, key))


def _date(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError as error:
        raise AdvisoryError(f"date illisible : {text!r}") from error
