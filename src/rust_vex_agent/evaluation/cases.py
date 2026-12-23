"""Lit et vérifie les fiches du jeu de cas. Le format est décrit dans `dataset/case-format.md`.

Une fiche est la référence à laquelle on compare les méthodes : une erreur dedans fausserait les
mesures sans bruit. On refuse donc tout ce qui s'écarte du format, y compris un champ inconnu.

Ce module ne vérifie que la forme. Vérifier qu'une preuve existe vraiment dans le code du projet
demande ce code : c'est un outil à part.
"""

import re
import tomllib
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from rust_vex_agent.verdict import Justification, Verdict

SPLITS = ("dev", "test")
ITEMS_SOURCES = ("functions", "text")
PREPARERS = ("human", "assistant")

REPOSITORY = re.compile(r"https://\S+")
COMMIT = re.compile(r"[0-9a-f]{40}")
ADVISORY_ID = re.compile(r"RUSTSEC-\d{4}-\d{4}")
# Une version exacte, comme dans Cargo.lock, et non une contrainte comme `^1.5`.
VERSION = re.compile(r"\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?")


class CaseError(ValueError):
    """Une fiche invalide, avec la liste complète de ses problèmes."""

    def __init__(self, path: Path, problems: list[str]) -> None:
        self.path = path
        self.problems = problems
        super().__init__("\n".join([f"{path} :", *(f"  - {problem}" for problem in problems)]))


# `frozen` : une fiche lue ne change plus, aucune méthode ne peut modifier la réponse attendue.
@dataclass(frozen=True)
class Project:
    repository: str
    commit: str


@dataclass(frozen=True)
class AdvisoryRef:
    id: str
    package: str
    version: str


@dataclass(frozen=True)
class Analysis:
    vulnerable_items: tuple[str, ...]
    items_source: str
    conditions: tuple[str, ...]


@dataclass(frozen=True)
class Evidence:
    path: str
    line: int
    contains: str
    note: str


@dataclass(frozen=True)
class Label:
    verdict: Verdict
    reason: str
    action: str | None
    justification: Justification | None
    searched: tuple[str, ...]
    features: tuple[str, ...]
    evidence: tuple[Evidence, ...]


@dataclass(frozen=True)
class Review:
    prepared_by: str
    validated_on: date | None


@dataclass(frozen=True)
class Case:
    name: str
    split: str
    project: Project
    advisory: AdvisoryRef
    analysis: Analysis
    label: Label
    review: Review

    @property
    def is_validated(self) -> bool:
        """Seuls les cas validés par un humain entrent dans les mesures."""
        return self.review.validated_on is not None


def load_cases(folder: Path) -> list[Case]:
    paths = sorted(folder.glob("*.toml"))
    if not paths:
        raise FileNotFoundError(f"aucune fiche .toml dans {folder}")
    return [load_case(path) for path in paths]


def load_case(path: Path) -> Case:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise CaseError(path, [f"TOML illisible : {error}"]) from error

    problems: list[str] = []
    root = _Table(data, "", problems)
    case = Case(
        name=path.stem,
        split=root.choice("split", SPLITS),
        project=_read_project(root.table("project")),
        advisory=_read_advisory(root.table("advisory")),
        analysis=_read_analysis(root.table("analysis")),
        label=_read_label(root.table("label")),
        review=_read_review(root.table("review")),
    )
    root.reject_unknown()

    if case.advisory.id and not path.stem.endswith(f"-{case.advisory.id.lower()}"):
        problems.append(f"nom du fichier : doit finir par -{case.advisory.id.lower()}.toml")
    # En cas de problème, `case` contient des valeurs de remplacement : il ne doit pas sortir d'ici.
    if problems:
        raise CaseError(path, problems)
    return case


def _read_project(table: "_Table") -> Project:
    project = Project(
        repository=table.text("repository", REPOSITORY, "une adresse https://"),
        commit=table.text("commit", COMMIT, "un SHA complet de 40 caractères"),
    )
    table.reject_unknown()
    return project


def _read_advisory(table: "_Table") -> AdvisoryRef:
    advisory = AdvisoryRef(
        id=table.text("id", ADVISORY_ID, "un identifiant RUSTSEC-AAAA-NNNN"),
        package=table.text("package"),
        version=table.text("version", VERSION, "une version exacte, comme 1.5.4"),
    )
    table.reject_unknown()
    return advisory


def _read_analysis(table: "_Table") -> Analysis:
    analysis = Analysis(
        vulnerable_items=table.texts("vulnerable_items"),
        items_source=table.choice("items_source", ITEMS_SOURCES),
        # Une liste vide est permise : certains avis ne posent aucune condition.
        conditions=table.texts("conditions", allow_empty=True),
    )
    table.reject_unknown()
    return analysis


def _read_label(table: "_Table") -> Label:
    verdict = table.choice("verdict", tuple(Verdict))
    affected = verdict == Verdict.AFFECTED
    not_affected = verdict == Verdict.NOT_AFFECTED

    evidence = tuple(_read_evidence(item) for item in table.tables("evidence"))
    if affected and not evidence:
        table.problem("evidence", "au moins une preuve est obligatoire pour affected")

    # Chaque champ propre à un verdict est obligatoire avec lui, et refusé avec les autres : une
    # `action` sur un `not_affected` trahit une fiche copiée et mal corrigée.
    action = table.text("action") if affected else None
    justification = table.choice("justification", tuple(Justification)) if not_affected else ""
    label = Label(
        verdict=Verdict(verdict) if verdict else Verdict.NEEDS_REVIEW,
        reason=table.text("reason"),
        action=action,
        justification=Justification(justification) if justification else None,
        searched=table.texts("searched") if not_affected else (),
        features=table.texts("features") if table.has("features") else (),
        evidence=evidence,
    )
    # Sans verdict valable, on ne sait pas quels champs sont attendus : inutile d'en rajouter.
    if verdict:
        table.reject_unknown(f"champ inconnu, ou sans objet pour {verdict}")
    return label


def _read_evidence(table: "_Table") -> Evidence:
    evidence = Evidence(
        path=table.relative_path("path"),
        line=table.positive_int("line"),
        contains=table.text("contains"),
        note=table.text("note"),
    )
    table.reject_unknown()
    return evidence


def _read_review(table: "_Table") -> Review:
    review = Review(
        prepared_by=table.choice("prepared_by", PREPARERS),
        validated_on=table.day("validated_on") if table.has("validated_on") else None,
    )
    table.reject_unknown()
    return review


class _Table:
    """Une table TOML dont on lit les champs un à un, en notant les problèmes au passage.

    On ne s'arrête pas à la première erreur : celui qui écrit une fiche les voit toutes d'un coup.
    Après un problème, chaque méthode rend une valeur neutre pour que la lecture continue.
    """

    def __init__(self, data: dict[str, Any], name: str, problems: list[str]) -> None:
        self._data = data
        self._name = name
        self._problems = problems
        self._read: set[str] = set()

    def problem(self, key: str, message: str) -> None:
        self._problems.append(f"{self._full_name(key)} : {message}")

    def has(self, key: str) -> bool:
        return key in self._data

    def text(self, key: str, pattern: re.Pattern[str] | None = None, expected: str = "") -> str:
        value = self._get(key, str, "un texte")
        if value is None:
            return ""
        if not value.strip():
            self.problem(key, "ne doit pas être vide")
            return ""
        if pattern and not pattern.fullmatch(value):
            self.problem(key, f"{value!r} n'est pas {expected}")
            return ""
        return value

    def choice(self, key: str, allowed: tuple[str, ...]) -> str:
        value = self.text(key)
        if value and value not in allowed:
            self.problem(key, f"{value!r} n'est pas une valeur permise ({', '.join(allowed)})")
            return ""
        return value

    def texts(self, key: str, *, allow_empty: bool = False) -> tuple[str, ...]:
        values = self._get(key, list, "une liste de textes")
        if values is None:
            return ()
        if not values and not allow_empty:
            self.problem(key, "ne doit pas être vide")
        if not all(isinstance(value, str) and value.strip() for value in values):
            self.problem(key, "ne doit contenir que des textes non vides")
            return ()
        return tuple(values)

    def positive_int(self, key: str) -> int:
        value = self._get(key, int, "un nombre entier")
        if value is None:
            return 0
        if value < 1:
            self.problem(key, "doit être au moins 1")
        return value

    def day(self, key: str) -> date | None:
        return self._get(key, date, "une date, sans guillemets ni heure")

    def relative_path(self, key: str) -> str:
        value = self.text(key)
        path = PurePosixPath(value)
        if path.is_absolute() or ".." in path.parts or "\\" in value:
            self.problem(key, "doit être un chemin depuis la racine du projet, sans `..`")
        return value

    def table(self, key: str) -> "_Table":
        value = self._get(key, dict, "une table")
        # Table absente : le problème est déjà noté, inutile de signaler aussi chacun de ses champs.
        problems = self._problems if value is not None else []
        return _Table(value or {}, self._full_name(key), problems)

    def tables(self, key: str) -> list["_Table"]:
        if not self.has(key):
            return []
        values = self._get(key, list, "une liste de tables")
        if values is None:
            return []
        if not all(isinstance(value, dict) for value in values):
            self.problem(key, "doit être une liste de tables")
            return []
        name = self._full_name(key)
        return [
            _Table(value, f"{name}[{number}]", self._problems)
            for number, value in enumerate(values, start=1)
        ]

    def reject_unknown(self, message: str = "champ inconnu") -> None:
        for key in self._data:
            if key not in self._read:
                self.problem(key, message)

    def _full_name(self, key: str) -> str:
        return f"{self._name}.{key}" if self._name else key

    def _get(self, key: str, kind: type, expected: str) -> Any:
        self._read.add(key)
        if key not in self._data:
            self.problem(key, "champ obligatoire absent")
            return None
        value = self._data[key]
        # En Python, `True` est aussi un `int`, et une date avec heure est aussi une `date`.
        misleading = isinstance(value, bool) or (kind is date and isinstance(value, datetime))
        if misleading or not isinstance(value, kind):
            self.problem(key, f"doit être {expected}")
            return None
        return value
