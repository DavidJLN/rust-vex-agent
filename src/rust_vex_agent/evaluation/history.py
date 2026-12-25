"""Cherche dans l'historique d'un projet le dernier commit qui utilisait une version touchée.

On ne lit que des fichiers texte (`Cargo.lock`, `Cargo.toml`) et des noms de fichiers. Rien n'est
extrait sur le disque, compilé ni exécuté.
"""

import re
import subprocess
import tempfile
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any

from rust_vex_agent.evaluation.git import run_git
from rust_vex_agent.evaluation.projects import ADVISORY_DB
from rust_vex_agent.tools.advisory import Advisory
from rust_vex_agent.tools.delivered import TEST_FOLDERS
from rust_vex_agent.tools.lockfile import (
    LockfileError,
    VersionStatus,
    affected_users,
    check_versions,
    parse_lockfile,
)
from rust_vex_agent.tools.versions import Version, VersionError

_TIMEOUT = 600  # secondes, par commande
_DELETED = "0" * 40


class Rejection(StrEnum):
    """Pourquoi un projet est écarté. Une raison ne parle jamais de la difficulté du cas."""

    NO_REPOSITORY = "pas de dépôt public"
    ALREADY_USED = "déjà utilisé"
    UNREACHABLE = "dépôt inaccessible"
    TOO_LONG = "téléchargement trop long"
    NO_LOCKFILE = "pas de Cargo.lock lisible à la racine"
    STILL_AFFECTED = "version actuelle touchée, ou impossible à vérifier"
    NEVER_AFFECTED = "jamais de version touchée"
    INDIRECT = "dépendance indirecte"
    TESTS_ONLY = "dépendance de test, ou introuvable dans Cargo.toml"
    NOT_A_PROGRAM = "ne fournit pas de programme"


@dataclass(frozen=True)
class Found:
    commit: str
    version: str


def inspect_repository(url: str, advisory: Advisory) -> Found | Rejection:
    """Télécharge l'historique dans un dossier temporaire, l'examine, puis efface tout."""
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary) / "projet"
        try:
            clone_history(url, folder)
        except subprocess.TimeoutExpired:
            return Rejection.TOO_LONG
        except subprocess.CalledProcessError:
            # Une coupure de réseau écarterait à tort tous les projets suivants : on vérifie qu'un
            # dépôt connu répond. Sinon cette commande échoue, et la recherche s'arrête.
            run_git(Path(temporary), "ls-remote", "--quiet", ADVISORY_DB, "HEAD", timeout=60)
            return Rejection.UNREACHABLE
        # Hors du `try` : le dépôt a répondu, donc une erreur vient de nous et doit se voir.
        return inspect_project(folder, advisory)


def clone_history(url: str, folder: Path, *, protocols: str = "https") -> None:
    """Récupère les commits et les noms de fichiers, sans le contenu des fichiers.

    `blob:none` fait gagner beaucoup de temps : on ne veut que quelques fichiers par projet.
    """
    run_git(
        folder.parent,
        "clone",
        "--quiet",
        "--no-checkout",
        "--single-branch",
        "--no-tags",
        "--filter=blob:none",
        # Gardé dans la configuration du clone : vaut aussi pour les téléchargements suivants.
        "--config",
        "protocol.allow=never",
        "--config",
        f"protocol.{protocols}.allow=always",
        "--",
        url,
        folder.name,
        environment={"GIT_ALLOW_PROTOCOL": protocols},
        timeout=_TIMEOUT,
    )


def inspect_project(folder: Path, advisory: Advisory) -> Found | Rejection:
    # Dans un dépôt sans aucun commit, `git log` échoue au lieu de rendre une liste vide.
    if not run_git(folder, "rev-list", "--max-count=1", "--all"):
        return Rejection.NO_LOCKFILE
    changes = _lockfile_changes(folder)
    if not changes or changes[0][1] == _DELETED:
        return Rejection.NO_LOCKFILE
    _download(folder, (blob for _, blob in changes))

    try:
        current = check_versions(advisory, parse_lockfile(_read(folder, changes[0][1])))
    except LockfileError:
        return Rejection.NO_LOCKFILE
    if any(item.status is not VersionStatus.NOT_AFFECTED for item in current):
        return Rejection.STILL_AFFECTED

    reason = Rejection.NEVER_AFFECTED
    # Du plus récent au plus ancien. Un Cargo.lock reste valable jusqu'au commit qui le remplace :
    # le dernier à l'utiliser est donc le parent de ce commit.
    for (replaced_by, _), (_, blob) in zip(changes, changes[1:], strict=False):
        if blob == _DELETED:
            continue
        result = _check_lockfile(folder, f"{replaced_by}^1", blob, advisory)
        if isinstance(result, Found):
            return result
        # On garde la raison du commit qui est allé le plus loin dans les vérifications.
        reason = max(reason, result, key=list(Rejection).index)
    return reason


def _check_lockfile(
    folder: Path, revision: str, blob: str, advisory: Advisory
) -> Found | Rejection:
    text = _read(folder, blob)
    if not _mentions_affected_version(text, advisory):
        return Rejection.NEVER_AFFECTED
    try:
        users = affected_users(advisory, parse_lockfile(text))
    except LockfileError:  # par exemple un conflit de fusion enregistré par erreur
        return Rejection.NEVER_AFFECTED
    if not users:
        return Rejection.INDIRECT

    files = _files(folder, revision)
    manifests = _read_manifests(folder, files)
    versions = [
        users[name] for name in users if _is_normal_dependency(name, advisory.package, manifests)
    ]
    if not versions:
        return Rejection.TESTS_ONLY
    if not _has_program(files, manifests):
        return Rejection.NOT_A_PROGRAM
    commit = run_git(folder, "rev-parse", revision).decode().strip()
    return Found(commit, max(versions, key=Version.parse))


def _mentions_affected_version(text: str, advisory: Advisory) -> bool:
    """Un tri rapide : lire entièrement des milliers de Cargo.lock prendrait des minutes."""
    pattern = rf'name = "{re.escape(advisory.package)}"\r?\nversion = "([^"]+)"'
    for version in re.findall(pattern, text):
        try:
            if advisory.affects(Version.parse(version)):
                return True
        except VersionError:
            continue
    return False


def _lockfile_changes(folder: Path) -> list[tuple[str, str]]:
    """Les commits qui ont changé Cargo.lock, du plus récent au plus ancien, avec son contenu."""
    # `first-parent` suit la branche principale, comme si chaque fusion était un seul commit.
    output = run_git(
        folder,
        "log",
        "--first-parent",
        "--diff-merges=first-parent",
        "--raw",
        "--no-abbrev",
        "--no-renames",
        "--format=%H",
        "--",
        "Cargo.lock",
    ).decode()
    changes: list[tuple[str, str]] = []
    commit = ""
    for line in output.splitlines():
        if line.startswith(":"):
            changes.append((commit, line.split()[3]))
        elif line:
            commit = line
    return changes


def _files(folder: Path, revision: str) -> dict[str, str]:
    """Le chemin de chaque fichier du projet, et l'identifiant de son contenu."""
    output = run_git(folder, "ls-tree", "-r", "-z", revision).decode(errors="replace")
    entries = (entry.split("\t", 1) for entry in output.split("\0") if entry)
    return {path: details.split()[2] for details, path in entries}


def _read_manifests(folder: Path, files: dict[str, str]) -> list[dict[str, Any]]:
    delivered = {
        path: blob
        for path, blob in files.items()
        if PurePosixPath(path).name == "Cargo.toml" and _is_delivered(path)
    }
    _download(folder, delivered.values())
    manifests = []
    for blob in delivered.values():
        try:
            manifests.append(tomllib.loads(_read(folder, blob)))
        except tomllib.TOMLDecodeError:  # un modèle de projet, par exemple
            continue
    return manifests


def _is_delivered(path: str) -> bool:
    return not TEST_FOLDERS.intersection(PurePosixPath(path).parent.parts)


def _is_normal_dependency(user: str, package: str, manifests: list[dict[str, Any]]) -> bool:
    """Cargo.lock mélange les dépendances normales et celles des tests : Cargo.toml les sépare."""
    shared = {
        name
        for manifest in manifests
        for name in _names_of(package, _table(_table(manifest, "workspace"), "dependencies"))
    }
    for manifest in manifests:
        described = _table(manifest, "package") or _table(manifest, "project")
        if described.get("name") != user:
            continue
        for section in _normal_sections(manifest):
            if _names_of(package, section):
                return True
            if any(_table(section, name).get("workspace") for name in shared):
                return True
    return False


def _normal_sections(manifest: dict[str, Any]) -> Iterator[dict[str, Any]]:
    targets = _table(manifest, "target")
    for table in (manifest, *(_table(targets, name) for name in targets)):
        for key in ("dependencies", "build-dependencies", "build_dependencies"):
            yield _table(table, key)


def _names_of(package: str, dependencies: dict[str, Any]) -> list[str]:
    """Le nom local d'une dépendance peut différer : `alias = { package = "exemple" }`."""
    return [
        name for name in dependencies if _table(dependencies, name).get("package", name) == package
    ]


def _table(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def _has_program(files: dict[str, str], manifests: list[dict[str, Any]]) -> bool:
    if any(manifest.get("bin") for manifest in manifests):
        return True
    paths = (PurePosixPath(path) for path in files if path.endswith(".rs") and _is_delivered(path))
    return any(path.parts[-2:] == ("src", "main.rs") or _is_in_bin(path) for path in paths)


def _is_in_bin(path: PurePosixPath) -> bool:
    return ("src", "bin") in zip(path.parts, path.parts[1:], strict=False)


def _download(folder: Path, blobs: Iterable[str]) -> None:
    """Demande d'un bloc les contenus absents. Sinon, git les téléchargerait un par un."""
    wanted = "\n".join(sorted({blob for blob in blobs if blob != _DELETED}))
    if not wanted:
        return
    known = run_git(
        folder,
        "cat-file",
        "--batch-check",
        stdin=wanted + "\n",
        environment={"GIT_NO_LAZY_FETCH": "1"},
    ).decode()
    missing = [line.split()[0] for line in known.splitlines() if line.endswith(" missing")]
    if missing:
        run_git(
            folder,
            # Sans cela, git annonce les commits déjà reçus. Le serveur croit alors que nous avons
            # aussi leurs fichiers, et ne les envoie pas.
            "-c",
            "fetch.negotiationAlgorithm=noop",
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            "--filter=blob:none",
            "--stdin",
            "origin",
            stdin="\n".join(missing) + "\n",
            timeout=_TIMEOUT,
        )


def _read(folder: Path, blob: str) -> str:
    return run_git(folder, "cat-file", "blob", blob).decode(errors="replace")
