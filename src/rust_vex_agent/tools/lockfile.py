"""Lit `Cargo.lock` et dit quelles versions d'une crate sont touchées par un avis.

`Cargo.lock` donne les versions exactes retenues, alors que `Cargo.toml` ne donne que des
contraintes. Il ne distingue pas les dépendances normales de celles des tests : une crate présente
ici n'est donc pas forcément dans le produit livré.
"""

import tomllib
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from rust_vex_agent.tools.advisory import Advisory
from rust_vex_agent.tools.versions import Version, VersionError

# Les deux adresses de crates.io : l'index git historique, et l'index HTTP plus récent.
_CRATES_IO = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
)


class LockfileError(ValueError):
    """Un `Cargo.lock` qu'on ne sait pas lire."""


class VersionStatus(StrEnum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class LockedPackage:
    name: str
    version: Version
    source: str | None  # absente pour les paquets du dépôt lui-même
    dependencies: tuple[str, ...]  # `nom`, `nom version` ou `nom version (source)`


@dataclass(frozen=True)
class Lockfile:
    packages: tuple[LockedPackage, ...]


@dataclass(frozen=True)
class LockedVersion:
    version: str
    status: VersionStatus
    is_direct: bool


def parse_lockfile(text: str) -> Lockfile:
    try:
        packages = tomllib.loads(text).get("package")
        if not isinstance(packages, list) or not packages:
            raise LockfileError("aucun paquet dans Cargo.lock")
        return Lockfile(tuple(_read_package(package) for package in packages))
    except (tomllib.TOMLDecodeError, VersionError) as error:
        raise LockfileError(f"Cargo.lock illisible : {error}") from error


def check_versions(advisory: Advisory, lockfile: Lockfile) -> tuple[LockedVersion, ...]:
    """Chaque version de la crate présente dans le projet. Un résultat vide : crate absente."""
    return tuple(
        LockedVersion(
            str(package.version), _status(advisory, package), _is_direct(package, lockfile)
        )
        for package in sorted(lockfile.packages, key=lambda package: package.version)
        if package.name == advisory.package
    )


def affected_users(advisory: Advisory, lockfile: Lockfile) -> dict[str, str]:
    """Les paquets du dépôt qui dépendent d'une version touchée, et cette version."""
    affected = [
        package
        for package in lockfile.packages
        if package.name == advisory.package and _status(advisory, package) is VersionStatus.AFFECTED
    ]
    return {
        user.name: str(target.version)
        for target in affected
        for user in _direct_users(target, lockfile)
    }


def _status(advisory: Advisory, package: LockedPackage) -> VersionStatus:
    # Un avis ne parle que des versions publiées sur crates.io. Le numéro d'une copie modifiée
    # (dépôt git, dossier local) ne dit pas si elle contient la faille, ni le correctif.
    if package.source not in _CRATES_IO:
        return VersionStatus.UNKNOWN
    if advisory.affects(package.version):
        return VersionStatus.AFFECTED
    return VersionStatus.NOT_AFFECTED


def _is_direct(target: LockedPackage, lockfile: Lockfile) -> bool:
    """Un paquet du dépôt dépend-il lui-même de cette version ?"""
    return bool(_direct_users(target, lockfile))


def _direct_users(target: LockedPackage, lockfile: Lockfile) -> list[LockedPackage]:
    return [
        package
        for package in lockfile.packages
        if package.source is None
        and any(_designates(dependency, target) for dependency in package.dependencies)
    ]


def _designates(dependency: str, package: LockedPackage) -> bool:
    name, version = _split_dependency(dependency)
    # Cargo n'écrit la version que si le projet contient plusieurs versions de la même crate.
    return name == package.name and version in (None, package.version)


def _split_dependency(dependency: str) -> tuple[str, Version | None]:
    name, *rest = dependency.split(" ")
    return name, Version.parse(rest[0]) if rest else None


def _read_package(data: Any) -> LockedPackage:
    if not isinstance(data, dict):
        raise LockfileError("un paquet de Cargo.lock n'est pas une table")
    name, version, source = data.get("name"), data.get("version"), data.get("source")
    dependencies = data.get("dependencies", [])
    if not isinstance(name, str) or not isinstance(version, str):
        raise LockfileError("un paquet de Cargo.lock n'a pas de nom ou de version")
    if source is not None and not isinstance(source, str):
        raise LockfileError(f"source invalide pour {name}")
    if not isinstance(dependencies, list) or not all(isinstance(d, str) for d in dependencies):
        raise LockfileError(f"dépendances invalides pour {name}")
    for dependency in dependencies:
        _split_dependency(dependency)  # refuse tout de suite une dépendance mal écrite
    return LockedPackage(name, Version.parse(version), source, tuple(dependencies))
