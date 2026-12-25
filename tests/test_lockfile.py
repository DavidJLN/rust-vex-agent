"""Lecture de Cargo.lock, et versions concernées par un avis."""

import pytest

from rust_vex_agent.tools.advisory import parse_advisory
from rust_vex_agent.tools.lockfile import (
    LockedVersion,
    LockfileError,
    VersionStatus,
    affected_users,
    check_versions,
    parse_lockfile,
)

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"

# `projet` et `projet-outils` n'ont pas de `source` : ce sont les paquets du dépôt lui-même.
LOCKFILE = f"""
version = 3

[[package]]
name = "projet"
version = "0.1.0"
dependencies = ["exemple 1.2.0", "projet-outils", "serde"]

[[package]]
name = "projet-outils"
version = "0.1.0"
dependencies = ["exemple 1.3.0 ({CRATES_IO})"]

[[package]]
name = "serde"
version = "1.0.0"
source = "{CRATES_IO}"
dependencies = ["exemple 1.1.0"]

[[package]]
name = "exemple"
version = "1.1.0"
source = "{CRATES_IO}"

[[package]]
name = "exemple"
version = "1.2.0"
source = "{CRATES_IO}"

[[package]]
name = "exemple"
version = "1.3.0"
source = "{CRATES_IO}"
"""

ADVISORY = parse_advisory("""```toml
[advisory]
id = "RUSTSEC-2099-0001"
package = "exemple"
date = "2099-01-21"

[versions]
patched = [">= 1.3.0"]
```

# Titre
""")


def one_package(source: str) -> str:
    return f"""
[[package]]
name = "projet"
version = "0.1.0"
dependencies = ["exemple"]

[[package]]
name = "exemple"
version = "1.3.0"
{source}
"""


def test_checks_every_locked_version() -> None:
    # Un projet peut contenir plusieurs versions d'une crate : il faut toutes les regarder.
    assert check_versions(ADVISORY, parse_lockfile(LOCKFILE)) == (
        LockedVersion("1.1.0", VersionStatus.AFFECTED, is_direct=False),
        LockedVersion("1.2.0", VersionStatus.AFFECTED, is_direct=True),
        LockedVersion("1.3.0", VersionStatus.NOT_AFFECTED, is_direct=True),
    )


def test_a_dependency_without_a_version_is_direct_too() -> None:
    # Cargo n'écrit la version que s'il y a ambiguïté.
    lockfile = parse_lockfile(one_package(f'source = "{CRATES_IO}"'))

    assert check_versions(ADVISORY, lockfile)[0].is_direct


def test_the_new_index_address_is_crates_io_too() -> None:
    lockfile = parse_lockfile(one_package('source = "sparse+https://index.crates.io/"'))

    assert check_versions(ADVISORY, lockfile)[0].status is VersionStatus.NOT_AFFECTED


@pytest.mark.parametrize("source", ['source = "git+https://example.org/fork#abc"', ""])
def test_a_fork_has_an_unknown_status(source: str) -> None:
    # Une copie modifiée peut porter le numéro 1.3.0 sans contenir le correctif.
    lockfile = parse_lockfile(one_package(source))

    assert check_versions(ADVISORY, lockfile)[0].status is VersionStatus.UNKNOWN


def test_an_absent_crate_gives_nothing() -> None:
    lockfile = parse_lockfile('[[package]]\nname = "projet"\nversion = "0.1.0"\n')

    assert check_versions(ADVISORY, lockfile) == ()


@pytest.mark.parametrize(
    "text",
    [
        "pas du TOML",
        "version = 3",
        "package = 3",
        '[[package]]\nname = "projet"',
        '[[package]]\nname = "projet"\nversion = "abc"',
        '[[package]]\nname = "projet"\nversion = "0.1.0"\ndependencies = [3]',
        '[[package]]\nname = "projet"\nversion = "0.1.0"\ndependencies = ["exemple abc"]',
    ],
)
def test_rejects_an_invalid_lockfile(text: str) -> None:
    with pytest.raises(LockfileError):
        parse_lockfile(text)


def test_names_the_packages_of_the_project_that_use_an_affected_version() -> None:
    assert affected_users(ADVISORY, parse_lockfile(LOCKFILE)) == {"projet": "1.2.0"}
