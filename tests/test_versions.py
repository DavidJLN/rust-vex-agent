"""Comparaison de versions, avec les mêmes règles que `cargo audit`."""

import pytest

from rust_vex_agent.tools.versions import Requirement, Version, VersionError


def test_orders_versions_as_semver_does() -> None:
    # Exemple de la spécification (https://semver.org/#spec-item-11), du plus ancien au plus récent.
    ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.2.0",
        "1.10.0",
    ]

    assert sorted(reversed(ordered), key=Version.parse) == ordered


def test_build_metadata_does_not_change_the_order() -> None:
    assert Version.parse("1.0.0+abc") == Version.parse("1.0.0")


@pytest.mark.parametrize("text", ["1.0.0", "1.0.0-beta.1", "0.16.1+1.7.1", "1.0.0-rc.1+abc"])
def test_a_version_is_displayed_as_written(text: str) -> None:
    assert str(Version.parse(text)) == text


@pytest.mark.parametrize("text", ["", "1", "1.2", "v1.2.3", "1.2.x", "1.2.3-", "01.2.3", "١.2.3"])
def test_rejects_an_invalid_version(text: str) -> None:
    with pytest.raises(VersionError):
        Version.parse(text)


@pytest.mark.parametrize(
    ("requirement", "inside", "outside"),
    [
        (">= 1.5.5", ["1.5.5", "1.10.0", "2.0.0"], ["1.5.4", "1.5.5-rc.1"]),
        ("> 1.5.5", ["1.5.6"], ["1.5.5"]),
        ("<= 3.1.2", ["3.1.2", "0.1.0"], ["3.1.3"]),
        ("< 2.3.0, >= 1.3.0", ["1.3.0", "2.2.2"], ["1.2.9", "2.3.0"]),
        (">=0.8.26, <1.0.0", ["0.8.26", "0.9.0"], ["0.8.25", "1.0.0"]),
        ("=0.15.0", ["0.15.0"], ["0.15.1"]),
        # `^` : tout ce qui est compatible, donc jusqu'au premier nombre non nul exclu
        ("^1.2.3", ["1.2.3", "1.9.0"], ["1.2.2", "2.0.0", "2.0.0-alpha.1"]),
        ("^0.5.1", ["0.5.1", "0.5.9"], ["0.5.0", "0.6.0", "0.6.0-rc.1"]),
        ("^0.0.3", ["0.0.3"], ["0.0.4"]),
        ("^ 2.2.1", ["2.5.0"], ["3.0.0"]),
        ("^0.1", ["0.1.0", "0.1.45"], ["0.2.0"]),
        ("^0.0", ["0.0.0", "0.0.9"], ["0.1.0"]),
        ("^0", ["0.9.9"], ["1.0.0"]),
        ("~1.2.3", ["1.2.9"], ["1.3.0"]),
        ("~1", ["1.9.0"], ["2.0.0"]),
        # Une version seule équivaut à `^`
        ("0.34.0", ["0.34.2"], ["0.35.0"]),
        ("0.20", ["0.20.9"], ["0.21.0"]),
        # Une version incomplète est complétée par des zéros
        ("< 0.3", ["0.2.9"], ["0.3.0"]),
        (">= 0", ["0.0.0", "9.9.9"], []),
        ("*", ["0.0.1", "9.9.9-beta.1"], []),
        # Contrairement aux dépendances dans Cargo, une préversion est comparée normalement :
        # sinon, une préversion vulnérable ne serait couverte par aucun intervalle.
        (">= 1.0.0", ["2.0.0-beta.1"], ["1.0.0-beta.1"]),
        (">= 0.9.0-beta.1, <= 0.9.0-beta.7", ["0.9.0-beta.7"], ["0.9.0-beta.11", "0.9.0"]),
    ],
)
def test_requirements(requirement: str, inside: list[str], outside: list[str]) -> None:
    parsed = Requirement.parse(requirement)

    for version in inside:
        assert parsed.matches(Version.parse(version)), f"{version} devrait satisfaire {requirement}"
    for version in outside:
        assert not parsed.matches(Version.parse(version)), f"{version} hors de {requirement}"


@pytest.mark.parametrize("text", ["", ">=", ">= abc", "1.*", "!= 1.0.0", ">= 1.0.0,", "1.0-beta"])
def test_rejects_an_unknown_requirement(text: str) -> None:
    # Mieux vaut une erreur qu'une contrainte mal comprise, qui donnerait un faux `not_affected`.
    with pytest.raises(VersionError):
        Requirement.parse(text)
