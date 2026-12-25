"""Tirage des avis pour les cas `test` (règle : `dataset/drawing-rules.md`)."""

from pathlib import Path

import pytest

from rust_vex_agent.evaluation.drawing import draw_advisories, load_advisories
from rust_vex_agent.tools.advisory import Advisory, parse_advisory


def advisory(number: int, package: str = "", *, extra: str = "", patched: str = '">= 2.0.0"'):
    return parse_advisory(
        f"""```toml
[advisory]
id = "RUSTSEC-2099-{number:04}"
package = "{package or f"crate-{number}"}"
date = "2099-01-21"
{extra}

[versions]
patched = [{patched}]
```

# Titre
"""
    )


def ids(advisories: list[Advisory]) -> list[str]:
    return [item.id for item in advisories]


def test_the_order_is_reproducible_and_ignores_the_input_order() -> None:
    advisories = [advisory(number) for number in range(20)]

    drawn = draw_advisories(advisories, seed="graine")

    assert ids(drawn) == ids(draw_advisories(advisories[::-1], seed="graine"))
    assert sorted(ids(drawn)) == ids(advisories)
    assert ids(drawn) != ids(advisories)


def test_the_order_is_frozen() -> None:
    # Si ce test casse, la liste publiée ne peut plus être refaite.
    drawn = draw_advisories([advisory(number) for number in range(1, 5)], seed="graine")

    assert [item.id[-1] for item in drawn] == ["4", "2", "1", "3"]


def test_another_seed_gives_another_order() -> None:
    advisories = [advisory(number) for number in range(20)]

    assert ids(draw_advisories(advisories, seed="a")) != ids(draw_advisories(advisories, seed="b"))


@pytest.mark.parametrize(
    "excluded",
    [
        advisory(1, extra='informational = "unmaintained"'),
        advisory(1, extra='informational = "notice"'),
        advisory(1, extra='withdrawn = "2099-02-01"'),
        advisory(1, patched=""),
    ],
    ids=["unmaintained", "notice", "retiré", "sans correctif"],
)
def test_ineligible_advisories_are_not_drawn(excluded: Advisory) -> None:
    assert ids(draw_advisories([excluded, advisory(2)], seed="graine")) == ["RUSTSEC-2099-0002"]


def test_an_unsound_advisory_is_eligible() -> None:
    unsound = advisory(1, extra='informational = "unsound"')

    assert draw_advisories([unsound], seed="graine") == [unsound]


def test_packages_already_used_are_not_drawn() -> None:
    advisories = [advisory(1, "zip"), advisory(2, "tar")]

    drawn = draw_advisories(advisories, seed="graine", used_packages={"zip"})

    assert [item.package for item in drawn] == ["tar"]


def test_a_package_is_drawn_once_with_its_first_advisory() -> None:
    advisories = [advisory(number, "zip") for number in range(5)]
    first = draw_advisories(
        [advisory(number, f"autre-{number}") for number in range(5)], seed="graine"
    )[0]

    assert ids(draw_advisories(advisories, seed="graine")) == [first.id]


def test_loads_every_advisory_of_the_database(tmp_path: Path) -> None:
    folder = tmp_path / "crates" / "exemple"
    folder.mkdir(parents=True)
    text = '```toml\n[advisory]\nid = "RUSTSEC-2099-0001"\npackage = "exemple"\n'
    (folder / "RUSTSEC-2099-0001.md").write_text(text + "[versions]\npatched = []\n```\n")
    (folder / "README.md").write_text("pas un avis")

    assert ids(load_advisories(tmp_path)) == ["RUSTSEC-2099-0001"]


def test_an_empty_database_is_an_error(tmp_path: Path) -> None:
    # Une base pas encore téléchargée ne doit pas passer pour un tirage vide.
    with pytest.raises(FileNotFoundError):
        load_advisories(tmp_path)
