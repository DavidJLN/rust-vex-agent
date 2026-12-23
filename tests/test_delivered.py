"""Distinguer le code livré du code de test."""

from pathlib import Path

import pytest

from rust_vex_agent.tools.delivered import keep_delivered
from rust_vex_agent.tools.source import SourceTree


def found_lines(root: Path, path: str, content: str) -> list[int]:
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(content)
    tree = SourceTree(root)
    return [line.number for line in keep_delivered(tree, tree.search("target").matches)]


@pytest.mark.parametrize("path", ["src/lib.rs", "crates/a/src/lib.rs", "src/testing.rs"])
def test_keeps_delivered_files(tmp_path: Path, path: str) -> None:
    assert found_lines(tmp_path, path, "target();\n") == [1]


@pytest.mark.parametrize("path", ["tests/a.rs", "crates/a/benches/b.rs", "examples/c/main.rs"])
def test_drops_test_folders(tmp_path: Path, path: str) -> None:
    assert found_lines(tmp_path, path, "target();\n") == []


@pytest.mark.parametrize(
    "opening",
    [
        "#[cfg(test)]\nmod tests {",
        "#[cfg(test)]\n#[allow(x)]\n\npub mod t {",
        "#[cfg(test)] mod t {",
    ],
)
def test_drops_what_follows_a_test_module(tmp_path: Path, opening: str) -> None:
    assert found_lines(tmp_path, "lib.rs", f"target();\n{opening}\n    target();\n}}\n") == [1]


@pytest.mark.parametrize("item", ["mod tests;", "use a::B;", "fn helper() {}"])
def test_a_single_test_item_does_not_hide_the_rest(tmp_path: Path, item: str) -> None:
    # Sinon, un `mod tests;` en haut d'un fichier ferait ignorer tout le code livré.
    assert found_lines(tmp_path, "lib.rs", f"#[cfg(test)]\n{item}\ntarget();\n") == [3]


def test_other_conditions_are_not_test_code(tmp_path: Path) -> None:
    content = "#[cfg(not(test))]\nmod a {\n    target();\n}\n"

    assert found_lines(tmp_path, "lib.rs", content) == [3]
