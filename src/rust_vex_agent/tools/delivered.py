"""Distingue le code livré du code de test (voir `dataset/labeling-rules.md`).

C'est une approximation par le texte, sans vraie lecture du Rust. Dans le doute, le code est gardé :
en écarter à tort pourrait donner un faux `not_affected`.
"""

import re
from collections.abc import Iterable
from pathlib import PurePosixPath

from rust_vex_agent.tools.source import SourceLine, SourceTree

TEST_FOLDERS = frozenset({"tests", "benches", "examples"})
_TEST_ATTRIBUTE = "#[cfg(test)]"
_INLINE_MODULE = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")


def keep_delivered(tree: SourceTree, lines: Iterable[SourceLine]) -> tuple[SourceLine, ...]:
    first_test_lines: dict[str, int | None] = {}
    kept = []
    for line in lines:
        if TEST_FOLDERS.intersection(PurePosixPath(line.path).parent.parts):
            continue
        if line.path not in first_test_lines:
            first_test_lines[line.path] = _first_test_line(tree, line.path)
        first = first_test_lines[line.path]
        if first is None or line.number < first:
            kept.append(line)
    return tuple(kept)


def _first_test_line(tree: SourceTree, path: str) -> int | None:
    """Le début du premier module de test. Par convention, il termine le fichier."""
    lines = tree.read_text(path).split("\n")
    for index, line in enumerate(lines):
        if not line.strip().startswith(_TEST_ATTRIBUTE):
            continue
        # L'attribut porte sur ce qui le suit. Devant `mod tests;` ou un `use`, il ne concerne
        # que cette ligne : seul un module ouvert par `{` contient du code de test.
        following = [line.strip().removeprefix(_TEST_ATTRIBUTE), *lines[index + 1 :]]
        item = next((text.strip() for text in following if _is_item(text.strip())), "")
        if _INLINE_MODULE.match(item):
            return index + 1
    return None


def _is_item(text: str) -> bool:
    return bool(text) and not text.startswith(("#[", "//"))
