"""La recherche simple : la première référence à battre, sans IA."""

from pathlib import Path

import pytest

from rust_vex_agent.baselines.simple_search import name_to_search, simple_search
from rust_vex_agent.tools.advisory import parse_advisory
from rust_vex_agent.tools.lockfile import parse_lockfile
from rust_vex_agent.tools.source import SourceTree
from rust_vex_agent.verdict import Answer, Justification, Verdict

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
FUNCTIONS = '[affected.functions]\n"exemple::Archive::extract" = ["< 1.3.0"]\n'


def run(
    root: Path,
    code: str,
    *,
    version: str = "1.2.0",
    functions: str = FUNCTIONS,
    source: str = CRATES_IO,
    dependencies: str = '["exemple"]',
    patched: str = '[">= 1.3.0"]',
) -> Answer:
    (root / "lib.rs").write_text(code)
    advisory = parse_advisory(f"""```toml
[advisory]
id = "RUSTSEC-2099-0001"
package = "exemple"
date = "2099-01-21"

{functions}
[versions]
patched = {patched}
```

# Titre
""")
    lockfile = parse_lockfile(f"""
[[package]]
name = "projet"
version = "0.1.0"
dependencies = {dependencies}

[[package]]
name = "exemple"
version = "{version}"
source = "{source}"
""")
    return simple_search(advisory, lockfile, SourceTree(root))


@pytest.mark.parametrize(
    ("function", "name"),
    [
        ("ammonia::clean_text", "clean_text"),
        ("zip::read::ZipArchive::extract", "ZipArchive::extract"),
        ("futures_util::stream::FuturesUnordered", "FuturesUnordered"),
        ("quote", "quote"),
    ],
)
def test_name_to_search(function: str, name: str) -> None:
    assert name_to_search(function) == name


def test_a_named_function_means_affected(tmp_path: Path) -> None:
    answer = run(tmp_path, "fn a() {\n    Archive::extract(x);\n}\n")

    assert answer.verdict is Verdict.AFFECTED
    assert answer.action == "Passer à exemple >= 1.3.0"
    assert [(e.path, e.line, e.contains) for e in answer.evidence] == [
        ("lib.rs", 2, "Archive::extract")
    ]


def test_without_a_fix_the_action_says_so(tmp_path: Path) -> None:
    answer = run(tmp_path, "Archive::extract(x);", patched="[]")

    assert answer.action is not None
    assert "aucune version corrigée" in answer.action


def test_nothing_found_means_not_affected(tmp_path: Path) -> None:
    answer = run(tmp_path, "fn a() {}")

    assert answer.verdict is Verdict.NOT_AFFECTED
    assert answer.justification is Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH
    assert "Archive::extract" in answer.searched[0]


def test_a_call_in_the_tests_does_not_count(tmp_path: Path) -> None:
    answer = run(tmp_path, "#[cfg(test)]\nmod tests {\n    Archive::extract(x);\n}\n")

    assert answer.verdict is Verdict.NOT_AFFECTED


def test_a_method_call_is_missed(tmp_path: Path) -> None:
    # La limite connue de cette méthode : elle ne sait pas que `archive` est une `Archive`.
    # Ce test documente l'erreur, que la mesure doit faire apparaître.
    assert run(tmp_path, "archive.extract(x);").verdict is Verdict.NOT_AFFECTED


def test_an_incomplete_search_needs_a_review(tmp_path: Path) -> None:
    (tmp_path / "outside.rs").symlink_to("/etc/passwd")

    assert run(tmp_path, "fn a() {}").verdict is Verdict.NEEDS_REVIEW


@pytest.mark.parametrize(
    "functions", ["", '[affected.functions]\n"exemple::Archive::extract" = ["< 1.0.0"]\n']
)
def test_without_a_function_to_search_it_needs_a_review(tmp_path: Path, functions: str) -> None:
    answer = run(tmp_path, "Archive::extract(x);", functions=functions)

    assert answer.verdict is Verdict.NEEDS_REVIEW


def test_a_patched_version_is_not_affected(tmp_path: Path) -> None:
    answer = run(tmp_path, "Archive::extract(x);", version="1.3.0")

    assert answer.verdict is Verdict.NOT_AFFECTED
    assert answer.justification is Justification.VULNERABLE_CODE_NOT_PRESENT


def test_an_absent_crate_is_not_affected(tmp_path: Path) -> None:
    advisory = parse_advisory(
        '```toml\n[advisory]\nid = "R"\npackage = "absente"\n[versions]\npatched = []\n```\n'
    )
    lockfile = parse_lockfile('[[package]]\nname = "projet"\nversion = "0.1.0"\n')

    answer = simple_search(advisory, lockfile, SourceTree(tmp_path))

    assert answer.justification is Justification.COMPONENT_NOT_PRESENT


def test_a_fork_needs_a_review(tmp_path: Path) -> None:
    answer = run(tmp_path, "fn a() {}", source="git+https://example.org/fork#abc")

    assert answer.verdict is Verdict.NEEDS_REVIEW


def test_an_indirect_dependency_needs_a_review(tmp_path: Path) -> None:
    # Hors du périmètre de la v1 : chercher dans le code du projet ne suffit pas.
    assert run(tmp_path, "fn a() {}", dependencies="[]").verdict is Verdict.NEEDS_REVIEW
