"""Vérification des preuves : une ligne citée doit exister et contenir le texte annoncé."""

from pathlib import Path

import pytest

from rust_vex_agent.tools.evidence import check_evidence
from rust_vex_agent.tools.source import SourceTree
from rust_vex_agent.verdict import Evidence


@pytest.fixture
def tree(tmp_path: Path) -> SourceTree:
    (tmp_path / "secret.rs").write_text("Regex::new(SECRET)\n")
    project = tmp_path / "projet"
    project.mkdir()
    (project / "lib.rs").write_text("fn build() {\n    Regex::new(pattern);\n}\n")
    (project / "link.rs").symlink_to(tmp_path / "secret.rs")
    return SourceTree(project)


def evidence(path: str = "lib.rs", line: int = 2, contains: str = "Regex::new") -> Evidence:
    return Evidence(path, line, contains, note="Compile le motif")


def test_accepts_a_true_evidence(tree: SourceTree) -> None:
    assert check_evidence(tree, [evidence()]) == ()


@pytest.mark.parametrize(
    ("wrong", "reason"),
    [
        (evidence(line=1), "ne contient pas"),
        (evidence(line=4), "n'existe pas"),
        (evidence(line=0), "impossible"),
        (evidence(contains="regex::new"), "ne contient pas"),
        (evidence(path="absent.rs"), "introuvable"),
        # Une preuve ne permet pas non plus de sortir du projet
        (evidence(path="../secret.rs", line=1), "sans `..`"),
        (evidence(path="link.rs", line=1), "hors du projet"),
        # Un texte aussi vague se trouve partout : il ne prouve rien
        (evidence(contains=""), "trop vague"),
        (evidence(contains="    "), "trop vague"),
        (evidence(contains="(p"), "trop vague"),
    ],
)
def test_rejects_a_false_evidence(tree: SourceTree, wrong: Evidence, reason: str) -> None:
    (problem,) = check_evidence(tree, [wrong])

    assert problem.startswith(f"{wrong.path}:{wrong.line} :")
    assert reason in problem


def test_reports_every_false_evidence(tree: SourceTree) -> None:
    problems = check_evidence(tree, [evidence(line=1), evidence(), evidence(line=3)])

    assert [problem.split(" ")[0] for problem in problems] == ["lib.rs:1", "lib.rs:3"]


def test_the_message_does_not_quote_the_code(tree: SourceTree) -> None:
    # Le message pourra être renvoyé au modèle : il ne doit pas lui donner la bonne réponse, ni
    # faire passer du code non fiable pour un message de l'outil.
    (problem,) = check_evidence(tree, [evidence(contains="autre")])

    assert "pattern" not in problem
