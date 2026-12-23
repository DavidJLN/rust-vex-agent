"""De la fiche au tableau de résultats, sur un petit projet inventé."""

import subprocess
from pathlib import Path

import pytest

from rust_vex_agent.evaluation.cases import Case, load_cases
from rust_vex_agent.evaluation.projects import fetch_commit
from rust_vex_agent.evaluation.report import format_report
from rust_vex_agent.evaluation.run import evaluate, select_cases
from rust_vex_agent.tools.advisory import Advisory
from rust_vex_agent.tools.lockfile import Lockfile
from rust_vex_agent.tools.source import SourceTree
from rust_vex_agent.verdict import Answer, Evidence, Verdict

CASE = """
split = "{split}"
[project]
repository = "https://example.org/projet"
commit = "0123456789abcdef0123456789abcdef01234567"
[advisory]
id = "RUSTSEC-2099-0001"
package = "exemple"
version = "1.2.0"
[analysis]
vulnerable_items = ["exemple::extract"]
items_source = "functions"
conditions = []
[label]
verdict = "affected"
reason = "raison"
action = "agir"
[[label.evidence]]
path = "lib.rs"
line = 1
contains = "extract"
note = "note"
[review]
prepared_by = "human"
{review}
"""


@pytest.fixture
def data(tmp_path: Path) -> Path:
    advisory = tmp_path / "advisory-db" / "crates" / "exemple" / "RUSTSEC-2099-0001.md"
    advisory.parent.mkdir(parents=True)
    advisory.write_text(
        '```toml\n[advisory]\nid = "RUSTSEC-2099-0001"\npackage = "exemple"\n'
        "[versions]\npatched = []\n```\n# Titre\n"
    )
    project = tmp_path / "projects" / "a-rustsec-2099-0001"
    project.mkdir(parents=True)
    (project / "Cargo.lock").write_text('[[package]]\nname = "projet"\nversion = "0.1.0"\n')
    (project / "lib.rs").write_text("extract();\n")
    return tmp_path


@pytest.fixture
def cases(tmp_path: Path) -> list[Case]:
    folder = tmp_path / "cases"
    folder.mkdir()
    dated = "validated_on = 2026-12-23"
    for name, split, review in (("a", "dev", dated), ("b", "dev", ""), ("c", "test", dated)):
        path = folder / f"{name}-rustsec-2099-0001.toml"
        path.write_text(CASE.format(split=split, review=review))
    return load_cases(folder)


def test_only_validated_cases_of_the_split_are_measured(cases: list[Case]) -> None:
    assert [case.name[0] for case in select_cases(cases, "dev")] == ["a"]
    assert [case.name[0] for case in select_cases(cases, "test")] == ["c"]


def test_evaluates_a_method(data: Path, cases: list[Case]) -> None:
    def method(advisory: Advisory, lockfile: Lockfile, tree: SourceTree) -> Answer:
        assert advisory.id == "RUSTSEC-2099-0001"
        true = Evidence("lib.rs", 1, "extract", "note")
        false = Evidence("lib.rs", 9, "extract", "note")
        return Answer(Verdict.AFFECTED, "raison", evidence=(true, false), action="agir")

    (result,) = evaluate(select_cases(cases, "dev"), method, data)

    assert result.expected is Verdict.AFFECTED
    assert result.answer.verdict is Verdict.AFFECTED
    assert len(result.false_evidence) == 1
    assert result.seconds >= 0


def test_a_missing_project_tells_what_to_do(tmp_path: Path, cases: list[Case]) -> None:
    with pytest.raises(FileNotFoundError, match="prepare"):
        evaluate(cases, lambda *_: Answer(Verdict.NEEDS_REVIEW, "x"), tmp_path / "vide")


def test_the_report_starts_with_the_worst_error(data: Path, cases: list[Case]) -> None:
    results = evaluate(
        select_cases(cases, "dev"), lambda *_: Answer(Verdict.NEEDS_REVIEW, "x"), data
    )

    report = format_report("recherche simple", "dev", results)

    assert report.index("Faux `not_affected`") < report.index("Précision")
    assert "| a-rustsec-2099-0001 | `affected` | `needs_review` |" in report


def test_fetches_one_commit_of_a_repository(tmp_path: Path) -> None:
    origin = tmp_path / "origin"
    origin.mkdir()

    def git(*arguments: str) -> str:
        identity = ("-c", "user.name=test", "-c", "user.email=test@example.org")
        command = ["git", *identity, "-c", "commit.gpgsign=false", *arguments]
        return subprocess.run(
            command, cwd=origin, check=True, capture_output=True, text=True
        ).stdout.strip()

    git("init", "-q")
    (origin / "lib.rs").write_text("ancien\n")
    git("add", ".")
    git("commit", "-qm", "un")
    old = git("rev-parse", "HEAD")
    (origin / "lib.rs").write_text("nouveau\n")
    git("commit", "-qam", "deux")

    folder = tmp_path / "copie"
    assert fetch_commit(str(origin), old, folder)
    assert (folder / "lib.rs").read_text() == "ancien\n"
    # Déjà là : rien à refaire.
    assert not fetch_commit(str(origin), old, folder)


def test_a_failed_download_leaves_nothing(tmp_path: Path) -> None:
    # Un dossier à moitié rempli passerait pour un projet sans code vulnérable.
    folder = tmp_path / "copie"

    with pytest.raises(subprocess.CalledProcessError):
        fetch_commit(str(tmp_path / "absent"), "0" * 40, folder)

    assert list(tmp_path.iterdir()) == []
