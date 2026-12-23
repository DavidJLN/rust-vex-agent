"""Lecture et vérification des fiches du jeu de cas (format : dataset/case-format.md)."""

from datetime import date
from pathlib import Path

import pytest

from rust_vex_agent.evaluation.cases import CaseError, load_case, load_cases
from rust_vex_agent.verdict import Justification, Verdict

CASES_DIR = Path(__file__).parent.parent / "dataset" / "cases"
FILE_NAME = "projet-rustsec-2022-0013.toml"

AFFECTED = """
split = "dev"

[project]
repository = "https://github.com/exemple/projet"
commit = "0123456789abcdef0123456789abcdef01234567"

[advisory]
id = "RUSTSEC-2022-0013"
package = "regex"
version = "1.5.4"

[analysis]
vulnerable_items = ["regex::Regex::new"]
items_source = "text"
conditions = ["L'expression vient d'une source non fiable"]

[label]
verdict = "affected"
reason = "Le motif reçu par HTTP est compilé sans contrôle."
action = "Passer à regex >= 1.5.5"

[[label.evidence]]
path = "src/recherche.rs"
line = 42
contains = "Regex::new"
note = "Compile le motif de la requête"

[review]
prepared_by = "assistant"
validated_on = 2026-12-23
"""

ACTION = 'action = "Passer à regex >= 1.5.5"\n'
EVIDENCE = AFFECTED[AFFECTED.index("[[label.evidence]]") : AFFECTED.index("[review]")]
NOT_AFFECTED = AFFECTED.replace('verdict = "affected"', 'verdict = "not_affected"').replace(
    ACTION,
    'justification = "vulnerable_code_not_in_execute_path"\nsearched = ["`Regex::new` partout"]\n',
)
NEEDS_REVIEW = AFFECTED.replace('verdict = "affected"', 'verdict = "needs_review"').replace(
    ACTION, ""
)


def write(folder: Path, content: str, name: str = FILE_NAME) -> Path:
    path = folder / name
    path.write_text(content, encoding="utf-8")
    return path


def test_reads_an_affected_case(tmp_path: Path) -> None:
    case = load_case(write(tmp_path, AFFECTED))

    assert case.name == "projet-rustsec-2022-0013"
    assert case.split == "dev"
    assert case.project.commit == "0123456789abcdef0123456789abcdef01234567"
    assert case.advisory.package == "regex"
    assert case.analysis.vulnerable_items == ("regex::Regex::new",)
    assert case.label.verdict is Verdict.AFFECTED
    assert case.label.action == "Passer à regex >= 1.5.5"
    assert case.label.evidence[0].line == 42
    assert case.review.validated_on == date(2026, 12, 23)
    assert case.is_validated


def test_reads_a_not_affected_case(tmp_path: Path) -> None:
    label = load_case(write(tmp_path, NOT_AFFECTED)).label

    assert label.verdict is Verdict.NOT_AFFECTED
    assert label.justification is Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH
    assert label.searched == ("`Regex::new` partout",)


@pytest.mark.parametrize("content", [NOT_AFFECTED, NEEDS_REVIEW])
def test_evidence_is_optional_unless_affected(tmp_path: Path, content: str) -> None:
    assert load_case(write(tmp_path, content.replace(EVIDENCE, ""))).label.evidence == ()


def test_a_case_without_a_date_is_not_validated(tmp_path: Path) -> None:
    content = AFFECTED.replace("validated_on = 2026-12-23\n", "")

    assert not load_case(write(tmp_path, content)).is_validated


# Chaque ligne : la fiche de départ, ce qu'on y remplace, et le champ que l'erreur doit nommer.
@pytest.mark.parametrize(
    ("base", "old", "new", "field"),
    [
        # Champs obligatoires et types
        (AFFECTED, 'split = "dev"\n', "", "split"),
        (AFFECTED, 'package = "regex"\n', "", "advisory.package"),
        (AFFECTED, 'package = "regex"', "package = 3", "advisory.package"),
        (AFFECTED, 'package = "regex"', 'package = "  "', "advisory.package"),
        (AFFECTED, '["regex::Regex::new"]', "[]", "analysis.vulnerable_items"),
        (AFFECTED, '["regex::Regex::new"]', "[1]", "analysis.vulnerable_items"),
        (AFFECTED, "line = 42", "line = 0", "label.evidence[1].line"),
        (AFFECTED, "line = 42", "line = true", "label.evidence[1].line"),
        (AFFECTED, 'contains = "Regex::new"\n', "", "label.evidence[1].contains"),
        # Valeurs permises
        (AFFECTED, 'split = "dev"', 'split = "train"', "split"),
        (AFFECTED, "https://", "http://", "project.repository"),
        (AFFECTED, "0123456789abcdef0123456789abcdef01234567", "main", "project.commit"),
        (AFFECTED, 'id = "RUSTSEC-2022-0013"', 'id = "CVE-2022-24713"', "advisory.id"),
        (AFFECTED, 'version = "1.5.4"', 'version = "^1.5"', "advisory.version"),
        (AFFECTED, 'items_source = "text"', 'items_source = "ia"', "analysis.items_source"),
        (AFFECTED, 'verdict = "affected"', 'verdict = "safe"', "label.verdict"),
        (AFFECTED, 'prepared_by = "assistant"', 'prepared_by = "gpt"', "review.prepared_by"),
        (AFFECTED, "2026-12-23", '"2026-12-23"', "review.validated_on"),
        (AFFECTED, "2026-12-23", "2026-12-23T10:00:00", "review.validated_on"),
        # Une preuve reste dans le dossier du projet
        (AFFECTED, "src/recherche.rs", "../secret.rs", "label.evidence[1].path"),
        (AFFECTED, "src/recherche.rs", "/etc/passwd", "label.evidence[1].path"),
        # Ce que chaque verdict exige, ou interdit
        (AFFECTED, ACTION, "", "label.action"),
        (AFFECTED, EVIDENCE, "", "label.evidence"),
        (NOT_AFFECTED, 'searched = ["`Regex::new` partout"]\n', "", "label.searched"),
        (NOT_AFFECTED, "vulnerable_code_not_in_execute_path", "autre", "label.justification"),
        (NEEDS_REVIEW, "[label]\n", "[label]\n" + ACTION, "label.action"),
        # Une faute de frappe dans un champ facultatif ne doit pas passer inaperçue
        (AFFECTED, "validated_on", "validatedon", "review.validatedon"),
    ],
)
def test_rejects_an_invalid_case(tmp_path: Path, base: str, old: str, new: str, field: str) -> None:
    assert old in base, "le test ne modifie rien"

    with pytest.raises(CaseError) as error:
        load_case(write(tmp_path, base.replace(old, new, 1)))

    assert any(problem.startswith(f"{field} :") for problem in error.value.problems)


def test_reports_all_the_problems_at_once(tmp_path: Path) -> None:
    content = AFFECTED.replace('"dev"', '"train"').replace("line = 42", "line = 0")

    with pytest.raises(CaseError) as error:
        load_case(write(tmp_path, content))

    assert len(error.value.problems) == 2
    assert FILE_NAME in str(error.value)


def test_rejects_invalid_toml(tmp_path: Path) -> None:
    with pytest.raises(CaseError, match="TOML"):
        load_case(write(tmp_path, "split = "))


def test_the_file_name_must_match_the_advisory(tmp_path: Path) -> None:
    with pytest.raises(CaseError, match="nom du fichier"):
        load_case(write(tmp_path, AFFECTED, name="projet-rustsec-2020-0001.toml"))


def test_loads_a_folder_in_a_stable_order(tmp_path: Path) -> None:
    for project in ("b", "a"):
        write(tmp_path, AFFECTED, name=f"{project}-rustsec-2022-0013.toml")

    assert [case.name[0] for case in load_cases(tmp_path)] == ["a", "b"]


def test_an_empty_folder_is_an_error(tmp_path: Path) -> None:
    # Sinon, une faute dans le chemin donnerait des mesures sur zéro cas, sans prévenir.
    with pytest.raises(FileNotFoundError):
        load_cases(tmp_path)


def test_the_real_cases_are_valid() -> None:
    assert load_cases(CASES_DIR)
