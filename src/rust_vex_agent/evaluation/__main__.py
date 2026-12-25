"""Commandes de mesure, à lancer depuis la racine du dépôt.

python -m rust_vex_agent.evaluation prepare    télécharge la base RustSec et les projets
python -m rust_vex_agent.evaluation run        mesure la recherche simple sur les cas `dev`
python -m rust_vex_agent.evaluation draw       affiche les avis tirés pour les cas `test`
python -m rust_vex_agent.evaluation search     cherche un projet pour chaque avis tiré
"""

import argparse
from pathlib import Path

from rust_vex_agent.baselines.simple_search import simple_search
from rust_vex_agent.evaluation.cases import SPLITS, Case, load_cases
from rust_vex_agent.evaluation.crates_io import list_users
from rust_vex_agent.evaluation.drawing import draw_advisories, load_advisories
from rust_vex_agent.evaluation.history import Found, Rejection, inspect_repository
from rust_vex_agent.evaluation.projects import ADVISORY_DB_COMMIT, prepare
from rust_vex_agent.evaluation.report import format_report
from rust_vex_agent.evaluation.run import evaluate, select_cases
from rust_vex_agent.evaluation.search import MAX_PROJECTS, search_projects
from rust_vex_agent.tools.advisory import Advisory

CASES = Path("dataset/cases")
RESERVE = Path("dataset/reserve")  # cas étiquetés, mais hors des mesures
DATA = Path("data")  # ignoré par git
# Reste en local : il nomme des projets dont la version actuelle est peut-être encore exposée.
SEARCH_JOURNAL = DATA / "test-search.jsonl"
TEST_CASES = 30  # 20 titulaires et 10 remplaçants


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m rust_vex_agent.evaluation")
    parser.add_argument("command", choices=("prepare", "run", "draw", "search"))
    parser.add_argument("--split", choices=SPLITS, default="dev", help="les cas à utiliser")
    arguments = parser.parse_args()

    if arguments.command == "draw":
        _print_drawing()
        return
    if arguments.command == "search":
        _search()
        return

    cases = select_cases(load_cases(CASES), arguments.split)
    if not cases:
        parser.error(f"aucun cas validé dans `{arguments.split}`")
    if arguments.command == "prepare":
        prepare(cases, DATA)
    else:
        results = evaluate(cases, simple_search, DATA)
        print(format_report("Recherche simple", arguments.split, results))


def _used_cases() -> list[Case]:
    # Les cas `test` ne comptent pas comme déjà utilisés : le tirage doit rester le même une fois
    # leurs fiches écrites.
    return select_cases(load_cases(CASES), "dev") + load_cases(RESERVE)


def _draw() -> list[Advisory]:
    return draw_advisories(
        load_advisories(DATA / "advisory-db"),
        seed=ADVISORY_DB_COMMIT,
        used_packages={case.advisory.package for case in _used_cases()},
    )


def _print_drawing() -> None:
    for position, advisory in enumerate(_draw(), start=1):
        print(f"{position:4} {advisory.id} {advisory.package}")


def _search() -> None:
    def inspect(url: str, advisory: Advisory) -> Found | Rejection:
        result = inspect_repository(url, advisory)
        answer = result if isinstance(result, Rejection) else f"retenu, version {result.version}"
        print(f"{advisory.id} {advisory.package} | {url} : {answer}", flush=True)
        return result

    results = search_projects(
        _draw(),
        TEST_CASES,
        lambda package: list_users(package, enough=MAX_PROJECTS),
        inspect,
        used={case.project.repository for case in _used_cases()},
        journal=SEARCH_JOURNAL,
    )
    found = sum(result.found is not None for result in results)
    print(f"{found} projets trouvés pour {len(results)} avis. Détail : {SEARCH_JOURNAL}")


if __name__ == "__main__":
    main()
