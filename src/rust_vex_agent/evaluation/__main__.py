"""Commandes de mesure, à lancer depuis la racine du dépôt.

python -m rust_vex_agent.evaluation prepare    télécharge la base RustSec et les projets
python -m rust_vex_agent.evaluation run        mesure la recherche simple sur les cas `dev`
python -m rust_vex_agent.evaluation draw       affiche les avis tirés pour les cas `test`
"""

import argparse
from pathlib import Path

from rust_vex_agent.baselines.simple_search import simple_search
from rust_vex_agent.evaluation.cases import SPLITS, load_cases
from rust_vex_agent.evaluation.drawing import draw_advisories, load_advisories
from rust_vex_agent.evaluation.projects import ADVISORY_DB_COMMIT, prepare
from rust_vex_agent.evaluation.report import format_report
from rust_vex_agent.evaluation.run import evaluate, select_cases

CASES = Path("dataset/cases")
RESERVE = Path("dataset/reserve")  # cas étiquetés, mais hors des mesures
DATA = Path("data")  # ignoré par git


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m rust_vex_agent.evaluation")
    parser.add_argument("command", choices=("prepare", "run", "draw"))
    parser.add_argument("--split", choices=SPLITS, default="dev", help="les cas à utiliser")
    arguments = parser.parse_args()

    if arguments.command == "draw":
        _print_drawing()
        return

    cases = select_cases(load_cases(CASES), arguments.split)
    if not cases:
        parser.error(f"aucun cas validé dans `{arguments.split}`")
    if arguments.command == "prepare":
        prepare(cases, DATA)
    else:
        results = evaluate(cases, simple_search, DATA)
        print(format_report("Recherche simple", arguments.split, results))


def _print_drawing() -> None:
    # Les cas `test` ne comptent pas comme déjà utilisés : le tirage doit rester le même une fois
    # leurs fiches écrites.
    used = select_cases(load_cases(CASES), "dev") + load_cases(RESERVE)
    drawn = draw_advisories(
        load_advisories(DATA / "advisory-db"),
        seed=ADVISORY_DB_COMMIT,
        used_packages={case.advisory.package for case in used},
    )
    for position, advisory in enumerate(drawn, start=1):
        print(f"{position:4} {advisory.id} {advisory.package}")


if __name__ == "__main__":
    main()
