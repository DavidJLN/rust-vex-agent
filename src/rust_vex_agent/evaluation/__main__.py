"""Commandes de mesure, à lancer depuis la racine du dépôt.

python -m rust_vex_agent.evaluation prepare    télécharge la base RustSec et les projets
python -m rust_vex_agent.evaluation run        mesure la recherche simple sur les cas `dev`
"""

import argparse
from pathlib import Path

from rust_vex_agent.baselines.simple_search import simple_search
from rust_vex_agent.evaluation.cases import SPLITS, load_cases
from rust_vex_agent.evaluation.projects import prepare
from rust_vex_agent.evaluation.report import format_report
from rust_vex_agent.evaluation.run import evaluate, select_cases

CASES = Path("dataset/cases")
DATA = Path("data")  # ignoré par git


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m rust_vex_agent.evaluation")
    parser.add_argument("command", choices=("prepare", "run"))
    parser.add_argument("--split", choices=SPLITS, default="dev", help="les cas à utiliser")
    arguments = parser.parse_args()

    cases = select_cases(load_cases(CASES), arguments.split)
    if not cases:
        parser.error(f"aucun cas validé dans `{arguments.split}`")
    if arguments.command == "prepare":
        prepare(cases, DATA)
    else:
        results = evaluate(cases, simple_search, DATA)
        print(format_report("Recherche simple", arguments.split, results))


if __name__ == "__main__":
    main()
