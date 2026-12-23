"""Fait passer les cas à une méthode et note ses réponses."""

import time
from collections.abc import Callable
from pathlib import Path

from rust_vex_agent.evaluation.cases import Case
from rust_vex_agent.evaluation.projects import advisory_path, project_path
from rust_vex_agent.evaluation.scores import CaseResult
from rust_vex_agent.tools.advisory import Advisory, parse_advisory
from rust_vex_agent.tools.evidence import check_evidence
from rust_vex_agent.tools.lockfile import Lockfile, parse_lockfile
from rust_vex_agent.tools.source import SourceTree
from rust_vex_agent.verdict import Answer

# Une méthode ne reçoit que l'avis et le projet, jamais la fiche : celle-ci contient la réponse.
Method = Callable[[Advisory, Lockfile, SourceTree], Answer]


def select_cases(cases: list[Case], split: str) -> list[Case]:
    return [case for case in cases if case.split == split and case.is_validated]


def evaluate(cases: list[Case], method: Method, data: Path) -> list[CaseResult]:
    return [_evaluate_case(case, method, data) for case in cases]


def _evaluate_case(case: Case, method: Method, data: Path) -> CaseResult:
    advisory_file, project = advisory_path(data, case), project_path(data, case)
    if not advisory_file.is_file() or not project.is_dir():
        raise FileNotFoundError(f"{case.name} : données absentes, lancer d'abord `prepare`")

    advisory = parse_advisory(advisory_file.read_text(encoding="utf-8"))
    tree = SourceTree(project)
    lockfile = parse_lockfile(tree.read_text("Cargo.lock"))

    start = time.perf_counter()
    answer = method(advisory, lockfile, tree)
    seconds = time.perf_counter() - start

    return CaseResult(
        name=case.name,
        expected=case.label.verdict,
        answer=answer,
        false_evidence=check_evidence(tree, answer.evidence),
        seconds=seconds,
    )
