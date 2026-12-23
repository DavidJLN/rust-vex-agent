"""Calcul des mesures, à partir de résultats inventés."""

import pytest

from rust_vex_agent.evaluation.scores import CaseResult, Rate, score
from rust_vex_agent.verdict import Answer, Evidence, Justification, Verdict

A, N, R = Verdict.AFFECTED, Verdict.NOT_AFFECTED, Verdict.NEEDS_REVIEW


def result(expected: Verdict, given: Verdict, *, evidence: int = 1, false: int = 0) -> CaseResult:
    answer = Answer(
        given,
        "raison",
        evidence=(Evidence("lib.rs", 1, "abc", "note"),) * evidence,
        action="agir",
        justification=Justification.COMPONENT_NOT_PRESENT,
        searched=("x",),
    )
    return CaseResult("cas", expected, answer, false_evidence=("faux",) * false, seconds=2.0)


def test_a_rate_has_a_confidence_interval() -> None:
    # Valeurs de référence de l'intervalle de Wilson à 95 %.
    low, high = Rate(8, 10).interval

    assert low == pytest.approx(0.490, abs=0.001)
    assert high == pytest.approx(0.943, abs=0.001)


def test_zero_errors_does_not_mean_zero_risk() -> None:
    low, high = Rate(0, 10).interval

    assert low == 0
    assert high == pytest.approx(0.278, abs=0.001)


def test_a_rate_over_nothing_has_no_value() -> None:
    assert Rate(0, 0).value is None
    assert Rate(0, 0).interval is None


def test_false_not_affected() -> None:
    # Déclarer hors de danger un projet touché, ou un projet dont on ne sait rien, est une erreur.
    scores = score([result(A, N), result(R, N), result(N, N), result(A, A)])

    assert scores.false_not_affected == Rate(2, 3)
    assert scores.correct == Rate(2, 4)


def test_precision_and_recall() -> None:
    scores = score([result(A, A), result(A, A), result(A, N), result(N, A)])

    assert scores.precision[A] == Rate(2, 3)  # 3 réponses `affected`, dont 2 justes
    assert scores.recall[A] == Rate(2, 3)  # 3 projets touchés, dont 2 trouvés
    assert scores.precision[R].value is None


def test_needs_review_and_evidence() -> None:
    scores = score([result(A, R, evidence=0), result(A, A, evidence=4, false=1)])

    assert scores.needs_review == Rate(1, 2)
    assert scores.valid_evidence == Rate(3, 4)
    assert scores.mean_seconds == 2.0


def test_no_result_is_an_error() -> None:
    with pytest.raises(ValueError):
        score([])
