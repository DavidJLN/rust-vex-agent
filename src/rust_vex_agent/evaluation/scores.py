"""Calcule les mesures à partir des réponses d'une méthode."""

import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from rust_vex_agent.verdict import Answer, Verdict


@dataclass(frozen=True)
class CaseResult:
    name: str
    expected: Verdict
    answer: Answer
    false_evidence: tuple[str, ...]
    seconds: float

    @property
    def is_correct(self) -> bool:
        return self.answer.verdict is self.expected


@dataclass(frozen=True)
class Rate:
    """Une proportion, avec son effectif : « 2 sur 3 » ne vaut pas « 200 sur 300 »."""

    count: int
    total: int

    @property
    def value(self) -> float | None:
        return self.count / self.total if self.total else None

    @property
    def interval(self) -> tuple[float, float] | None:
        """Intervalle de confiance à 95 %, par la méthode de Wilson.

        La formule habituelle donne une marge nulle pour 0 erreur sur 10, comme si on était certain
        de n'en faire jamais. Celle de Wilson reste correcte avec peu de cas : ici, 0 à 28 %.
        """
        if not self.total:
            return None
        z = 1.96  # pour 95 % de confiance
        p, n = self.count / self.total, self.total
        center = p + z**2 / (2 * n)
        margin = z * math.sqrt(p * (1 - p) / n + z**2 / (4 * n**2))
        scale = 1 + z**2 / n
        return max(0.0, (center - margin) / scale), min(1.0, (center + margin) / scale)


@dataclass(frozen=True)
class Scores:
    false_not_affected: Rate
    correct: Rate
    precision: dict[Verdict, Rate]
    recall: dict[Verdict, Rate]
    needs_review: Rate
    valid_evidence: Rate
    mean_seconds: float


def score(results: Sequence[CaseResult]) -> Scores:
    if not results:
        raise ValueError("aucun résultat à mesurer")

    def rate(among: Callable[[CaseResult], bool], count: Callable[[CaseResult], bool]) -> Rate:
        selected = [result for result in results if among(result)]
        return Rate(sum(count(result) for result in selected), len(selected))

    def gives(verdict: Verdict) -> Callable[[CaseResult], bool]:
        return lambda result: result.answer.verdict is verdict

    def expects(verdict: Verdict) -> Callable[[CaseResult], bool]:
        return lambda result: result.expected is verdict

    cited = sum(len(result.answer.evidence) for result in results)
    false = sum(len(result.false_evidence) for result in results)
    return Scores(
        # Parmi les projets qu'il ne fallait pas déclarer hors de danger, combien l'ont été ?
        false_not_affected=rate(
            lambda result: result.expected is not Verdict.NOT_AFFECTED, gives(Verdict.NOT_AFFECTED)
        ),
        correct=rate(lambda _: True, lambda result: result.is_correct),
        # Précision : quand la méthode donne ce verdict, a-t-elle raison ?
        precision={v: rate(gives(v), lambda result: result.is_correct) for v in Verdict},
        # Rappel : quand ce verdict est le bon, la méthode le trouve-t-elle ?
        recall={v: rate(expects(v), lambda result: result.is_correct) for v in Verdict},
        needs_review=rate(lambda _: True, gives(Verdict.NEEDS_REVIEW)),
        valid_evidence=Rate(cited - false, cited),
        mean_seconds=sum(result.seconds for result in results) / len(results),
    )
