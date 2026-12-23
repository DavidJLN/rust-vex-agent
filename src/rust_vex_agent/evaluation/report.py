"""Présente les résultats d'une méthode en Markdown."""

from collections.abc import Sequence

from rust_vex_agent.evaluation.scores import CaseResult, Rate, score
from rust_vex_agent.verdict import Verdict


def format_report(method: str, split: str, results: Sequence[CaseResult]) -> str:
    scores = score(results)
    return "\n".join(
        [
            f"# {method} : {len(results)} cas `{split}`",
            "",
            # L'erreur la plus grave, à part et en premier.
            f"**Faux `not_affected` : {_format(scores.false_not_affected)}**",
            "",
            "| Verdict | Précision | Rappel |",
            "|---|---|---|",
            *(
                f"| `{verdict}` | {_format(scores.precision[verdict])} "
                f"| {_format(scores.recall[verdict])} |"
                for verdict in Verdict
            ),
            "",
            f"- Réponses justes : {_format(scores.correct)}",
            f"- Réponses `needs_review` : {_format(scores.needs_review)}",
            f"- Preuves valides : {_format(scores.valid_evidence)}",
            f"- Durée moyenne par alerte : {scores.mean_seconds:.2f} s",
            "",
            "Entre crochets : intervalle de confiance à 95 %.",
            "",
            "| Cas | Attendu | Réponse | Juste | Raison donnée |",
            "|---|---|---|---|---|",
            *(
                f"| {result.name} | `{result.expected}` | `{result.answer.verdict}` "
                f"| {'oui' if result.is_correct else '**non**'} | {result.answer.reason} |"
                for result in results
            ),
        ]
    )


def _format(rate: Rate) -> str:
    if rate.value is None or rate.interval is None:
        return "sans objet"
    low, high = rate.interval
    return f"{rate.count}/{rate.total} ({rate.value:.0%}) [{low:.0%} à {high:.0%}]"
