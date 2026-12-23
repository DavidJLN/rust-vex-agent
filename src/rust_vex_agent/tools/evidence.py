"""Vérifie les preuves citées à l'appui d'un verdict.

Un modèle peut citer un fichier ou une ligne qui n'existe pas, avec beaucoup d'assurance. On ne lui
demande donc pas de se relire : c'est ce code qui ouvre le fichier et regarde la ligne.

Une preuve vraie n'est pas forcément une bonne preuve. On sait ici que la ligne existe et contient
le texte annoncé, pas qu'elle justifie le verdict.
"""

import re
from collections.abc import Iterable

from rust_vex_agent.tools.source import SourceError, SourceTree
from rust_vex_agent.verdict import Evidence

# En dessous, le texte annoncé (`}`, `(x`...) se trouve sur trop de lignes pour prouver quoi que ce
# soit.
MIN_WORD_CHARACTERS = 3


def check_evidence(tree: SourceTree, evidence: Iterable[Evidence]) -> tuple[str, ...]:
    """Un message par preuve fausse. Un résultat vide : toutes les preuves sont vraies."""
    return tuple(
        f"{item.path}:{item.line} : {problem}"
        for item in evidence
        if (problem := _find_problem(tree, item))
    )


def _find_problem(tree: SourceTree, evidence: Evidence) -> str | None:
    if len(re.findall(r"\w", evidence.contains)) < MIN_WORD_CHARACTERS:
        return f"le texte annoncé {evidence.contains!r} est trop vague"
    try:
        lines = tree.read_lines(evidence.path, evidence.line, evidence.line)
    except SourceError as error:
        return str(error)
    if not lines:
        return "cette ligne n'existe pas"
    if evidence.contains not in lines[0].text:
        return f"la ligne ne contient pas {evidence.contains!r}"
    return None
