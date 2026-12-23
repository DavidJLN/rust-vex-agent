"""Les réponses possibles, communes aux fiches, aux méthodes de référence et à l'agent."""

from dataclasses import dataclass
from enum import StrEnum


class Verdict(StrEnum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    NEEDS_REVIEW = "needs_review"


class Justification(StrEnum):
    """Les raisons d'un `not_affected`, telles que définies par la spécification OpenVEX."""

    COMPONENT_NOT_PRESENT = "component_not_present"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY = (
        "vulnerable_code_cannot_be_controlled_by_adversary"
    )
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"


@dataclass(frozen=True)
class Evidence:
    """Une ligne de code qui appuie un verdict. Elle est vérifiée par `tools/evidence.py`."""

    path: str
    line: int
    contains: str  # un court texte présent sur la ligne
    note: str  # ce que la ligne montre
