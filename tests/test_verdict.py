"""Une réponse doit respecter les exigences de son verdict (voir CLAUDE.md)."""

import pytest

from rust_vex_agent.verdict import Answer, Evidence, Justification, Verdict

EVIDENCE = (Evidence("lib.rs", 1, "Regex::new", "Appel"),)
JUSTIFICATION = Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH


def test_accepts_complete_answers() -> None:
    Answer(Verdict.AFFECTED, "raison", evidence=EVIDENCE, action="Mettre à jour")
    Answer(Verdict.NOT_AFFECTED, "raison", justification=JUSTIFICATION, searched=("x",))
    Answer(Verdict.NEEDS_REVIEW, "raison")


@pytest.mark.parametrize(
    ("verdict", "fields"),
    [
        (Verdict.AFFECTED, {"action": "Mettre à jour"}),
        (Verdict.AFFECTED, {"evidence": EVIDENCE}),
        (Verdict.NOT_AFFECTED, {"searched": ("x",)}),
        (Verdict.NOT_AFFECTED, {"justification": JUSTIFICATION}),
    ],
)
def test_rejects_an_incomplete_answer(verdict: Verdict, fields: dict) -> None:
    with pytest.raises(ValueError):
        Answer(verdict, "raison", **fields)


def test_a_reason_is_always_required() -> None:
    with pytest.raises(ValueError):
        Answer(Verdict.NEEDS_REVIEW, " ")
