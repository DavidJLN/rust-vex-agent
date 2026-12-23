"""Première référence : chercher les fonctions listées par l'avis, sans IA.

C'est ce qu'on obtient presque gratuitement. Un modèle, puis un agent, doivent faire mieux pour
valoir leur coût. Ses erreurs sont gardées telles quelles : l'améliorer en regardant les cas
fausserait la comparaison.
"""

from rust_vex_agent.tools.advisory import Advisory
from rust_vex_agent.tools.delivered import keep_delivered
from rust_vex_agent.tools.lockfile import LockedVersion, Lockfile, VersionStatus, check_versions
from rust_vex_agent.tools.source import SourceTree
from rust_vex_agent.tools.versions import Version
from rust_vex_agent.verdict import Answer, Evidence, Justification, Verdict

# Assez grand pour ne presque jamais couper : les résultats situés dans les tests sont écartés
# après la recherche, et une liste coupée rend la recherche incomplète.
MAX_MATCHES = 10_000


def simple_search(advisory: Advisory, lockfile: Lockfile, tree: SourceTree) -> Answer:
    versions = check_versions(advisory, lockfile)
    affected = [
        item for item in versions if item.is_direct and item.status is VersionStatus.AFFECTED
    ]
    # Une copie modifiée de la crate, ou une version touchée amenée par une autre dépendance :
    # chercher dans le code du projet ne suffit pas à l'écarter.
    has_doubt = any(
        item.status is VersionStatus.UNKNOWN
        or (item.status is VersionStatus.AFFECTED and not item.is_direct)
        for item in versions
    )
    if not affected:
        return _answer_from_versions(advisory, versions, has_doubt=has_doubt)

    names = _names_to_search(advisory, affected)
    if not names:
        return _needs_review("L'avis ne liste aucune fonction vulnérable pour cette version.")

    evidence: list[Evidence] = []
    is_complete = True
    for name in names:
        result = tree.search(name, max_matches=MAX_MATCHES)
        is_complete = is_complete and result.is_complete
        evidence += [
            Evidence(line.path, line.number, name, "Nomme une fonction listée par l'avis")
            for line in keep_delivered(tree, result.matches)
        ]

    if evidence:
        return Answer(
            Verdict.AFFECTED,
            "Le code livré nomme une fonction listée par l'avis.",
            evidence=tuple(evidence),
            action=_action(advisory),
        )
    if not is_complete:
        return _needs_review("Aucune fonction trouvée, mais une partie du code n'a pas été lue.")
    if has_doubt:
        return _needs_review(
            "Une autre version de la crate, présente dans le projet, est douteuse."
        )
    return Answer(
        Verdict.NOT_AFFECTED,
        "Aucune fonction listée par l'avis n'est nommée dans le code livré.",
        justification=Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH,
        searched=tuple(f"`{name}` dans les fichiers .rs du code livré" for name in names),
    )


def name_to_search(function: str) -> str:
    """Le nom sous lequel une fonction est d'habitude écrite dans le code.

    Une méthode garde son type (`ZipArchive::extract`), sinon `extract` se trouverait partout. Une
    fonction simple perd son module, qui est en général importé (`use ammonia::clean_text`).
    """
    *_, parent, name = ["", *function.split("::")]
    # Par convention, en Rust, seuls les types commencent par une majuscule.
    return f"{parent}::{name}" if parent[:1].isupper() else name


def _names_to_search(advisory: Advisory, affected: list[LockedVersion]) -> list[str]:
    names = (
        name_to_search(function)
        for item in affected
        for function in advisory.functions_in(Version.parse(item.version))
    )
    return list(dict.fromkeys(names))  # sans doublon, dans l'ordre de l'avis


def _answer_from_versions(
    advisory: Advisory, versions: tuple[LockedVersion, ...], *, has_doubt: bool
) -> Answer:
    if has_doubt:
        return _needs_review(
            "La version ne permet pas de conclure : dépendance indirecte ou copie."
        )
    if not versions:
        return Answer(
            Verdict.NOT_AFFECTED,
            f"Le projet ne dépend pas de {advisory.package}.",
            justification=Justification.COMPONENT_NOT_PRESENT,
            searched=(f"`{advisory.package}` dans Cargo.lock",),
        )
    found = ", ".join(item.version for item in versions)
    return Answer(
        Verdict.NOT_AFFECTED,
        f"La version utilisée ({found}) n'est pas touchée par l'avis.",
        justification=Justification.VULNERABLE_CODE_NOT_PRESENT,
        searched=(f"version de `{advisory.package}` dans Cargo.lock",),
    )


def _needs_review(reason: str) -> Answer:
    return Answer(Verdict.NEEDS_REVIEW, reason)


def _action(advisory: Advisory) -> str:
    if not advisory.patched:
        return f"Remplacer {advisory.package} : aucune version corrigée n'existe"
    return f"Passer à {advisory.package} " + " ou ".join(item.text for item in advisory.patched)
