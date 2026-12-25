"""Télécharge ce dont les mesures ont besoin : la base RustSec et les projets des cas.

Le réseau et `git` ne servent qu'à préparer les mesures et à chercher les cas. Ces commandes sont
lancées à la main, et aucun modèle n'y a accès. Le code est téléchargé, jamais compilé ni exécuté.
"""

import shutil
import tempfile
from pathlib import Path

from rust_vex_agent.evaluation.cases import Case
from rust_vex_agent.evaluation.git import run_git

ADVISORY_DB = "https://github.com/rustsec/advisory-db"
# Un commit fixe : un avis peut être corrigé plus tard, et les mesures ne seraient plus comparables.
ADVISORY_DB_COMMIT = "6c06395c4661f1b5e775137d274fe4a5b7bab578"


def advisory_path(data: Path, case: Case) -> Path:
    return data / "advisory-db" / "crates" / case.advisory.package / f"{case.advisory.id}.md"


def project_path(data: Path, case: Case) -> Path:
    return data / "projects" / case.name


def prepare(cases: list[Case], data: Path) -> None:
    _fetch("base RustSec", ADVISORY_DB, ADVISORY_DB_COMMIT, data / "advisory-db")
    for case in cases:
        project = case.project
        _fetch(case.name, project.repository, project.commit, project_path(data, case))


def _fetch(name: str, repository: str, commit: str, folder: Path) -> None:
    print(f"{name} : {'téléchargé' if fetch_commit(repository, commit, folder) else 'déjà là'}")


def fetch_commit(repository: str, commit: str, folder: Path) -> bool:
    """Télécharge un seul commit, sans l'historique. Faux si le dossier existe déjà."""
    if folder.exists():
        return False
    folder.parent.mkdir(parents=True, exist_ok=True)
    # On travaille à côté, puis on renomme : un téléchargement interrompu ne laisse pas un projet
    # incomplet, où la recherche conclurait à tort que la fonction n'est pas utilisée.
    temporary = Path(tempfile.mkdtemp(dir=folder.parent, prefix=".tmp-"))
    try:
        run_git(temporary, "init", "--quiet")
        run_git(temporary, "fetch", "--quiet", "--depth", "1", "--", repository, commit)
        run_git(temporary, "checkout", "--quiet", "FETCH_HEAD")
        temporary.rename(folder)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    return True
