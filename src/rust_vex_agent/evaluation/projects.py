"""Télécharge ce dont les mesures ont besoin : la base RustSec et les projets des cas.

C'est la seule partie qui utilise le réseau et lance une commande (`git`). Elle est lancée à la main
avant les mesures, et aucun modèle n'y a accès. Le code est téléchargé, jamais compilé ni exécuté.
"""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from rust_vex_agent.evaluation.cases import Case

ADVISORY_DB = "https://github.com/rustsec/advisory-db"
# Un commit fixe : un avis peut être corrigé plus tard, et les mesures ne seraient plus comparables.
ADVISORY_DB_COMMIT = "6c06395c4661f1b5e775137d274fe4a5b7bab578"

# `git` peut lancer des programmes : hooks et filtres (Git LFS) configurés sur la machine.
_SAFE_OPTIONS = (
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "filter.lfs.smudge=",
    "-c",
    "filter.lfs.process=",
    "-c",
    "filter.lfs.required=false",
    "-c",
    "advice.detachedHead=false",
)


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
        _git(temporary, "init", "--quiet")
        _git(temporary, "fetch", "--quiet", "--depth", "1", "--", repository, commit)
        _git(temporary, "checkout", "--quiet", "FETCH_HEAD")
        temporary.rename(folder)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    return True


def _git(folder: Path, *arguments: str) -> None:
    # Sans invite de mot de passe : un dépôt introuvable doit échouer, pas attendre une réponse.
    environment = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    subprocess.run(["git", *_SAFE_OPTIONS, *arguments], cwd=folder, check=True, env=environment)
