"""Lance `git` sans rien exécuter de ce que contient un dépôt inconnu."""

import os
import subprocess
from pathlib import Path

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
    # N'envoie jamais les identifiants enregistrés sur la machine : un dépôt privé doit échouer.
    "-c",
    "credential.helper=",
)


def run_git(
    folder: Path,
    *arguments: str,
    stdin: str = "",
    environment: dict[str, str] | None = None,
    timeout: float | None = None,
) -> bytes:
    """Rend la sortie de la commande. Une erreur de git lève `CalledProcessError`."""
    # Sans invite de mot de passe : un dépôt introuvable doit échouer, pas attendre une réponse.
    variables = {**os.environ, "GIT_TERMINAL_PROMPT": "0", **(environment or {})}
    return subprocess.run(
        ["git", *_SAFE_OPTIONS, *arguments],
        cwd=folder,
        check=True,
        input=stdin.encode(),
        capture_output=True,
        env=variables,
        timeout=timeout,
    ).stdout
