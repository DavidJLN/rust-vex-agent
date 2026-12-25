"""Liste les projets qui utilisent une bibliothèque, d'après l'API de crates.io.

L'API ne connaît que les paquets publiés, et leur dernière version. Un programme jamais publié, ou
qui n'utilise plus la bibliothèque, n'apparaît donc pas : c'est une limite du tirage, à signaler.
"""

import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

_API = "https://crates.io/api/v1/crates"
_PAGE = 100  # le maximum accepté
# crates.io demande un nom d'outil et au plus une requête par seconde.
_HEADERS = {"User-Agent": "advisory-case-search"}
_PAUSE = 1.0


@dataclass(frozen=True)
class CrateUser:
    package: str
    repository: str | None


def list_users(package: str, enough: int) -> list[CrateUser]:
    """Du plus téléchargé au moins téléchargé, jusqu'à avoir assez de projets différents."""
    users: list[CrateUser] = []
    page, total = 1, 1
    while (page - 1) * _PAGE < total and count_projects(users) < enough:
        time.sleep(_PAUSE)
        url = f"{_API}/{quote(package, safe='')}/reverse_dependencies?per_page={_PAGE}&page={page}"
        try:
            with urllib.request.urlopen(
                urllib.request.Request(url, headers=_HEADERS), timeout=30
            ) as response:
                text = response.read().decode()
        except urllib.error.HTTPError as error:
            if error.code == 404:  # bibliothèque retirée de crates.io
                return users
            raise
        users += read_users(text)
        total = json.loads(text)["meta"]["total"]
        page += 1
    return users


def read_users(text: str) -> list[CrateUser]:
    page = json.loads(text)
    versions = {version["id"]: version for version in page["versions"]}
    # L'ordre des dépendances est celui des téléchargements. Celui de `versions` ne veut rien dire.
    return [
        CrateUser(version["crate"], version.get("repository"))
        for dependency in page["dependencies"]
        if dependency["kind"] != "dev"
        for version in [versions[dependency["version_id"]]]
    ]


def count_projects(users: Iterable[CrateUser]) -> int:
    return len({project_key(user) for user in users})


def project_key(user: CrateUser) -> str:
    """Le même texte pour tous les paquets d'un même dépôt."""
    url = normalize_repository(user.repository)
    # Les hébergeurs ne distinguent pas les majuscules.
    return url.lower() if url else f"sans dépôt : {user.package}"


def normalize_repository(url: str | None) -> str | None:
    """L'adresse du dépôt, sans dossier ni branche. `None` si elle est inutilisable."""
    try:
        parts = urlsplit((url or "").strip())
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc:
        return None
    host = parts.netloc.lower().removeprefix("www.")
    path = re.split(r"/(?:-|tree|blob|src)/", parts.path)[0].strip("/")
    names = path.removesuffix(".git").split("/")
    if len(names) < 2 or not all(names):
        return None
    # Sur GitHub, un dépôt est toujours `compte/nom`. GitLab, lui, permet des sous-groupes.
    if host == "github.com":
        names = [names[0], names[1].removesuffix(".git")]
    return f"https://{host}/{'/'.join(names)}"
