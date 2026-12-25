"""Trouve un projet pour chaque avis tiré. La règle est dans `dataset/drawing-rules.md`.

Le programme prend toujours le premier projet qui convient et note pourquoi il écarte les autres :
personne ne choisit les cas.
"""

import json
from collections.abc import Callable, Collection, Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

from rust_vex_agent.evaluation.crates_io import CrateUser, normalize_repository, project_key
from rust_vex_agent.evaluation.history import Found, Rejection
from rust_vex_agent.tools.advisory import Advisory

MAX_PROJECTS = 20

ListUsers = Callable[[str], list[CrateUser]]
Inspect = Callable[[str, Advisory], Found | Rejection]


@dataclass(frozen=True)
class RejectedProject:
    package: str
    repository: str | None
    reason: Rejection


@dataclass(frozen=True)
class SearchResult:
    advisory: str
    package: str
    repository: str | None  # `None` si aucun projet ne convient
    found: Found | None
    rejections: tuple[RejectedProject, ...]


def search_projects(
    drawn: Iterable[Advisory],
    target: int,
    list_users: ListUsers,
    inspect: Inspect,
    *,
    used: Collection[str],
    journal: Path,
) -> list[SearchResult]:
    """Suit l'ordre du tirage jusqu'à avoir trouvé `target` projets.

    Chaque résultat est ajouté au journal dès qu'il est connu : une recherche interrompue reprend
    où elle en était.
    """
    done = _read_journal(journal)
    results: list[SearchResult] = []
    taken = set(used)
    for position, advisory in enumerate(drawn):
        if sum(result.found is not None for result in results) >= target:
            break
        if position < len(done):
            result = done[position]
            if (result.advisory, result.package) != (advisory.id, advisory.package):
                raise ValueError(f"{journal} vient d'un autre tirage : le renommer ou l'effacer")
        else:
            result = find_project(advisory, list_users(advisory.package), inspect, used=taken)
            with journal.open("a", encoding="utf-8") as file:
                file.write(json.dumps(asdict(result), ensure_ascii=False) + "\n")
        if result.repository:
            taken.add(result.repository)
        results.append(result)
    return results


def find_project(
    advisory: Advisory, users: Iterable[CrateUser], inspect: Inspect, *, used: Collection[str]
) -> SearchResult:
    used_keys = {url.lower() for url in used}
    seen: set[str] = set()
    rejections: list[RejectedProject] = []
    for user in users:
        key = project_key(user)
        if key in seen:  # un autre paquet du même dépôt
            continue
        if len(seen) == MAX_PROJECTS:
            break
        seen.add(key)

        url = normalize_repository(user.repository)
        if url is None:
            result: Found | Rejection = Rejection.NO_REPOSITORY
        elif key in used_keys:
            result = Rejection.ALREADY_USED
        else:
            result = inspect(url, advisory)
        if isinstance(result, Found):
            return SearchResult(advisory.id, advisory.package, url, result, tuple(rejections))
        rejections.append(RejectedProject(user.package, url, result))
    return SearchResult(advisory.id, advisory.package, None, None, tuple(rejections))


def _read_journal(path: Path) -> list[SearchResult]:
    if not path.exists():
        return []
    return [_read_result(json.loads(line)) for line in path.read_text("utf-8").splitlines()]


def _read_result(data: dict) -> SearchResult:
    return SearchResult(
        advisory=data["advisory"],
        package=data["package"],
        repository=data["repository"],
        found=Found(**data["found"]) if data["found"] else None,
        rejections=tuple(
            RejectedProject(item["package"], item["repository"], Rejection(item["reason"]))
            for item in data["rejections"]
        ),
    )
