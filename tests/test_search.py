"""Recherche d'un projet pour chaque avis tiré (règle : `dataset/drawing-rules.md`).

Aucun réseau : les projets sont de petits dépôts git créés pour le test.
"""

import json
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from rust_vex_agent.evaluation import history
from rust_vex_agent.evaluation.crates_io import CrateUser, normalize_repository, read_users
from rust_vex_agent.evaluation.history import Found, Rejection, clone_history, inspect_project
from rust_vex_agent.evaluation.search import find_project, search_projects
from rust_vex_agent.tools.advisory import Advisory, parse_advisory

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


def make_advisory(package: str = "exemple") -> Advisory:
    return parse_advisory(
        f"""```toml
[advisory]
id = "RUSTSEC-2099-0001"
package = "{package}"
date = "2099-01-21"

[versions]
patched = [">= 2.0.0"]
```
"""
    )


ADVISORY = make_advisory()
MANIFEST = '[package]\nname = "projet"\nversion = "0.1.0"\n'
NORMAL = MANIFEST + '[dependencies]\nexemple = "1"\n'


def lock(version: str | None, *, direct: bool = True, source: str = CRATES_IO) -> str:
    uses = "exemple" if version and direct else "autre"
    text = f'[[package]]\nname = "projet"\nversion = "0.1.0"\ndependencies = ["{uses}"]\n'
    text += f'[[package]]\nname = "autre"\nversion = "1.0.0"\nsource = "{CRATES_IO}"\n'
    if version:
        text += f'[[package]]\nname = "exemple"\nversion = "{version}"\nsource = "{source}"\n'
    return text


class Repository:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir()
        self.git("init", "-q", "-b", "main")

    def git(self, *arguments: str) -> str:
        identity = ("-c", "user.name=test", "-c", "user.email=test@example.org")
        command = ["git", *identity, "-c", "commit.gpgsign=false", *arguments]
        result = subprocess.run(
            command, cwd=self.folder, check=True, capture_output=True, text=True
        )
        return result.stdout.strip()

    def commit(self, **files: str | None) -> str:
        """Enregistre des fichiers ; `Cargo__lock` désigne `Cargo.lock`, `src___main__rs` etc."""
        for name, text in files.items():
            path = self.folder / name.replace("___", "/").replace("__", ".")
            path.parent.mkdir(parents=True, exist_ok=True)
            if text is None:
                path.unlink()
            else:
                path.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-qm", "x", "--allow-empty")
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def repository(tmp_path: Path) -> Repository:
    return Repository(tmp_path / "projet")


def test_finds_the_last_commit_with_an_affected_version(repository: Repository) -> None:
    repository.commit(Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("1.0.0"))
    repository.commit(Cargo__lock=lock("1.5.0"))
    # Le code change encore, sans toucher à Cargo.lock : c'est ce commit qu'il faut étudier.
    last = repository.commit(src___main__rs="fn main() {}")
    repository.commit(Cargo__lock=lock("2.0.0"))

    assert inspect_project(repository.folder, ADVISORY) == Found(last, "1.5.0")


def test_a_project_that_dropped_the_crate_is_kept(repository: Repository) -> None:
    last = repository.commit(Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("1.0.0"))
    repository.commit(Cargo__lock=lock(None))

    assert inspect_project(repository.folder, ADVISORY) == Found(last, "1.0.0")


def test_a_project_still_on_an_affected_version_is_rejected(repository: Repository) -> None:
    repository.commit(Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("1.0.0"))

    assert inspect_project(repository.folder, ADVISORY) is Rejection.STILL_AFFECTED


def test_a_modified_copy_does_not_count_as_fixed(repository: Repository) -> None:
    repository.commit(Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("1.0.0"))
    repository.commit(Cargo__lock=lock("2.0.0", source="git+https://example.org/copie#abc"))

    assert inspect_project(repository.folder, ADVISORY) is Rejection.STILL_AFFECTED


def test_a_project_without_lockfile_is_rejected(repository: Repository) -> None:
    repository.commit(Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("1.0.0"))
    repository.commit(Cargo__lock=None)

    assert inspect_project(repository.folder, ADVISORY) is Rejection.NO_LOCKFILE


def test_an_empty_repository_is_rejected(repository: Repository) -> None:
    # Un dépôt créé, puis jamais rempli : cela arrive vraiment.
    assert inspect_project(repository.folder, ADVISORY) is Rejection.NO_LOCKFILE


def test_a_project_never_affected_is_rejected(repository: Repository) -> None:
    repository.commit(Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("2.0.0"))

    assert inspect_project(repository.folder, ADVISORY) is Rejection.NEVER_AFFECTED


def test_an_indirect_dependency_is_rejected(repository: Repository) -> None:
    repository.commit(
        Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("1.0.0", direct=False)
    )
    repository.commit(Cargo__lock=lock("2.0.0"))

    assert inspect_project(repository.folder, ADVISORY) is Rejection.INDIRECT


@pytest.mark.parametrize(
    "dependencies",
    [
        '[dependencies]\nexemple = "1"\n',
        '[dependencies.exemple]\nversion = "1"\n',
        '[target."cfg(unix)".dependencies]\nexemple = "1"\n',
        '[dependencies]\nalias = { package = "exemple", version = "1" }\n',
        "[dependencies]\nalias = { workspace = true }\n"
        '[workspace.dependencies]\nalias = { package = "exemple", version = "1" }\n',
        '[build-dependencies]\nexemple = "1"\n',
    ],
    ids=["simple", "table", "plateforme", "renommée", "workspace", "compilation"],
)
def test_recognizes_a_normal_dependency(repository: Repository, dependencies: str) -> None:
    last = repository.commit(
        Cargo__toml=MANIFEST + dependencies, src___main__rs="", Cargo__lock=lock("1.0.0")
    )
    repository.commit(Cargo__lock=lock("2.0.0"))

    assert inspect_project(repository.folder, ADVISORY) == Found(last, "1.0.0")


def test_a_test_dependency_is_rejected(repository: Repository) -> None:
    repository.commit(
        Cargo__toml=MANIFEST + '[dev-dependencies]\nexemple = "1"\n',
        src___main__rs="",
        Cargo__lock=lock("1.0.0"),
    )
    repository.commit(Cargo__lock=lock("2.0.0"))

    assert inspect_project(repository.folder, ADVISORY) is Rejection.TESTS_ONLY


def test_an_older_commit_can_fit_when_the_last_one_only_tests(repository: Repository) -> None:
    first = repository.commit(Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("1.0.0"))
    repository.commit(
        Cargo__toml=MANIFEST + '[dev-dependencies]\nexemple = "1"\n', Cargo__lock=lock("1.5.0")
    )
    repository.commit(Cargo__lock=lock("2.0.0"))

    assert inspect_project(repository.folder, ADVISORY) == Found(first, "1.0.0")


@pytest.mark.parametrize(
    ("files", "is_program"),
    [
        ({"src___lib__rs": ""}, False),
        ({"examples___demo___src___main__rs": ""}, False),
        ({"src___bin___outil__rs": ""}, True),
        ({"outil___src___main__rs": ""}, True),
        ({"Cargo__toml": NORMAL + '[[bin]]\nname = "outil"\npath = "outil.rs"\n'}, True),
    ],
    ids=["bibliothèque", "exemple", "src/bin", "sous-paquet", "[[bin]]"],
)
def test_the_project_must_provide_a_program(
    repository: Repository, files: dict[str, str], is_program: bool
) -> None:
    repository.commit(**{"Cargo__toml": NORMAL, "Cargo__lock": lock("1.0.0"), **files})
    repository.commit(Cargo__lock=lock("2.0.0"))

    result = inspect_project(repository.folder, ADVISORY)

    assert isinstance(result, Found) if is_program else result is Rejection.NOT_A_PROGRAM


def test_an_unreadable_old_lockfile_is_skipped(repository: Repository) -> None:
    first = repository.commit(Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("1.0.0"))
    repository.commit(Cargo__lock='<<<<<<< conflit\nname = "exemple"\n')
    repository.commit(Cargo__lock=lock("2.0.0"))

    assert inspect_project(repository.folder, ADVISORY) == Found(first, "1.0.0")


def test_a_change_made_on_a_merged_branch_is_seen(repository: Repository) -> None:
    last = repository.commit(Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("1.0.0"))
    repository.git("checkout", "-q", "-b", "correctif")
    repository.commit(Cargo__lock=lock("2.0.0"))
    repository.git("checkout", "-q", "main")
    repository.git("merge", "-q", "--no-ff", "-m", "fusion", "correctif")

    assert inspect_project(repository.folder, ADVISORY) == Found(last, "1.0.0")


def test_inspects_a_clone_without_file_contents(repository: Repository, tmp_path: Path) -> None:
    # Le clone ne contient que l'historique : les fichiers utiles sont demandés ensuite, d'un bloc.
    repository.git("config", "uploadpack.allowFilter", "true")
    repository.git("config", "uploadpack.allowAnySHA1InWant", "true")
    last = repository.commit(Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("1.0.0"))
    repository.commit(Cargo__lock=lock("2.0.0"))

    folder = tmp_path / "copie"
    clone_history(f"file://{repository.folder}", folder, protocols="file")

    assert not (folder / "Cargo.lock").exists()
    assert inspect_project(folder, ADVISORY) == Found(last, "1.0.0")


def test_never_claims_to_have_the_files_already(
    repository: Repository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Régression : git annonçait les commits déjà reçus (`have`), et GitHub en déduisait que nous
    # avions aussi leurs fichiers. Il ne les envoyait pas, et le projet passait pour inaccessible.
    repository.git("config", "uploadpack.allowFilter", "true")
    repository.git("config", "uploadpack.allowAnySHA1InWant", "true")
    repository.commit(Cargo__toml=NORMAL, src___main__rs="", Cargo__lock=lock("1.0.0"))
    repository.commit(Cargo__lock=lock("2.0.0"))
    folder = tmp_path / "copie"
    clone_history(f"file://{repository.folder}", folder, protocols="file")

    trace = tmp_path / "trace"
    monkeypatch.setenv("GIT_TRACE_PACKET", str(trace))
    inspect_project(folder, ADVISORY)

    packets = trace.read_text()
    assert "> want " in packets
    assert "> have " not in packets


def test_a_git_error_after_the_download_is_not_a_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Le dépôt a répondu : l'erreur vient de nous. Écarter le projet fausserait le tirage.
    monkeypatch.setattr(history, "clone_history", lambda url, folder: folder.mkdir())

    with pytest.raises(subprocess.CalledProcessError):
        history.inspect_repository("https://example.org/a/b", ADVISORY)


def test_refuses_a_protocol_other_than_https(repository: Repository, tmp_path: Path) -> None:
    # L'adresse vient de crates.io, où chacun écrit ce qu'il veut.
    repository.commit(Cargo__toml=NORMAL)

    with pytest.raises(subprocess.CalledProcessError):
        clone_history(f"file://{repository.folder}", tmp_path / "copie")


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/a/b", "https://github.com/a/b"),
        ("http://github.com/a/b.git/", "https://github.com/a/b"),
        ("https://www.github.com/a/b/tree/main/c", "https://github.com/a/b"),
        ("https://github.com/a/b#readme", "https://github.com/a/b"),
        ("https://gitlab.com/a/b/c/-/tree/main", "https://gitlab.com/a/b/c"),
        ("https://codeberg.org/a/b", "https://codeberg.org/a/b"),
        ("git@github.com:a/b.git", None),
        ("file:///etc", None),
        ("https://user:secret@example.org/a", None),
        ("https://github.com/a", None),
        ("", None),
        (None, None),
    ],
)
def test_normalizes_a_repository(url: str | None, expected: str | None) -> None:
    assert normalize_repository(url) == expected


def test_reads_the_users_of_a_crate_in_order() -> None:
    def version(number: int, crate: str) -> dict[str, object]:
        return {"id": number, "crate": crate, "repository": f"https://github.com/x/{crate}"}

    page = {
        "dependencies": [
            {"version_id": 2, "kind": "normal"},
            {"version_id": 3, "kind": "dev"},
            {"version_id": 1, "kind": "build"},
        ],
        "versions": [version(1, "a"), version(2, "b"), version(3, "c")],
    }

    assert read_users(json.dumps(page)) == [
        CrateUser("b", "https://github.com/x/b"),
        CrateUser("a", "https://github.com/x/a"),
    ]


Inspect = Callable[[str, Advisory], Found | Rejection]
FOUND = Found("a" * 40, "1.0.0")


def users(*names: str) -> list[CrateUser]:
    return [CrateUser(name, f"https://github.com/x/{name}") for name in names]


def test_keeps_the_first_project_that_fits() -> None:
    answers = {"a": Rejection.INDIRECT, "b": FOUND, "c": FOUND}

    result = find_project(
        ADVISORY, users("a", "b", "c"), lambda url, _: answers[url[-1]], used=set()
    )

    assert result.repository == "https://github.com/x/b"
    assert result.found == FOUND
    assert [(item.package, item.reason) for item in result.rejections] == [
        ("a", Rejection.INDIRECT)
    ]


def test_the_order_wins_over_the_speed() -> None:
    # Plusieurs projets sont examinés en même temps : le plus rapide ne doit pas passer devant.
    second_is_done = threading.Event()

    def inspect(url: str, _: Advisory) -> Found:
        if url.endswith("b"):
            second_is_done.set()
        else:
            assert second_is_done.wait(timeout=5)
        return FOUND

    result = find_project(ADVISORY, users("a", "b"), inspect, used=set())

    assert result.repository == "https://github.com/x/a"
    assert result.rejections == ()


def test_does_not_wait_for_projects_that_no_longer_matter() -> None:
    # Le premier convient : inutile d'attendre la fin du téléchargement d'un énorme voisin.
    second_started, released = threading.Event(), threading.Event()

    def inspect(url: str, _: Advisory) -> Found:
        if url.endswith("b"):
            second_started.set()
            released.wait(timeout=2)
        else:
            assert second_started.wait(timeout=2)
        return FOUND

    started = time.monotonic()
    find_project(ADVISORY, users("a", "b"), inspect, used=set())
    elapsed = time.monotonic() - started
    released.set()

    assert elapsed < 1


def test_stops_after_twenty_projects() -> None:
    names = [f"p{number}" for number in range(25)]

    result = find_project(
        ADVISORY,
        users(*names),
        lambda url, _: FOUND if url.endswith("p20") else Rejection.INDIRECT,
        used=set(),
    )

    assert result.found is None
    assert len(result.rejections) == 20


def test_two_packages_of_one_repository_are_one_project() -> None:
    seen: list[str] = []

    def inspect(url: str, _: Advisory) -> Rejection:
        seen.append(url)
        return Rejection.INDIRECT

    same = [CrateUser(name, "https://github.com/X/Depot") for name in ("a", "b")]
    result = find_project(
        ADVISORY, [*same, CrateUser("c", "https://github.com/x/depot.git")], inspect, used=set()
    )

    assert seen == ["https://github.com/X/Depot"]
    assert len(result.rejections) == 1


def test_a_used_project_or_a_missing_repository_is_not_inspected() -> None:
    def inspect(*_: object) -> Found:
        raise AssertionError("ne doit pas être examiné")

    result = find_project(
        ADVISORY,
        [*users("a"), CrateUser("b", None)],
        inspect,
        used={"https://github.com/X/A"},
    )

    assert [item.reason for item in result.rejections] == [
        Rejection.ALREADY_USED,
        Rejection.NO_REPOSITORY,
    ]


def test_a_project_is_used_only_once_and_the_search_stops_at_the_target(tmp_path: Path) -> None:
    drawn = [make_advisory(name) for name in ("un", "deux", "trois", "quatre")]
    lists = {
        "un": users("a"),
        "deux": users("a"),
        "trois": users("a", "b"),
        "quatre": users("c"),
    }

    results = search_projects(
        drawn, 2, lists.__getitem__, lambda *_: FOUND, used=set(), journal=tmp_path / "j.jsonl"
    )

    assert [(item.package, item.repository) for item in results] == [
        ("un", "https://github.com/x/a"),
        ("deux", None),
        ("trois", "https://github.com/x/b"),
    ]


def test_an_interrupted_search_resumes(tmp_path: Path) -> None:
    drawn = [make_advisory("un"), make_advisory("deux")]
    journal = tmp_path / "j.jsonl"
    asked: list[str] = []

    def list_users(package: str) -> list[CrateUser]:
        asked.append(package)
        return users("a", "b")

    first = search_projects(drawn, 1, list_users, lambda *_: FOUND, used=set(), journal=journal)
    both = search_projects(drawn, 2, list_users, lambda *_: FOUND, used=set(), journal=journal)

    assert asked == ["un", "deux"]
    assert both[:1] == first
    # Le projet retenu avant l'interruption reste pris.
    assert both[1].repository == "https://github.com/x/b"


def test_a_journal_from_another_drawing_is_refused(tmp_path: Path) -> None:
    journal = tmp_path / "j.jsonl"

    def run(package: str) -> None:
        search_projects(
            [make_advisory(package)],
            1,
            lambda _: users("a"),
            lambda *_: FOUND,
            used=set(),
            journal=journal,
        )

    run("un")
    with pytest.raises(ValueError, match="autre tirage"):
        run("deux")
