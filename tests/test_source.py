"""Lecture et recherche dans le code d'un projet, sans jamais sortir de son dossier."""

import os
from pathlib import Path

import pytest

from rust_vex_agent.tools import source
from rust_vex_agent.tools.source import SourceError, SourceLine, SourceTree

LIB = """use regex::Regex;

fn build(pattern: &str) {
    Regex::new(pattern);
    MyRegex::new(pattern);
    Regex::new_unchecked(pattern);
}
"""


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """Un projet, avec un fichier secret juste à côté de son dossier."""
    (tmp_path / "secret.rs").write_text("Regex::new(SECRET)\n")
    project = tmp_path / "projet"
    (project / "src").mkdir(parents=True)
    (project / "src" / "lib.rs").write_text(LIB)
    (project / "Cargo.toml").write_text('[dependencies]\nregex = "1"\n')
    return project


@pytest.fixture
def tree(root: Path) -> SourceTree:
    return SourceTree(root)


# --- Lire ---


def test_reads_a_whole_file(tree: SourceTree) -> None:
    assert tree.read_text("src/lib.rs") == LIB


def test_reads_numbered_lines(tree: SourceTree) -> None:
    assert tree.read_lines("src/lib.rs", 3, 4) == (
        SourceLine("src/lib.rs", 3, "fn build(pattern: &str) {"),
        SourceLine("src/lib.rs", 4, "    Regex::new(pattern);"),
    )


def test_reading_past_the_end_stops_at_the_last_line(tree: SourceTree) -> None:
    assert [line.number for line in tree.read_lines("src/lib.rs", 7, 100)] == [7]
    assert tree.read_lines("src/lib.rs", 50, 60) == ()


@pytest.mark.parametrize(("start", "end"), [(0, 3), (-1, 3), (4, 3)])
def test_rejects_an_impossible_range(tree: SourceTree, start: int, end: int) -> None:
    with pytest.raises(SourceError):
        tree.read_lines("src/lib.rs", start, end)


def test_lines_are_numbered_as_in_an_editor(root: Path, tree: SourceTree) -> None:
    # `str.splitlines()` couperait aussi sur ces caractères, et décalerait les numéros de ligne.
    (root / "a.rs").write_bytes("a\x0cb\u2028c\r\nd\n".encode())

    assert [line.text for line in tree.read_lines("a.rs", 1, 9)] == ["a\x0cb\u2028c", "d"]


def test_invalid_utf8_does_not_stop_the_reading(root: Path, tree: SourceTree) -> None:
    (root / "a.rs").write_bytes(b"// \xff\nRegex::new(x)\n")

    assert tree.read_lines("a.rs", 2, 2)[0].text == "Regex::new(x)"


# --- Ne pas sortir du projet ---


@pytest.mark.parametrize(
    "path",
    [
        "../secret.rs",
        "src/../../secret.rs",
        "/etc/passwd",
        "",
        ".",
        "src",
        "absent.rs",
        "src/lib.rs\0.txt",
        "a" * 5000,
    ],
)
def test_refuses_a_forbidden_path(tree: SourceTree, path: str) -> None:
    with pytest.raises(SourceError):
        tree.read_text(path)


def test_refuses_an_absolute_path_even_inside_the_project(root: Path, tree: SourceTree) -> None:
    with pytest.raises(SourceError):
        tree.read_text(str(root / "src" / "lib.rs"))


def test_refuses_links_that_leave_the_project(root: Path, tree: SourceTree) -> None:
    (root / "file.rs").symlink_to(root.parent / "secret.rs")
    (root / "folder").symlink_to(root.parent)

    for path in ("file.rs", "folder/secret.rs"):
        with pytest.raises(SourceError):
            tree.read_text(path)


def test_accepts_a_link_that_stays_in_the_project(root: Path, tree: SourceTree) -> None:
    (root / "link.rs").symlink_to("src/lib.rs")

    assert tree.read_text("link.rs") == LIB


def test_a_similar_folder_name_is_outside(root: Path, tree: SourceTree) -> None:
    # `/x/projet-prive` commence comme `/x/projet`, mais n'est pas dedans.
    neighbour = root.parent / "projet-prive"
    neighbour.mkdir()
    (neighbour / "a.rs").write_text("Regex::new(SECRET)")
    (root / "a.rs").symlink_to(neighbour / "a.rs")

    with pytest.raises(SourceError):
        tree.read_text("a.rs")


@pytest.mark.parametrize("folder", [".git", ".GIT"])
def test_refuses_the_git_folder(root: Path, tree: SourceTree, folder: str) -> None:
    # `.git/config` peut contenir un jeton d'accès.
    (root / folder).mkdir()
    (root / folder / "config").write_text("token")
    (root / "link").symlink_to(f"{folder}/config")

    for path in (f"{folder}/config", "link"):
        with pytest.raises(SourceError):
            tree.read_text(path)


def test_refuses_a_special_file(root: Path, tree: SourceTree) -> None:
    # Lire un tube nommé attendrait sans fin que quelqu'un y écrive.
    os.mkfifo(root / "pipe.rs")

    with pytest.raises(SourceError):
        tree.read_text("pipe.rs")
    assert tree.search("Regex::new").skipped == ("pipe.rs",)


def test_the_error_does_not_reveal_where_a_link_goes(root: Path, tree: SourceTree) -> None:
    (root / "file.rs").symlink_to(root.parent / "secret.rs")

    with pytest.raises(SourceError) as error:
        tree.read_text("file.rs")

    assert "secret" not in str(error.value)


def test_the_root_must_be_a_folder(root: Path) -> None:
    with pytest.raises(SourceError):
        SourceTree(root / "Cargo.toml")


# --- Chercher ---


def test_finds_whole_names_only(tree: SourceTree) -> None:
    # Ni `MyRegex::new`, ni `Regex::new_unchecked`.
    result = tree.search("Regex::new")

    assert result.matches == (SourceLine("src/lib.rs", 4, "    Regex::new(pattern);"),)
    assert result.total == 1
    assert result.is_complete


def test_can_find_parts_of_names(tree: SourceTree) -> None:
    result = tree.search("Regex::new", whole_word=False)

    assert [match.number for match in result.matches] == [4, 5, 6]


def test_the_text_is_not_a_pattern(tree: SourceTree) -> None:
    assert tree.search("Regex..new").matches == ()
    assert [m.number for m in tree.search("(pattern);").matches] == [4, 5, 6]


def test_searches_only_the_requested_files(tree: SourceTree) -> None:
    assert [match.path for match in tree.search("regex").matches] == ["src/lib.rs"]
    assert [m.path for m in tree.search("regex", suffixes=(".toml",)).matches] == ["Cargo.toml"]


def test_results_are_in_a_stable_order(root: Path, tree: SourceTree) -> None:
    for name in ("b.rs", "a.rs", "src/a.rs"):
        (root / name).write_text("x()\nx()\n")

    matches = tree.search("x").matches

    assert [(m.path, m.number) for m in matches] == [
        ("a.rs", 1),
        ("a.rs", 2),
        ("b.rs", 1),
        ("b.rs", 2),
        ("src/a.rs", 1),
        ("src/a.rs", 2),
    ]


def test_too_many_results_are_cut_and_reported(root: Path, tree: SourceTree) -> None:
    (root / "a.rs").write_text("x()\n" * 5)

    result = tree.search("x", max_matches=2)

    assert len(result.matches) == 2
    assert result.total == 5
    assert not result.is_complete


def test_a_file_too_big_is_reported(
    root: Path, tree: SourceTree, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(source, "MAX_FILE_SIZE", 10)

    result = tree.search("Regex::new")

    assert result.skipped == ("src/lib.rs",)
    assert not result.is_complete
    with pytest.raises(SourceError):
        tree.read_text("src/lib.rs")


def test_links_are_searched_once_and_reported_if_they_leave(root: Path, tree: SourceTree) -> None:
    (root / "inside.rs").symlink_to("src/lib.rs")
    (root / "loop").symlink_to(root)
    (root / "outside.rs").symlink_to(root.parent / "secret.rs")
    (root / "outside").symlink_to(root.parent)

    result = tree.search("Regex::new")

    assert [match.path for match in result.matches] == ["src/lib.rs"]
    assert result.skipped == ("outside", "outside.rs")


def test_a_link_can_give_rust_code_another_name(root: Path, tree: SourceTree) -> None:
    # `real.txt` n'est pas cherché sous son vrai nom : il faut le lire par le lien.
    (root / "real.txt").write_text("hidden()\n")
    (root / "link.rs").symlink_to("real.txt")

    assert [match.path for match in tree.search("hidden").matches] == ["link.rs"]


def test_the_git_folder_is_not_searched(root: Path, tree: SourceTree) -> None:
    (root / ".git").mkdir()
    (root / ".git" / "a.rs").write_text("Regex::new(x)\n")

    assert [match.path for match in tree.search("Regex::new").matches] == ["src/lib.rs"]


@pytest.mark.parametrize("text", ["", "  ", "a\nb"])
def test_rejects_an_impossible_search(tree: SourceTree, text: str) -> None:
    with pytest.raises(SourceError):
        tree.search(text)
