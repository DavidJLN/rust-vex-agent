"""Lit et cherche dans le code d'un projet, sans jamais sortir de son dossier.

Le projet analysé n'est pas fiable, et c'est un modèle qui choisira les chemins à lire : un lien
symbolique ou un `../..` pourrait viser une clé privée ou un mot de passe de la machine. Tous les
accès aux fichiers passent donc par `SourceTree`, qui vérifie chaque chemin.

Ce module ne sait que lire : rien n'y écrit, n'exécute de commande, ni n'utilise le réseau.
"""

import os
import re
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

# Au-delà, c'est presque toujours du code généré. Le fichier n'est pas lu, mais il est signalé.
MAX_FILE_SIZE = 2_000_000


class SourceError(ValueError):
    """Une lecture ou une recherche refusée."""


@dataclass(frozen=True)
class SourceLine:
    path: str
    number: int  # à partir de 1
    text: str


@dataclass(frozen=True)
class SearchResult:
    matches: tuple[SourceLine, ...]
    total: int  # le nombre de lignes trouvées, même si `matches` a été coupé
    skipped: tuple[str, ...]  # ce qui n'a pas pu être lu

    @property
    def is_complete(self) -> bool:
        """Faux si quelque chose a pu échapper à la recherche.

        « Rien trouvé » ne vaut comme argument pour `not_affected` que si la recherche est complète.
        """
        return not self.skipped and self.total == len(self.matches)


class SourceTree:
    def __init__(self, root: Path) -> None:
        # Chemin réel, liens suivis : c'est à lui qu'on compare les chemins demandés.
        self._root = root.resolve()
        if not self._root.is_dir():
            raise SourceError(f"{root} n'est pas un dossier")

    def read_text(self, path: str) -> str:
        """Le contenu d'un fichier, désigné par son chemin depuis la racine du projet."""
        return self._read(self._resolve(path), path)

    def read_lines(self, path: str, start: int, end: int) -> tuple[SourceLine, ...]:
        """Les lignes `start` à `end` comprises, ou moins si le fichier s'arrête avant."""
        if start < 1 or end < start:
            raise SourceError(f"lignes {start} à {end} : intervalle impossible")
        lines = _split_lines(self.read_text(path))
        return tuple(
            SourceLine(path, number, text)
            for number, text in enumerate(lines[start - 1 : end], start=start)
        )

    def search(
        self,
        text: str,
        *,
        suffixes: tuple[str, ...] = (".rs",),
        whole_word: bool = True,
        max_matches: int = 200,
    ) -> SearchResult:
        """Les lignes qui contiennent `text`.

        `text` est cherché tel quel, ce n'est pas une expression régulière : certains motifs
        prennent un temps énorme, et le modèle pourrait en proposer un, par erreur ou parce qu'un
        texte piégé le lui demande.

        Avec `whole_word`, `Regex::new` ne trouve ni `MyRegex::new`, ni `Regex::new_unchecked`.
        """
        if not text.strip() or "\n" in text:
            raise SourceError("le texte cherché doit tenir sur une ligne et ne pas être vide")
        pattern = _literal_pattern(text, whole_word=whole_word)

        matches: list[SourceLine] = []
        skipped: list[str] = []
        total = 0
        for path in sorted(self._walk(suffixes, skipped)):
            try:
                content = self.read_text(path)
            except SourceError:
                skipped.append(path)
                continue
            for number, line in enumerate(_split_lines(content), start=1):
                if pattern.search(line):
                    total += 1
                    if len(matches) < max_matches:
                        matches.append(SourceLine(path, number, line))
        return SearchResult(tuple(matches), total, tuple(sorted(skipped)))

    def _resolve(self, path: str) -> Path:
        """Le chemin réel d'un fichier du projet, ou une erreur s'il est ailleurs."""
        parts = PurePosixPath(path)
        if not path or parts.is_absolute() or ".." in parts.parts:
            raise SourceError(f"{path!r} : il faut un chemin depuis la racine du projet, sans `..`")
        try:
            real = (self._root / path).resolve(strict=True)
        except (OSError, ValueError, RuntimeError):
            # `from None` : l'erreur d'origine contient des chemins de la machine.
            raise SourceError(f"{path[:200]!r} : fichier introuvable") from None
        # On vérifie le chemin réel, donc après avoir suivi les liens. `is_relative_to` compare
        # dossier par dossier : `/x/projet-prive` n'est pas dans `/x/projet`.
        if not real.is_relative_to(self._root):
            raise SourceError(f"{path!r} : hors du projet")
        if _is_in_git_folder(real.relative_to(self._root)):
            raise SourceError(f"{path!r} : le dossier .git n'est pas lisible")
        return real

    def _read(self, real: Path, path: str) -> str:
        try:
            # O_NOFOLLOW : échoue si le fichier a été remplacé par un lien depuis la vérification.
            # O_NONBLOCK : un tube nommé ne bloque pas le programme.
            descriptor = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with open(descriptor, "rb") as file:
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode):
                    raise SourceError(f"{path!r} : n'est pas un fichier ordinaire")
                if info.st_size > MAX_FILE_SIZE:
                    raise SourceError(f"{path!r} : fichier trop gros ({info.st_size} octets)")
                content = file.read()
        except OSError:
            raise SourceError(f"{path!r} : lecture impossible") from None
        # Un octet invalide devient `\ufffd` : il ne doit pas cacher le reste du fichier.
        return content.decode("utf-8", errors="replace")

    def _walk(self, suffixes: tuple[str, ...], skipped: list[str]) -> Iterator[str]:
        """Les fichiers du projet qui ont une de ces extensions. Complète `skipped` au passage.

        Seul `.git` est ignoré. Un dossier `target` peut être un vrai module : on ne le devine pas.
        """

        def report(error: OSError) -> None:
            # Par défaut, `os.walk` passe sous silence les dossiers illisibles.
            skipped.append(self._relative(Path(error.filename)))

        # `os.walk` ne suit pas les liens vers des dossiers, donc une boucle est sans danger.
        for folder, subfolders, files in os.walk(self._root, onerror=report):
            subfolders[:] = [name for name in subfolders if name.lower() != ".git"]
            for name in subfolders:
                link = Path(folder, name)
                # La cible d'un lien interne est parcourue sous son vrai nom.
                if link.is_symlink() and not self._is_inside(link):
                    skipped.append(self._relative(link))
            for name in files:
                file = Path(folder, name)
                if file.suffix not in suffixes:
                    continue
                if file.is_symlink() and self._is_inside(file):
                    # Même fichier, déjà cherché sous son vrai nom : ne pas le compter deux fois.
                    if file.resolve().suffix in suffixes:
                        continue
                yield self._relative(file)

    def _is_inside(self, link: Path) -> bool:
        try:
            self._resolve(self._relative(link))
        except SourceError:
            return False
        return True

    def _relative(self, path: Path) -> str:
        return path.relative_to(self._root).as_posix()


def _is_in_git_folder(relative: Path) -> bool:
    # `.lower()` : sur macOS et Windows, `.GIT` désigne le même dossier que `.git`.
    return any(part.lower() == ".git" for part in relative.parts)


def _split_lines(text: str) -> list[str]:
    """Coupe comme un éditeur ou GitHub, pour que les numéros de ligne soient les mêmes.

    `str.splitlines()` coupe aussi sur des caractères rares, comme le saut de page.
    """
    lines = [line.removesuffix("\r") for line in text.split("\n")]
    if lines[-1] == "":
        lines.pop()  # le texte finit par un retour à la ligne : ce n'est pas une ligne de plus
    return lines


def _literal_pattern(text: str, *, whole_word: bool) -> re.Pattern[str]:
    """`re.escape` retire tout sens spécial au texte : la recherche reste rapide."""
    before = r"(?<!\w)" if whole_word and re.match(r"\w", text) else ""
    after = r"(?!\w)" if whole_word and re.search(r"\w\Z", text) else ""
    return re.compile(before + re.escape(text) + after)
