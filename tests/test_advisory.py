"""Lecture des avis RustSec (textes d'avis inventés, au format de la base)."""

from datetime import date

import pytest

from rust_vex_agent.tools.advisory import AdvisoryError, parse_advisory
from rust_vex_agent.tools.versions import Version

ADVISORY = """```toml
[advisory]
id = "RUSTSEC-2099-0001"
package = "exemple"
date = "2099-01-21"
url = "https://example.org/avis"
categories = ["code-execution"]
aliases = ["CVE-2099-0001"]
license = "CC-BY-4.0"

[affected]
os = ["linux"]

[affected.functions]
"exemple::quote" = ["< 1.2.1"]
"exemple::Type::join" = [">= 1.1.0, < 1.3.0"]

[versions]
patched = [">= 1.3.0"]
unaffected = ["< 1.0.0"]
```

# Des caractères ne sont pas protégés

Le texte de l'avis.

```toml
[advisory]
id = "un exemple dans le texte, à ne pas lire"
```
"""

MINIMAL = """```toml
[advisory]
id = "RUSTSEC-2099-0002"
package = "exemple"
date = "2099-01-21"

[versions]
patched = []
```

# Sans correctif
"""


def test_reads_an_advisory() -> None:
    advisory = parse_advisory(ADVISORY)

    assert advisory.id == "RUSTSEC-2099-0001"
    assert advisory.package == "exemple"
    assert advisory.title == "Des caractères ne sont pas protégés"
    assert "Le texte de l'avis." in advisory.description
    assert advisory.url == "https://example.org/avis"
    assert advisory.license == "CC-BY-4.0"
    assert advisory.aliases == ("CVE-2099-0001",)
    assert advisory.os == ("linux",)
    assert advisory.withdrawn is None


def test_optional_fields_can_be_absent() -> None:
    advisory = parse_advisory(MINIMAL)

    assert advisory.functions == ()
    assert advisory.url is None
    assert advisory.license == "CC0-1.0"  # licence par défaut de la base
    assert advisory.informational is None


def test_reads_the_withdrawn_date() -> None:
    text = MINIMAL.replace('date = "2099-01-21"', 'date = "2099-01-21"\nwithdrawn = "2099-02-01"')

    assert parse_advisory(text).withdrawn == date(2099, 2, 1)


@pytest.mark.parametrize(
    ("version", "affected"),
    [("0.9.0", False), ("1.0.0", True), ("1.2.9", True), ("1.3.0", False)],
)
def test_affected_versions(version: str, affected: bool) -> None:
    assert parse_advisory(ADVISORY).affects(Version.parse(version)) is affected


def test_without_a_fix_every_version_is_affected() -> None:
    assert parse_advisory(MINIMAL).affects(Version.parse("99.0.0"))


def test_vulnerable_functions_depend_on_the_version() -> None:
    advisory = parse_advisory(ADVISORY)

    assert advisory.functions_in(Version.parse("1.0.0")) == ("exemple::quote",)
    assert advisory.functions_in(Version.parse("1.2.0")) == (
        "exemple::quote",
        "exemple::Type::join",
    )
    assert advisory.functions_in(Version.parse("1.2.1")) == ("exemple::Type::join",)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            "```toml",
            "",
        ),
        ('package = "exemple"\n', ""),
        ('package = "exemple"', "package = 3"),
        ("patched = []", 'patched = ["pas une version"]'),
        ("patched = []", 'patched = ">= 1.0.0"'),
        ("[versions]\npatched = []\n", ""),
        ("patched = []", "patched ="),
    ],
)
def test_rejects_an_invalid_advisory(old: str, new: str) -> None:
    assert old in MINIMAL

    with pytest.raises(AdvisoryError):
        parse_advisory(MINIMAL.replace(old, new, 1))
