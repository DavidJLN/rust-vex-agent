from importlib.metadata import version

import rust_vex_agent


def test_version_matches_the_package_metadata() -> None:
    # La version est écrite à deux endroits (pyproject.toml et le paquet) : ils doivent s'accorder.
    assert rust_vex_agent.__version__ == version("rust-vex-agent")
