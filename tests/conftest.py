"""Global pytest configuration, fixtures, and environment setup for PhishLens."""

import pathlib

import pytest


@pytest.fixture(scope="session")
def project_root() -> pathlib.Path:
    """Return the absolute path to the PhishLens repository root."""
    return pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def fixtures_dir(project_root: pathlib.Path) -> pathlib.Path:
    """Return the path to the synthetic test fixtures directory."""
    return project_root / "tests" / "fixtures" / "synthetic"
