"""Shared pytest fixtures for deterministic cross-environment test isolation."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_ambient_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent ambient host environment variables from leaking into tests."""
    for var in (
        "HONEYPOT_SKILL_ASSETS_DIR",
        "HONEYPOT_SKILL_LOG_LEVEL",
        "GTK_THEME",
    ):
        monkeypatch.delenv(var, raising=False)
