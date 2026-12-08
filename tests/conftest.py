"""Shared pytest configuration to keep offline test runs hermetic."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _disable_host_user_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent host `~/.config/anvil-review/config.toml` from altering CLI tests."""
    monkeypatch.setenv("ANVIL_REVIEW_NO_USER_CONFIG", "1")
