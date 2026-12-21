"""Pytest fixtures ensuring unit tests never pollute repo-level `traces/`."""
from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_traces_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_TRACES_DIR", str(tmp_path / "traces"))
