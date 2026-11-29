"""Keep CLI run output isolated from the checkout during automated tests."""
from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolate_tenet_run_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import src.main as main_module

    project_root = tmp_path / "codex-project"
    (project_root / "traces").mkdir(parents=True)
    monkeypatch.setattr(main_module, "TENET_ROOT", project_root)
