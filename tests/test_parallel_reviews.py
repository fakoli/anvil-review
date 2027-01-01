"""Integration tests for concurrency defaults read from the trusted base."""

import json
from pathlib import Path
import threading

import pytest

from anvil_review.cli import main
from test_cli import _git, _init_sample_repo


@pytest.mark.parametrize(("tier", "specialists"), [("light", 2), ("standard", 3), ("deep", 4)])
def test_repository_defaults_overlap_specialists_before_judging(
    tier: str, specialists: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys,
) -> None:
    from anvil_review.sandbox import LocalExecutor, SandboxReceipt

    repo, _ = _init_sample_repo(tmp_path)
    policy = Path(__file__).resolve().parents[1] / ".anvil-review.toml"
    (repo / policy.name).write_bytes(policy.read_bytes())
    _git(repo, "add", policy.name)
    _git(repo, "commit", "-m", "Use project review defaults")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "app.py").write_text("def greet(): return 'hello'\n")
    _git(repo, "commit", "-am", "Change greeting")

    # A serial executor cannot clear this barrier, regardless of machine speed.
    group = threading.Barrier(specialists, timeout=5)
    completed = []

    def execute(self, cmd, **kwargs):
        prompt = kwargs["stdin_text"]
        stderr = ""
        if "Verification Judge" in prompt:
            assert len(completed) == specialists
            stdout = json.dumps({
                "schema_version": "1.0", "recommendation": "Approve",
                "summary_markdown": "Checked.", "findings": [], "dropped_findings": [],
            })
        else:
            if "Stage 1 (Codebase Explorer)" not in prompt:
                completed.append(group.wait())
            stdout = "Checked."
            stderr = "anvil-review: thinking_budget=61440 max_tokens=65536"
        return SandboxReceipt(backend="local", sandbox_name=None, custody_verified=True,
                              exit_code=0, duration_s=0.01, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(LocalExecutor, "execute", execute)
    assert main(["run", "--repo", str(repo), "--base", base, "--tier", tier,
                 "--out", str(tmp_path / "case"), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "completed" and not result["fallback_activated"]
    assert result["summary"]["recommendation"] == "Approve"
