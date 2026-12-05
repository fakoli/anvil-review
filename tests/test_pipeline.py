"""Tests for the 3-stage parallel pipeline, incremental rounds, and Case Store."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

from anvil_review.harnesses import MockHarness
from anvil_review.pipeline import parse_judge_summary, run_review_pipeline


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _init_sample_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "sample-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "lib.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    _git(repo, "add", "lib.py")
    _git(repo, "commit", "-m", "initial")
    base_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "lib.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8"
    )
    _git(repo, "add", "lib.py")
    _git(repo, "commit", "-m", "add type annotations")
    return repo, base_sha


def test_parse_judge_summary_structured_and_fallback() -> None:
    structured = (
        "### Recommendation: Changes Requested\n\n"
        "## Blockers\n1. Foo\n\n## Should Fix\n1. Bar\n2. Baz\n\n"
        "ANVIL_REVIEW_SUMMARY: recommendation=Changes Requested "
        "blockers=1 should_fix=2 subtract=3 nits=4 dropped=5\n"
    )
    s1 = parse_judge_summary(structured)
    assert s1.recommendation == "Changes Requested"
    assert (s1.blockers, s1.should_fix, s1.subtract, s1.nits, s1.dropped) == (1, 2, 3, 4, 5)

    fallback = (
        "### Recommendation: Approve\n\n"
        "## Blockers\nNone.\n\n"
        "## Should Fix\nNone.\n\n"
        "## Subtract / Simplify\n- Trim helper\n\n"
        "## Nits\n- Import style\n- Naming\n\n"
        "## Dropped on verification\n1. False positive\n"
    )
    s2 = parse_judge_summary(fallback)
    assert s2.recommendation == "Approve"
    assert (s2.blockers, s2.should_fix, s2.subtract, s2.nits, s2.dropped) == (0, 0, 1, 2, 1)


def test_multi_round_pipeline_and_stage_overrides(tmp_path: Path) -> None:
    repo, base_sha = _init_sample_repo(tmp_path)
    case_dir = tmp_path / "case-out"
    seen_prompts: list[tuple[str, str]] = []

    def responder(sys_prompt: str, user_prompt: str) -> str:
        seen_prompts.append((sys_prompt, user_prompt))
        if "Codebase Explorer" in sys_prompt:
            if "incremental amendment" in user_prompt:
                return "# Amendment\nVerified updated commit."
            return "# Dossier\n1. `lib.py:1` adds type hints."
        if "Verification Judge" in sys_prompt:
            return (
                "### Recommendation: Approve\n\n"
                "## Blockers\nNone.\n\n## Should Fix\nNone.\n\n"
                "## Subtract / Simplify\nNone.\n\n## Nits\n- Looks clean.\n\n"
                "## Dropped on verification\n1. Ignored speculative note.\n\n"
                "ANVIL_REVIEW_SUMMARY: recommendation=Approve blockers=0 "
                "should_fix=0 subtract=0 nits=1 dropped=1\n"
            )
        return "Checked."

    mock_inst = MockHarness(responder=responder)
    r1 = run_review_pipeline(
        repo=repo,
        base_ref=base_sha,
        head_ref="HEAD",
        out_dir=case_dir,
        harness_name="mock",
        stage_harnesses={"subtraction": "mock"},
        title="Type annotate add()",
        harness_instances={"mock": mock_inst},
    )
    assert r1["round_number"] == 1
    assert r1["summary"]["recommendation"] == "Approve"
    assert r1["summary"]["nits"] == 1
    assert r1["summary"]["dropped"] == 1
    assert set(r1["stages"]) == {
        "explorer",
        "value_charter",
        "subtraction",
        "contracts_gates",
        "code_correctness",
        "verifier_judge",
    }

    # Commit another change and run Round 2 into the same case_dir
    (repo / "lib.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8"
    )
    _git(repo, "add", "lib.py")
    _git(repo, "commit", "-m", "noop offset")

    r2 = run_review_pipeline(
        repo=repo,
        base_ref=base_sha,
        head_ref="HEAD",
        out_dir=case_dir,
        harness_name="mock",
        harness_instances={"mock": mock_inst},
    )
    assert r2["round_number"] == 2
    case_json = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    assert len(case_json["rounds"]) == 2
    assert case_json["rounds"][1]["prior_head_sha"] == r1["head_sha"]

    # Round 2 explorer must receive prior dossier and incremental delta
    r2_explorer_prompts = [
        up for sp, up in seen_prompts if "Codebase Explorer" in sp and "incremental amendment" in up
    ]
    assert len(r2_explorer_prompts) == 1
    assert "1. `lib.py:1` adds type hints." in r2_explorer_prompts[0]
    assert "+    return a + b + 0" in r2_explorer_prompts[0]
