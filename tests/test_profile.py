"""Tests for StageTelemetry, pipeline Stage 0/4 timings, and anvil-review profile."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
import os
import stat
from typing import Any

import pytest

from anvil_review import (
    StageTelemetry,
    format_profile_text,
    profile_case_dir,
    profile_eval_receipt,
)
from anvil_review.cli import main
from anvil_review.harnesses import HarnessResult, ReviewHarness
from anvil_review.models import CaseRecord, ReviewSummary, RoundRecord, StageArtifact
from anvil_review.pipeline import run_review_pipeline
from anvil_review.sandbox import SandboxConfig, SandboxError, SandboxExecutor, SandboxReceipt


def _init_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "app.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    (repo / "app.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "update"], cwd=repo, check=True, capture_output=True)
    return repo, base_sha


def test_stage_telemetry_and_legacy_round_backwards_compatibility() -> None:
    tel = StageTelemetry.from_dict(
        {
            "prompt_chars": 1200,
            "output_chars": 340,
            "ttft_s": 1.25,
            "turn_count": 3,
            "tool_call_count": 4,
            "input_tokens": 5000,
            "cached_input_tokens": 4200,
            "output_tokens": 350,
            "sandbox_setup_s": 0.85,
            "sandbox_teardown_s": 0.42,
        }
    )
    assert tel is not None
    assert tel.prompt_chars == 1200
    assert tel.cached_input_tokens == 4200
    assert tel.to_dict()["sandbox_setup_s"] == 0.85

    # Boolean / non-finite values fail safe to None/0
    bad_tel = StageTelemetry.from_dict(
        {
            "prompt_chars": True,
            "output_chars": -5,
            "ttft_s": -1.2,
            "turn_count": -3,
            "tool_call_count": -2,
            "input_tokens": -10,
            "cached_input_tokens": -4,
            "output_tokens": -7,
            "sandbox_setup_s": float("inf"),
            "sandbox_teardown_s": -0.5,
        }
    )
    assert bad_tel is not None
    assert bad_tel.prompt_chars == 0
    assert bad_tel.output_chars == 0
    assert bad_tel.ttft_s is None
    assert bad_tel.turn_count is None
    assert bad_tel.tool_call_count is None
    assert bad_tel.input_tokens is None
    assert bad_tel.cached_input_tokens is None
    assert bad_tel.output_tokens is None
    assert bad_tel.sandbox_setup_s is None
    assert bad_tel.sandbox_teardown_s is None
    assert StageTelemetry.from_dict(None) is None

    nan_art = StageArtifact.from_dict(
        {
            "stage": "explorer",
            "harness": "claude",
            "model": "m",
            "exit_code": 0,
            "duration_s": float("nan"),
            "report_relpath": "rounds/round-01/explorer.md",
        }
    )
    assert nan_art.duration_s == 0.0

    # Huge integer overflow in StageTelemetry / StageArtifact / eval receipt fails safe to None or ValueError (exit 2)
    overflow_tel = StageTelemetry.from_dict({"ttft_s": 10**400, "sandbox_setup_s": 10**400})
    assert overflow_tel is not None
    assert overflow_tel.ttft_s is None
    assert overflow_tel.sandbox_setup_s is None
    overflow_art = StageArtifact.from_dict(
        {
            "stage": "explorer",
            "harness": "claude",
            "model": "m",
            "exit_code": 0,
            "duration_s": 10**400,
            "report_relpath": "rounds/round-01/explorer.md",
        }
    )
    assert overflow_art.duration_s == 0.0
    with pytest.raises(ValueError, match="exit_code"):
        StageArtifact.from_dict(
            {
                "stage": "explorer",
                "harness": "claude",
                "model": "m",
                "exit_code": float("inf"),
                "duration_s": 1.0,
                "report_relpath": "rounds/round-01/explorer.md",
            }
        )

    # Legacy round.json / case.json without telemetry or Stage 0/4 timing fields loads cleanly
    legacy_case = CaseRecord.from_dict(
        {
            "schema_version": "1.0",
            "case_id": "legacy-1",
            "title": "Legacy PR",
            "repo": "/tmp/repo",
            "base_ref": "main",
            "created_at": "2026-01-01T00:00:00+00:00",
            "rounds": [
                {
                    "schema_version": "1.0",
                    "round_number": 1,
                    "created_at": "2026-01-01T00:00:00+00:00",
                    "base_sha": "aaa",
                    "head_sha": "bbb",
                    "prior_head_sha": None,
                    "harness": "claude",
                    "stages": {
                        "verifier_judge": {
                            "stage": "verifier_judge",
                            "harness": "claude",
                            "model": "claude-opus-5-5",
                            "exit_code": 0,
                            "duration_s": 12.0,
                            "report_relpath": "rounds/round-01/verifier_judge.md",
                        }
                    },
                    "summary": {"recommendation": "Approve", "verified": 1, "dropped_judge": 0},
                }
            ],
        }
    )
    rnd = legacy_case.rounds[0]
    assert isinstance(rnd, RoundRecord)
    assert rnd.diff_collect_s is None
    assert rnd.render_s is None
    art = rnd.stages["verifier_judge"]
    assert isinstance(art, StageArtifact)
    assert art.telemetry is None


def test_pipeline_records_telemetry_and_profile_case_dir(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(tmp_path)
    out_dir = tmp_path / "case-telemetry"

    class _TelemetryHarness(ReviewHarness):
        name = "claude"
        binary = "claude"
        confinement_mode = "restricted"

        def build_command(self, **kwargs: Any) -> list[str]:
            del kwargs
            return ["claude", "-p"]

        def run(
            self,
            *,
            prompt: str,
            system_prompt: str,
            cwd: str | Path,
            timeout_s: int = 300,
            model: str | None = None,
            effort: str | None = None,
            json_schema: dict[str, Any] | str | None = None,
            executor: Any = None,
        ) -> HarnessResult:
            del cwd, timeout_s, effort, json_schema, executor
            prompt_chars = len(prompt) + len(system_prompt)
            if "Verification Judge" in system_prompt:
                out = json.dumps(
                    {
                        "schema_version": "1.0",
                        "recommendation": "Approve",
                        "summary_markdown": "Clean.",
                        "findings": [],
                        "dropped_findings": [
                            {
                                "title": "Speculative nit",
                                "path": "app.py",
                                "line_start": 1,
                                "source_stage": "code_correctness",
                                "reason": "No bug",
                            }
                        ],
                    }
                )
                return HarnessResult(
                    harness="claude",
                    model=model,
                    command=["claude"],
                    exit_code=0,
                    stdout=out,
                    stderr="",
                    duration_s=2.5,
                    resolved_model=model,
                    telemetry=StageTelemetry(
                        prompt_chars=prompt_chars,
                        output_chars=len(out),
                        ttft_s=0.45,
                        turn_count=2,
                        tool_call_count=1,
                        input_tokens=1000,
                        cached_input_tokens=800,
                        output_tokens=200,
                    ),
                )
            if "subtraction" in system_prompt.lower():
                dur = 4.5
                tokens = (1000, 600, 150)
                turns, tools = 3, 2
            else:
                dur = 1.5
                tokens = (1000, 700, 100)
                turns, tools = 2, 1
            body = "No issues found."
            return HarnessResult(
                harness="claude",
                model=model,
                command=["claude"],
                exit_code=0,
                stdout=body,
                stderr="",
                duration_s=dur,
                resolved_model=model,
                telemetry=StageTelemetry(
                    prompt_chars=prompt_chars,
                    output_chars=len(body),
                    ttft_s=0.3,
                    turn_count=turns,
                    tool_call_count=tools,
                    input_tokens=tokens[0],
                    cached_input_tokens=tokens[1],
                    output_tokens=tokens[2],
                ),
            )

    res = run_review_pipeline(
        repo=repo,
        base_ref=base_sha,
        out_dir=out_dir,
        harness_name="claude",
        model="claude-test",
        tier="light",
        specialists=("code_correctness", "subtraction"),
        harness_instances={"claude": _TelemetryHarness()},
    )
    assert res["status"] == "completed"
    timings = res["timings"]
    assert isinstance(timings, dict)
    assert timings["diff_collect_s"] is not None
    assert timings["policy_load_s"] is not None
    assert timings["verify_s"] is not None
    assert timings["render_s"] is not None

    # Verify round.json on disk persisted both telemetry and render_s
    on_disk_round = json.loads((out_dir / "rounds" / "round-01" / "round.json").read_text())
    assert on_disk_round["render_s"] == timings["render_s"]
    assert on_disk_round["stages"]["subtraction"]["telemetry"]["cached_input_tokens"] == 600

    prof = profile_case_dir(out_dir)
    assert prof["ok"] is True
    assert prof["round_number"] == 1
    wf = prof["waterfall"]
    assert wf["stage_2_max_s"] == 4.5
    assert wf["stage_2_min_s"] == 1.5
    assert wf["stage_2_straggler"] == "subtraction"
    assert wf["stage_2_barrier_skew_s"] == 3.0
    assert wf["stage_3_s"] == 2.5
    assert wf["sum_stage_durations_s"] == 8.5

    tok = prof["tokens"]
    assert tok["total_input_tokens"] == 3000
    assert tok["total_cached_input_tokens"] == 2100
    assert tok["total_output_tokens"] == 450
    assert tok["cache_hit_rate_pct"] == 70.0
    assert tok["total_turns"] == 7
    assert tok["total_tool_calls"] == 4

    je = prof["judge_efficiency"]
    assert je["verified"] == 0
    assert je["dropped_judge"] == 1
    assert je["judge_drop_ratio"] == 1.0
    assert je["judge_drop_pct"] == 100.0

    # CLI profile --case-dir --json & plain text
    cli_out = tmp_path / "profile-out.json"
    rc = main(
        [
            "profile",
            "--case-dir",
            str(out_dir),
            "--round",
            "1",
            "--out",
            str(cli_out),
            "--json",
        ]
    )
    assert rc == 0
    assert json.loads(cli_out.read_text(encoding="utf-8"))["waterfall"]["stage_2_straggler"] == "subtraction"
    assert "Case Profile:" in format_profile_text(prof)


def test_profile_eval_receipt_and_cli_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    receipt_path = Path(__file__).resolve().parents[1] / "benchmarks" / "v1-ablation-receipt.json"
    report = profile_eval_receipt(receipt_path, profile_name="no_explorer_ablation", top_n=3)
    assert report["ok"] is True
    assert list(report["profiles"]) == ["no_explorer_ablation"]
    prof = report["profiles"]["no_explorer_ablation"]
    assert prof["case_count"] == 21
    assert prof["defect_case_count"] == 15
    assert prof["clean_case_count"] == 6
    assert prof["p50_latency_s"] == 130
    assert prof["p95_latency_s"] == 277
    assert prof["stage_call_count"] == 84
    assert prof["judge_efficiency"]["dropped_judge"] == 161
    assert len(prof["slowest_cases"]) == 3
    assert prof["slowest_cases"][0]["latency_s"] >= prof["slowest_cases"][1]["latency_s"]

    # CLI execution on single-profile eval receipt + case-dir combined
    single_receipt = tmp_path / "single-eval.json"
    single_receipt.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "status": "measured",
                "corpus": {"corpus_id": "test-corpus"},
                "selected_profile": {
                    "profile": "fast_std",
                    "pipeline_tier": "standard",
                    "harness": "claude",
                    "model": "claude-sonnet",
                    "dropped_by_stage": {"dropped_judge": 2, "dropped_deterministic": 1, "suppressed": 0},
                },
                "cases": [
                    {"case_id": "c1", "is_clean_control": False, "status": "completed", "latency_s": 12.0, "stage_calls": 4, "predicted_count": 2, "dropped_by_stage": {"dropped_judge": 1}},
                    {"case_id": "c2", "is_clean_control": True, "status": "completed", "latency_s": 8.0, "stage_calls": 4, "predicted_count": 0, "dropped_by_stage": {"dropped_judge": 1}},
                ],
            }
        ),
        encoding="utf-8",
    )
    rc = main(["profile", "--eval-receipt", str(single_receipt)])
    assert rc == 0
    stdout_text = capsys.readouterr().out
    assert "[fast_std]" in stdout_text
    assert "c1: 12.0s" in stdout_text

    # Error handling: missing inputs / bad top / unknown profile -> exit 2
    assert main(["profile"]) == 2
    capsys.readouterr()
    assert main(["profile", "--eval-receipt", str(receipt_path), "--top", "0"]) == 2
    capsys.readouterr()
    with pytest.raises(ValueError, match="not found"):
        profile_eval_receipt(receipt_path, profile_name="nonexistent")


def test_profile_case_dir_lock_free_readonly_and_sandbox_timings(
    tmp_path: Path,
) -> None:
    repo, base_sha = _init_repo(tmp_path)
    out_dir = tmp_path / "case-ro"

    class _TimedExecutor(SandboxExecutor):
        def __init__(self) -> None:
            self.config = SandboxConfig(backend="local")

        def execute(
            self,
            cmd: list[str],
            *,
            cwd: str | Path,
            stdin_text: str | None = None,
            env: dict[str, str] | None = None,
            timeout_s: int = 300,
            head_sha: str = "HEAD",
            cancel_token: Any = None,
        ) -> SandboxReceipt:
            del cmd, cwd, stdin_text, env, timeout_s, head_sha, cancel_token
            out = json.dumps(
                {
                    "schema_version": "1.0",
                    "recommendation": "Approve",
                    "summary_markdown": "Clean.",
                    "findings": [],
                    "dropped_findings": [],
                }
            )
            return SandboxReceipt(
                backend="local",
                sandbox_name="sb-1",
                exit_code=0,
                stdout=out,
                stderr="",
                duration_s=1.0,
                custody_verified=True,
                teardown_status="deleted",
                sandbox_setup_s=1.25,
                sandbox_teardown_s=0.75,
            )

        def cancel(self) -> None:
            return None

    class _SimpleHarness(ReviewHarness):
        name = "mock"

        def build_command(self, **kwargs: Any) -> list[str]:
            del kwargs
            return ["simple"]

    res = run_review_pipeline(
        repo=repo,
        base_ref=base_sha,
        head_ref="HEAD",
        out_dir=out_dir,
        harness_name="mock",
        model="mock-v1",
        tier="light",
        executor=_TimedExecutor(),
        harness_instances={
            "correctness_invariants": _SimpleHarness(),
            "contracts_simplicity": _SimpleHarness(),
            "verifier_judge": _SimpleHarness(),
        },
        max_workers=1,
    )
    assert res["status"] == "completed"
    lock_file = out_dir / ".case.lock"
    if lock_file.exists():
        lock_file.unlink()

    # Read-only case directory must succeed without creating .case.lock
    os.chmod(out_dir, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP)
    try:
        prof = profile_case_dir(out_dir)
    finally:
        os.chmod(out_dir, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
    assert not lock_file.exists()
    assert prof["tokens"]["total_sandbox_setup_s"] == pytest.approx(3.75)
    assert prof["tokens"]["total_sandbox_teardown_s"] == pytest.approx(2.25)

    # Missing case-dir must not create empty directory
    missing_dir = tmp_path / "never-created"
    with pytest.raises(FileNotFoundError):
        profile_case_dir(missing_dir)
    assert not missing_dir.exists()

    # SandboxError fallback receipt preserves setup/teardown timings end-to-end in run_review_pipeline
    class _FailingJudgeExecutor(SandboxExecutor):
        def __init__(self) -> None:
            self.config = SandboxConfig(backend="local")
            self.calls = 0

        def execute(
            self,
            cmd: list[str],
            *,
            cwd: str | Path,
            stdin_text: str | None = None,
            env: dict[str, str] | None = None,
            timeout_s: int = 300,
            head_sha: str = "HEAD",
            cancel_token: Any = None,
        ) -> SandboxReceipt:
            del cmd, cwd, stdin_text, env, timeout_s, head_sha, cancel_token
            self.calls += 1
            if self.calls == 3:
                raise SandboxError(
                    "upload failed",
                    sandbox_setup_s=0.4,
                    sandbox_teardown_s=0.2,
                )
            return SandboxReceipt(
                backend="local",
                sandbox_name="sb-ok",
                exit_code=0,
                stdout="No issues.",
                stderr="",
                duration_s=0.5,
                custody_verified=True,
                teardown_status="deleted",
            )

        def cancel(self) -> None:
            return None

    err_out = tmp_path / "case-sandbox-err"
    err_res = run_review_pipeline(
        repo=repo,
        base_ref=base_sha,
        head_ref="HEAD",
        out_dir=err_out,
        harness_name="mock",
        model="mock-v1",
        tier="light",
        executor=_FailingJudgeExecutor(),
        harness_instances={
            "correctness_invariants": _SimpleHarness(),
            "contracts_simplicity": _SimpleHarness(),
            "verifier_judge": _SimpleHarness(),
        },
        max_workers=1,
    )
    assert err_res["status"] == "failed"
    vj_receipt = err_res["sandbox_receipt"]["stages"]["verifier_judge"]
    assert vj_receipt["sandbox_setup_s"] == 0.4
    assert vj_receipt["sandbox_teardown_s"] == 0.2

    # Codex JSONL exit-0 without an agent_message fails closed -> degraded round in run_review_pipeline
    class _CodexNoAgentMessageExecutor(SandboxExecutor):
        def __init__(self) -> None:
            self.config = SandboxConfig(backend="local")

        def execute(
            self,
            cmd: list[str],
            *,
            cwd: str | Path,
            stdin_text: str | None = None,
            env: dict[str, str] | None = None,
            timeout_s: int = 300,
            head_sha: str = "HEAD",
            cancel_token: Any = None,
        ) -> SandboxReceipt:
            del cwd, stdin_text, env, timeout_s, head_sha, cancel_token
            if "--json" in cmd:
                out = "\n".join(
                    [
                        json.dumps({"type": "thread.started", "thread_id": "t-degraded"}),
                        json.dumps({"type": "item.completed", "item": {"type": "command_execution", "command": "git status"}}),
                        json.dumps({"type": "turn.completed", "usage": {"input_tokens": 30, "output_tokens": 0}}),
                    ]
                )
            else:
                out = json.dumps(
                    {
                        "schema_version": "1.0",
                        "recommendation": "Approve",
                        "summary_markdown": "Clean.",
                        "findings": [],
                        "dropped_findings": [],
                    }
                )
            return SandboxReceipt(
                backend="local",
                sandbox_name="sb-codex",
                exit_code=0,
                stdout=out,
                stderr="",
                duration_s=0.3,
                custody_verified=True,
                teardown_status="deleted",
            )

        def cancel(self) -> None:
            return None

    from anvil_review.harnesses import CodexHarness

    class _StubCodexHarness(CodexHarness):
        def build_command(self, **kwargs: Any) -> list[str]:
            del kwargs
            return ["codex", "exec", "--json", "-"]

    codex_degraded_out = tmp_path / "case-codex-degraded"
    degraded_res = run_review_pipeline(
        repo=repo,
        base_ref=base_sha,
        head_ref="HEAD",
        out_dir=codex_degraded_out,
        harness_name="mock",
        model="mock-v1",
        stage_harnesses={"correctness_invariants": "codex"},
        harness_models={"codex": "gpt-5.4"},
        tier="light",
        executor=_CodexNoAgentMessageExecutor(),
        harness_instances={
            "codex": _StubCodexHarness(),
            "mock": _SimpleHarness(),
        },
        max_workers=1,
    )
    assert degraded_res["status"] == "degraded"
    assert "correctness_invariants" in str(degraded_res["status_reason"])
    prof_degraded = profile_case_dir(codex_degraded_out)
    ci_row = next(
        row for row in prof_degraded["stages"] if row["stage"] == "correctness_invariants"
    )
    degraded_tel = ci_row["telemetry"]
    assert degraded_tel["input_tokens"] == 30
    assert degraded_tel["tool_call_count"] == 1
    assert degraded_tel["output_chars"] == 0
    assert prof_degraded["waterfall"]["stage_2_failed"] == ["correctness_invariants"]
    assert prof_degraded["waterfall"]["stage_2_straggler"] == "contracts_simplicity"
    assert (
        prof_degraded["waterfall"]["stage_2_min_s"]
        == prof_degraded["waterfall"]["stage_2_durations"]["contracts_simplicity"]
    )
    assert prof_degraded["waterfall"]["stage_2_barrier_skew_s"] == 0.0
    assert "failed=correctness_invariants" in format_profile_text(prof_degraded)


def test_profile_cache_rate_paired_and_eval_reconciliation_edge_cases(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Mixed stages where one lacks input_tokens must not inflate cache_hit_rate_pct > 100%
    case_dir = tmp_path / "case-mixed-tokens"
    case_dir.mkdir()
    case = CaseRecord(
        schema_version="1.0",
        case_id="c-mixed",
        title="Mixed tokens",
        repo="/tmp/example",
        base_ref="main",
        created_at="2026-12-07T00:00:00+00:00",
        rounds=[
            RoundRecord(
                round_number=1,
                created_at="2026-12-07T00:00:00+00:00",
                base_sha="1" * 40,
                head_sha="2" * 40,
                prior_head_sha=None,
                harness="claude",
                merge_base_sha="1" * 40,
                delta_mode="none",
                status="completed",
                tier="light",
                summary=ReviewSummary(
                    recommendation="Comment",
                    verified=1,
                    dropped_judge=1,
                    dropped_deterministic=2,
                    suppressed=3,
                    dropped=3,
                ),
                stages={
                    "correctness_invariants": StageArtifact(
                        stage="correctness_invariants",
                        harness="codex",
                        model="m1",
                        exit_code=0,
                        duration_s=1.0,
                        report_relpath="rounds/round-01/correctness_invariants.md",
                        telemetry=StageTelemetry(
                            output_chars=100,
                            input_tokens=None,
                            cached_input_tokens=5000,
                        ),
                    ),
                    "verifier_judge": StageArtifact(
                        stage="verifier_judge",
                        harness="claude",
                        model="m2",
                        exit_code=0,
                        duration_s=2.0,
                        report_relpath="rounds/round-01/verifier_judge.md",
                        telemetry=StageTelemetry(
                            output_chars=100,
                            input_tokens=1000,
                            cached_input_tokens=800,
                        ),
                    ),
                },
            )
        ],
    )
    (case_dir / "case.json").write_text(json.dumps(case.to_dict()), encoding="utf-8")
    prof_case = profile_case_dir(case_dir)
    assert prof_case["tokens"]["cache_hit_rate_pct"] == 80.0
    assert prof_case["judge_efficiency"]["total_dropped"] == 3
    assert prof_case["judge_efficiency"]["suppressed"] == 3

    # 2. dropped_judge == 0 must NOT overwrite non-zero per-case dropped_deterministic / suppressed
    per_case_receipt = tmp_path / "per-case.json"
    per_case_receipt.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "status": "measured",
                "selected_profile": {
                    "profile": "std",
                    "dropped_by_stage": {"dropped_judge": 0, "dropped_deterministic": 99, "suppressed": 88},
                },
                "cases": [
                    {
                        "case_id": "c1",
                        "is_clean_control": False,
                        "status": "completed",
                        "latency_s": 5.0,
                        "stage_calls": 4,
                        "predicted_count": 2,
                        "dropped_by_stage": {
                            "dropped_judge": 0,
                            "dropped_deterministic": 4,
                            "suppressed": 1,
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    rep_pc = profile_eval_receipt(per_case_receipt)
    je_pc = rep_pc["profiles"]["std"]["judge_efficiency"]
    assert je_pc["dropped_judge"] == 0
    assert je_pc["dropped_deterministic"] == 4
    assert je_pc["suppressed"] == 1
    assert je_pc["total_dropped"] == 4

    # 3. Summary-only receipt (cases: []) uses raw_fp / adjudicated_valid_extra and None for unknown stats
    summary_only = tmp_path / "summary-only.json"
    summary_only.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "status": "measured",
                "selected_profile": {
                    "profile": "summary_prof",
                    "p50_latency_s": 42.6,
                    "p95_latency_s": 89.2,
                    "stage_call_count": 40,
                    "avg_stage_calls_per_case": 4.0,
                    "tp": 8,
                    "adjudicated_valid_extra": 3,
                    "fp": 1,
                    "dropped_by_stage": {"dropped_judge": 6, "dropped_deterministic": 2, "suppressed": 1},
                },
                "cases": [],
            }
        ),
        encoding="utf-8",
    )
    rep_sum = profile_eval_receipt(summary_only)
    ps = rep_sum["profiles"]["summary_prof"]
    assert ps["p50_latency_s"] == 43
    assert ps["p95_latency_s"] == 89
    assert ps["mean_latency_s"] is None
    assert ps["max_latency_s"] is None
    assert ps["defect_p50_latency_s"] is None
    assert ps["clean_p50_latency_s"] is None
    assert ps["total_predicted"] == 12
    assert ps["judge_efficiency"]["total_dropped"] == 8
    assert "clean_p50=n/a" in format_profile_text(rep_sum)

    # 4. Malformed eval-receipt values raise ValueError and map to exit 2 (not TypeError traceback)
    bad_receipt = tmp_path / "bad-receipt.json"
    bad_receipt.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "cases": [{"case_id": "bad", "stage_calls": [1], "latency_s": 1.0}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="stage_calls"):
        profile_eval_receipt(bad_receipt)
    assert main(["profile", "--eval-receipt", str(bad_receipt), "--json"]) == 2
    err_payload = json.loads(capsys.readouterr().err)
    assert err_payload["ok"] is False

    # 5. Timed-out Stage 2 specialist (exit_code=124, duration_s=300.0) stays in stage_2_max_s / critical_path_s
    #    while stage_2_min_s, barrier skew, and straggler summarize completed specialists only.
    degraded_dir = tmp_path / "case-degraded-skew"
    degraded_dir.mkdir()
    degraded_case = CaseRecord(
        schema_version="1.0",
        case_id="c-deg",
        title="Degraded skew",
        repo="/tmp/example",
        base_ref="main",
        created_at="2026-12-07T00:00:00+00:00",
        rounds=[
            RoundRecord(
                round_number=1,
                created_at="2026-12-07T00:00:00+00:00",
                base_sha="1" * 40,
                head_sha="2" * 40,
                prior_head_sha=None,
                harness="claude",
                merge_base_sha="1" * 40,
                delta_mode="none",
                status="degraded",
                tier="standard",
                stages={
                    "correctness_invariants": StageArtifact(
                        stage="correctness_invariants",
                        harness="claude",
                        model="m",
                        exit_code=0,
                        duration_s=2.0,
                        report_relpath="rounds/round-01/correctness_invariants.md",
                    ),
                    "contracts_hygiene": StageArtifact(
                        stage="contracts_hygiene",
                        harness="claude",
                        model="m",
                        exit_code=0,
                        duration_s=5.0,
                        report_relpath="rounds/round-01/contracts_hygiene.md",
                    ),
                    "simplicity_scope": StageArtifact(
                        stage="simplicity_scope",
                        harness="claude",
                        model="m",
                        exit_code=124,
                        duration_s=300.0,
                        report_relpath="rounds/round-01/simplicity_scope.md",
                    ),
                    "verifier_judge": StageArtifact(
                        stage="verifier_judge",
                        harness="claude",
                        model="m",
                        exit_code=0,
                        duration_s=3.0,
                        report_relpath="rounds/round-01/verifier_judge.md",
                    ),
                },
            )
        ],
    )
    (degraded_dir / "case.json").write_text(json.dumps(degraded_case.to_dict()), encoding="utf-8")
    deg_prof = profile_case_dir(degraded_dir)
    assert deg_prof["waterfall"]["stage_2_min_s"] == 2.0
    assert deg_prof["waterfall"]["stage_2_max_s"] == 300.0
    assert deg_prof["waterfall"]["critical_path_s"] == 303.0
    assert deg_prof["waterfall"]["stage_2_barrier_skew_s"] == 3.0
    assert deg_prof["waterfall"]["stage_2_straggler"] == "contracts_hygiene"
    assert deg_prof["waterfall"]["stage_2_failed"] == ["simplicity_scope"]
    assert "failed=simplicity_scope" in format_profile_text(deg_prof)

    # Huge integer latency_s in eval receipt fails closed with ValueError / exit 2 (not OverflowError traceback)
    overflow_receipt = tmp_path / "overflow-receipt.json"
    overflow_receipt.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "cases": [{"case_id": "ov", "latency_s": 10**400}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="overflow"):
        profile_eval_receipt(overflow_receipt)
    assert main(["profile", "--eval-receipt", str(overflow_receipt), "--json"]) == 2
    capsys.readouterr()

    # 6. Empty latency groups return None (not 0/0.0) and skipped cases are excluded from slowest_cases
    no_clean_receipt = tmp_path / "no-clean.json"
    no_clean_receipt.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "status": "measured",
                "selected_profile": {"profile": "std"},
                "cases": [
                    {"case_id": "d1", "is_clean_control": False, "status": "completed", "latency_s": 10.0},
                    {"case_id": "skip1", "is_clean_control": False, "status": "skipped", "latency_s": 99.0},
                ],
            }
        ),
        encoding="utf-8",
    )
    nc_prof = profile_eval_receipt(no_clean_receipt)["profiles"]["std"]
    assert nc_prof["clean_p50_latency_s"] is None
    assert nc_prof["p50_latency_s"] == 10
    assert [row["case_id"] for row in nc_prof["slowest_cases"]] == ["d1"]

    all_skipped_receipt = tmp_path / "all-skipped.json"
    all_skipped_receipt.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "status": "measured",
                "selected_profile": {"profile": "std"},
                "cases": [
                    {"case_id": "s1", "is_clean_control": True, "status": "skipped", "latency_s": 5.0},
                ],
            }
        ),
        encoding="utf-8",
    )
    as_prof = profile_eval_receipt(all_skipped_receipt)["profiles"]["std"]
    assert as_prof["p50_latency_s"] is None
    assert as_prof["p95_latency_s"] is None
    assert as_prof["mean_latency_s"] is None
    assert as_prof["max_latency_s"] is None
    assert "p50=n/a" in format_profile_text(profile_eval_receipt(all_skipped_receipt))


def test_profile_excludes_charter_gate_from_stage_2_specialists_and_tracks_stage_0_5_s(
    tmp_path: Path,
) -> None:
    from anvil_review.eval_harness import _extract_case_latency_s

    case_dir = tmp_path / "charter-profile-case"
    case_dir.mkdir(parents=True, exist_ok=True)
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-07T00:00:00+00:00",
        base_sha="1" * 40,
        head_sha="2" * 40,
        prior_head_sha=None,
        harness="claude",
        merge_base_sha="1" * 40,
        delta_mode="none",
        status="completed",
        tier="deep",
        diff_collect_s=0.5,
        policy_load_s=0.2,
        context_pack_s=0.3,
        verify_s=0.1,
        render_s=0.1,
        stages={
            "charter_gate": StageArtifact(
                stage="charter_gate",
                harness="claude",
                model="claude-test",
                duration_s=1.5,
                exit_code=0,
                report_relpath="rounds/round-01/charter_gate.md",
                telemetry=StageTelemetry(prompt_chars=200, output_chars=80),
            ),
            "explorer": StageArtifact(
                stage="explorer",
                harness="claude",
                model="claude-test",
                duration_s=2.0,
                exit_code=0,
                report_relpath="rounds/round-01/explorer.md",
                telemetry=StageTelemetry(prompt_chars=400, output_chars=200),
            ),
            "correctness_invariants": StageArtifact(
                stage="correctness_invariants",
                harness="claude",
                model="claude-test",
                duration_s=4.0,
                exit_code=0,
                report_relpath="rounds/round-01/correctness_invariants.md",
                telemetry=StageTelemetry(prompt_chars=600, output_chars=250),
            ),
            "contracts_hygiene": StageArtifact(
                stage="contracts_hygiene",
                harness="claude",
                model="claude-test",
                duration_s=3.0,
                exit_code=0,
                report_relpath="rounds/round-01/contracts_hygiene.md",
                telemetry=StageTelemetry(prompt_chars=600, output_chars=220),
            ),
            "evidence_provenance": StageArtifact(
                stage="evidence_provenance",
                harness="claude",
                model="claude-test",
                duration_s=1.2,
                exit_code=0,
                report_relpath="rounds/round-01/evidence_provenance.md",
                telemetry=StageTelemetry(prompt_chars=500, output_chars=150),
            ),
            "verifier_judge": StageArtifact(
                stage="verifier_judge",
                harness="claude",
                model="claude-test",
                duration_s=2.5,
                exit_code=0,
                report_relpath="rounds/round-01/verifier_judge.md",
                telemetry=StageTelemetry(prompt_chars=900, output_chars=300),
            ),
        },
        summary=ReviewSummary(recommendation="Approve"),
    )
    case = CaseRecord(
        schema_version="1.0",
        case_id="case-charter-prof",
        title="Charter profile",
        repo="/tmp/repo",
        base_ref="main",
        created_at="2026-12-07T00:00:00+00:00",
        rounds=[rnd],
    )
    (case_dir / "case.json").write_text(json.dumps(case.to_dict()), encoding="utf-8")
    round_dir = case_dir / "rounds" / "round-01"
    round_dir.mkdir(parents=True, exist_ok=True)
    (round_dir / "round.json").write_text(json.dumps(rnd.to_dict()), encoding="utf-8")

    prof = profile_case_dir(case_dir)
    wf = prof["waterfall"]
    assert wf["stage_0_5_s"] == 1.5
    assert wf["stage_1_s"] == 2.0
    assert wf["stage_2_durations"] == {
        "correctness_invariants": 4.0,
        "contracts_hygiene": 3.0,
    }
    assert wf["stage_2_max_s"] == 4.0
    assert wf["stage_2_min_s"] == 3.0
    assert wf["stage_2_straggler"] == "correctness_invariants"
    assert wf["stage_2_failed"] == []
    assert wf["stage_2_provenance_s"] == 1.2
    # 1.0 (stage 0) + 1.5 (stage 0.5) + 2.0 (stage 1) + 4.0 (stage 2) + 1.2 (prov) + 2.5 (stage 3) + 0.2 (stage 4) = 12.4
    assert wf["critical_path_s"] == 12.4
    prof_text = format_profile_text(prof)
    assert "stage_0_5=1.5s" in prof_text
    assert "stage_2_provenance=1.2s" in prof_text

    # Also verify eval_harness fallback stage critical sum excludes charter_gate and evidence_provenance from specialist barrier
    assert _extract_case_latency_s(
        {"round_number": 1},
        wall_elapsed_s=0.0,
        case_dir=case_dir,
    ) == pytest.approx(11.2)
