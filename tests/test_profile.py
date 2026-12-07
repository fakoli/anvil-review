"""Tests for StageTelemetry, pipeline Stage 0/4 timings, and anvil-review profile."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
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
from anvil_review.models import CaseRecord, RoundRecord, StageArtifact
from anvil_review.pipeline import run_review_pipeline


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
            "ttft_s": float("nan"),
            "turn_count": False,
            "input_tokens": "not-an-int",
            "sandbox_setup_s": float("inf"),
        }
    )
    assert bad_tel is not None
    assert bad_tel.prompt_chars == 0
    assert bad_tel.output_chars == 0
    assert bad_tel.ttft_s is None
    assert bad_tel.turn_count is None
    assert bad_tel.input_tokens is None
    assert bad_tel.sandbox_setup_s is None
    assert StageTelemetry.from_dict(None) is None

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
