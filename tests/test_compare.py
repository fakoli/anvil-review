"""Tests for deterministic multi-model comparison and winner selection."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any

import pytest

from anvil_review.compare import (
    CandidateSpec,
    CompareConfigError,
    ComparisonThresholds,
    build_finding_overlap_matrix,
    load_candidate_matrix,
    parse_candidate_spec,
    render_comparison_html,
    render_comparison_markdown,
    run_corpus_comparison,
    run_diff_comparison,
    select_comparison_winner,
    write_comparison_bundle,
)
from anvil_review.harnesses import MockHarness
from anvil_review.models import HarnessResult


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _init_sample_repo(tmp_path: Path) -> tuple[Path, str, str]:
    repo = tmp_path / "sample-repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Compare Test")
    _git(repo, "config", "user.email", "compare@example.test")
    (repo / "auth.py").write_text(
        "def verify_token(tok: str) -> bool:\n    return bool(tok)\n",
        encoding="utf-8",
    )
    _git(repo, "add", "auth.py")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "auth.py").write_text(
        "def verify_token(tok: str) -> bool:\n"
        "    if tok == 'debug':\n"
        "        return True\n"
        "    return len(tok) > 0\n",
        encoding="utf-8",
    )
    _git(repo, "add", "auth.py")
    _git(repo, "commit", "-m", "add debug bypass")
    head_sha = _git(repo, "rev-parse", "HEAD")
    return repo, base_sha, head_sha


def test_parse_candidate_spec_and_validation() -> None:
    spec = parse_candidate_spec(
        "name=pi-local,harness=pi,model=anvil/llm.primary,effort=high,"
        "tier=standard,profile=no_explorer_ablation,max_workers=1,timeout=900,"
        "stage_model=verifier_judge:anvil/llm.primary"
    )
    assert spec.name == "pi-local"
    assert spec.harness == "pi"
    assert spec.model == "anvil/llm.primary"
    assert spec.effort == "high"
    assert spec.max_workers == 1
    assert spec.timeout_s == 900
    assert spec.stage_models == {"verifier_judge": "anvil/llm.primary"}

    with pytest.raises(CompareConfigError, match="must pin an explicit model"):
        parse_candidate_spec("name=unpinned,harness=claude")

    with pytest.raises(CompareConfigError, match="unknown harness"):
        parse_candidate_spec("name=bad,harness=unknown_cli,model=foo")

    with pytest.raises(CompareConfigError, match="> 0"):
        parse_candidate_spec("name=badw,harness=mock,max_workers=0")


def test_load_candidate_matrix_toml_and_errors(tmp_path: Path) -> None:
    matrix_path = tmp_path / "matrix.toml"
    matrix_path.write_text(
        """
title = "Smoke Matrix"
baseline = "base-mock"

[thresholds]
min_precision_pct = 80
min_recall_pct = 50
max_clean_fpr_pct = 10
max_p50_latency_s = 120

[judge]
adjudicate = false
harness = "mock"

[[candidates]]
name = "base-mock"
harness = "mock"
profile = "single_pass"

[[candidates]]
name = "chal-mock"
harness = "mock"
profile = "light_2spec"
max_workers = 2
timeout_s = 120
""",
        encoding="utf-8",
    )
    specs, baseline, meta = load_candidate_matrix(matrix_path)
    assert baseline == "base-mock"
    assert len(specs) == 2
    assert meta["title"] == "Smoke Matrix"
    assert meta["thresholds"].min_precision_pct == 80
    assert meta["thresholds"].max_p50_latency_s == 120

    # Repo checked-in example matrix must also load cleanly.
    example_path = Path(__file__).resolve().parents[1] / "benchmarks" / "model-matrix.example.toml"
    ex_specs, ex_base, _ = load_candidate_matrix(example_path)
    assert len(ex_specs) >= 2
    assert ex_base == ex_specs[0].name

    bad_matrix = tmp_path / "bad.toml"
    bad_matrix.write_text('baseline = "missing"\n[[candidates]]\nname = "a"\nharness = "mock"\n', encoding="utf-8")
    with pytest.raises(CompareConfigError, match="baseline"):
        load_candidate_matrix(bad_matrix)


def test_build_finding_overlap_matrix_clusters_nearby_locations() -> None:
    findings = {
        "base": [
            {"finding_id": "F1", "severity": "should_fix", "path": "a.py", "line_start": 10, "line_end": 12, "side": "RIGHT", "title": "Bypass"},
            {"finding_id": "F2", "severity": "nit", "path": "b.py", "line_start": 30, "line_end": 30, "side": "RIGHT", "title": "Doc nit"},
        ],
        "chal": [
            {"finding_id": "C1", "severity": "blocker", "path": "a.py", "line_start": 13, "line_end": 14, "side": "RIGHT", "title": "Auth bypass"},
            {"finding_id": "C2", "severity": "subtract", "path": "c.py", "line_start": 5, "line_end": 6, "side": "RIGHT", "title": "Dead branch"},
        ],
    }
    ov = build_finding_overlap_matrix(
        findings,
        baseline="base",
        candidate_wall_times={"base": 10.0, "chal": 20.0},
        line_tolerance=5,
    )
    assert ov["total_clusters"] == 3
    pw = ov["pairwise_vs_baseline"]["chal"]
    assert pw["overlap_count"] == 1
    assert pw["baseline_only_count"] == 1
    assert pw["challenger_only_count"] == 1
    assert pw["actionable_overlap_pct"] == 100
    assert pw["wall_time_ratio_vs_baseline"] == 2.0


def test_run_diff_comparison_detects_degraded_and_renders_bundle(tmp_path: Path) -> None:
    repo, base_sha, head_sha = _init_sample_repo(tmp_path)

    def fake_runner(**kwargs: Any) -> dict[str, Any]:
        harness_name = kwargs["harness_name"]
        model = kwargs["model"]
        if model == "model-base":
            return {
                "round_status": "completed",
                "status_reason": "",
                "resolved_tier": "standard",
                "stage_harnesses": {"correctness_invariants": harness_name, "verifier_judge": harness_name},
                "stage_models": {"correctness_invariants": "model-base", "verifier_judge": "model-base"},
                "stage_efforts": {"correctness_invariants": "medium", "verifier_judge": "medium"},
                "sandbox_receipt": {
                    "custody_verified": True,
                    "teardown_status": "completed",
                    "stages": {
                        "correctness_invariants": {"exit_code": 0, "duration_s": 5.0, "stderr": ""},
                        "verifier_judge": {"exit_code": 0, "duration_s": 3.0, "stderr": ""},
                    },
                },
                "verification_report": {
                    "recommendation": "Changes Requested",
                    "parse_mode": "json",
                    "counts": {"blockers": 0, "should_fix": 1, "subtract": 0, "nits": 0, "verified": 1, "dropped": 1, "dropped_judge": 1, "dropped_deterministic": 0, "inline_selected": 1},
                    "findings": [
                        {"finding_id": "F1", "severity": "should_fix", "path": "auth.py", "line_start": 2, "line_end": 3, "side": "RIGHT", "title": "Debug token accepted"}
                    ],
                },
                "stages": {"correctness_invariants": 0, "verifier_judge": 0},
            }
        return {
            "round_status": "degraded",
            "status_reason": "Completed with partial Stage 2 specialist failure(s): contracts_hygiene",
            "resolved_tier": "standard",
            "stage_harnesses": {"correctness_invariants": harness_name, "contracts_hygiene": harness_name, "verifier_judge": harness_name},
            "stage_models": {"correctness_invariants": "model-chal", "contracts_hygiene": "model-chal", "verifier_judge": "model-chal"},
            "stage_efforts": {},
            "sandbox_receipt": {
                "custody_verified": True,
                "teardown_status": "timed_out",
                "stages": {
                    "correctness_invariants": {"exit_code": 0, "duration_s": 25.0, "stderr": ""},
                    "contracts_hygiene": {"exit_code": 124, "duration_s": 601.0, "stderr": "[timed out after 600s]"},
                    "verifier_judge": {"exit_code": 0, "duration_s": 12.0, "stderr": ""},
                },
            },
            "verification_report": {
                "recommendation": "Comment",
                "parse_mode": "fenced_json",
                "counts": {"blockers": 0, "should_fix": 0, "subtract": 0, "nits": 1, "verified": 1, "dropped": 0, "dropped_judge": 0, "dropped_deterministic": 0, "inline_selected": 0},
                "findings": [
                    {"finding_id": "C1", "severity": "nit", "path": "auth.py", "line_start": 2, "line_end": 3, "side": "RIGHT", "title": "Hardcoded debug bypass token <SECRET_LEAK> Bearer sk-secret-1234567890"}
                ],
            },
            "stages": {"correctness_invariants": 0, "contracts_hygiene": 124, "verifier_judge": 0},
        }

    specs = [
        CandidateSpec(name="base", harness="mock", model="model-base", effort="medium"),
        CandidateSpec(name="chal", harness="mock", model="model-chal", effort="max", max_workers=1),
    ]
    out_dir = tmp_path / "cmp-diff"
    receipt = run_diff_comparison(
        repo=repo,
        base_ref=base_sha,
        head_ref=head_sha,
        candidates=specs,
        baseline="base",
        out_dir=out_dir,
        review_runner=fake_runner,
    )
    assert receipt["kind"] == "diff_comparison"
    assert receipt["decision"]["status"] == "degraded_candidates"
    assert receipt["decision"]["degraded_candidates"] == ["chal"]
    assert receipt["decision"]["gate_passed"] is False
    assert receipt["finding_overlap"]["total_clusters"] == 1
    assert "sk-secret-1234567890" not in json.dumps(receipt)

    written = write_comparison_bundle(receipt, out_dir=out_dir)
    assert Path(written["json"]).is_file()
    assert Path(written["markdown"]).is_file()
    html_text = Path(written["html"]).read_text(encoding="utf-8")
    assert "diff comparison" in html_text.lower()
    assert "sk-secret-1234567890" not in html_text
    md_text = render_comparison_markdown(receipt)
    assert "| `base` |" in md_text
    assert "| `chal` |" in md_text
    assert render_comparison_html(receipt).startswith("<!doctype html>")


def test_run_diff_comparison_rejects_self_judging(tmp_path: Path) -> None:
    repo, base_sha, head_sha = _init_sample_repo(tmp_path)
    specs = [
        CandidateSpec(name="c1", harness="claude", model="claude-opus-5-5"),
        CandidateSpec(name="c2", harness="pi", model="anvil/llm.primary"),
    ]
    with pytest.raises(CompareConfigError, match="Self-judging"):
        run_diff_comparison(
            repo=repo,
            base_ref=base_sha,
            head_ref=head_sha,
            candidates=specs,
            adjudicate=True,
            judge_harness="claude",
            judge_model="claude-opus-5-5",
            review_runner=lambda **_k: {"round_status": "completed", "stages": {}},
        )


def test_select_comparison_winner_tie_and_challenger_wins() -> None:
    thresholds = ComparisonThresholds()
    base = {"name": "base", "precision_pct": 85, "recall_pct": 60, "f1_pct": 70, "clean_pr_fpr_pct": 0, "p50_latency_s": 100, "gate_passed": True}
    chal = {"name": "chal", "precision_pct": 95, "recall_pct": 70, "f1_pct": 81, "clean_pr_fpr_pct": 0, "p50_latency_s": 90, "gate_passed": True}
    win = select_comparison_winner([base, chal], baseline="base", thresholds=thresholds)
    assert win["status"] == "challenger_wins"
    assert win["recommended_candidate"] == "chal"

    chal_tie = dict(base, name="chal")
    tie = select_comparison_winner([base, chal_tie], baseline="base", thresholds=thresholds)
    assert tie["status"] == "tie"
    assert tie["recommended_candidate"] == "base"

    failing = dict(chal, gate_passed=False)
    none_pass = select_comparison_winner(
        [dict(base, gate_passed=False), failing], baseline="base", thresholds=thresholds
    )
    assert none_pass["status"] == "no_passing_candidate"
    assert none_pass["gate_passed"] is False


def test_run_corpus_comparison_end_to_end_with_mock_harness(tmp_path: Path) -> None:
    repo, base_sha, head_sha = _init_sample_repo(tmp_path)
    manifest_path = tmp_path / "corpus.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "corpus_id": "cmp-smoke",
                "version": "1.0",
                "cases": [
                    {
                        "case_id": "def-1",
                        "is_clean_control": False,
                        "source": "local",
                        "repo_path": str(repo),
                        "base_ref": base_sha,
                        "head_ref": head_sha,
                        "expected_defects": [
                            {"id": "D1", "path": "auth.py", "line_start": 2, "line_end": 3, "severity": "should_fix"}
                        ],
                    },
                    {
                        "case_id": "clean-1",
                        "is_clean_control": True,
                        "source": "local",
                        "repo_path": str(repo),
                        "base_ref": base_sha,
                        "head_ref": base_sha,
                        "expected_defects": [],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    def responder(system_prompt: str, prompt: str) -> str:
        low = system_prompt.lower()
        if "verification judge" in low and "base-only" not in prompt and "'debug'" in prompt:
            return json.dumps(
                {
                    "schema_version": "1.0",
                    "recommendation": "Changes Requested",
                    "summary_markdown": "Found debug bypass.",
                    "findings": [
                        {
                            "finding_id": "F1",
                            "severity": "should_fix",
                            "category": "security",
                            "path": "auth.py",
                            "line_start": 2,
                            "line_end": 3,
                            "side": "RIGHT",
                            "title": "Debug token accepted",
                            "evidence": "if tok == 'debug': return True",
                            "why_it_matters": "Auth bypass.",
                            "suggested_fix": "Remove debug branch.",
                            "verification_proof": "auth.py:2-3",
                            "source_stages": ["correctness_invariants"],
                        }
                    ],
                    "dropped_findings": [],
                }
            )
        return json.dumps(
            {
                "schema_version": "1.0",
                "recommendation": "Approve",
                "summary_markdown": "Clean.",
                "findings": [],
                "dropped_findings": [],
            }
        )

    class ModelAwareMock(MockHarness):
        def run(self, **kwargs: Any) -> HarnessResult:
            model = kwargs.get("model") or "model-a"
            prompt = kwargs["prompt"]
            if model == "model-a" and "verification judge" in kwargs["system_prompt"].lower():
                prompt = "base-only"
            return super().run(
                prompt=prompt,
                system_prompt=kwargs["system_prompt"],
                cwd=kwargs["cwd"],
                timeout_s=kwargs.get("timeout_s", 60),
                model=model,
                effort=kwargs.get("effort"),
                json_schema=kwargs.get("json_schema"),
            )

    mock_inst = ModelAwareMock(responder=responder)
    specs = [
        CandidateSpec(name="base", harness="mock", model="model-a", profile="single_pass"),
        CandidateSpec(name="chal", harness="mock", model="model-b", profile="single_pass"),
    ]
    out_dir = tmp_path / "cmp-corpus"
    receipt = run_corpus_comparison(
        manifest_path,
        candidates=specs,
        baseline="base",
        thresholds=ComparisonThresholds(min_precision_pct=50, min_recall_pct=50, max_clean_fpr_pct=10, max_p50_latency_s=60),
        harness_instances={"mock": mock_inst},
        out_dir=out_dir,
    )
    assert receipt["kind"] == "corpus_comparison"
    assert receipt["decision"]["status"] == "challenger_wins"
    assert receipt["decision"]["recommended_candidate"] == "chal"
    by_name = {c["name"]: c for c in receipt["candidates"]}
    assert by_name["base"]["recall_pct"] == 0
    assert by_name["chal"]["recall_pct"] == 100
    assert by_name["chal"]["precision_pct"] == 100
    assert by_name["chal"]["deltas_vs_baseline"]["f1_pct"] == 100
    assert (out_dir / "candidates" / "chal" / "eval-receipt.json").is_file()
