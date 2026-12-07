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
    load_baseline_receipt_row,
    load_candidate_matrix,
    parse_candidate_spec,
    render_comparison_html,
    render_comparison_markdown,
    run_corpus_comparison,
    run_diff_comparison,
    select_comparison_winner,
    write_comparison_bundle,
)
from anvil_review.eval_harness import load_corpus_manifest
from anvil_review.harnesses import HOST_HARNESS_RUN_ONLY_ERROR, MockHarness
from anvil_review.models import HarnessResult
from anvil_review.validate import validate_comparison_receipt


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


def test_load_baseline_receipt_row_and_opus_matrix() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    manifest = load_corpus_manifest(repo_root / "benchmarks" / "corpus.json")
    receipt_path = repo_root / "benchmarks" / "v1-ablation-receipt.json"

    row, detail, status, versions = load_baseline_receipt_row(
        receipt_path,
        manifest=manifest,
        thresholds=ComparisonThresholds(),
        baseline_name="claude-opus-5-5-medium",
        baseline_profile="no_explorer_ablation",
    )
    assert status == "measured"
    assert row["name"] == "claude-opus-5-5-medium"
    assert row["source"] == "baseline_receipt"
    assert row["baseline_receipt_path"] == "v1-ablation-receipt.json"
    assert "/" not in row["baseline_receipt_path"]
    assert row["harness"] == "claude"
    assert row["model"] == "claude-opus-5-5"
    assert row["precision_pct"] == 96
    assert row["recall_pct"] == 61
    assert row["f1_pct"] == 74
    assert row["clean_pr_fpr_pct"] == 0
    assert row["p50_latency_s"] == 130
    assert row["gate_passed"] is True
    assert detail["selected_profile"]["profile"] == "no_explorer_ablation"
    assert "claude" in versions

    # Checked-in Opus baseline matrix must parse with external baseline receipt intact.
    matrix_path = repo_root / "benchmarks" / "opus-baseline-matrix.example.toml"
    specs, base_name, meta = load_candidate_matrix(matrix_path)
    assert base_name == "claude-opus-5-5-medium"
    assert len(specs) == 1
    assert Path(meta["baseline_receipt"]).resolve() == receipt_path.resolve()
    assert meta["baseline_profile"] == "no_explorer_ablation"

    with pytest.raises(CompareConfigError, match="does not contain profile"):
        load_baseline_receipt_row(
            receipt_path,
            manifest=manifest,
            thresholds=ComparisonThresholds(),
            baseline_profile="nonexistent_profile",
        )


def test_run_corpus_comparison_against_baseline_receipt(tmp_path: Path) -> None:
    repo, base_sha, head_sha = _init_sample_repo(tmp_path)
    manifest_path = tmp_path / "corpus.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "corpus_id": "base-receipt-cmp",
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
    manifest = load_corpus_manifest(manifest_path)

    baseline_receipt_path = tmp_path / "frozen-baseline.json"
    baseline_receipt_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "status": "measured",
                "independent_judge": True,
                "corpus": {"digest": manifest.corpus_digest},
                "selected_profile": {
                    "profile": "no_explorer_ablation",
                    "harness": "claude",
                    "model": "claude-opus-5-5",
                    "stage_efforts": {"verifier_judge": "medium"},
                    "precision_pct": 80,
                    "strict_precision_pct": 80,
                    "recall_pct": 60,
                    "f1_pct": 69,
                    "clean_pr_fpr_pct": 0,
                    "p50_latency_s": 130,
                    "p95_latency_s": 180,
                    "tp": 3,
                    "adjudicated_valid_extra": 0,
                    "fp": 1,
                    "raw_fp": 1,
                    "fn": 2,
                    "failed_cases": 0,
                    "adjudication_errors": [],
                    "stage_call_count": 8,
                },
                "cases": [{"case_id": "def-1", "status": "completed"}],
            }
        ),
        encoding="utf-8",
    )

    # Mismatched corpus digest must fail closed.
    bad_digest_path = tmp_path / "bad-digest.json"
    bad_payload = json.loads(baseline_receipt_path.read_text(encoding="utf-8"))
    bad_payload["corpus"]["digest"] = "0" * 64
    bad_digest_path.write_text(json.dumps(bad_payload), encoding="utf-8")
    with pytest.raises(CompareConfigError, match="corpus.digest"):
        load_baseline_receipt_row(
            bad_digest_path,
            manifest=manifest,
            thresholds=ComparisonThresholds(),
        )

    def responder(system_prompt: str, _prompt: str) -> str:
        if "verification judge" in system_prompt.lower():
            return json.dumps(
                {
                    "schema_version": "1.0",
                    "recommendation": "Approve",
                    "summary_markdown": "Clean",
                    "findings": [],
                    "dropped_findings": [],
                }
            )
        return json.dumps(
            {
                "schema_version": "1.0",
                "recommendation": "Approve",
                "summary_markdown": "Clean",
                "findings": [],
                "dropped_findings": [],
            }
        )

    receipt = run_corpus_comparison(
        manifest_path,
        candidates=[CandidateSpec(name="mock-challenger", harness="mock", profile="single_pass")],
        baseline="opus-frozen",
        baseline_receipt=baseline_receipt_path,
        thresholds=ComparisonThresholds(min_precision_pct=75, min_recall_pct=50, max_clean_fpr_pct=10, max_p50_latency_s=360),
        harness_instances={"mock": MockHarness(responder=responder)},
        out_dir=tmp_path / "out",
    )
    assert receipt["baseline"] == "opus-frozen"
    assert receipt["baseline_receipt"]["path"] == "frozen-baseline.json"
    assert receipt["status"] == "mock"
    assert len(receipt["candidates"]) == 2
    assert receipt["decision"]["recommended_candidate"] == "opus-frozen"
    assert receipt["decision"]["status"] == "baseline_retains"
    md = render_comparison_markdown(receipt)
    assert "Baseline Receipt" in md
    assert "frozen-baseline.json" in md
    html_out = render_comparison_html(receipt)
    assert "frozen-baseline.json" in html_out

    comp_json = tmp_path / "comp.json"
    write_comparison_bundle(receipt, json_path=comp_json)
    val = validate_comparison_receipt(comp_json, candidate="opus-frozen")
    assert val["ok"] is True


def test_compare_rejects_host_harness_across_specs_matrices_and_judges(
    tmp_path: Path,
) -> None:
    repo, base_sha, head_sha = _init_sample_repo(tmp_path)
    expected_msg = HOST_HARNESS_RUN_ONLY_ERROR

    for kwargs in (
        {"name": "c1", "harness": "host", "model": "m1"},
        {"name": "c2", "harness": " HOST ", "model": "m1"},
        {"name": "c3", "harness": "mock", "stage_harnesses": {"security": "host"}},
        {"name": "c4", "harness": "mock", "harness_models": {" HOST ": "m1"}},
    ):
        with pytest.raises(CompareConfigError, match=expected_msg):
            CandidateSpec(**kwargs)

    for raw_spec in (
        "name=s1,harness=host,model=m1",
        "name=s2,harness=mock,stage_harness=verifier_judge:Host",
        "name=s3,harness=mock,harness_model=host:m1",
    ):
        with pytest.raises(CompareConfigError, match=expected_msg):
            parse_candidate_spec(raw_spec)

    for idx, toml_body in enumerate(
        (
            'baseline = "a"\n[[candidates]]\nname = "a"\nharness = "host"\nmodel = "m1"\n',
            'baseline = "a"\n[[candidates]]\nname = "a"\nharness = "mock"\nstage_harnesses = { security = "HOST" }\n',
            'baseline = "a"\n[[candidates]]\nname = "a"\nharness = "mock"\nharness_models = { host = "m1" }\n',
            'baseline = "a"\n[judge]\nharness = "host"\n[[candidates]]\nname = "a"\nharness = "mock"\n',
        )
    ):
        mpath = tmp_path / f"host-{idx}.toml"
        mpath.write_text(toml_body, encoding="utf-8")
        with pytest.raises(CompareConfigError, match=expected_msg):
            load_candidate_matrix(mpath)

    cands = [
        CandidateSpec(name="a", harness="mock"),
        CandidateSpec(name="b", harness="mock"),
    ]
    with pytest.raises(CompareConfigError, match=expected_msg):
        run_diff_comparison(
            repo=repo,
            base_ref=base_sha,
            head_ref=head_sha,
            candidates=cands,
            adjudicate=False,
            judge_harness="host",
        )
    with pytest.raises(CompareConfigError, match=expected_msg):
        run_diff_comparison(
            repo=repo,
            base_ref=base_sha,
            head_ref=head_sha,
            candidates=cands,
            adjudicate=True,
            judge_harness=" HOST ",
        )

    manifest_path = tmp_path / "corpus.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "corpus_id": "host-reject",
                "version": "1.0",
                "cases": [
                    {
                        "case_id": "c1",
                        "is_clean_control": True,
                        "expected_defects": [],
                        "fixtures": {"base_files": {"a.py": "x=1\n"}, "head_files": {"a.py": "x=2\n"}},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(CompareConfigError, match=expected_msg):
        run_corpus_comparison(
            manifest_path,
            candidates=cands,
            adjudicate_unmatched=False,
            judge_harness="host",
        )

    class HostNamedJudge(MockHarness):
        name = "host"

    with pytest.raises(CompareConfigError, match=expected_msg):
        run_diff_comparison(
            repo=repo,
            base_ref=base_sha,
            head_ref=head_sha,
            candidates=cands,
            adjudicate=False,
            judge_harness=None,
            judge_harness_instance=HostNamedJudge(),
        )
    with pytest.raises(CompareConfigError, match=expected_msg):
        run_corpus_comparison(
            manifest_path,
            candidates=cands,
            adjudicate_unmatched=False,
            judge_harness=None,
            judge_harness_instance=HostNamedJudge(),
        )


def test_asymmetric_speed_matrix_loads_and_validates_against_v1_baseline() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    matrix_path = repo_root / "benchmarks" / "asymmetric-speed-matrix.example.toml"
    manifest = load_corpus_manifest(repo_root / "benchmarks" / "corpus.json")
    receipt_path = repo_root / "benchmarks" / "v1-ablation-receipt.json"

    raw_text = matrix_path.read_text(encoding="utf-8")
    assert "localhost" not in raw_text.lower()
    assert "/home/" not in raw_text

    specs, baseline_name, meta = load_candidate_matrix(matrix_path)
    assert baseline_name == "claude-opus-5-5-medium"
    assert Path(meta["baseline_receipt"]).resolve() == receipt_path.resolve()
    assert meta["baseline_profile"] == "no_explorer_ablation"
    assert len(specs) >= 4

    by_name = {s.name: s for s in specs}
    assert by_name["claude-sonnet-specs-opus-judge"].stage_models["verifier_judge"] == "claude-opus-5-5"
    assert by_name["claude-sonnet-specs-opus-judge"].max_workers == 4
    assert by_name["claude-opus-low-specs-med-judge"].effort == "low"
    assert by_name["claude-opus-low-specs-med-judge"].stage_efforts["verifier_judge"] == "medium"
    assert by_name["pi-local-fast-specs-opus-judge"].concurrency_preset == "local-serialized"
    assert by_name["pi-local-fast-specs-opus-judge"].max_workers == 1
    assert by_name["pi-local-fast-specs-primary-judge"].concurrency_preset == "local-serialized"
    assert by_name["pi-local-fast-specs-primary-judge"].max_workers == 1
    assert all(not s.warnings for s in specs)

    base_row, _detail, status, _versions = load_baseline_receipt_row(
        meta["baseline_receipt"],
        manifest=manifest,
        thresholds=meta["thresholds"],
        baseline_name=baseline_name,
        baseline_profile=meta["baseline_profile"],
    )
    assert status == "measured"
    assert base_row["name"] == "claude-opus-5-5-medium"
    assert base_row["gate_passed"] is True


def test_local_concurrency_preset_auto_serialization_and_warnings_in_compare(
    tmp_path: Path,
) -> None:
    repo, base_sha, head_sha = _init_sample_repo(tmp_path)

    # 1. Local endpoint without max_workers auto-serializes cleanly to max_workers=1.
    auto_local = parse_candidate_spec(
        "name=pi-auto,harness=pi,model=anvil/llm.primary,effort=high"
    )
    assert auto_local.max_workers == 1
    assert auto_local.warnings == []

    # 2. Explicit concurrency_preset=local-serialized sets max_workers=1; conflicting >1 fails.
    preset_local = parse_candidate_spec(
        "name=pi-preset,harness=pi,model=anvil/llm.fast,concurrency_preset=local-serialized"
    )
    assert preset_local.max_workers == 1
    assert preset_local.concurrency_preset == "local-serialized"

    with pytest.raises(CompareConfigError, match="cannot be combined"):
        parse_candidate_spec(
            "name=bad-combo,harness=pi,model=anvil/llm.primary,concurrency_preset=local-serialized,max_workers=4"
        )

    # 3. Unpinned stage_harness model fails closed at CandidateSpec load time.
    with pytest.raises(CompareConfigError, match="verifier_judge"):
        CandidateSpec(
            name="missing-judge-pin",
            harness="pi",
            model="anvil/llm.fast",
            stage_harnesses={"verifier_judge": "claude"},
        )

    # 4. Explicit max_workers=4 on local endpoint warns in CandidateSpec and diff comparison receipt.
    warn_local = parse_candidate_spec(
        "name=pi-warn,harness=pi,model=anvil/llm.primary,max_workers=4"
    )
    assert warn_local.max_workers == 4
    assert len(warn_local.warnings) == 1
    assert "max_workers=4" in warn_local.warnings[0]

    cloud_base = CandidateSpec(name="cloud-base", harness="claude", model="claude-opus-5-5")
    assert cloud_base.max_workers == 4
    assert cloud_base.warnings == []

    receipt = run_diff_comparison(
        repo=repo,
        base_ref=base_sha,
        head_ref=head_sha,
        candidates=[cloud_base, warn_local],
        baseline="cloud-base",
        review_runner=lambda **_k: {
            "round_status": "completed",
            "stages": {"correctness_invariants": 0, "verifier_judge": 0},
            "verification_report": {
                "recommendation": "Approve",
                "parse_mode": "json",
                "counts": {},
                "findings": [],
            },
        },
    )
    assert len(receipt["warnings"]) == 1
    assert "anvil/llm.primary" in receipt["warnings"][0]
    by_name = {c["name"]: c for c in receipt["candidates"]}
    assert by_name["pi-warn"]["warnings"] == warn_local.warnings
    assert by_name["cloud-base"]["warnings"] == []

    # 5. tier="auto" local-endpoint candidate resolves standard specialists and auto-serializes,
    #    and catches unpinned stage_harnesses overrides; tier="skip" emits no local warning.
    auto_tier_local = parse_candidate_spec(
        "name=pi-auto-tier,harness=pi,model=anvil/llm.primary,tier=auto"
    )
    assert auto_tier_local.max_workers == 1
    assert auto_tier_local.concurrency_preset == "auto"
    assert auto_tier_local.warnings == []

    with pytest.raises(CompareConfigError, match="correctness_invariants"):
        CandidateSpec(
            name="auto-unpinned-spec",
            harness="pi",
            model="anvil/llm.fast",
            tier="auto",
            stage_harnesses={"correctness_invariants": "claude"},
        )

    skip_local = CandidateSpec(
        name="pi-skip",
        harness="pi",
        model="anvil/llm.primary",
        tier="skip",
        max_workers=4,
    )
    assert skip_local.warnings == []

    with pytest.raises(CompareConfigError, match="max_workers"):
        CandidateSpec(name="bad-workers", harness="pi", model="anvil/llm.primary", max_workers=0)
    with pytest.raises(CompareConfigError, match="max_workers"):
        CandidateSpec(name="bool-workers", harness="pi", model="anvil/llm.primary", max_workers=True)  # type: ignore[arg-type]

