"""Tests for the empirical evaluation harness and stage-count ablation engine."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any

import pytest

from anvil_review.eval_harness import (
    DEFAULT_ABLATION_PROFILES,
    EVAL_PROFILES,
    CorpusManifest,
    EvalCase,
    EvalConfigError,
    EvalProfile,
    ExpectedDefect,
    compute_latency_percentiles,
    get_eval_profile,
    load_corpus_manifest,
    match_case_findings,
    run_ablation,
    run_evaluation,
    validate_judge_independence,
    write_eval_receipt,
)
from anvil_review.harnesses import MockHarness
from anvil_review.prompts import DEEP_SPECIALISTS, LIGHT_SPECIALISTS, STANDARD_SPECIALISTS


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _init_defect_repo(tmp_path: Path, name: str = "sample-repo") -> tuple[Path, str, str]:
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Eval Test")
    _git(repo, "config", "user.email", "eval@example.invalid")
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
    _git(repo, "commit", "-m", "add token check")
    head_sha = _git(repo, "rev-parse", "HEAD")
    return repo, base_sha, head_sha


def _sample_manifest_dict(repo_path: str | None = None) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "corpus_id": "v1-smoke",
        "version": "1.0",
        "cases": [
            {
                "case_id": "pr-defect-1",
                "is_clean_control": False,
                "source": "local",
                "language": "python",
                "repo_path": repo_path,
                "expected_defects": [
                    {
                        "id": "D1",
                        "path": "auth.py",
                        "line_start": 2,
                        "line_end": 3,
                        "severity": "blocker",
                        "description": "Hardcoded debug bypass returns True.",
                        "keywords": ["debug", "bypass"],
                    }
                ],
            },
            {
                "case_id": "pr-clean-1",
                "is_clean_control": True,
                "source": "swr_bench",
                "language": "python",
                "repo_path": repo_path,
                "expected_defects": [],
            },
        ],
    }


def _finding(
    *,
    finding_id: str = "F1",
    severity: str = "blocker",
    path: str = "auth.py",
    line_start: int = 2,
    line_end: int = 3,
    side: str = "RIGHT",
    title: str = "Hardcoded debug bypass",
    category: str = "security",
) -> dict[str, Any]:
    return {
        "finding_id": finding_id,
        "severity": severity,
        "category": category,
        "path": path,
        "line_start": line_start,
        "line_end": line_end,
        "side": side,
        "title": title,
        "evidence": f"{path}:{line_start}",
        "why_it_matters": "Allows unauthorized access.",
        "suggested_fix": "Remove debug token backdoor.",
        "verification_proof": "Read auth.py lines 2-3.",
        "source_stages": ["correctness_invariants"],
    }


def test_load_corpus_manifest_deterministic_digest_and_roundtrip(tmp_path: Path) -> None:
    p1 = tmp_path / "m1.json"
    p2 = tmp_path / "m2.json"
    data = _sample_manifest_dict()
    p1.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # Reorder top-level and nested dict keys with compact formatting.
    reordered = {
        "cases": [
            {
                "expected_defects": [
                    {
                        "keywords": ["debug", "bypass"],
                        "description": "Hardcoded debug bypass returns True.",
                        "severity": "blocker",
                        "line_end": 3,
                        "line_start": 2,
                        "path": "./auth.py",
                        "id": "D1",
                    }
                ],
                "language": "python",
                "source": "local",
                "is_clean_control": False,
                "case_id": "pr-defect-1",
            },
            {
                "expected_defects": [],
                "is_clean_control": True,
                "case_id": "pr-clean-1",
                "source": "swr_bench",
                "language": "python",
            },
        ],
        "version": "1.0",
        "corpus_id": "v1-smoke",
    }
    p2.write_text(json.dumps(reordered), encoding="utf-8")

    m1 = load_corpus_manifest(p1)
    m2 = load_corpus_manifest(p2)
    assert m1.corpus_digest == m2.corpus_digest
    assert len(m1.corpus_digest) == 64
    assert m1.defect_pr_count == 1
    assert m1.clean_control_count == 1
    assert m1.total_expected_defects == 1

    # Round-trip preserves digest.
    reloaded = CorpusManifest.from_dict(m1.to_dict())
    assert reloaded.corpus_digest == m1.corpus_digest


def test_manifest_validation_rejects_invalid_inputs(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.json"
    with pytest.raises(EvalConfigError):
        load_corpus_manifest(missing)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(EvalConfigError):
        load_corpus_manifest(bad_json)

    # Empty corpus
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"corpus_id": "c", "cases": []}), encoding="utf-8")
    with pytest.raises(EvalConfigError, match="non-empty"):
        load_corpus_manifest(empty)

    # Duplicate case_id
    dup = _sample_manifest_dict()
    dup["cases"].append(dict(dup["cases"][1]))
    dup_path = tmp_path / "dup.json"
    dup_path.write_text(json.dumps(dup), encoding="utf-8")
    with pytest.raises(EvalConfigError, match="Duplicate case_id"):
        load_corpus_manifest(dup_path)

    # Clean control with defects
    bad_clean = _sample_manifest_dict()
    bad_clean["cases"][1]["expected_defects"] = [
        {"id": "X1", "path": "a.py", "line_start": 1, "line_end": 1, "severity": "nit"}
    ]
    bad_clean_path = tmp_path / "bad_clean.json"
    bad_clean_path.write_text(json.dumps(bad_clean), encoding="utf-8")
    with pytest.raises(EvalConfigError, match="Clean control"):
        load_corpus_manifest(bad_clean_path)

    # Defect case without defects
    no_defects = _sample_manifest_dict()
    no_defects["cases"][0]["expected_defects"] = []
    no_defects_path = tmp_path / "no_defects.json"
    no_defects_path.write_text(json.dumps(no_defects), encoding="utf-8")
    with pytest.raises(EvalConfigError, match="at least one expected defect"):
        load_corpus_manifest(no_defects_path)

    # Malformed defect specs (line range, severity, path traversal)
    with pytest.raises(EvalConfigError, match="line range"):
        ExpectedDefect(id="D1", path="a.py", line_start=10, line_end=5)
    with pytest.raises(EvalConfigError, match="invalid severity"):
        ExpectedDefect(id="D1", path="a.py", line_start=1, line_end=2, severity="critical")
    with pytest.raises(EvalConfigError, match="safe relative path"):
        ExpectedDefect(id="D1", path="../secret.py", line_start=1, line_end=2)

    # Digest mismatch rejected
    tampered = _sample_manifest_dict()
    tampered["corpus_digest"] = "0" * 64
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(EvalConfigError, match="corpus_digest mismatch"):
        load_corpus_manifest(tampered_path)


def test_validate_judge_independence_rejects_self_and_accepts_independent() -> None:
    # Self-judging: default harness matches judge_harness even when models omitted.
    with pytest.raises(EvalConfigError, match="Self-judging"):
        validate_judge_independence(
            review_harness="claude",
            judge_harness="claude",
            independent_judge=True,
        )

    # Self-judging: judge_model specified while review_model omitted.
    with pytest.raises(EvalConfigError, match="Self-judging"):
        validate_judge_independence(
            review_harness="claude",
            review_model=None,
            judge_harness="claude",
            judge_model="claude-sonnet",
            independent_judge=True,
        )

    # Self-judging via stage_harnesses (e.g., Stage 3 verifier_judge).
    with pytest.raises(EvalConfigError, match="stage:verifier_judge"):
        validate_judge_independence(
            review_harness="codex",
            stage_harnesses={"verifier_judge": "claude"},
            judge_harness="claude",
            independent_judge=True,
        )

    # Self-judging via identical explicit model across different harnesses.
    with pytest.raises(EvalConfigError, match="judge_model"):
        validate_judge_independence(
            review_harness="pi",
            review_model="qwen-3",
            judge_harness="codex",
            judge_model="qwen-3",
            independent_judge=True,
        )

    # LLM judge required when uses_llm_judge=True.
    with pytest.raises(EvalConfigError, match="judge_harness"):
        validate_judge_independence(
            review_harness="claude",
            judge_harness=None,
            independent_judge=True,
            uses_llm_judge=True,
        )

    # Accepted: distinct judge harness and model.
    validate_judge_independence(
        review_harness="claude",
        review_model="claude-sonnet",
        stage_harnesses={"verifier_judge": "pi"},
        judge_harness="codex",
        judge_model="gpt-5",
        independent_judge=True,
    )

    # Accepted: deterministic / executable ground truth without LLM judge.
    validate_judge_independence(
        review_harness="claude",
        judge_harness=None,
        independent_judge=True,
    )

    # Accepted: self-judging explicitly allowed only when independent_judge=False.
    validate_judge_independence(
        review_harness="claude",
        judge_harness="claude",
        independent_judge=False,
    )


def test_run_evaluation_and_ablation_enforce_independence_guard() -> None:
    manifest = CorpusManifest.from_dict(_sample_manifest_dict())

    with pytest.raises(EvalConfigError, match="Self-judging"):
        run_evaluation(
            manifest,
            profile="standard_3spec",
            review_harness="claude",
            judge_harness="claude",
            independent_judge=True,
            review_runner=lambda case, prof: {"status": "completed"},
        )

    with pytest.raises(EvalConfigError, match="Self-judging"):
        run_ablation(
            manifest,
            profiles=("single_pass", "standard_3spec"),
            review_harness="codex",
            stage_harnesses={"verifier_judge": "pi"},
            judge_harness="pi",
            independent_judge=True,
            review_runner=lambda case, prof: {"status": "completed"},
        )


def test_bipartite_matching_prevents_double_counting() -> None:
    # One finding cannot claim two expected defects.
    defects = [
        ExpectedDefect(id="D1", path="a.py", line_start=10, line_end=12, severity="blocker"),
        ExpectedDefect(id="D2", path="a.py", line_start=11, line_end=13, severity="blocker"),
    ]
    one_pred = [_finding(path="a.py", line_start=11, line_end=11)]
    res1 = match_case_findings(one_pred, defects, line_tolerance=2)
    assert res1.tp == 1
    assert res1.fp == 0
    assert res1.fn == 1

    # Two findings on the same single defect count 1 TP + 1 FP.
    two_preds = [
        _finding(finding_id="F1", path="a.py", line_start=10, line_end=12),
        _finding(finding_id="F2", path="a.py", line_start=11, line_end=12),
    ]
    res2 = match_case_findings(two_preds, [defects[0]], line_tolerance=2)
    assert res2.tp == 1
    assert res2.fp == 1
    assert res2.fn == 0

    # Keyword tie-breaking pairs each finding to the right nearby defect.
    nearby_defects = [
        ExpectedDefect(
            id="D_NULL",
            path="a.py",
            line_start=10,
            line_end=10,
            severity="blocker",
            keywords=["null", "none"],
        ),
        ExpectedDefect(
            id="D_SQL",
            path="a.py",
            line_start=11,
            line_end=11,
            severity="blocker",
            keywords=["sql", "injection"],
        ),
    ]
    preds = [
        _finding(finding_id="F_SQL", path="a.py", line_start=10, line_end=11, title="SQL injection"),
        _finding(finding_id="F_NULL", path="a.py", line_start=10, line_end=11, title="None deref"),
    ]
    res3 = match_case_findings(preds, nearby_defects, line_tolerance=2)
    assert res3.tp == 2
    assert dict(res3.matched_pairs) == {0: "D_SQL", 1: "D_NULL"}


def test_offline_mock_corpus_exact_integer_metrics_and_receipt(tmp_path: Path) -> None:
    # Build a 6-case corpus: 3 defect PRs (4 defects total) + 3 clean control PRs.
    cases = [
        EvalCase(
            case_id="defect-1",
            is_clean_control=False,
            expected_defects=[
                ExpectedDefect(id="D1", path="a.py", line_start=10, line_end=12, severity="blocker"),
                ExpectedDefect(id="D2", path="a.py", line_start=40, line_end=42, severity="should_fix"),
            ],
        ),
        EvalCase(
            case_id="defect-2",
            is_clean_control=False,
            expected_defects=[
                ExpectedDefect(id="D3", path="b.py", line_start=5, line_end=6, severity="blocker"),
            ],
        ),
        EvalCase(
            case_id="defect-3",
            is_clean_control=False,
            expected_defects=[
                ExpectedDefect(id="D4", path="c.py", line_start=20, line_end=22, severity="should_fix"),
            ],
        ),
        EvalCase(case_id="clean-1", is_clean_control=True),
        EvalCase(case_id="clean-2", is_clean_control=True),
        EvalCase(case_id="clean-3", is_clean_control=True),
    ]
    manifest = CorpusManifest(corpus_id="offline-exact", version="1.0", cases=cases)

    # Outcomes:
    # - defect-1: D1 matched (TP=1), D2 missed (FN=1), 1 spurious FP -> TP=1, FP=1, FN=1
    # - defect-2: D3 matched (TP=1), nit ignored -> TP=1, FP=0, FN=0
    # - defect-3: D4 matched (TP=1) -> TP=1, FP=0, FN=0
    # - clean-1: 0 findings -> clean OK
    # - clean-2: only a 'nit' finding -> must NOT count as clean-PR FP!
    # - clean-3: 2 'should_fix' findings -> 1 clean-PR FP, 2 FP findings
    # Totals: TP=3, FP=3 (1 on defect-1 + 2 on clean-3), FN=1
    # precision_pct = round(100 * 3 / 6) = 50
    # recall_pct = round(100 * 3 / 4) = 75
    # f1_pct = round(200 * 3 / (6 + 3 + 1)) = 60
    # clean_pr_fpr_pct = round(100 * 1 / 3) = 33
    # Latencies: [10, 20, 30, 40, 50, 100] -> p50 = 30 (ceil(0.5*6)-1=2), p95 = 100 (ceil(0.95*6)-1=5)
    responses: dict[str, dict[str, Any]] = {
        "defect-1": {
            "status": "completed",
            "duration_s": 10.0,
            "verification_report": {
                "verified_findings": [
                    _finding(finding_id="P1", path="a.py", line_start=10, line_end=11, severity="blocker"),
                    _finding(finding_id="P2", path="a.py", line_start=99, line_end=100, severity="should_fix"),
                ],
                "dropped_judge": [{"title": "noise"}],
                "dropped_deterministic": [
                    {"reason": "missing_path_at_head"},
                    {"reason": "line_out_of_bounds"},
                ],
                "suppressed_findings": [{"title": "sup"}],
            },
        },
        "defect-2": {
            "status": "completed",
            "duration_s": 20.0,
            "verification_report": {
                "verified_findings": [
                    _finding(finding_id="P3", path="b.py", line_start=5, line_end=6, severity="blocker"),
                    _finding(finding_id="P4", path="b.py", line_start=1, line_end=1, severity="nit"),
                ],
                "dropped_judge": [],
                "dropped_deterministic": [{"reason": "missing_path_at_head"}],
                "suppressed_findings": [],
            },
        },
        "defect-3": {
            "status": "completed",
            "duration_s": 30.0,
            "verification_report": {
                "verified_findings": [
                    _finding(finding_id="P5", path="c.py", line_start=21, line_end=21, severity="should_fix"),
                ],
                "dropped_judge": [],
                "dropped_deterministic": [],
                "suppressed_findings": [],
            },
        },
        "clean-1": {"status": "completed", "duration_s": 40.0, "verification_report": {"verified_findings": []}},
        "clean-2": {
            "status": "completed",
            "duration_s": 50.0,
            "verification_report": {
                "verified_findings": [
                    _finding(finding_id="P6", path="clean.py", line_start=1, line_end=1, severity="nit"),
                ]
            },
        },
        "clean-3": {
            "status": "completed",
            "duration_s": 100.0,
            "verification_report": {
                "verified_findings": [
                    _finding(finding_id="P7", path="clean.py", line_start=2, line_end=2, severity="should_fix"),
                    _finding(finding_id="P8", path="clean.py", line_start=8, line_end=9, severity="blocker"),
                ]
            },
        },
    }

    receipt = run_evaluation(
        manifest,
        profile="standard_3spec",
        review_harness="claude",
        judge_harness="codex",
        independent_judge=True,
        line_tolerance=1,
        review_runner=lambda case, prof: responses[case.case_id],
    )

    # JSON round-trip check.
    encoded = json.dumps(receipt)
    decoded = json.loads(encoded)
    assert decoded["schema_version"] == "1.0"
    assert decoded["status"] == "mock"
    assert decoded["corpus"]["digest"] == manifest.corpus_digest
    assert decoded["corpus"]["defect_pr_count"] == 3
    assert decoded["corpus"]["clean_control_count"] == 3

    sp = decoded["selected_profile"]
    assert sp["profile"] == "standard_3spec"
    assert sp["tp"] == 3
    assert sp["fp"] == 3
    assert sp["fn"] == 1
    assert sp["precision_pct"] == 50
    assert sp["recall_pct"] == 75
    assert sp["f1_pct"] == 60
    assert sp["clean_pr_fpr_pct"] == 33
    assert sp["clean_control_false_positive_prs"] == 1
    assert sp["clean_control_false_positive_findings"] == 2
    assert sp["p50_latency_s"] == 30
    assert sp["p95_latency_s"] == 100
    assert sp["stage_call_count"] == 30  # 6 cases * 5 calls
    assert sp["dropped_by_stage"] == {
        "dropped_judge": 1,
        "dropped_deterministic": 3,
        "dropped_deterministic_by_reason": {
            "line_out_of_bounds": 1,
            "missing_path_at_head": 2,
        },
        "suppressed": 1,
        "total_dropped": 4,
    }

    receipt_file = write_eval_receipt(tmp_path / "out" / "receipt.json", decoded)
    assert json.loads(receipt_file.read_text(encoding="utf-8"))["selected_profile"]["f1_pct"] == 60


def test_real_pipeline_integration_across_all_named_profiles(tmp_path: Path) -> None:
    repo, base_sha, head_sha = _init_defect_repo(tmp_path)
    cases = [
        EvalCase(
            case_id="real-defect",
            is_clean_control=False,
            repo_path=str(repo),
            base_ref=base_sha,
            head_ref=head_sha,
            expected_defects=[
                ExpectedDefect(
                    id="D1",
                    path="auth.py",
                    line_start=2,
                    line_end=3,
                    severity="blocker",
                    keywords=["debug"],
                )
            ],
        ),
        EvalCase(
            case_id="fixture-clean",
            is_clean_control=True,
            fixtures={
                "base_files": {"util.py": "def ok():\n    return 1\n"},
                "head_files": {"util.py": "def ok() -> int:\n    return 1\n"},
            },
        ),
    ]
    manifest = CorpusManifest(corpus_id="pipeline-int", version="1.0", cases=cases)

    calls_by_profile: dict[str, list[str]] = {}

    def _factory(case: EvalCase, profile: EvalProfile) -> MockHarness:
        calls_by_profile.setdefault(profile.name, [])

        def _respond(sys_prompt: str, user_prompt: str) -> str:
            _ = user_prompt
            lower = sys_prompt.lower()
            if "stage 1 (codebase explorer)" in lower:
                calls_by_profile[profile.name].append("explorer")
                return "1. Inspected changed file."
            if "stage 3 (skeptical verification judge)" in lower:
                calls_by_profile[profile.name].append("verifier_judge")
                findings: list[dict[str, Any]] = []
                if not case.is_clean_control:
                    findings.append(
                        _finding(
                            finding_id="F_REAL",
                            path="auth.py",
                            line_start=2,
                            line_end=3,
                            severity="blocker",
                        )
                    )
                    # Add an out-of-bounds finding that Stage 4 verify.py must drop!
                    findings.append(
                        _finding(
                            finding_id="F_OOB",
                            path="auth.py",
                            line_start=999,
                            line_end=999,
                            severity="blocker",
                        )
                    )
                return json.dumps(
                    {
                        "schema_version": "1.0",
                        "recommendation": "Changes Requested" if findings else "Approve",
                        "summary_markdown": "Verified.",
                        "findings": findings,
                        "dropped_findings": [],
                    }
                )
            calls_by_profile[profile.name].append("specialist")
            return "### Findings\nChecked lens."

        return MockHarness(responder=_respond)

    ablation = run_ablation(
        manifest,
        profiles=DEFAULT_ABLATION_PROFILES,
        review_harness="mock",
        judge_harness="codex",
        independent_judge=True,
        harness_factory=_factory,
        out_dir=tmp_path / "eval-out",
    )

    assert ablation["status"] == "mock"
    assert set(ablation["profiles"]) == set(DEFAULT_ABLATION_PROFILES)

    # Verify exact stage topology invoked per profile across 2 cases:
    assert calls_by_profile["single_pass"] == ["verifier_judge", "verifier_judge"]
    assert calls_by_profile["light_2spec"].count("explorer") == 0
    assert calls_by_profile["light_2spec"].count("specialist") == 2 * len(LIGHT_SPECIALISTS)
    assert calls_by_profile["no_explorer_ablation"].count("explorer") == 0
    assert calls_by_profile["no_explorer_ablation"].count("specialist") == 2 * len(STANDARD_SPECIALISTS)
    assert calls_by_profile["standard_3spec"].count("explorer") == 2
    assert calls_by_profile["standard_3spec"].count("specialist") == 2 * len(STANDARD_SPECIALISTS)
    assert calls_by_profile["deep_4spec"].count("explorer") == 2
    assert calls_by_profile["deep_4spec"].count("specialist") == 2 * len(DEEP_SPECIALISTS)

    # Stage 4 deterministic gate dropped F_OOB on every profile.
    std_summary = ablation["profiles"]["standard_3spec"]["selected_profile"]
    assert std_summary["precision_pct"] == 100
    assert std_summary["recall_pct"] == 100
    assert std_summary["clean_pr_fpr_pct"] == 0
    assert std_summary["dropped_by_stage"]["dropped_deterministic"] == 1
    assert any(
        "line_out_of_bounds" in reason
        for reason in std_summary["dropped_by_stage"]["dropped_deterministic_by_reason"]
    )


def test_ablation_comparison_markdown_and_t019_receipt_contract(tmp_path: Path) -> None:
    # Build a >=15 defect + >=5 clean control corpus matching T019 assertion minimums.
    cases: list[EvalCase] = []
    for idx in range(15):
        cases.append(
            EvalCase(
                case_id=f"defect-{idx + 1}",
                is_clean_control=False,
                expected_defects=[
                    ExpectedDefect(
                        id=f"D{idx + 1}",
                        path="pkg/mod.py",
                        line_start=10,
                        line_end=12,
                        severity="blocker",
                    )
                ],
            )
        )
    for idx in range(5):
        cases.append(EvalCase(case_id=f"clean-{idx + 1}", is_clean_control=True))

    manifest = CorpusManifest(corpus_id="t019-contract", version="1.0", cases=cases)

    # Simulate realistic ablation progression:
    # - single_pass: low recall (40%) -> fails target
    # - light_2spec: high FPR (20% = 1/5 clean PRs) -> fails target
    # - no_explorer_ablation: precision 68% -> fails target
    # - standard_3spec: precision 100%, recall 80%, FPR 0%, p50 45s -> meets all targets!
    # - deep_4spec: precision 100%, recall 93%, FPR 0%, p50 120s -> meets targets, more complex
    def _runner(case: EvalCase, profile: EvalProfile) -> dict[str, Any]:
        idx = int(case.case_id.split("-")[1])
        findings: list[dict[str, Any]] = []
        latency_map = {
            "single_pass": 15.0,
            "light_2spec": 30.0,
            "no_explorer_ablation": 40.0,
            "standard_3spec": 45.0,
            "deep_4spec": 120.0,
        }
        if case.is_clean_control:
            if profile.name == "light_2spec" and idx == 1:
                findings.append(_finding(path="pkg/mod.py", line_start=1, line_end=1))
        else:
            if profile.name == "single_pass" and idx <= 6:
                findings.append(_finding(path="pkg/mod.py", line_start=10, line_end=12))
            elif profile.name == "light_2spec" and idx <= 12:
                findings.append(_finding(path="pkg/mod.py", line_start=10, line_end=12))
            elif profile.name == "no_explorer_ablation" and idx <= 13:
                findings.append(_finding(path="pkg/mod.py", line_start=10, line_end=12))
                if idx <= 6:
                    findings.append(_finding(finding_id="FP", path="pkg/mod.py", line_start=80, line_end=80))
            elif profile.name == "standard_3spec" and idx <= 12:
                findings.append(_finding(path="pkg/mod.py", line_start=10, line_end=12))
            elif profile.name == "deep_4spec" and idx <= 14:
                findings.append(_finding(path="pkg/mod.py", line_start=10, line_end=12))

        return {
            "status": "completed",
            "duration_s": latency_map[profile.name],
            "verification_report": {
                "verified_findings": findings,
                "dropped_judge": [],
                "dropped_deterministic": [],
                "suppressed_findings": [],
            },
        }

    receipt = run_ablation(
        manifest,
        profiles=("single_pass", "light_2spec", "no_explorer_ablation", "standard_3spec", "deep_4spec"),
        review_harness="claude",
        judge_harness="codex",
        independent_judge=True,
        status="measured",
        probe_versions=False,
        review_runner=_runner,
    )

    # Assert T019 artifact_assertions contract.
    assert receipt["status"] == "measured"
    assert receipt["corpus"]["clean_control_count"] >= 5
    assert receipt["corpus"]["defect_pr_count"] >= 15
    selected = receipt["selected_profile"]
    assert selected["profile"] == "standard_3spec"
    assert selected["precision_pct"] >= 75
    assert selected["clean_pr_fpr_pct"] <= 10
    assert selected["recall_pct"] >= 50
    assert selected["p50_latency_s"] <= 360

    assert len(receipt["comparison"]) == 5
    md = receipt["markdown_table"]
    assert "| Profile | Tier | Specialists | Explorer |" in md
    assert "`single_pass`" in md
    assert "`standard_3spec`" in md
    assert "`deep_4spec`" in md

    # Verify profile lookup errors and latency percentile helper.
    with pytest.raises(EvalConfigError, match="Unknown evaluation profile"):
        get_eval_profile("nonexistent")
    with pytest.raises(EvalConfigError, match="Duplicate ablation profile"):
        run_ablation(
            manifest,
            profiles=("light_2spec", "light_2spec"),
            review_runner=_runner,
        )
    assert compute_latency_percentiles([]) == (0, 0)
    assert EVAL_PROFILES["standard_3spec"].expected_llm_calls == 5
