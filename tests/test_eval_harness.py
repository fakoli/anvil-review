"""Tests for the empirical evaluation harness and stage-count ablation engine."""

from __future__ import annotations

import json
import math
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
    _detect_stage_from_prompt,
    _extract_case_latency_s,
    _extract_stage_calls,
    compute_latency_percentiles,
    get_eval_profile,
    load_corpus_manifest,
    match_case_findings,
    run_ablation,
    run_evaluation,
    validate_judge_independence,
    write_eval_receipt,
)
from anvil_review.harnesses import ClaudeHarness, MockHarness, ReviewHarness
from anvil_review.models import HarnessResult
from anvil_review.prompts import (
    DEEP_SPECIALISTS,
    LIGHT_SPECIALISTS,
    STANDARD_SPECIALISTS,
    build_stage_prompt,
)
from anvil_review.git_context import DiffContext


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


class _NonMockHarness(ReviewHarness):
    """Test harness simulating a non-mock CLI implementation."""

    name = "claude"
    binary = "claude"
    confinement_mode = "test"

    def __init__(self, responder: Any, *, name: str = "claude") -> None:
        super().__init__()
        self.name = name
        self.binary = name
        self._responder = responder

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
    ) -> list[str]:
        return [self.binary, "--cwd", str(cwd)]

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
        _ = (cwd, timeout_s, effort, json_schema, executor)
        code, stdout, stderr = self._responder(system_prompt, prompt)
        return HarnessResult(
            harness=self.name,
            model=model or "test-model",
            command=[self.binary],
            exit_code=code,
            stdout=stdout,
            stderr=stderr,
            duration_s=1.0,
        )


def test_load_corpus_manifest_deterministic_digest_and_roundtrip(tmp_path: Path) -> None:
    p1 = tmp_path / "m1.json"
    p2 = tmp_path / "m2.json"
    data = _sample_manifest_dict()
    p1.write_text(json.dumps(data, indent=2), encoding="utf-8")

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

    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"corpus_id": "c", "cases": []}), encoding="utf-8")
    with pytest.raises(EvalConfigError, match="non-empty"):
        load_corpus_manifest(empty)

    dup = _sample_manifest_dict()
    dup["cases"].append(dict(dup["cases"][1]))
    dup_path = tmp_path / "dup.json"
    dup_path.write_text(json.dumps(dup), encoding="utf-8")
    with pytest.raises(EvalConfigError, match="Duplicate case_id"):
        load_corpus_manifest(dup_path)

    bad_clean = _sample_manifest_dict()
    bad_clean["cases"][1]["expected_defects"] = [
        {"id": "X1", "path": "a.py", "line_start": 1, "line_end": 1, "severity": "nit"}
    ]
    bad_clean_path = tmp_path / "bad_clean.json"
    bad_clean_path.write_text(json.dumps(bad_clean), encoding="utf-8")
    with pytest.raises(EvalConfigError, match="Clean control"):
        load_corpus_manifest(bad_clean_path)

    no_defects = _sample_manifest_dict()
    no_defects["cases"][0]["expected_defects"] = []
    no_defects_path = tmp_path / "no_defects.json"
    no_defects_path.write_text(json.dumps(no_defects), encoding="utf-8")
    with pytest.raises(EvalConfigError, match="at least one expected defect"):
        load_corpus_manifest(no_defects_path)

    with pytest.raises(EvalConfigError, match="line range"):
        ExpectedDefect(id="D1", path="a.py", line_start=10, line_end=5)
    with pytest.raises(EvalConfigError, match="invalid severity"):
        ExpectedDefect(id="D1", path="a.py", line_start=1, line_end=2, severity="critical")
    with pytest.raises(EvalConfigError, match="unsafe path segment"):
        ExpectedDefect(id="D1", path="../secret.py", line_start=1, line_end=2)
    with pytest.raises(EvalConfigError, match="invalid source"):
        EvalCase(case_id="c1", is_clean_control=True, source="unknown_source")

    # stage_models is now supported directly with run_review_pipeline (mock harness)
    sample_with_fixtures = _sample_manifest_dict()
    sample_with_fixtures["cases"][0]["fixtures"] = {"head_files": {"auth.py": "def f():\n    return 1\n"}}
    sample_with_fixtures["cases"][1]["fixtures"] = {"head_files": {"clean.py": "x = 1\n"}}
    sm_res = run_evaluation(
        CorpusManifest.from_dict(sample_with_fixtures),
        profile="single_pass",
        review_harness="mock",
        stage_models={"verifier_judge": "mock-stage-m1"},
    )
    assert sm_res["selected_profile"]["stage_models"] == {"verifier_judge": "mock-stage-m1"}
    assert sm_res["selected_profile"]["resolved_stage_models"] == {
        "verifier_judge": "mock-stage-m1"
    }

    # Non-mapping fixtures / metadata and blank or non-string corpus_digest
    bad_fixtures = _sample_manifest_dict()
    bad_fixtures["cases"][1]["fixtures"] = ["not-a-dict"]
    with pytest.raises(EvalConfigError, match="fixtures must be a mapping"):
        CorpusManifest.from_dict(bad_fixtures)

    for bad_digest in ("", "   ", 12345):
        bad_d = _sample_manifest_dict()
        bad_d["corpus_digest"] = bad_digest
        with pytest.raises(EvalConfigError, match="corpus_digest"):
            CorpusManifest.from_dict(bad_d)

    tampered = _sample_manifest_dict()
    tampered["corpus_digest"] = "0" * 64
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(EvalConfigError, match="corpus_digest mismatch"):
        load_corpus_manifest(tampered_path)


def test_path_traversal_and_git_fixture_hardening(tmp_path: Path) -> None:
    # Unsafe case_id and EvalProfile.name rejected
    for unsafe_id in (
        "../escape",
        "sub/case",
        "sub\\case",
        ".hidden",
        "..",
        "a..b",
        "C:drive",
        "bad\x00id",
        "   ",
        " padded ",
    ):
        with pytest.raises(EvalConfigError):
            EvalCase(case_id=unsafe_id, is_clean_control=True)
        with pytest.raises(EvalConfigError):
            EvalProfile(
                name=unsafe_id,
                pipeline_tier="light",
                specialists=(),
                run_explorer=False,
                description="bad",
            )

    # Explicit run_explorer overrides are permitted across non-skip pipeline tiers
    prof_custom = EvalProfile(
        name="custom_std_no_exp",
        pipeline_tier="standard",
        specialists=STANDARD_SPECIALISTS,
        run_explorer=False,
        description="custom",
    )
    assert prof_custom.run_explorer is False
    assert EVAL_PROFILES["no_explorer_ablation"].pipeline_tier == "standard"
    assert EVAL_PROFILES["no_explorer_ablation"].run_explorer is False

    # Unsafe git refs rejected
    with pytest.raises(EvalConfigError, match="Invalid git ref"):
        EvalCase(case_id="c1", is_clean_control=True, base_ref="--upload-pack=evil")
    with pytest.raises(EvalConfigError, match="Invalid git ref"):
        EvalCase(case_id="c1", is_clean_control=True, head_sha="main..HEAD")

    # .git/* and unsafe paths in fixtures rejected before git commit!
    for unsafe_path in (
        ".git/hooks/pre-commit",
        ".GIT/config",
        "sub/.git/HEAD",
        "foo\\bar.py",
        "a//b.py",
        "C:\\evil.py",
        "/etc/passwd",
        ".",
        "a/../b.py",
        "bad\x00.py",
    ):
        manifest = CorpusManifest(
            corpus_id="unsafe-fixture",
            version="1.0",
            cases=[
                EvalCase(
                    case_id="bad-fix",
                    is_clean_control=True,
                    fixtures={"head_files": {unsafe_path: "#!/bin/sh\nexit 1\n"}},
                )
            ],
        )
        with pytest.raises(EvalConfigError):
            run_evaluation(
                manifest,
                profile="single_pass",
                review_harness="mock",
                out_dir=tmp_path / "out",
            )

    # Failed diff_text raises EvalConfigError instead of silently committing empty head
    bad_diff_manifest = CorpusManifest(
        corpus_id="bad-diff",
        version="1.0",
        cases=[
            EvalCase(
                case_id="bad-diff-case",
                is_clean_control=True,
                fixtures={"base_files": {"a.py": "x = 1\n"}},
                diff_text="--- a/nonexistent.py\n+++ b/nonexistent.py\n@@ -1 +1 @@\n-old\n+new\n",
            )
        ],
    )
    with pytest.raises(EvalConfigError, match="diff_text failed to apply"):
        run_evaluation(
            bad_diff_manifest,
            profile="single_pass",
            review_harness="mock",
            out_dir=tmp_path / "out2",
        )


def test_fixture_repo_head_files_deletion_diffs(tmp_path: Path) -> None:
    observed_diffs: list[str] = []

    def _factory(case: EvalCase, profile: EvalProfile) -> MockHarness:
        _ = (case, profile)

        def _respond(sys_prompt: str, user_prompt: str) -> str:
            if "stage 3 (skeptical verification judge)" in sys_prompt.lower():
                observed_diffs.append(user_prompt)
                return json.dumps(
                    {
                        "schema_version": "1.0",
                        "recommendation": "Approve",
                        "summary_markdown": "Checked.",
                        "findings": [],
                        "dropped_findings": [],
                    }
                )
            return "No issues."

        return MockHarness(responder=_respond)

    # Case 1: keep.py kept, remove.py deleted in head_files
    # Case 2: head_files={} deletes all tracked files from base_files
    manifest = CorpusManifest(
        corpus_id="deletions",
        version="1.0",
        cases=[
            EvalCase(
                case_id="delete-one",
                is_clean_control=True,
                fixtures={
                    "base_files": {"keep.py": "x = 1\n", "remove.py": "y = 2\n"},
                    "head_files": {"keep.py": "x = 1\n"},
                },
            ),
            EvalCase(
                case_id="delete-all",
                is_clean_control=True,
                fixtures={
                    "base_files": {"only.py": "z = 3\n"},
                    "head_files": {},
                },
            ),
        ],
    )
    receipt = run_evaluation(
        manifest,
        profile="single_pass",
        review_harness="mock",
        harness_factory=_factory,
        out_dir=tmp_path / "del-out",
    )
    assert receipt["status"] == "mock"
    assert len(observed_diffs) == 2
    assert "deleted file mode" in observed_diffs[0]
    assert "remove.py" in observed_diffs[0]
    assert "deleted file mode" in observed_diffs[1]
    assert "only.py" in observed_diffs[1]


def test_validate_judge_independence_rejects_self_and_accepts_independent() -> None:
    with pytest.raises(EvalConfigError, match="Self-judging"):
        validate_judge_independence(
            review_harness="claude",
            judge_harness="claude",
            independent_judge=True,
        )

    with pytest.raises(EvalConfigError, match="Self-judging"):
        validate_judge_independence(
            review_harness="claude",
            review_model=None,
            judge_harness="claude",
            judge_model="claude-sonnet",
            independent_judge=True,
        )

    with pytest.raises(EvalConfigError, match="stage:verifier_judge"):
        validate_judge_independence(
            review_harness="codex",
            stage_harnesses={"verifier_judge": "claude"},
            judge_harness="claude",
            independent_judge=True,
        )

    with pytest.raises(EvalConfigError, match="judge_model"):
        validate_judge_independence(
            review_harness="pi",
            review_model="qwen-3",
            judge_harness="codex",
            judge_model="qwen-3",
            independent_judge=True,
        )

    # Self-judging via stage_models without stage_harnesses override
    with pytest.raises(EvalConfigError, match="stage:verifier_judge"):
        validate_judge_independence(
            review_harness="pi",
            review_model="qwen-3",
            stage_models={"verifier_judge": "gpt-5"},
            judge_harness="codex",
            judge_model="gpt-5",
            independent_judge=True,
        )

    # Judge model set without judge_harness rejected
    with pytest.raises(EvalConfigError, match="judge_harness"):
        validate_judge_independence(
            review_harness="claude",
            judge_harness=None,
            judge_model="claude-sonnet",
            independent_judge=True,
        )

    # Swapped concrete instance implementation in harness_instances rejected
    with pytest.raises(EvalConfigError, match="instance:codex"):
        validate_judge_independence(
            review_harness="codex",
            judge_harness="claude",
            independent_judge=True,
            harness_instances={"codex": ClaudeHarness()},
        )

    with pytest.raises(EvalConfigError, match="judge_harness"):
        validate_judge_independence(
            review_harness="claude",
            judge_harness=None,
            independent_judge=True,
            uses_llm_judge=True,
        )

    validate_judge_independence(
        review_harness="claude",
        review_model="claude-sonnet",
        stage_harnesses={"verifier_judge": "pi"},
        judge_harness="codex",
        judge_model="gpt-5",
        independent_judge=True,
    )
    validate_judge_independence(
        review_harness="claude",
        judge_harness=None,
        independent_judge=True,
    )
    validate_judge_independence(
        review_harness="claude",
        judge_harness="claude",
        independent_judge=False,
    )


def test_measured_status_rejected_for_mock_and_runner_paths(tmp_path: Path) -> None:
    manifest = CorpusManifest.from_dict(_sample_manifest_dict())

    with pytest.raises(EvalConfigError, match="status='measured'"):
        run_evaluation(
            manifest,
            profile="single_pass",
            review_harness="claude",
            judge_harness="codex",
            status="measured",
            review_runner=lambda case, prof: {"status": "completed"},
        )

    with pytest.raises(EvalConfigError, match="status='measured'"):
        run_ablation(
            manifest,
            profiles=("single_pass",),
            review_harness="mock",
            judge_harness="codex",
            status="measured",
            harness_factory=lambda case, prof: MockHarness(),
        )

    with pytest.raises(EvalConfigError, match="status='measured'"):
        run_evaluation(
            manifest,
            profile="single_pass",
            review_harness="claude",
            review_model="claude-test-model",
            stage_harnesses={"verifier_judge": "mock"},
            judge_harness="codex",
            status="measured",
        )

    with pytest.raises(EvalConfigError, match="status='measured'"):
        run_evaluation(
            manifest,
            profile="single_pass",
            review_harness="claude",
            review_model="claude-test-model",
            judge_harness="codex",
            harness_instances={"claude": MockHarness()},
            status="measured",
        )

    # harness_factory returning MockHarness dynamically also blocks status='measured'
    fix_manifest = CorpusManifest(
        corpus_id="fix-m",
        version="1.0",
        cases=[
            EvalCase(
                case_id="c1",
                is_clean_control=True,
                fixtures={"head_files": {"a.py": "x = 1\n"}},
            )
        ],
    )
    with pytest.raises(EvalConfigError, match="MockHarness"):
        run_evaluation(
            fix_manifest,
            profile="single_pass",
            review_harness="claude",
            judge_harness="codex",
            status="measured",
            harness_factory=lambda case, prof: MockHarness(),
            out_dir=tmp_path / "m-out",
        )

    # All-failed non-mock run must never report status='measured'
    failing_live = _NonMockHarness(lambda sys_p, usr_p: (1, "", "boom"), name="claude")
    failed_receipt = run_evaluation(
        fix_manifest,
        profile="single_pass",
        review_harness="claude",
        review_model="claude-test-model",
        judge_harness="codex",
        harness_instances={"claude": failing_live},
        out_dir=tmp_path / "fail-out",
    )
    assert failed_receipt["status"] == "failed"
    assert failed_receipt["selected_profile"]["failed_cases"] == 1
    assert failed_receipt["selected_profile"]["stage_call_count"] == 1

    # Non-mock live run with passing response emits status='measured'
    passing_live = _NonMockHarness(
        lambda sys_p, usr_p: (
            0,
            json.dumps(
                {
                    "schema_version": "1.0",
                    "recommendation": "Approve",
                    "summary_markdown": "Clean.",
                    "findings": [],
                    "dropped_findings": [],
                }
            ),
            "",
        ),
        name="claude",
    )
    ok_receipt = run_evaluation(
        fix_manifest,
        profile="single_pass",
        review_harness="claude",
        review_model="claude-test-model",
        judge_harness="codex",
        harness_instances={"claude": passing_live},
        out_dir=tmp_path / "ok-out",
    )
    assert ok_receipt["status"] == "measured"


def test_detect_stage_from_prompt_and_mock_responses_routing(tmp_path: Path) -> None:
    diff_ctx = DiffContext(
        repo=str(tmp_path),
        base_ref="main",
        head_ref="HEAD",
        base_sha="0" * 40,
        head_sha="1" * 40,
        changed_files=["a.py"],
        diff_stat=" a.py | 1 +",
        commit_log="init",
        diff_text="--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x=1\n+x=2\n",
    )
    all_stages = (
        "explorer",
        "correctness_invariants",
        "contracts_hygiene",
        "simplicity_scope",
        "contracts_simplicity",
        "value_charter",
        "subtraction",
        "contracts_gates",
        "code_correctness",
        "verifier_judge",
    )
    for stage in all_stages:
        sys_prompt, _ = build_stage_prompt(stage, diff_ctx)
        assert _detect_stage_from_prompt(sys_prompt) == stage

    # End-to-end EvalCase.mock_responses per-stage routing
    manifest = CorpusManifest(
        corpus_id="mock-resp",
        version="1.0",
        cases=[
            EvalCase(
                case_id="c-mock",
                is_clean_control=False,
                fixtures={
                    "base_files": {"a.py": "x = 1\n"},
                    "head_files": {"a.py": "x = 1\ny = 2\n"},
                },
                expected_defects=[
                    ExpectedDefect(
                        id="D1",
                        path="a.py",
                        line_start=2,
                        line_end=2,
                        severity="blocker",
                    )
                ],
                mock_responses={
                    "correctness_invariants": "Found blocker on a.py:2",
                    "verifier_judge": {
                        "schema_version": "1.0",
                        "recommendation": "Changes Requested",
                        "summary_markdown": "Verified D1.",
                        "findings": [
                            _finding(
                                finding_id="F1",
                                path="a.py",
                                line_start=2,
                                line_end=2,
                                severity="blocker",
                            )
                        ],
                        "dropped_findings": [],
                    },
                },
            )
        ],
    )
    res = run_evaluation(
        manifest,
        profile="light_2spec",
        review_harness="mock",
        out_dir=tmp_path / "mock-resp-out",
    )
    assert res["selected_profile"]["tp"] == 1
    assert res["selected_profile"]["precision_pct"] == 100
    assert res["selected_profile"]["recall_pct"] == 100


def test_latency_extraction_round_nn_json_and_stage_calls(tmp_path: Path) -> None:
    case_dir = tmp_path / "case-1"
    round_dir = case_dir / "rounds" / "round-02"
    round_dir.mkdir(parents=True)
    (round_dir / "round.json").write_text(
        json.dumps(
            {
                "stages": {
                    "explorer": {"duration_s": 5.0},
                    "correctness_invariants": {"duration_s": 12.0},
                    "contracts_hygiene": {"duration_s": 20.0},
                    "verifier_judge": {"duration_s": 8.0},
                }
            }
        ),
        encoding="utf-8",
    )
    # Critical path = 5.0 (explorer) + max(12.0, 20.0) + 8.0 (judge) = 33.0
    lat = _extract_case_latency_s(
        {"round_number": 2},
        wall_elapsed_s=0.01,
        case_dir=case_dir,
    )
    assert lat == 33.0

    # Booleans and NaNs in duration_s are ignored cleanly.
    lat_bool = _extract_case_latency_s(
        {"duration_s": True, "latency_s": math.nan, "round_number": 2},
        wall_elapsed_s=0.01,
        case_dir=case_dir,
    )
    assert lat_bool == 33.0

    # Empty stages dict on failed/skipped returns 0, not expected_llm_calls.
    prof = get_eval_profile("standard_3spec")
    assert _extract_stage_calls({"status": "failed", "stages": {}}, prof) == 0
    assert _extract_stage_calls({"status": "skipped", "stages": {}}, prof) == 0
    assert _extract_stage_calls({"status": "completed", "stages": {"explorer": 1}}, prof) == 1


def test_bipartite_matching_keywords_and_empty_totals() -> None:
    defects = [
        ExpectedDefect(id="D1", path="a.py", line_start=10, line_end=12, severity="blocker"),
        ExpectedDefect(id="D2", path="a.py", line_start=11, line_end=13, severity="blocker"),
    ]
    one_pred = [_finding(path="a.py", line_start=11, line_end=11)]
    res1 = match_case_findings(one_pred, defects, line_tolerance=2)
    assert (res1.tp, res1.fp, res1.fn) == (1, 0, 1)

    two_preds = [
        _finding(finding_id="F1", path="a.py", line_start=10, line_end=12),
        _finding(finding_id="F2", path="a.py", line_start=11, line_end=12),
    ]
    res2 = match_case_findings(two_preds, [defects[0]], line_tolerance=2)
    assert (res2.tp, res2.fp, res2.fn) == (1, 1, 0)

    # require_keywords=True rejects finding missing expected keywords
    kw_defect = ExpectedDefect(
        id="D_KW",
        path="a.py",
        line_start=10,
        line_end=10,
        severity="blocker",
        keywords=["overflow"],
    )
    no_kw_finding = _finding(path="a.py", line_start=10, line_end=10, title="Null check")
    res_no_kw = match_case_findings([no_kw_finding], [kw_defect], require_keywords=True)
    assert (res_no_kw.tp, res_no_kw.fp, res_no_kw.fn) == (0, 1, 1)
    kw_finding = _finding(path="a.py", line_start=10, line_end=10, title="Integer overflow")
    res_kw = match_case_findings([kw_finding], [kw_defect], require_keywords=True)
    assert (res_kw.tp, res_kw.fp, res_kw.fn) == (1, 0, 0)

    # Empty predictions on defect corpus yields 0 percentages cleanly
    empty_manifest = CorpusManifest(
        corpus_id="zero-pred",
        version="1.0",
        cases=[
            EvalCase(
                case_id="d1",
                is_clean_control=False,
                expected_defects=[kw_defect],
            )
        ],
    )
    zero_res = run_evaluation(
        empty_manifest,
        profile="single_pass",
        review_runner=lambda c, p: {"status": "completed", "verification_report": {"verified_findings": []}},
    )
    sp = zero_res["selected_profile"]
    assert sp["precision_pct"] == 0
    assert sp["recall_pct"] == 0
    assert sp["f1_pct"] == 0
    assert sp["clean_pr_fpr_pct"] == 0


def test_offline_mock_corpus_exact_integer_metrics_and_receipt(tmp_path: Path) -> None:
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

    decoded = json.loads(json.dumps(receipt))
    assert decoded["schema_version"] == "1.0"
    assert decoded["status"] == "mock"
    assert decoded["corpus"]["digest"] == manifest.corpus_digest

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
    assert sp["stage_call_count"] == 30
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

    assert calls_by_profile["single_pass"] == ["verifier_judge", "verifier_judge"]
    assert calls_by_profile["light_2spec"].count("explorer") == 0
    assert calls_by_profile["light_2spec"].count("specialist") == 2 * len(LIGHT_SPECIALISTS)
    assert calls_by_profile["no_explorer_ablation"].count("explorer") == 0
    assert calls_by_profile["no_explorer_ablation"].count("specialist") == 2 * len(STANDARD_SPECIALISTS)
    assert calls_by_profile["standard_3spec"].count("explorer") == 2
    assert calls_by_profile["standard_3spec"].count("specialist") == 2 * len(STANDARD_SPECIALISTS)
    assert calls_by_profile["deep_4spec"].count("explorer") == 2
    assert calls_by_profile["deep_4spec"].count("specialist") == 2 * len(DEEP_SPECIALISTS)

    std_summary = ablation["profiles"]["standard_3spec"]["selected_profile"]
    assert std_summary["precision_pct"] == 100
    assert std_summary["recall_pct"] == 100
    assert std_summary["clean_pr_fpr_pct"] == 0
    assert std_summary["dropped_by_stage"]["dropped_deterministic"] == 1


def test_ablation_comparison_markdown_and_t019_receipt_contract(tmp_path: Path) -> None:
    _ = tmp_path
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
        probe_versions=False,
        review_runner=_runner,
    )

    assert receipt["status"] == "mock"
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

    # Explicit select_profile override works and unknown select_profile raises EvalConfigError
    explicit = run_ablation(
        manifest,
        profiles=("single_pass", "deep_4spec"),
        select_profile="deep_4spec",
        review_harness="claude",
        judge_harness="codex",
        review_runner=_runner,
    )
    assert explicit["selected_profile"]["profile"] == "deep_4spec"

    with pytest.raises(EvalConfigError, match="was not evaluated"):
        run_ablation(
            manifest,
            profiles=("single_pass",),
            select_profile="deep_4spec",
            review_harness="claude",
            judge_harness="codex",
            review_runner=_runner,
        )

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


def test_eval_fail_closed_model_validation_harness_models_and_resolved_telemetry(
    tmp_path: Path,
) -> None:
    manifest = CorpusManifest(
        corpus_id="m-pin",
        version="1.0",
        cases=[
            EvalCase(
                case_id="c1",
                is_clean_control=True,
                fixtures={"head_files": {"a.py": "x = 1\n"}},
            )
        ],
    )

    # 1. Fail-closed when non-mock eval omits model
    with pytest.raises(EvalConfigError, match="Explicit model selection is required"):
        run_evaluation(
            manifest,
            profile="single_pass",
            review_harness="claude",
            judge_harness="codex",
        )
    with pytest.raises(EvalConfigError, match="Explicit model selection is required"):
        run_ablation(
            manifest,
            profiles=("single_pass", "no_explorer_ablation"),
            review_harness="claude",
            judge_harness="codex",
        )

    # 2. validate_judge_independence catches self-judging via harness_models
    with pytest.raises(EvalConfigError, match="Self-judging"):
        validate_judge_independence(
            review_harness="claude",
            review_model="claude-test-model",
            harness_models={"agy": "shared-judge-model"},
            judge_harness="codex",
            judge_model="shared-judge-model",
        )

    # 3. Direct pipeline run forwards harness_models/stage_models/stage_efforts & records telemetry
    seen_calls: list[tuple[str | None, str | None]] = []

    class _TrackedLiveHarness(ReviewHarness):
        name = "claude"
        binary = "claude"
        confinement_mode = "restricted"

        def build_command(self, **kwargs: Any) -> list[str]:
            return ["claude"]

        def run(
            self,
            *,
            prompt: str,
            system_prompt: str,
            cwd: str | Path,
            timeout_s: int = 300,
            model: str | None = None,
            effort: str | None = None,
            json_schema: Any = None,
            executor: Any = None,
        ) -> HarnessResult:
            del prompt, cwd, timeout_s, json_schema, executor
            seen_calls.append((model, effort))
            is_judge = "Verification Judge" in system_prompt
            out = (
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "recommendation": "Approve",
                        "summary_markdown": "Clean.",
                        "findings": [],
                        "dropped_findings": [],
                    }
                )
                if is_judge
                else "Checked."
            )
            return HarnessResult(
                harness=self.name,
                model=model,
                resolved_model=f"resolved-{model}",
                command=["claude"],
                exit_code=0,
                stdout=out,
                stderr="",
                duration_s=0.01,
            )

    rec = run_ablation(
        manifest,
        profiles=("single_pass",),
        review_harness="claude",
        review_model="claude-base",
        effort="medium",
        harness_models={"claude": "claude-h-pin"},
        stage_models={"verifier_judge": "claude-judge-pin"},
        stage_efforts={"verifier_judge": "high"},
        judge_harness="codex",
        judge_model="codex-independent",
        harness_instances={"claude": _TrackedLiveHarness()},
        out_dir=tmp_path / "eval-out",
    )
    assert rec["status"] == "measured"
    assert seen_calls == [("claude-judge-pin", "high")]
    sel = rec["selected_profile"]
    assert sel["harness_models"] == {"claude": "claude-h-pin"}
    assert sel["stage_models"] == {"verifier_judge": "claude-judge-pin"}
    assert sel["stage_efforts"] == {"verifier_judge": "high"}
    assert sel["resolved_stage_models"] == {"verifier_judge": "resolved-claude-judge-pin"}


def test_defect_span_validation_and_multi_hunk_matching() -> None:
    from anvil_review.eval_harness import DefectSpan, match_case_findings

    # Invalid DefectSpan validation
    with pytest.raises(EvalConfigError, match="invalid line range"):
        DefectSpan(path="src/mod.py", line_start=10, line_end=5)
    with pytest.raises(EvalConfigError, match="unsafe path segment"):
        DefectSpan(path="../escape.py", line_start=1, line_end=2)
    with pytest.raises(EvalConfigError, match="invalid side"):
        DefectSpan(path="src/mod.py", line_start=1, line_end=2, side="MIDDLE")

    # Digest stability: empty extra_spans omits extra_spans from serialized dict
    d_plain = ExpectedDefect(id="D1", path="src/mod.py", line_start=10, line_end=15)
    assert "extra_spans" not in d_plain.to_dict()

    # Multi-hunk defect matches finding at caller extra_span cleanly (TP=1, FP=0, FN=0)
    d_multi = ExpectedDefect.from_dict(
        {
            "id": "D1",
            "path": "src/mod.py",
            "line_start": 10,
            "line_end": 15,
            "severity": "should_fix",
            "extra_spans": [
                {"path": "src/caller.py", "line_start": 42, "line_end": 46, "side": "RIGHT"}
            ],
        }
    )
    res = match_case_findings(
        predicted=[
            {
                "path": "src/caller.py",
                "line_start": 43,
                "line_end": 45,
                "side": "RIGHT",
                "severity": "should_fix",
                "title": "Caller triggers bug",
            }
        ],
        expected=[d_multi],
    )
    assert res.tp == 1
    assert res.fp == 0
    assert res.fn == 0
    assert res.matched_pairs == [(0, "D1")]


def test_adjudicate_unmatched_cross_family_judge_and_fail_closed(tmp_path: Path) -> None:
    d_bug = EvalCase(
        case_id="defect-with-extra",
        is_clean_control=False,
        source="local",
        language="python",
        title="Add parser",
        fixtures={
            "base_files": {"src/app.py": "def parse(x):\n    return x\n"},
            "head_files": {"src/app.py": "def parse(x):\n    return x\n"},
        },
        expected_defects=[
            ExpectedDefect(id="D1", path="src/app.py", line_start=1, line_end=2, severity="blocker")
        ],
    )
    d_fp = EvalCase(
        case_id="defect-with-fp",
        is_clean_control=False,
        source="local",
        language="python",
        title="Update helper",
        fixtures={
            "base_files": {"src/helper.py": "def run():\n    return 1\n"},
            "head_files": {"src/helper.py": "def run():\n    return 2\n"},
        },
        expected_defects=[
            ExpectedDefect(id="D1", path="src/helper.py", line_start=1, line_end=2, severity="should_fix")
        ],
    )
    c_clean = EvalCase(
        case_id="clean-with-fp",
        is_clean_control=True,
        source="local",
        language="python",
        title="Clean change",
        fixtures={
            "base_files": {"src/clean.py": "X = 1\n"},
            "head_files": {"src/clean.py": "X = 2\n"},
        },
        expected_defects=[],
    )
    manifest = CorpusManifest(corpus_id="adj-test", version="1.0", cases=[d_bug, d_fp, c_clean])

    def _runner(case: EvalCase, _prof: EvalProfile) -> dict[str, Any]:
        if case.case_id == "defect-with-extra":
            return {
                "status": "completed",
                "duration_s": 5.0,
                "stage_models": {"verifier_judge": "claude-opus-5-5"},
                "verification_report": {
                    "verified_findings": [
                        {"path": "src/app.py", "line_start": 1, "line_end": 2, "side": "RIGHT", "severity": "blocker", "title": "Expected bug"},
                        {"path": "src/app.py", "line_start": 2, "line_end": 2, "side": "RIGHT", "severity": "should_fix", "title": "Real extra bug", "evidence": "bad return", "why_it_matters": "crashes caller", "suggested_fix": "fix it"},
                    ]
                },
            }
        if case.case_id == "defect-with-fp":
            return {
                "status": "completed",
                "duration_s": 5.0,
                "stage_models": {"verifier_judge": "claude-opus-5-5"},
                "verification_report": {
                    "verified_findings": [
                        {"path": "src/helper.py", "line_start": 99, "line_end": 100, "side": "RIGHT", "severity": "should_fix", "title": "Bogus claim"},
                    ]
                },
            }
        return {
            "status": "completed",
            "duration_s": 3.0,
            "stage_models": {"verifier_judge": "claude-opus-5-5"},
            "verification_report": {
                "verified_findings": [
                    {"path": "src/clean.py", "line_start": 1, "line_end": 1, "side": "RIGHT", "severity": "should_fix", "title": "Clean FP"},
                ]
            },
        }

    judge_calls: list[str] = []

    def _judge_fn(_sys: str, user: str) -> str:
        judge_calls.append(user)
        if "Case ID: defect-with-extra" in user:
            return json.dumps(
                {
                    "verdicts": [
                        {"finding_index": 1, "verdict": "valid_unannotated_defect", "reason": "Confirmed bug"}
                    ]
                }
            )
        if "Case ID: defect-with-fp" in user:
            return json.dumps(
                {
                    "verdicts": [
                        {"finding_index": 0, "verdict": "false_positive", "reason": "Not a bug"}
                    ]
                }
            )
        raise AssertionError("Clean control must never be sent to adjudicator")

    mock_judge = MockHarness(responder=_judge_fn)
    out = run_evaluation(
        manifest,
        profile="single_pass",
        review_harness="claude",
        review_model="claude-opus-5-5",
        judge_harness="mock",
        judge_model="gpt-6-astra",
        judge_effort="medium",
        adjudicate_unmatched=True,
        judge_harness_instance=mock_judge,
        review_runner=_runner,
        out_dir=tmp_path / "out",
    )
    assert len(judge_calls) == 2
    sel = out["selected_profile"]
    # TP=1 (matched D1 on defect-with-extra; missed D1 on defect-with-fp -> FN=1)
    # raw_fp=3 (extra on defect-with-extra, bogus on defect-with-fp, clean FP on clean-with-fp)
    # valid_extra=1 -> confirmed fp=2 -> strict_precision=25%, adjudicated precision=(1+1)/(2+2)=50%, recall=50%
    assert sel["tp"] == 1
    assert sel["adjudicated_valid_extra"] == 1
    assert sel["raw_fp"] == 3
    assert sel["fp"] == 2
    assert sel["fn"] == 1
    assert sel["strict_precision_pct"] == 25
    assert sel["precision_pct"] == 50
    assert sel["recall_pct"] == 50
    assert sel["clean_pr_fpr_pct"] == 100
    assert sel["adjudication_calls"] == 2
    assert sel["adjudication_errors"] == []
    assert sel["judge_effort"] == "medium"

    # Fail-closed across non-zero exit, malformed JSON, omitted index, duplicate index,
    # boolean/unexpected index, invalid verdict, and HarnessError exception
    d_multi_fp = EvalCase(
        case_id="defect-two-extra",
        is_clean_control=False,
        source="local",
        language="python",
        title="Multi extra",
        fixtures={
            "base_files": {"src/m.py": "def m():\n    return 1\n"},
            "head_files": {"src/m.py": "def m():\n    return 2\n"},
        },
        expected_defects=[
            ExpectedDefect(id="D1", path="src/m.py", line_start=1, line_end=2, severity="blocker")
        ],
    )
    manifest_fail = CorpusManifest(
        corpus_id="adj-fail", version="1.0", cases=[d_bug, d_fp, d_multi_fp, c_clean]
    )

    def _runner_fail(case: EvalCase, prof: EvalProfile) -> dict[str, Any]:
        if case.case_id == "defect-two-extra":
            return {
                "status": "completed",
                "duration_s": 4.0,
                "stage_models": {"verifier_judge": "claude-opus-5-5"},
                "verification_report": {
                    "verified_findings": [
                        {"path": "src/m.py", "line_start": 10, "line_end": 11, "side": "RIGHT", "severity": "should_fix", "title": "Unmatched 0"},
                        {"path": "src/m.py", "line_start": 20, "line_end": 21, "side": "RIGHT", "severity": "should_fix", "title": "Unmatched 1"},
                        {"path": "src/m.py", "line_start": 30, "line_end": 31, "side": "RIGHT", "severity": "should_fix", "title": "Unmatched 2"},
                    ]
                },
            }
        return _runner(case, prof)

    class _FailingJudge(MockHarness):
        def run(self, **kwargs: Any) -> HarnessResult:
            prompt = kwargs["prompt"]
            if "Case ID: defect-with-extra" in prompt:
                return HarnessResult(
                    harness="mock",
                    model="gpt-6-astra",
                    command=["mock"],
                    exit_code=2,
                    stdout="",
                    stderr="token Bearer sk_test_1234567890abcdef failed",
                    duration_s=0.1,
                    resolved_model="gpt-6-astra",
                )
            if "Case ID: defect-with-fp" in prompt:
                return HarnessResult(
                    harness="mock",
                    model="gpt-6-astra",
                    command=["mock"],
                    exit_code=0,
                    stdout="{not valid json",
                    stderr="",
                    duration_s=0.1,
                    resolved_model="gpt-6-astra",
                )
            if "Case ID: defect-two-extra" in prompt:
                # Duplicate finding_index=0 (invalid then valid -> must still fail closed!),
                # boolean/unexpected finding_index=True, invalid verdict on index 1, omitted index 2.
                return HarnessResult(
                    harness="mock",
                    model="gpt-6-astra",
                    command=["mock"],
                    exit_code=0,
                    stdout=json.dumps(
                        {
                            "verdicts": [
                                {"finding_index": 0, "verdict": "bogus", "reason": "bad first"},
                                {"finding_index": 0, "verdict": "valid_unannotated_defect", "reason": "dup override"},
                                {"finding_index": True, "verdict": "valid_unannotated_defect", "reason": "bool idx"},
                                {"finding_index": 1, "verdict": "unknown_verdict", "reason": "bad verdict"},
                            ]
                        }
                    ),
                    stderr="",
                    duration_s=0.1,
                    resolved_model="gpt-6-astra",
                )
            raise AssertionError("Clean control must never be sent to adjudicator")

    out_fail = run_evaluation(
        manifest_fail,
        profile="single_pass",
        review_harness="claude",
        review_model="claude-opus-5-5",
        judge_harness="mock",
        judge_model="gpt-6-astra",
        adjudicate_unmatched=True,
        judge_harness_instance=_FailingJudge(),
        review_runner=_runner_fail,
        out_dir=tmp_path / "out-fail",
    )
    sel_fail = out_fail["selected_profile"]
    assert sel_fail["adjudicated_valid_extra"] == 0
    assert sel_fail["fp"] == 6
    assert sel_fail["precision_pct"] == 14
    assert sel_fail["resolved_judge_model"] == "gpt-6-astra"
    err_blob = "\n".join(sel_fail["adjudication_errors"])
    assert "exited with code 2" in err_blob
    assert "duplicate finding_index=0" in err_blob
    assert "unexpected finding_index=True" in err_blob
    assert "Invalid adjudication verdict 'bogus' for index 0" in err_blob
    assert "omitted finding_index=2" in err_blob
    assert "sk_test_" not in err_blob

    # Fail-closed when judge_harness.run raises HarnessError
    from anvil_review.harnesses import HarnessError

    class _RaisingJudge(MockHarness):
        def run(self, **kwargs: Any) -> HarnessResult:
            raise HarnessError("Bearer sk_test_9876543210secret adjudicator crashed")

    out_exc = run_evaluation(
        manifest,
        profile="single_pass",
        review_harness="claude",
        review_model="claude-opus-5-5",
        judge_harness="mock",
        judge_model="gpt-6-astra",
        adjudicate_unmatched=True,
        judge_harness_instance=_RaisingJudge(),
        review_runner=_runner,
        out_dir=tmp_path / "out-exc",
    )
    sel_exc = out_exc["selected_profile"]
    assert sel_exc["adjudicated_valid_extra"] == 0
    assert sel_exc["fp"] == 3
    assert any("adjudicator invocation failed" in e for e in sel_exc["adjudication_errors"])
    assert "sk_test_" not in "\n".join(sel_exc["adjudication_errors"])

    # Identical duplicate finding_index (both valid) must ALSO fail closed to false_positive
    class _DupValidJudge(MockHarness):
        def run(self, **kwargs: Any) -> HarnessResult:
            return HarnessResult(
                harness="mock",
                model="gpt-6-astra",
                command=["mock"],
                exit_code=0,
                stdout=json.dumps(
                    {
                        "verdicts": [
                            {"finding_index": 1, "verdict": "valid_unannotated_defect", "reason": "first"},
                            {"finding_index": 1, "verdict": "valid_unannotated_defect", "reason": "dup"},
                        ]
                    }
                ),
                stderr="",
                duration_s=0.1,
                resolved_model="gpt-6-astra",
            )

    manifest_single = CorpusManifest(corpus_id="adj-dup", version="1.0", cases=[d_bug])
    out_dup = run_evaluation(
        manifest_single,
        profile="single_pass",
        review_harness="claude",
        review_model="claude-opus-5-5",
        judge_harness="mock",
        judge_model="gpt-6-astra",
        adjudicate_unmatched=True,
        judge_harness_instance=_DupValidJudge(),
        review_runner=_runner,
        out_dir=tmp_path / "out-dup",
    )
    assert out_dup["selected_profile"]["adjudicated_valid_extra"] == 0
    assert out_dup["selected_profile"]["fp"] == 1
    assert any("duplicate finding_index=1" in e for e in out_dup["selected_profile"]["adjudication_errors"])


def test_adjudicate_unmatched_validation_guards(tmp_path: Path) -> None:
    c = EvalCase(
        case_id="c1",
        is_clean_control=False,
        source="local",
        language="python",
        title="t",
        fixtures={"base_files": {"a.py": "x=1\n"}, "head_files": {"a.py": "x=2\n"}},
        expected_defects=[ExpectedDefect(id="D1", path="a.py", line_start=1, line_end=1)],
    )
    manifest = CorpusManifest(corpus_id="v", version="1.0", cases=[c])

    # Self-judging rejected
    with pytest.raises(EvalConfigError, match="Self-judging configuration rejected"):
        run_evaluation(
            manifest,
            profile="single_pass",
            review_harness="claude",
            review_model="claude-opus-5-5",
            judge_harness="claude",
            judge_model="claude-sonnet-4",
            adjudicate_unmatched=True,
            out_dir=tmp_path / "o1",
        )

    # Non-mock judge without explicit judge_model rejected unless allow_default_model=True
    with pytest.raises(EvalConfigError, match="requires explicit judge_model"):
        run_evaluation(
            manifest,
            profile="single_pass",
            review_harness="claude",
            review_model="claude-opus-5-5",
            judge_harness="codex",
            adjudicate_unmatched=True,
            out_dir=tmp_path / "o2",
        )

    # Mock judge instance rejected with status="measured"
    with pytest.raises(EvalConfigError, match="status='measured' is not allowed"):
        run_evaluation(
            manifest,
            profile="single_pass",
            review_harness="claude",
            review_model="claude-opus-5-5",
            judge_harness="mock",
            judge_model="gpt-6-astra",
            adjudicate_unmatched=True,
            judge_harness_instance=MockHarness(),
            status="measured",
            out_dir=tmp_path / "o3",
        )

    # Conflicting judge_harness vs judge_harness_instance.name rejected in run_evaluation and run_ablation
    with pytest.raises(EvalConfigError, match="conflicts with judge_harness_instance.name"):
        run_evaluation(
            manifest,
            profile="single_pass",
            review_harness="claude",
            review_model="claude-opus-5-5",
            judge_harness="codex",
            judge_model="gpt-6-astra",
            adjudicate_unmatched=True,
            judge_harness_instance=ClaudeHarness(),
            out_dir=tmp_path / "o4",
        )

    with pytest.raises(EvalConfigError, match="conflicts with judge_harness_instance.name"):
        run_ablation(
            manifest,
            profiles=("single_pass",),
            review_harness="claude",
            review_model="claude-opus-5-5",
            judge_harness="codex",
            judge_model="gpt-6-astra",
            adjudicate_unmatched=True,
            judge_harness_instance=MockHarness(),
            out_dir=tmp_path / "o5",
        )

    # run_ablation enforces the same self-judging and explicit judge_model guards
    with pytest.raises(EvalConfigError, match="Self-judging configuration rejected"):
        run_ablation(
            manifest,
            profiles=("single_pass",),
            review_harness="claude",
            review_model="claude-opus-5-5",
            judge_harness="claude",
            judge_model="claude-sonnet-4",
            adjudicate_unmatched=True,
            out_dir=tmp_path / "o6",
        )

    with pytest.raises(EvalConfigError, match="requires explicit judge_model"):
        run_ablation(
            manifest,
            profiles=("single_pass",),
            review_harness="claude",
            review_model="claude-opus-5-5",
            judge_harness="codex",
            adjudicate_unmatched=True,
            out_dir=tmp_path / "o7",
        )
