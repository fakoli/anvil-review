"""Tests for stage-specific fallbacks, USD cost tracking, and cost caps."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any

import pytest

from anvil_review.case_store import load_case
from anvil_review.cli import main as cli_main
from anvil_review.coordinator import (
    CoordinatorConfig,
    PreparedCheckout,
    ReviewCoordinator,
    validate_coordinator_models,
)
from anvil_review.harnesses import (
    AgyHarness,
    ClaudeHarness,
    CodexHarness,
    MockHarness,
    PiHarness,
    ReviewHarness,
)
from anvil_review.models import HarnessResult, StageTelemetry
from anvil_review.pipeline import run_review_pipeline
from anvil_review.pricing import (
    estimate_stage_cost,
    format_cost_usd,
    is_local_model,
    resolve_model_pricing,
    summarize_round_cost,
)
from anvil_review.profile import format_profile_text, profile_case_dir
from anvil_review.queue_store import QueueStore, ReviewJob
from anvil_review.user_config import (
    UserReviewDefaults,
    load_user_review_defaults,
    parse_repo_review_defaults,
    resolve_defaults_for_tier,
    resolve_merged_defaults_for_tier,
)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp_path: Path, *, repo_toml: str | None = None) -> tuple[Path, str, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "dev@example.test")
    _git(repo, "config", "user.name", "Dev")
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    if repo_toml is not None:
        (repo / ".anvil-review.toml").write_text(repo_toml, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    base_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "app.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n\n"
        "def sub(a: int, b: int) -> int:\n    return a - b\n",
        encoding="utf-8",
    )
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "add sub")
    head_sha = _git(repo, "rev-parse", "HEAD")
    return repo, base_sha, head_sha


class _FakeHarness(ReviewHarness):
    """Configurable in-memory harness for fallback and cost-cap tests."""

    def __init__(
        self,
        name: str,
        *,
        fail: bool = False,
        cost_usd: float | None = None,
        input_tokens: int | None = None,
        cached_input_tokens: int | None = None,
        output_tokens: int | None = None,
        output_text: str | None = None,
        judge_json: bool = False,
    ) -> None:
        super().__init__()
        self.name = name
        self.binary = name
        self.confinement_mode = "test"
        self._fail = fail
        self._cost_usd = cost_usd
        self._input_tokens = input_tokens
        self._cached_input_tokens = cached_input_tokens
        self._output_tokens = output_tokens
        self._output_text = output_text
        self._judge_json = judge_json
        self.calls: list[dict[str, Any]] = []

    def build_command(self, **kwargs: Any) -> list[str]:
        return [self.binary]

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
        del cwd, timeout_s, executor
        self.calls.append({"model": model, "effort": effort, "has_schema": json_schema is not None})
        tel = StageTelemetry(
            prompt_chars=len(prompt) + len(system_prompt),
            output_chars=0,
            input_tokens=self._input_tokens,
            cached_input_tokens=self._cached_input_tokens,
            output_tokens=self._output_tokens,
            cost_usd=self._cost_usd,
            cost_source="reported" if self._cost_usd is not None else None,
        )
        c_usd, c_src = estimate_stage_cost(tel, model=model, harness=self.name)
        tel.cost_usd = c_usd
        tel.cost_source = c_src
        if self._fail:
            return HarnessResult(
                harness=self.name,
                model=model,
                command=[self.binary],
                exit_code=1,
                stdout="",
                stderr=f"{self.name} simulated failure",
                duration_s=0.1,
                resolved_model=model,
                telemetry=tel,
            )
        if json_schema is not None or self._judge_json:
            if isinstance(json_schema, dict) and "verification_steps" in str(json_schema):
                out = json.dumps(
                    {
                        "summary": "Run pytest",
                        "verification_steps": [
                            {"step": "pytest", "command": "pytest -q", "expected": "pass"}
                        ],
                        "risk_notes": [],
                    }
                )
            else:
                out = json.dumps(
                    {
                        "schema_version": "1.0",
                        "recommendation": "Approve",
                        "summary_markdown": f"Verified by {self.name}/{model}.",
                        "findings": [],
                        "dropped_findings": [],
                    }
                )
        else:
            out = self._output_text or (
                f"Analysis by {self.name}/{model}.\n\n"
                "CANDIDATE_CLAIMS_JSON\n```json\n[]\n```\n"
            )
        tel.output_chars = len(out)
        return HarnessResult(
            harness=self.name,
            model=model,
            command=[self.binary],
            exit_code=0,
            stdout=out,
            stderr="",
            duration_s=0.05,
            resolved_model=model,
            telemetry=tel,
        )


def test_pricing_local_and_estimated_rates() -> None:
    assert is_local_model("anvil/llm.primary", harness="pi")
    assert is_local_model("mock", harness="mock")
    assert not is_local_model("gemini-helium-medium", harness="agy")

    tel_local = StageTelemetry(input_tokens=500_000, output_tokens=5_000)
    assert estimate_stage_cost(tel_local, model="anvil/llm.primary", harness="pi") == (0.0, "local")

    helium_rate = resolve_model_pricing("gemini-helium-medium", harness="agy")
    luna_rate = resolve_model_pricing("gpt-6-luna", harness="codex")
    reserve_rate = resolve_model_pricing("gpt-reserve", harness="codex")
    neon_rate = resolve_model_pricing("gemini-4-neon-medium", harness="agy")
    astra_rate = resolve_model_pricing("gpt-6.3-astra", harness="codex")
    assert (
        helium_rate is not None
        and luna_rate is not None
        and reserve_rate is not None
        and neon_rate is not None
        and astra_rate is not None
    )
    assert (
        helium_rate.input_per_mtok
        < luna_rate.input_per_mtok
        < neon_rate.input_per_mtok
        < astra_rate.input_per_mtok
    )
    assert luna_rate == reserve_rate

    # Verify cached tokens are charged at cached rate and not double-counted.
    tel = StageTelemetry(input_tokens=100_000, cached_input_tokens=80_000, output_tokens=2_000)
    usd, src = estimate_stage_cost(tel, model="gemini-4-neon-medium", harness="agy")
    assert src == "estimated"
    # uncached=20k * 1.25/1M = 0.025, cached=80k * 0.3125/1M = 0.025, out=2k * 10/1M = 0.020 => 0.070
    assert usd == pytest.approx(0.07, abs=1e-6)

    # Reported cost takes precedence over token estimate.
    tel_rep = StageTelemetry(
        input_tokens=100_000,
        output_tokens=2_000,
        cost_usd=0.042,
        cost_source="reported",
    )
    assert estimate_stage_cost(tel_rep, model="gemini-4-neon-medium", harness="agy") == (
        0.042,
        "reported",
    )
    assert format_cost_usd(0.0) == "$0.00"
    assert format_cost_usd(0.07) == "$0.0700"
    assert format_cost_usd(None) == "n/a"


def test_harness_telemetry_extracts_agy_cache_read_and_reported_costs() -> None:
    agy = AgyHarness()
    agy_ndjson = json.dumps(
        {
            "event": "result",
            "result": {
                "response": "OK",
                "usage": {
                    "input_tokens": 33683,
                    "output_tokens": 2000,
                    "cache_read_tokens": 28092,
                },
            },
        }
    )
    tel_agy = agy._extract_telemetry(agy_ndjson, prompt_chars=100, output_chars=2)
    assert tel_agy.input_tokens == 33683
    assert tel_agy.cached_input_tokens == 28092
    assert tel_agy.output_tokens == 2000
    est_usd, est_src = estimate_stage_cost(tel_agy, model="gemini-4-neon-medium", harness="agy")
    assert est_src == "estimated"
    assert est_usd is not None and est_usd < 0.05

    claude = ClaudeHarness()
    claude_json = json.dumps(
        {
            "type": "result",
            "result": "OK",
            "total_cost_usd": 0.1234,
            "usage": {"input_tokens": 1000, "output_tokens": 200},
        }
    )
    tel_claude = claude._extract_telemetry(claude_json)
    assert tel_claude.cost_usd == pytest.approx(0.1234, abs=1e-6)
    assert tel_claude.cost_source == "reported"

    pi = PiHarness()
    pi_ndjson = "\n".join(
        [
            json.dumps({"type": "session"}),
            json.dumps(
                {
                    "type": "message_end",
                    "message": {
                        "role": "assistant",
                        "usage": {
                            "input": 1000,
                            "cacheRead": 500,
                            "output": 200,
                            "cost": {"total": 0.015},
                        },
                    },
                }
            ),
        ]
    )
    tel_pi = pi._extract_telemetry(pi_ndjson)
    assert tel_pi.cost_usd == pytest.approx(0.015, abs=1e-6)
    assert tel_pi.cost_source == "reported"

    codex = CodexHarness()
    codex_ndjson = json.dumps(
        {
            "type": "turn.completed",
            "cost_usd": 0.088,
            "usage": {"input_tokens": 10000, "cached_input_tokens": 5000, "output_tokens": 300},
        }
    )
    tel_codex = codex._extract_telemetry(codex_ndjson)
    assert tel_codex.cost_usd == pytest.approx(0.088, abs=1e-6)
    assert tel_codex.cost_source == "reported"


def test_user_and_repo_config_stage_fallbacks_and_operator_cost_cap_ceiling(
    tmp_path: Path,
) -> None:
    user_toml = tmp_path / "config.toml"
    user_toml.write_text(
        """
[defaults]
harness = "pi"
model = "anvil/llm.primary"
effort = "low"
fallback_harness = "agy"
fallback_model = "gemini-helium-medium"
fallback_effort = "medium"
adjudicator_harness = "agy"
adjudicator_model = "gemini-4-neon-medium"
adjudicator_effort = "medium"
adjudicator_fallback_harness = "codex"
adjudicator_fallback_model = "gpt-6.3-astra"
adjudicator_fallback_effort = "medium"
max_cost_usd = 0.50

[defaults.tiers.deep]
max_cost_usd = 1.00
""".strip()
        + "\n",
        encoding="utf-8",
    )
    user_cfg = load_user_review_defaults(user_toml)
    assert user_cfg.adjudicator_fallback_harness == "codex"
    assert user_cfg.adjudicator_fallback_model == "gpt-6.3-astra"
    assert user_cfg.adjudicator_fallback_effort == "medium"
    assert user_cfg.max_cost_usd == 0.50

    # Repo attempting to raise max_cost_usd above operator ceiling is clamped to operator cap.
    warnings: list[str] = []
    repo_raise = parse_repo_review_defaults({"max_cost_usd": 25.0}, warnings)
    assert not warnings
    merged_std = resolve_merged_defaults_for_tier(user_cfg, repo_raise, "standard")
    assert merged_std["max_cost_usd"] == 0.50
    merged_deep = resolve_merged_defaults_for_tier(user_cfg, repo_raise, "deep")
    assert merged_deep["max_cost_usd"] == 1.00

    # Repo tightening max_cost_usd below operator ceiling is honored.
    repo_tight = parse_repo_review_defaults({"max_cost_usd": 0.20}, warnings)
    merged_tight = resolve_merged_defaults_for_tier(user_cfg, repo_tight, "standard")
    assert merged_tight["max_cost_usd"] == 0.20

    # Switching adjudicator_harness clears stale adjudicator_fallback_* unless re-specified.
    repo_switch_adj = parse_repo_review_defaults(
        {"adjudicator_harness": "codex", "adjudicator_model": "gpt-6.3-astra"}, warnings
    )
    merged_sw = resolve_merged_defaults_for_tier(user_cfg, repo_switch_adj, "standard")
    assert merged_sw["adjudicator_harness"] == "codex"
    assert "adjudicator_fallback_harness" not in merged_sw
    assert "adjudicator_fallback_model" not in merged_sw

    # Validation rejects negative max_cost_usd and orphan adjudicator_fallback_model.
    bad_toml = tmp_path / "bad.toml"
    bad_toml.write_text("[defaults]\nmax_cost_usd = -0.1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="max_cost_usd"):
        load_user_review_defaults(bad_toml)

    bad_fb = tmp_path / "bad_fb.toml"
    bad_fb.write_text("[defaults]\nadjudicator_fallback_model = 'gpt-6.3-astra'\n", encoding="utf-8")
    with pytest.raises(ValueError, match="adjudicator_fallback_harness"):
        load_user_review_defaults(bad_fb)

    # Zero-dollar cap is valid.
    zero_toml = tmp_path / "zero.toml"
    zero_toml.write_text("[defaults]\nmax_cost_usd = 0.0\n", encoding="utf-8")
    assert load_user_review_defaults(zero_toml).max_cost_usd == 0.0


def test_pipeline_separate_reviewer_and_adjudicator_fallbacks(tmp_path: Path) -> None:
    repo, base_sha, head_sha = _init_repo(tmp_path)
    out_dir = tmp_path / "case-separate-fb"

    # Case 1: Primary reviewer (pi) fails -> reviewer stages fall back to agy/helium,
    # while adjudicator STILL runs primary agy/neon-medium (NOT falsely routed to codex!).
    pi_fail = _FakeHarness("pi", fail=True)
    agy_ok = _FakeHarness("agy", input_tokens=50_000, cached_input_tokens=40_000, output_tokens=500)
    codex_backup = _FakeHarness("codex", input_tokens=50_000, output_tokens=500)

    res = run_review_pipeline(
        repo=str(repo),
        base_ref=base_sha,
        head_ref=head_sha,
        out_dir=str(out_dir),
        harness_name="pi",
        model="anvil/llm.primary",
        effort="low",
        stage_harnesses={"verifier_judge": "agy"},
        stage_models={"verifier_judge": "gemini-4-neon-medium"},
        stage_efforts={"verifier_judge": "medium"},
        fallback_harness="agy",
        fallback_model="gemini-helium-medium",
        fallback_effort="medium",
        adjudicator_fallback_harness="codex",
        adjudicator_fallback_model="gpt-6.3-astra",
        adjudicator_fallback_effort="medium",
        tier="light",
        harness_instances={"pi": pi_fail, "agy": agy_ok, "codex": codex_backup},
    )
    assert res["ok"] is True
    assert res["fallback_activated"] is True
    assert res["stage_harnesses"]["correctness_invariants"] == "agy"
    assert res["stage_models"]["correctness_invariants"] == "gemini-helium-medium"
    assert res["stage_harnesses"]["verifier_judge"] == "agy"
    assert res["stage_models"]["verifier_judge"] == "gemini-4-neon-medium"
    assert codex_backup.calls == []  # Adjudicator primary succeeded; codex backup untouched!
    assert isinstance(res["cost_usd"], float) and res["cost_usd"] > 0.0

    # Case 2: Reviewer (pi) succeeds, adjudicator (agy) fails -> adjudicator falls back to codex/gpt-6.3-astra.
    out_dir2 = tmp_path / "case-adj-fb"
    pi_ok = _FakeHarness("pi", input_tokens=40_000, output_tokens=500)
    agy_fail = _FakeHarness("agy", fail=True)
    codex_ok = _FakeHarness("codex", input_tokens=40_000, cached_input_tokens=20_000, output_tokens=400)

    res2 = run_review_pipeline(
        repo=str(repo),
        base_ref=base_sha,
        head_ref=head_sha,
        out_dir=str(out_dir2),
        harness_name="pi",
        model="anvil/llm.primary",
        effort="low",
        stage_harnesses={"verifier_judge": "agy"},
        stage_models={"verifier_judge": "gemini-4-neon-medium"},
        stage_efforts={"verifier_judge": "medium"},
        fallback_harness="agy",
        fallback_model="gemini-helium-medium",
        fallback_effort="medium",
        adjudicator_fallback_harness="codex",
        adjudicator_fallback_model="gpt-6.3-astra",
        adjudicator_fallback_effort="medium",
        tier="light",
        harness_instances={"pi": pi_ok, "agy": agy_fail, "codex": codex_ok},
    )
    assert res2["ok"] is True
    assert res2["fallback_activated"] is True
    assert res2["stage_harnesses"]["correctness_invariants"] == "pi"
    assert res2["stage_harnesses"]["verifier_judge"] == "codex"
    assert res2["stage_models"]["verifier_judge"] == "gpt-6.3-astra"
    assert res2["stage_efforts"]["verifier_judge"] == "medium"
    assert len(codex_ok.calls) == 1
    assert res2["diff_summary"]["adjudicator_fallback_harness"] == "codex"


def test_pipeline_cost_cap_aborts_before_judge_and_skips_verification_plan(
    tmp_path: Path,
) -> None:
    repo, base_sha, head_sha = _init_repo(tmp_path)

    # Cap exceeded during Stage 2 -> Stage 3 judge must NOT run.
    out_abort = tmp_path / "case-cap-abort"
    spec_expensive = _FakeHarness("agy", cost_usd=0.35)
    judge_sentinel = _FakeHarness("codex", cost_usd=0.10)

    res = run_review_pipeline(
        repo=str(repo),
        base_ref=base_sha,
        head_ref=head_sha,
        out_dir=str(out_abort),
        harness_name="agy",
        model="gemini-helium-medium",
        stage_harnesses={"verifier_judge": "codex"},
        stage_models={"verifier_judge": "gpt-6.3-astra"},
        tier="light",
        max_workers=1,
        max_cost_usd=0.25,
        harness_instances={"agy": spec_expensive, "codex": judge_sentinel},
    )
    assert res["ok"] is False
    assert res["status"] == "failed"
    assert "Cost cap exceeded" in str(res["status_reason"])
    assert judge_sentinel.calls == []
    assert res["cost_summary"]["cap_exceeded"] is True
    assert res["cost_summary"]["max_cost_usd"] == 0.25
    assert res["cost_usd"] == pytest.approx(0.35, abs=1e-6)

    # Rendered Case File and profile both expose cost and cap status.
    case_html = (out_abort / "case.html").read_text(encoding="utf-8")
    case_md = (out_abort / "case.md").read_text(encoding="utf-8")
    pr_md = (out_abort / "pr-comment.md").read_text(encoding="utf-8")
    assert "<th>Cost</th>" in case_html
    assert "EXCEEDED" in case_html
    assert "**Cost:**" in case_md
    assert "**Review Cost:**" in pr_md

    prof = profile_case_dir(out_abort)
    assert prof["cost"]["cap_exceeded"] is True
    assert prof["cost"]["total_cost_usd"] == pytest.approx(0.35, abs=1e-6)
    prof_text = format_profile_text(prof)
    assert "Cost: total=$0.3500, cap=$0.2500 [EXCEEDED]" in prof_text

    # Cap exceeded after Stage 3 completes -> Stage 3.5 verification_plan skipped, Approve kept.
    out_vp = tmp_path / "case-cap-vp"
    pi_free = _FakeHarness("pi", input_tokens=10_000, output_tokens=500)
    agy_judge = _FakeHarness("agy", cost_usd=0.30)
    res_vp = run_review_pipeline(
        repo=str(repo),
        base_ref=base_sha,
        head_ref=head_sha,
        out_dir=str(out_vp),
        harness_name="pi",
        model="anvil/llm.primary",
        stage_harnesses={"verifier_judge": "agy"},
        stage_models={"verifier_judge": "gemini-4-neon-medium"},
        tier="light",
        generate_verification_plan=True,
        max_cost_usd=0.20,
        harness_instances={"pi": pi_free, "agy": agy_judge},
    )
    assert res_vp["ok"] is True
    assert res_vp["summary"]["recommendation"] == "Approve"
    assert "verification_plan" not in res_vp["stages"]
    assert res_vp["cost_summary"]["cap_exceeded"] is True
    assert "verification_plan" in res_vp["cost_summary"]["cap_skipped_stages"]

    # Cap exceeded on a failed primary attempt before fallback retry -> cost MUST NOT double-count.
    out_fb_cap = tmp_path / "case-cap-before-fb"
    expensive_fail = _FakeHarness("agy", fail=True, cost_usd=0.35)
    fallback_sentinel = _FakeHarness("codex", cost_usd=0.10)
    res_fb_cap = run_review_pipeline(
        repo=str(repo),
        base_ref=base_sha,
        head_ref=head_sha,
        out_dir=str(out_fb_cap),
        harness_name="agy",
        model="gemini-helium-medium",
        fallback_harness="codex",
        fallback_model="gpt-6.3-astra",
        tier="light",
        max_workers=1,
        max_cost_usd=0.25,
        harness_instances={"agy": expensive_fail, "codex": fallback_sentinel},
    )
    assert res_fb_cap["ok"] is False
    assert fallback_sentinel.calls == []
    assert res_fb_cap["cost_summary"]["cap_exceeded"] is True
    assert res_fb_cap["cost_summary"]["extra_attempt_cost_usd"] == 0.0
    assert res_fb_cap["cost_usd"] == pytest.approx(0.35, abs=1e-6)


def test_pi_no_tools_stdin_payload_includes_no_tools_guard() -> None:
    pi_nt = PiHarness(no_tools=True)
    payload_nt = pi_nt._stdin_payload("diff body", "role prompt")
    assert "interactive tools are disabled" in payload_nt
    assert "DSML" in payload_nt

    pi_default = PiHarness(no_tools=False)
    payload_default = pi_default._stdin_payload("diff body", "role prompt")
    assert "interactive tools are disabled" not in payload_default


def test_run_defaults_do_not_inject_fallbacks_when_primary_harness_is_host(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from anvil_review.cli import _apply_user_defaults_to_run_args, build_parser

    repo, base_sha, head_sha = _init_repo(
        tmp_path,
        repo_toml="""
[defaults]
harness = "pi"
model = "anvil/llm.primary"
fallback_harness = "agy"
fallback_model = "gemini-helium-medium"
adjudicator_harness = "agy"
adjudicator_model = "gemini-4-neon-medium"
adjudicator_fallback_harness = "codex"
adjudicator_fallback_model = "gpt-6.3-astra"
adjudicator_fallback_effort = "medium"
""".strip()
        + "\n",
    )
    monkeypatch.setenv("ANVIL_REVIEW_NO_USER_CONFIG", "1")
    parser = build_parser()
    args = parser.parse_args(
        ["run", "--repo", str(repo), "--base", base_sha, "--head", head_sha, "--harness", "host"]
    )
    _apply_user_defaults_to_run_args(args)
    assert args.harness == "host"
    assert args.fallback_harness is None
    assert args.adjudicator_fallback_harness is None
    assert args.adjudicator_fallback_model is None
    assert args.adjudicator_fallback_effort is None


def test_coordinator_and_cli_wire_adjudicator_fallback_and_cost_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo_toml = """
[defaults]
harness = "mock"
fallback_harness = "mock"
adjudicator_harness = "mock"
adjudicator_fallback_harness = "mock"
max_cost_usd = 5.00
""".strip() + "\n"
    repo, base_sha, head_sha = _init_repo(tmp_path, repo_toml=repo_toml)

    # Coordinator rejects unpinned adjudicator_fallback_harness unless model given.
    cfg_missing = CoordinatorConfig(
        cases_dir=tmp_path / "cases",
        harness_name="mock",
        adjudicator_fallback_harness="codex",
    )
    with pytest.raises(ValueError, match="adjudicator_fallback"):
        validate_coordinator_models(cfg_missing)

    # Coordinator enforces operator max_cost_usd ceiling over repo config.
    store = QueueStore(tmp_path / "q.sqlite3")
    try:
        cfg = CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            harness_name="mock",
            max_cost_usd=0.50,
            use_repo_defaults=True,
        )
        coord = ReviewCoordinator(store, cfg)
        job = ReviewJob(
            job_id="j1",
            repo_full_name="org/repo",
            pr_number=1,
            head_sha=head_sha,
            base_ref=base_sha,
            action_reason="pull_request.opened",
            requester="dev",
            is_fork=False,
            tier_override=None,
            payload_json="{}",
            status="queued",
            debounce_until=0.0,
            created_at="2026-01-01T00:00:00Z",
            updated_at="2026-01-01T00:00:00Z",
        )
        prepared = PreparedCheckout(
            checkout_dir=repo,
            base_ref=base_sha,
            head_ref=head_sha,
            cleanup=lambda: None,
        )
        resolved = coord._resolve_job_execution_config(prepared, job)
        assert resolved["adjudicator_fallback_harness"] == "mock"
        assert resolved["max_cost_usd"] == 0.50  # clamped to operator ceiling!
    finally:
        store.close()

    # CLI serve --check-config emits new fields cleanly.
    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "test-secret")
    monkeypatch.setenv("ANVIL_REVIEW_NO_USER_CONFIG", "1")
    rc = cli_main(
        [
            "serve",
            "--db-path",
            str(tmp_path / "srv.sqlite3"),
            "--cases-dir",
            str(tmp_path / "srv-cases"),
            "--harness",
            "mock",
            "--adjudicator-fallback-harness",
            "mock",
            "--max-cost-usd",
            "0.5",
            "--check-config",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["adjudicator_fallback_harness"] == "mock"
    assert payload["max_cost_usd"] == 0.5
