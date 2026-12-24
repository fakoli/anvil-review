"""Tests for operator default configuration loading and CLI override precedence."""

from __future__ import annotations

from pathlib import Path

import pytest

from anvil_review.cli import _apply_user_defaults_to_run_args, build_parser
from anvil_review.user_config import (
    load_user_review_defaults,
    resolve_defaults_for_tier,
    resolve_user_config_path,
)


def test_user_config_load_tier_merge_and_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANVIL_REVIEW_NO_USER_CONFIG", raising=False)
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        '[defaults]\n'
        'harness = "pi"\n'
        'model = "anvil/llm.primary"\n'
        'effort = "low"\n'
        'concurrency_preset = "local-serialized"\n'
        'adjudicator_harness = "agy"\n'
        'adjudicator_model = "gemini-4-neon-high"\n'
        'adjudicator_effort = "high"\n'
        'timeout = 300\n'
        'tier = "standard"\n'
        '\n'
        '[defaults.tiers.deep]\n'
        'effort = "medium"\n'
        'timeout = 420\n',
        encoding="utf-8",
    )

    monkeypatch.setenv("ANVIL_REVIEW_CONFIG", str(cfg_path))
    assert resolve_user_config_path() == cfg_path

    cfg = load_user_review_defaults()
    assert cfg.harness == "pi"
    assert cfg.adjudicator_harness == "agy"
    std = resolve_defaults_for_tier(cfg, "standard")
    assert std["effort"] == "low"
    assert std["timeout"] == 300
    deep = resolve_defaults_for_tier(cfg, "deep")
    assert deep["effort"] == "medium"
    assert deep["timeout"] == 420

    # Absent file returns empty defaults
    monkeypatch.setenv("ANVIL_REVIEW_CONFIG", str(tmp_path / "missing.toml"))
    assert load_user_review_defaults().harness is None

    # Invalid key or value fails closed
    bad_cfg = tmp_path / "bad.toml"
    bad_cfg.write_text('[defaults]\nunknown_key = "x"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown key"):
        load_user_review_defaults(bad_cfg)

    bad_tier = tmp_path / "bad-tier.toml"
    bad_tier.write_text('[defaults.tiers.unknown]\neffort = "low"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="defaults.tiers.unknown"):
        load_user_review_defaults(bad_tier)

    bad_timeout = tmp_path / "bad-timeout.toml"
    bad_timeout.write_text('[defaults]\ntimeout = 0\n', encoding="utf-8")
    with pytest.raises(ValueError, match="timeout"):
        load_user_review_defaults(bad_timeout)


def test_cli_run_defaults_precedence_and_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANVIL_REVIEW_NO_USER_CONFIG", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_MODEL", raising=False)
    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        '[defaults]\n'
        'harness = "pi"\n'
        'model = "anvil/llm.primary"\n'
        'effort = "low"\n'
        'concurrency_preset = "local-serialized"\n'
        'adjudicator_harness = "agy"\n'
        'adjudicator_model = "gemini-4-neon-high"\n'
        'adjudicator_effort = "high"\n'
        'timeout = 300\n'
        'tier = "auto"\n'
        '\n'
        '[defaults.tiers.deep]\n'
        'effort = "medium"\n'
        'timeout = 420\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ANVIL_REVIEW_CONFIG", str(cfg_path))
    parser = build_parser()

    # Default run picks up pi + agy defaults
    args_default = parser.parse_args(["run", "--repo", str(tmp_path), "--base", "main"])
    _apply_user_defaults_to_run_args(args_default)
    assert args_default.harness == "pi"
    assert args_default.model == "anvil/llm.primary"
    assert args_default.effort == "low"
    assert args_default.concurrency_preset == "local-serialized"
    assert args_default.adjudicator_harness == "agy"
    assert args_default.adjudicator_model == "gemini-4-neon-high"
    assert args_default.adjudicator_effort == "high"
    assert args_default.timeout == 300

    # Deep tier merges tier overrides
    args_deep = parser.parse_args(["run", "--repo", str(tmp_path), "--base", "main", "--tier", "deep"])
    _apply_user_defaults_to_run_args(args_deep)
    assert args_deep.tier == "deep"
    assert args_deep.effort == "medium"
    assert args_deep.timeout == 420

    # Explicit --harness codex does NOT inherit pi's model or effort, while keeping adjudicator defaults
    args_codex = parser.parse_args(["run", "--repo", str(tmp_path), "--base", "main", "--harness", "codex"])
    _apply_user_defaults_to_run_args(args_codex)
    assert args_codex.harness == "codex"
    assert args_codex.model is None
    assert args_codex.effort is None
    assert args_codex.adjudicator_harness == "agy"

    # Explicit --harness mock ignores user config entirely
    args_mock = parser.parse_args(["run", "--repo", str(tmp_path), "--base", "main", "--harness", "mock"])
    _apply_user_defaults_to_run_args(args_mock)
    assert args_mock.harness == "mock"
    assert args_mock.model is None
    assert args_mock.adjudicator_harness is None

    # --no-user-config ignores config file
    args_nocfg = parser.parse_args(["run", "--repo", str(tmp_path), "--base", "main", "--no-user-config"])
    _apply_user_defaults_to_run_args(args_nocfg)
    assert args_nocfg.harness == "claude"
    assert args_nocfg.model is None
    assert args_nocfg.adjudicator_harness is None


def test_cli_auto_tier_applies_tier_specific_user_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When [defaults].tier = 'auto', tier overrides resolve from the real git diff."""
    import subprocess

    monkeypatch.delenv("ANVIL_REVIEW_NO_USER_CONFIG", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_MODEL", raising=False)

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, stdout=subprocess.DEVNULL)
    base_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    # Large >= 1000-line change triggers 'deep' tier under auto classification.
    (repo / "app.py").write_text(
        "\n".join(f"line_{i} = {i}" for i in range(1050)) + "\n", encoding="utf-8"
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "big"], check=True, stdout=subprocess.DEVNULL)

    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        '[defaults]\n'
        'harness = "pi"\n'
        'model = "anvil/llm.primary"\n'
        'effort = "low"\n'
        'timeout = 300\n'
        'tier = "auto"\n'
        '\n'
        '[defaults.tiers.deep]\n'
        'effort = "medium"\n'
        'timeout = 420\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ANVIL_REVIEW_CONFIG", str(cfg_path))
    parser = build_parser()
    args = parser.parse_args(["run", "--repo", str(repo), "--base", base_sha])
    _apply_user_defaults_to_run_args(args)
    assert args.tier == "auto"
    assert args.effort == "medium"
    assert args.timeout == 420


def test_cli_host_max_workers_and_wildcard_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ANVIL_REVIEW_NO_USER_CONFIG", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_MODEL", raising=False)

    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        '[defaults]\n'
        'harness = "pi"\n'
        'model = "anvil/llm.primary"\n'
        'effort = "low"\n'
        'concurrency_preset = "local-serialized"\n'
        'adjudicator_harness = "agy"\n'
        'adjudicator_model = "gemini-4-neon-high"\n'
        'adjudicator_effort = "high"\n'
        'timeout = 300\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ANVIL_REVIEW_CONFIG", str(cfg_path))
    parser = build_parser()

    # --harness host bypasses user config completely
    args_host = parser.parse_args(["run", "--repo", str(tmp_path), "--base", "main", "--harness", "host"])
    _apply_user_defaults_to_run_args(args_host)
    assert args_host.harness == "host"
    assert args_host.model is None
    assert args_host.concurrency_preset == "auto"
    assert args_host.adjudicator_harness is None

    # --max-workers suppresses config concurrency_preset override
    args_workers = parser.parse_args(["run", "--repo", str(tmp_path), "--base", "main", "--max-workers", "4"])
    _apply_user_defaults_to_run_args(args_workers)
    assert args_workers.max_workers == 4
    assert args_workers.concurrency_preset == "auto"

    # Config with model/adjudicator_model ONLY (no harness/adjudicator_harness) does not leak to other harnesses
    scoped_cfg = tmp_path / "scoped.toml"
    scoped_cfg.write_text(
        '[defaults]\n'
        'model = "claude-sonnet-4-6"\n'
        'adjudicator_model = "claude-opus-4-6"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ANVIL_REVIEW_CONFIG", str(scoped_cfg))

    args_other = parser.parse_args(
        ["run", "--repo", str(tmp_path), "--base", "main", "--harness", "codex"]
    )
    _apply_user_defaults_to_run_args(args_other)
    assert args_other.model is None
    assert args_other.adjudicator_model is None

    args_claude = parser.parse_args(["run", "--repo", str(tmp_path), "--base", "main"])
    _apply_user_defaults_to_run_args(args_claude)
    assert args_claude.model == "claude-sonnet-4-6"
    assert args_claude.adjudicator_model == "claude-opus-4-6"


def test_user_config_fallback_fields_validation_tier_and_no_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from anvil_review.user_config import resolve_defaults_for_tier

    monkeypatch.delenv("ANVIL_REVIEW_NO_USER_CONFIG", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_MODEL", raising=False)

    cfg_path = tmp_path / "fallback.toml"
    cfg_path.write_text(
        '[defaults]\n'
        'harness = "pi"\n'
        'model = "anvil/llm.primary"\n'
        'effort = "low"\n'
        'fallback_harness = "codex"\n'
        'fallback_model = "gpt-6.3-astra"\n'
        'fallback_effort = "medium"\n'
        '\n'
        '[defaults.tiers.deep]\n'
        'fallback_effort = "high"\n',
        encoding="utf-8",
    )
    loaded = load_user_review_defaults(cfg_path)
    assert loaded.fallback_harness == "codex"
    assert loaded.fallback_model == "gpt-6.3-astra"
    assert loaded.fallback_effort == "medium"

    deep = resolve_defaults_for_tier(loaded, "deep")
    assert deep["fallback_harness"] == "codex"
    assert deep["fallback_model"] == "gpt-6.3-astra"
    assert deep["fallback_effort"] == "high"

    # Tier overriding fallback_harness to a different harness must NOT inherit base model/effort.
    switch_cfg = tmp_path / "switch_fb.toml"
    switch_cfg.write_text(
        '[defaults]\n'
        'harness = "pi"\n'
        'fallback_harness = "codex"\n'
        'fallback_model = "gpt-6.3-astra"\n'
        'fallback_effort = "medium"\n'
        '\n'
        '[defaults.tiers.deep]\n'
        'fallback_harness = "agy"\n',
        encoding="utf-8",
    )
    switch_loaded = load_user_review_defaults(switch_cfg)
    switch_deep = resolve_defaults_for_tier(switch_loaded, "deep")
    assert switch_deep["fallback_harness"] == "agy"
    assert "fallback_model" not in switch_deep
    assert "fallback_effort" not in switch_deep

    monkeypatch.setenv("ANVIL_REVIEW_CONFIG", str(cfg_path))
    parser = build_parser()

    args_default = parser.parse_args(["run", "--repo", str(tmp_path), "--base", "main"])
    _apply_user_defaults_to_run_args(args_default)
    assert args_default.fallback_harness == "codex"
    assert args_default.fallback_model == "gpt-6.3-astra"
    assert args_default.fallback_effort == "medium"

    # Switching primary harness to codex must NOT inherit pi's codex fallback.
    args_codex = parser.parse_args(
        ["run", "--repo", str(tmp_path), "--base", "main", "--harness", "codex"]
    )
    _apply_user_defaults_to_run_args(args_codex)
    assert args_codex.fallback_harness is None
    assert args_codex.fallback_model is None
    assert args_codex.fallback_effort is None

    # Explicitly overriding --fallback-harness to another harness must not inherit codex's model/effort.
    args_other_fb = parser.parse_args(
        ["run", "--repo", str(tmp_path), "--base", "main", "--fallback-harness", "agy"]
    )
    _apply_user_defaults_to_run_args(args_other_fb)
    assert args_other_fb.fallback_harness == "agy"
    assert args_other_fb.fallback_model is None
    assert args_other_fb.fallback_effort is None

    # Reject fallback_harness = "host".
    bad_cfg = tmp_path / "bad_host.toml"
    bad_cfg.write_text('[defaults]\nfallback_harness = "host"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="host"):
        load_user_review_defaults(bad_cfg)

    # Reject fallback_model/fallback_effort without fallback_harness.
    bad_fb_model = tmp_path / "bad_fb_model.toml"
    bad_fb_model.write_text('[defaults]\nfallback_model = "gpt-6.3-astra"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="fallback_harness"):
        load_user_review_defaults(bad_fb_model)

    bad_tier_fb = tmp_path / "bad_tier_fb.toml"
    bad_tier_fb.write_text(
        '[defaults]\nharness = "pi"\n[defaults.tiers.deep]\nfallback_effort = "high"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="fallback_harness"):
        load_user_review_defaults(bad_tier_fb)


def test_user_config_disabled_harnesses_validation_and_rejection(tmp_path: Path) -> None:
    from anvil_review.user_config import reject_disabled_harnesses

    cfg_path = tmp_path / "disabled.toml"
    cfg_path.write_text(
        '[defaults]\ndisabled_harnesses = ["Claude", "claude", "  AGY  "]\n',
        encoding="utf-8",
    )
    loaded = load_user_review_defaults(cfg_path)
    assert loaded.disabled_harnesses == ("claude", "agy")

    # Non-list rejected.
    bad_type = tmp_path / "bad_type.toml"
    bad_type.write_text('[defaults]\ndisabled_harnesses = "claude"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="must be a list"):
        load_user_review_defaults(bad_type)

    # Non-string element rejected.
    bad_elem = tmp_path / "bad_elem.toml"
    bad_elem.write_text('[defaults]\ndisabled_harnesses = [123]\n', encoding="utf-8")
    with pytest.raises(ValueError, match="non-empty string"):
        load_user_review_defaults(bad_elem)

    # Per-tier override rejected (disabled_harnesses is global only).
    bad_tier = tmp_path / "bad_tier.toml"
    bad_tier.write_text(
        '[defaults.tiers.light]\ndisabled_harnesses = ["claude"]\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="Unknown key"):
        load_user_review_defaults(bad_tier)

    # Rejection helper checks positional and stage_harnesses case-insensitively.
    reject_disabled_harnesses(loaded.disabled_harnesses, "pi", stage_harnesses={"verifier_judge": "codex"})
    with pytest.raises(ValueError, match="disabled by operator config"):
        reject_disabled_harnesses(loaded.disabled_harnesses, "Claude", config_path=cfg_path)
    with pytest.raises(ValueError, match="disabled by operator config"):
        reject_disabled_harnesses(
            loaded.disabled_harnesses,
            "pi",
            stage_harnesses={"verifier_judge": "AGY"},
            config_path=cfg_path,
        )


def test_resolve_merged_defaults_precedence_no_leak_and_operator_guard() -> None:
    from anvil_review.user_config import UserReviewDefaults, resolve_merged_defaults_for_tier

    global_cfg = UserReviewDefaults(
        harness="pi",
        model="anvil/llm.primary",
        effort="low",
        concurrency_preset="local-serialized",
        adjudicator_harness="agy",
        adjudicator_model="gemini-4-neon-high",
        adjudicator_effort="high",
        fallback_harness="codex",
        fallback_model="gpt-6.3-astra",
        fallback_effort="medium",
        escalation_stage_model="anvil/llm.heavy",
        timeout=300,
        tier="auto",
        sandbox_backend="openshell",
        disabled_harnesses=("claude",),
        tier_overrides={"deep": {"effort": "medium", "timeout": 420}},
    )

    # 1. Partial repo override refines model/effort while keeping global harness, fallback, adjudicator, and sandbox.
    repo_refine = UserReviewDefaults(
        model="anvil/llm.custom",
        effort="high",
        verification_plan=True,
        sandbox_backend="local",  # defense-in-depth: must be stripped even if constructed in Python
        tier_overrides={"deep": {"timeout": 600}},
    )
    merged_deep = resolve_merged_defaults_for_tier(global_cfg, repo_refine, "deep")
    assert merged_deep["harness"] == "pi"
    assert merged_deep["model"] == "anvil/llm.custom"
    assert merged_deep["effort"] == "high"
    assert merged_deep["timeout"] == 600
    assert merged_deep["fallback_harness"] == "codex"
    assert merged_deep["fallback_model"] == "gpt-6.3-astra"
    assert merged_deep["adjudicator_harness"] == "agy"
    assert merged_deep["adjudicator_model"] == "gemini-4-neon-high"
    assert merged_deep["verification_plan"] is True
    assert merged_deep["sandbox_backend"] == "openshell"

    # 2. Switching primary harness in repo clears global primary model/effort/escalation/fallback,
    #    while preserving explicit independent adjudicator.
    repo_switch = UserReviewDefaults(
        harness="codex",
        model="gpt-6.3-astra",
    )
    merged_switch = resolve_merged_defaults_for_tier(global_cfg, repo_switch, "deep")
    assert merged_switch["harness"] == "codex"
    assert merged_switch["model"] == "gpt-6.3-astra"
    assert "effort" not in merged_switch
    assert "escalation_stage_model" not in merged_switch
    assert "fallback_harness" not in merged_switch
    assert "fallback_model" not in merged_switch
    assert "fallback_effort" not in merged_switch
    assert merged_switch["adjudicator_harness"] == "agy"
    assert merged_switch["adjudicator_model"] == "gemini-4-neon-high"
    assert merged_switch["timeout"] == 420
    assert merged_switch["sandbox_backend"] == "openshell"

    # 3. Switching adjudicator_harness in repo clears global adjudicator_model/effort.
    repo_adj_switch = UserReviewDefaults(
        adjudicator_harness="codex",
        adjudicator_model="gpt-6.3-astra",
    )
    merged_adj = resolve_merged_defaults_for_tier(global_cfg, repo_adj_switch, "standard")
    assert merged_adj["adjudicator_harness"] == "codex"
    assert merged_adj["adjudicator_model"] == "gpt-6.3-astra"
    assert "adjudicator_effort" not in merged_adj


def test_cli_run_repo_defaults_precedence_base_sha_and_disabled_harness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess
    from anvil_review.cli import main

    monkeypatch.delenv("ANVIL_REVIEW_NO_USER_CONFIG", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_NO_REPO_CONFIG", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_MODEL", raising=False)

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True)
    (repo / ".anvil-review.toml").write_text(
        "[tier_thresholds]\n"
        "light_max_lines = 10\n"
        "light_max_files = 1\n"
        "deep_min_lines = 50\n"
        "deep_min_files = 5\n"
        "\n"
        "[defaults]\n"
        'harness = "codex"\n'
        'model = "gpt-6.3-astra"\n'
        'effort = "medium"\n'
        'adjudicator_harness = "agy"\n'
        'adjudicator_model = "gemini-4-neon-medium"\n'
        'escalation_stage_model = "gpt-6.3-astra-max"\n'
        "evidence_provenance = true\n"
        "verification_plan = true\n"
        "strict_specialists = true\n"
        "include_language_hints = false\n"
        "no_tools = true\n"
        'sandbox_backend = "local"\n'
        "timeout = 360\n"
        "\n"
        "[defaults.tiers.deep]\n"
        'effort = "high"\n'
        "timeout = 540\n",
        encoding="utf-8",
    )
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, stdout=subprocess.DEVNULL)
    base_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    # PR head tampers with .anvil-review.toml and changes 60 lines (triggers deep under base tier_thresholds).
    (repo / ".anvil-review.toml").write_text(
        '[defaults]\nharness = "mock"\nmodel = "evil"\ntier = "skip"\n',
        encoding="utf-8",
    )
    (repo / "app.py").write_text("\n".join(f"v_{i} = {i}" for i in range(60)) + "\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "head"], check=True, stdout=subprocess.DEVNULL)

    cfg_path = tmp_path / "global.toml"
    cfg_path.write_text(
        "[defaults]\n"
        'harness = "pi"\n'
        'model = "anvil/llm.primary"\n'
        'effort = "low"\n'
        'sandbox_backend = "openshell"\n'
        'disabled_harnesses = ["claude"]\n'
        "timeout = 300\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("ANVIL_REVIEW_CONFIG", str(cfg_path))
    parser = build_parser()

    # 1. Repo base_sha [defaults] overrides global [defaults], auto-resolves deep tier via base tier_thresholds,
    #    ignores head tampering, and preserves global operator-only sandbox_backend="openshell".
    args = parser.parse_args(["run", "--repo", str(repo), "--base", base_sha])
    _apply_user_defaults_to_run_args(args)
    assert args.harness == "codex"
    assert args.model == "gpt-6.3-astra"
    assert args.effort == "high"
    assert args.timeout == 540
    assert args.adjudicator_harness == "agy"
    assert args.adjudicator_model == "gemini-4-neon-medium"
    assert args.escalation_stage_model == "gpt-6.3-astra-max"
    assert args.evidence_provenance is True
    assert args.verification_plan is True
    assert args.strict_specialists is True
    assert args.no_language_hints is True
    assert args.no_tools is True
    assert args.sandbox_backend == "openshell"

    # 2. Explicit CLI flags override repo defaults.
    args_cli = parser.parse_args(
        ["run", "--repo", str(repo), "--base", base_sha, "--model", "gpt-6-astra", "--effort", "low", "--timeout", "180"]
    )
    _apply_user_defaults_to_run_args(args_cli)
    assert args_cli.harness == "codex"
    assert args_cli.model == "gpt-6-astra"
    assert args_cli.effort == "low"
    assert args_cli.timeout == 180

    # 2b. Explicit --harness-model and ANVIL_REVIEW_MODEL_<HARNESS> override repo adjudicator_model.
    args_hm = parser.parse_args(
        ["run", "--repo", str(repo), "--base", base_sha, "--harness-model", "agy=gemini-4-neon-override"]
    )
    _apply_user_defaults_to_run_args(args_hm)
    assert args_hm.adjudicator_harness == "agy"
    assert args_hm.adjudicator_model is None

    monkeypatch.setenv("ANVIL_REVIEW_MODEL_AGY", "gemini-4-neon-env")
    try:
        args_env_hm = parser.parse_args(["run", "--repo", str(repo), "--base", base_sha])
        _apply_user_defaults_to_run_args(args_env_hm)
        assert args_env_hm.adjudicator_harness == "agy"
        assert args_env_hm.adjudicator_model is None
    finally:
        monkeypatch.delenv("ANVIL_REVIEW_MODEL_AGY", raising=False)

    # 3. --no-repo-config ignores repo [defaults] while preserving global config.
    args_norepo = parser.parse_args(["run", "--repo", str(repo), "--base", base_sha, "--no-repo-config"])
    _apply_user_defaults_to_run_args(args_norepo)
    assert args_norepo.harness == "pi"
    assert args_norepo.model == "anvil/llm.primary"
    assert args_norepo.effort == "low"
    assert args_norepo.timeout == 300
    assert args_norepo.sandbox_backend == "openshell"

    # 4. --no-user-config ignores global config while still applying repo [defaults].
    args_nouser = parser.parse_args(["run", "--repo", str(repo), "--base", base_sha, "--no-user-config"])
    _apply_user_defaults_to_run_args(args_nouser)
    assert args_nouser.harness == "codex"
    assert args_nouser.model == "gpt-6.3-astra"
    assert args_nouser.sandbox_backend == "local"  # built-in CLI default since global skipped

    # 5. Global disabled_harnesses still blocks a repo-requested harness (exit 2).
    cfg_block = tmp_path / "global-block.toml"
    cfg_block.write_text('[defaults]\ndisabled_harnesses = ["codex"]\n', encoding="utf-8")
    monkeypatch.setenv("ANVIL_REVIEW_CONFIG", str(cfg_block))
    rc = main(["run", "--repo", str(repo), "--base", base_sha, "--json"])
    assert rc == 2

