"""Offline deterministic unit tests for harness doctor and profiler regressions."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from anvil_review.case_store import save_case, save_round_artifact, save_round_record
from anvil_review.cli import main
from anvil_review.doctor import format_doctor_text, run_harness_doctor
from anvil_review.harnesses import AgyHarness
from anvil_review.models import (
    CaseRecord,
    ReviewSummary,
    RoundRecord,
    StageArtifact,
    StageTelemetry,
)
from anvil_review.pricing import is_generic_pricing_match, resolve_model_pricing_match
from anvil_review.profile import (
    detect_case_regressions,
    format_profile_text,
    profile_case_dir,
    profile_eval_receipt,
)


_MOCK_SNAPSHOT = {
    "claude": {"available": False, "binary": "claude", "path": None, "version": None},
    "codex": {"available": True, "binary": "codex", "path": "/usr/bin/codex", "version": "0.180.0"},
    "agy": {"available": True, "binary": "agy", "path": "/usr/bin/agy", "version": "1.6.4"},
    "pi": {"available": True, "binary": "pi", "path": "/usr/bin/pi", "version": "1.10.0"},
    "mock": {"available": True, "binary": "(builtin)", "path": "builtin", "version": "mock-v1"},
}


def _init_git_repo_with_policy(repo_dir: Path, policy_toml: str) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", str(repo_dir)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.email", "ci@example.test"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.name", "CI"],
        check=True,
        capture_output=True,
    )
    (repo_dir / ".anvil-review.toml").write_text(policy_toml, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", ".anvil-review.toml"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-m", "Add policy"],
        check=True,
        capture_output=True,
    )


def test_agy_telemetry_extracts_model_duration_from_completed_steps() -> None:
    agy = AgyHarness()
    events = [
        {"event": "init", "conversation_id": "conv-1"},
        {
            "event": "step_update",
            "step_update": {
                "step_index": 1,
                "state": "ACTIVE",
                "step_type": "agent_response",
            },
        },
        {
            "event": "step_update",
            "step_update": {
                "step_index": 1,
                "state": "DONE",
                "step_type": "agent_response",
                "duration_seconds": 8.25,
            },
        },
        # Duplicate step_index update overwrites rather than double-counting.
        {
            "event": "step_update",
            "step_update": {
                "step_index": 1,
                "state": "DONE",
                "step_type": "agent_response",
                "duration_seconds": 11.79,
            },
        },
        {
            "event": "result",
            "result": {
                "status": "SUCCESS",
                "response": "OK",
                "duration_seconds": 360.03,
                "num_turns": 1,
                "usage": {
                    "input_tokens": 30047,
                    "output_tokens": 1820,
                    "cache_read_tokens": 0,
                },
            },
        },
    ]
    raw_ndjson = "\n".join(json.dumps(e) for e in events)
    tel = agy._extract_telemetry(raw_ndjson, prompt_chars=500, output_chars=2)
    assert tel.model_duration_s == pytest.approx(11.79, abs=1e-3)
    assert tel.input_tokens == 30047
    assert tel.output_tokens == 1820

    round_tripped = StageTelemetry.from_dict(tel.to_dict())
    assert round_tripped is not None
    assert round_tripped.model_duration_s == pytest.approx(11.79, abs=1e-3)


def test_pricing_match_distinguishes_explicit_luna_from_generic_gpt6() -> None:
    needle, pricing = resolve_model_pricing_match("gpt-6-luna", harness="codex")
    assert needle == "gpt-6-luna"
    assert pricing is not None and pricing.input_per_mtok == pytest.approx(0.40)
    assert not is_generic_pricing_match("gpt-6-luna", harness="codex")

    assert is_generic_pricing_match("gpt-6-unlisted-future", harness="codex")


def test_harness_doctor_detects_stalled_mcp_and_terminates_subprocess(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    cfg_dir = fake_home / ".gemini" / "config"
    cfg_dir.mkdir(parents=True)

    fast_srv = tmp_path / "fast_mcp.py"
    fast_srv.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    if 'id' not in msg:\n"
        "        continue\n"
        "    if msg.get('method') == 'initialize':\n"
        "        res = {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'fast', 'version': '1.0'}}\n"
        "    else:\n"
        "        res = {'tools': []}\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )

    hung_srv = tmp_path / "hung_mcp.py"
    hung_srv.write_text(
        "import time\ntime.sleep(30)\n",
        encoding="utf-8",
    )

    (cfg_dir / "mcp_config.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fast-local": {"command": sys.executable, "args": [str(fast_srv)]},
                    "hung-server": {"command": sys.executable, "args": [str(hung_srv)]},
                }
            }
        ),
        encoding="utf-8",
    )

    user_cfg_dir = fake_home / ".config" / "anvil-review"
    user_cfg_dir.mkdir(parents=True)
    (user_cfg_dir / "config.toml").write_text(
        '[defaults]\n'
        'harness = "pi"\n'
        'model = "anvil/llm.primary"\n'
        'fallback_harness = "codex"\n'
        'fallback_model = "gpt-6-luna"\n'
        'adjudicator_harness = "agy"\n'
        'adjudicator_model = "gemini-4-neon-medium"\n'
        'disabled_harnesses = ["claude"]\n',
        encoding="utf-8",
    )

    report = run_harness_doctor(
        home_dir=fake_home,
        mcp_timeout_s=0.35,
        harness_snapshot=_MOCK_SNAPSHOT,
    )
    assert report["ok"] is False
    assert report["failed_count"] == 1
    by_id = {c["id"]: c for c in report["checks"]}
    assert by_id["mcp_headless_handshake"]["status"] == "fail"
    assert "hung-server" in by_id["mcp_headless_handshake"]["detail"]
    assert "FAIL" in format_doctor_text(report)


def test_harness_doctor_warns_on_npx_latest_browser_bloat_inversion_and_pricing(
    tmp_path: Path,
) -> None:
    fake_home = tmp_path / "home"
    cfg_dir = fake_home / ".gemini" / "config"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "mcp_config.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "chrome-devtools": {
                        "command": "npx",
                        "args": ["-y", "chrome-devtools-mcp@latest"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    user_cfg_dir = fake_home / ".config" / "anvil-review"
    user_cfg_dir.mkdir(parents=True)
    (user_cfg_dir / "config.toml").write_text(
        '[defaults]\n'
        'harness = "pi"\n'
        'model = "anvil/llm.primary"\n'
        'adjudicator_harness = "agy"\n'
        'adjudicator_model = "gemini-4-neon-medium"\n'
        'disabled_harnesses = ["claude"]\n',
        encoding="utf-8",
    )

    repo_dir = tmp_path / "repo"
    _init_git_repo_with_policy(
        repo_dir,
        '[defaults]\n'
        'harness = "agy"\n'
        'model = "gemini-helium-high"\n'
        'fallback_harness = "pi"\n'
        'fallback_model = "anvil/llm.primary"\n'
        'adjudicator_harness = "agy"\n'
        'adjudicator_model = "gemini-4-neon-medium"\n'
        'adjudicator_fallback_harness = "codex"\n'
        'adjudicator_fallback_model = "gpt-6-future-unlisted"\n',
    )

    def _fake_prober(spec: object, timeout_s: float, env: object) -> dict[str, object]:
        del spec, timeout_s, env
        return {
            "probe_status": "ok",
            "init_ms": 12.0,
            "tools_list_ms": 18.5,
            "tool_count": 38,
            "error": None,
        }

    report = run_harness_doctor(
        home_dir=fake_home,
        repo_dir=repo_dir,
        harness_snapshot=_MOCK_SNAPSHOT,
        mcp_prober=_fake_prober,
    )
    assert report["ok"] is True
    assert report["warning_count"] == 4
    by_id = {c["id"]: c for c in report["checks"]}
    assert by_id["mcp_launcher_hygiene"]["status"] == "warn"
    assert "@latest" in by_id["mcp_launcher_hygiene"]["detail"]
    assert by_id["mcp_headless_handshake"]["status"] == "warn"
    assert "38 browser tool(s)" in by_id["mcp_headless_handshake"]["detail"]
    assert by_id["role_independence_and_routing"]["status"] == "warn"
    assert "share vendor family" in by_id["role_independence_and_routing"]["detail"]
    assert "overrides local primary" in by_id["role_independence_and_routing"]["detail"]
    assert by_id["pricing_coverage"]["status"] == "warn"
    assert "generic family fallback" in by_id["pricing_coverage"]["detail"]

    strict_report = run_harness_doctor(
        home_dir=fake_home,
        repo_dir=repo_dir,
        strict=True,
        harness_snapshot=_MOCK_SNAPSHOT,
        mcp_prober=_fake_prober,
    )
    assert strict_report["ok"] is False


def test_harnesses_cli_doctor_guardrails_and_mock_canary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["harnesses", "--strict"]) == 2
    err = json.loads(capsys.readouterr().err)
    assert "require --doctor" in err["error"]

    # Explicit default values still fail closed without --doctor / --canary.
    assert main(["harnesses", "--mcp-timeout", "3.0"]) == 2
    assert "require --doctor" in json.loads(capsys.readouterr().err)["error"]
    assert main(["harnesses", "--base", "HEAD"]) == 2
    assert "require --doctor" in json.loads(capsys.readouterr().err)["error"]

    assert main(["harnesses", "--doctor", "--canary-timeout", "10"]) == 2
    err2 = json.loads(capsys.readouterr().err)
    assert "requires --canary" in err2["error"]
    assert main(["harnesses", "--doctor", "--canary-timeout", "45"]) == 2
    assert "requires --canary" in json.loads(capsys.readouterr().err)["error"]

    fake_home = tmp_path / "clean_home"
    cfg_dir = fake_home / ".config" / "anvil-review"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "config.toml").write_text(
        '[defaults]\n'
        'harness = "mock"\n'
        'model = "mock"\n'
        'adjudicator_harness = "mock"\n'
        'adjudicator_model = "mock"\n',
        encoding="utf-8",
    )
    rc = main(
        [
            "harnesses",
            "--doctor",
            "--home-dir",
            str(fake_home),
            "--skip-mcp-probe",
            "--canary",
            "--json",
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["ok"] is True
    assert len(out["canary"]) == 1
    assert out["canary"][0]["ok"] is True


def test_profile_detects_stalls_timeouts_cache_stampede_and_cli_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case_dir = tmp_path / "case-reg"
    case = CaseRecord(
        case_id="reg-case",
        title="Test",
        repo="/repo",
        base_ref="main",
        created_at="2026-12-26T00:00:00Z",
    )
    stages = {
        "simplicity_scope": StageArtifact(
            stage="simplicity_scope",
            harness="pi",
            model="anvil/llm.primary",
            exit_code=0,
            duration_s=39.0,
            report_relpath="rounds/round-01/simplicity_scope.md",
            telemetry=StageTelemetry(
                prompt_chars=120000,
                output_chars=1200,
                input_tokens=40200,
                cached_input_tokens=444,
                output_tokens=5800,
                cost_usd=0.0,
                cost_source="local",
            ),
        ),
        "contracts_hygiene": StageArtifact(
            stage="contracts_hygiene",
            harness="pi",
            model="anvil/llm.primary",
            exit_code=0,
            duration_s=42.0,
            report_relpath="rounds/round-01/contracts_hygiene.md",
            telemetry=StageTelemetry(
                prompt_chars=120000,
                output_chars=1300,
                input_tokens=40198,
                cached_input_tokens=444,
                output_tokens=5360,
                cost_usd=0.0,
                cost_source="local",
            ),
        ),
        "correctness_invariants": StageArtifact(
            stage="correctness_invariants",
            harness="pi",
            model="anvil/llm.primary",
            exit_code=0,
            duration_s=50.0,
            report_relpath="rounds/round-01/correctness_invariants.md",
            telemetry=StageTelemetry(
                prompt_chars=120000,
                output_chars=1250,
                input_tokens=40283,
                cached_input_tokens=444,
                output_tokens=6669,
                cost_usd=0.0,
                cost_source="local",
            ),
        ),
        "verifier_judge": StageArtifact(
            stage="verifier_judge",
            harness="agy",
            model="gemini-4-neon-medium",
            exit_code=0,
            duration_s=360.5,
            report_relpath="rounds/round-01/verifier_judge.md",
            telemetry=StageTelemetry(
                prompt_chars=150000,
                output_chars=3900,
                model_duration_s=11.8,
                turn_count=1,
                tool_call_count=0,
                input_tokens=30047,
                cached_input_tokens=0,
                output_tokens=1820,
                cost_usd=0.055,
                cost_source="estimated",
            ),
        ),
    }
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-26T00:01:00Z",
        base_sha="1" * 40,
        head_sha="2" * 40,
        prior_head_sha=None,
        harness="pi",
        stage_harnesses={k: v.harness for k, v in stages.items()},
        stage_models={k: v.model for k, v in stages.items()},
        stage_efforts={k: "medium" for k in stages},
        stages=stages,
        summary=ReviewSummary(recommendation="Approve"),
        notes=[
            "Stage 2 specialist 'contracts_hygiene' fell back from agy (gemini-helium-high) "
            "to pi (anvil/llm.primary) after failure: Stage contracts_hygiene exited with code 124"
        ],
    )
    case.rounds.append(rnd)
    save_case(case_dir, case)
    for k in stages:
        save_round_artifact(case_dir, 1, k, "ok")
    save_round_record(case_dir, rnd)

    reg = detect_case_regressions(rnd)
    assert reg["ok"] is False
    ids = {item["id"] for item in reg["items"]}
    assert "pre_turn_stall" in ids
    assert "stage_timeout" in ids
    assert "parallel_cold_cache_stampede" in ids

    prof = profile_case_dir(case_dir)
    assert prof["ok"] is True
    assert prof["regressions"]["count"] == 3
    text = format_profile_text(prof)
    assert "Regressions: 3" in text

    # Default CLI invocation remains informational (exit 0).
    assert main(["profile", "--case-dir", str(case_dir)]) == 0
    capsys.readouterr()

    # --check-regressions turns regressions into a gate failure (exit 1).
    assert main(["profile", "--case-dir", str(case_dir), "--check-regressions", "--json"]) == 1
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["ok"] is False

    # Eval receipt regression check.
    bad_receipt = tmp_path / "slow-eval.json"
    bad_receipt.write_text(
        json.dumps(
            {
                "status": "measured",
                "selected_profile": {
                    "profile": "standard_3spec",
                    "p50_latency_s": 510,
                    "p95_latency_s": 620,
                    "failed_cases": 1,
                },
            }
        ),
        encoding="utf-8",
    )
    ev_prof = profile_eval_receipt(bad_receipt)
    assert ev_prof["regressions"]["count"] == 2
    assert main(["profile", "--eval-receipt", str(bad_receipt), "--check-regressions"]) == 1
    capsys.readouterr()


def test_doctor_handles_duplicate_mcp_names_verbose_stderr_harness_switch_and_bad_git_repo(
    tmp_path: Path,
) -> None:
    fake_home = tmp_path / "home_edge"
    global_cfg_dir = fake_home / ".gemini" / "config"
    plugin_dir = global_cfg_dir / "plugins" / "shared-srv"
    plugin_dir.mkdir(parents=True)

    # Child MCP server writes 256 KB to stderr before answering JSON-RPC to ensure no pipe deadlock.
    noisy_srv = tmp_path / "noisy_mcp.py"
    noisy_srv.write_text(
        "import json, sys\n"
        "sys.stderr.write('x' * 262144 + '\\n')\n"
        "sys.stderr.flush()\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    if 'id' not in msg:\n"
        "        continue\n"
        "    if msg.get('method') == 'initialize':\n"
        "        res = {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'noisy', 'version': '1.0'}}\n"
        "    else:\n"
        "        res = {'tools': [{'name': 'ping'}]}\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    hung_srv = tmp_path / "hung_dup.py"
    hung_srv.write_text("import time\ntime.sleep(30)\n", encoding="utf-8")

    # Same server name 'shared-srv' appears disabled globally AND enabled in a same-named plugin,
    # plus an enabled colliding pair 'dup-live' (global hung vs plugin healthy).
    (global_cfg_dir / "mcp_config.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "shared-srv": {
                        "command": sys.executable,
                        "args": [str(hung_srv)],
                        "disabled": True,
                    },
                    "dup-live": {
                        "command": sys.executable,
                        "args": [str(hung_srv)],
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    plugin_dup_dir = global_cfg_dir / "plugins" / "dup-live"
    plugin_dup_dir.mkdir(parents=True)
    (plugin_dir / "mcp_config.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "shared-srv": {
                        "command": sys.executable,
                        "args": [str(noisy_srv)],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (plugin_dup_dir / "mcp_config.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "dup-live": {
                        "command": sys.executable,
                        "args": [str(noisy_srv)],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    user_cfg_dir = fake_home / ".config" / "anvil-review"
    user_cfg_dir.mkdir(parents=True)
    (user_cfg_dir / "config.toml").write_text(
        '[defaults]\n'
        'harness = "pi"\n'
        'model = "anvil/llm.primary"\n'
        'effort = "medium"\n'
        'fallback_harness = "codex"\n'
        'fallback_model = "gpt-6-luna"\n'
        'adjudicator_harness = "agy"\n'
        'adjudicator_model = "gemini-4-neon-medium"\n',
        encoding="utf-8",
    )

    # 1. Non-git repo_dir catches subprocess.SubprocessError into config_load fail,
    #    disabled global 'shared-srv' stays skipped, noisy stderr plugin succeeds,
    #    and global 'dup-live' stall is NOT masked by plugin 'dup-live' success.
    non_git_dir = tmp_path / "not_a_git_repo"
    non_git_dir.mkdir()
    report = run_harness_doctor(
        home_dir=fake_home,
        repo_dir=non_git_dir,
        mcp_timeout_s=0.5,
        harness_snapshot=_MOCK_SNAPSHOT,
    )
    by_id = {c["id"]: c for c in report["checks"]}
    assert by_id["config_load"]["status"] == "fail"
    assert by_id["mcp_headless_handshake"]["status"] == "fail"
    assert "dup-live (.gemini/config/mcp_config.json)" in by_id["mcp_headless_handshake"]["detail"]

    rows_by_key = {(r["name"], r["source"]): r for r in report["mcp_servers"]}
    assert rows_by_key[("shared-srv", ".gemini/config/mcp_config.json")]["probe_status"] == "skipped"
    assert (
        rows_by_key[("shared-srv", ".gemini/config/plugins/shared-srv/mcp_config.json")]["probe_status"]
        == "ok"
    )
    assert rows_by_key[("dup-live", ".gemini/config/mcp_config.json")]["probe_status"] == "timeout"
    assert (
        rows_by_key[("dup-live", ".gemini/config/plugins/dup-live/mcp_config.json")]["probe_status"]
        == "ok"
    )

    # 2. Repo switching primary harness clears stale operator model and fallback_* per resolve_merged_defaults_for_tier.
    switch_repo = tmp_path / "switch_repo"
    _init_git_repo_with_policy(
        switch_repo,
        '[defaults]\n'
        'harness = "codex"\n',
    )
    switch_report = run_harness_doctor(
        home_dir=fake_home,
        repo_dir=switch_repo,
        probe_mcp=False,
        harness_snapshot=_MOCK_SNAPSHOT,
    )
    assert switch_report["effective_roles"]["primary"] == {
        "harness": "codex",
        "model": None,
        "effort": None,
    }
    assert switch_report["effective_roles"]["fallback"] == {
        "harness": None,
        "model": None,
        "effort": None,
    }
    assert switch_report["effective_roles"]["adjudicator"]["harness"] == "agy"
    assert switch_report["effective_roles"]["adjudicator"]["model"] == "gemini-4-neon-medium"


def test_detect_case_regressions_handles_mixed_none_and_string_models() -> None:
    stages = {
        "simplicity_scope": StageArtifact(
            stage="simplicity_scope",
            harness="pi",
            model=None,
            resolved_model=None,
            exit_code=0,
            duration_s=12.0,
            report_relpath="rounds/round-01/simplicity_scope.md",
        ),
        "correctness_invariants": StageArtifact(
            stage="correctness_invariants",
            harness="pi",
            model="anvil/llm.primary",
            exit_code=0,
            duration_s=14.0,
            report_relpath="rounds/round-01/correctness_invariants.md",
        ),
    }
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-26T00:01:00Z",
        base_sha="1" * 40,
        head_sha="2" * 40,
        prior_head_sha=None,
        harness="pi",
        stage_harnesses={k: v.harness for k, v in stages.items()},
        stage_models={k: v.model for k, v in stages.items()},
        stage_efforts={k: None for k in stages},
        stages=stages,
        summary=ReviewSummary(recommendation="Approve"),
    )
    reg = detect_case_regressions(rnd)
    assert [i["id"] for i in reg["items"]] == ["unpriced_cloud_stage"]
    assert reg["items"][0]["stage"] == "simplicity_scope"


def test_detect_case_regressions_unpriced_cloud_without_tokens_and_deduped_timeout() -> None:
    stages = {
        "contracts_hygiene": StageArtifact(
            stage="contracts_hygiene",
            harness="codex",
            model="custom-unlisted-cloud-v1",
            exit_code=124,
            duration_s=300.0,
            report_relpath="rounds/round-01/contracts_hygiene.md",
            telemetry=None,
        ),
    }
    rnd = RoundRecord(
        round_number=1,
        created_at="2026-12-26T00:01:00Z",
        base_sha="1" * 40,
        head_sha="2" * 40,
        prior_head_sha=None,
        harness="codex",
        stage_harnesses={"contracts_hygiene": "codex"},
        stage_models={"contracts_hygiene": "custom-unlisted-cloud-v1"},
        stage_efforts={"contracts_hygiene": "medium"},
        stages=stages,
        summary=ReviewSummary(recommendation="Changes Requested"),
        notes=[
            "Stage 2 specialist 'contracts_hygiene' fell back from codex (custom-unlisted-cloud-v1) "
            "to codex (custom-unlisted-cloud-v1) after failure: Stage contracts_hygiene exited with code 124"
        ],
    )
    reg = detect_case_regressions(rnd)
    assert reg["ok"] is False
    timeout_items = [i for i in reg["items"] if i["id"] == "stage_timeout"]
    unpriced_items = [i for i in reg["items"] if i["id"] == "unpriced_cloud_stage"]
    assert len(timeout_items) == 1
    assert len(unpriced_items) == 1
