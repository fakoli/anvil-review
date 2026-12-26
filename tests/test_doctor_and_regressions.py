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

    assert main(["harnesses", "--doctor", "--canary-timeout", "10"]) == 2
    err2 = json.loads(capsys.readouterr().err)
    assert "requires --canary" in err2["error"]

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
