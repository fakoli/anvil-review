"""Comprehensive tests for the thin v1 CLI (`anvil_review.cli`)."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import threading
from typing import Any
from unittest.mock import patch

import pytest

from anvil_review import cli
from anvil_review.case_store import load_or_create_case, save_case
from anvil_review.cli import build_parser, build_serve_runtime, main, run_serve_loop
from anvil_review.coordinator import NoOpPublisher
from anvil_review.github_publisher import GitHubReviewPublisher
from anvil_review.models import CaseRecord, ReviewSummary, RoundRecord
from anvil_review.render import render_case_bundle
from anvil_review.sandbox import SandboxConfig


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _init_sample_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.test")
    (repo / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "init")
    base_sha = _git(repo, "rev-parse", "HEAD")
    (repo / "app.py").write_text("def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "update")
    return repo, base_sha


def _sign(secret: str, payload: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _write_eval_manifest(tmp_path: Path) -> Path:
    manifest = {
        "schema_version": "1.0",
        "corpus_id": "cli-test-corpus",
        "version": "1.0",
        "cases": [
            {
                "case_id": "clean_case_1",
                "is_clean_control": True,
                "expected_defects": [],
                "fixtures": {
                    "base_files": {"app.py": "def f():\n    return 1\n"},
                    "head_files": {"app.py": "def f() -> int:\n    return 1\n"},
                },
                "mock_responses": {
                    "verifier_judge": {
                        "schema_version": "1.0",
                        "recommendation": "Approve",
                        "summary_markdown": "Clean change.",
                        "findings": [],
                        "dropped_findings": [],
                    }
                },
            }
        ],
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def test_cli_help_and_all_subcommands_exit_zero() -> None:
    src_root = str(Path(__file__).resolve().parents[1] / "src")
    env = dict(os.environ)
    env["PYTHONPATH"] = src_root

    root_proc = subprocess.run(
        [sys.executable, "-m", "anvil_review", "--help"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert root_proc.returncode == 0, root_proc.stderr
    for subcmd in ("harnesses", "init", "run", "render", "webhook-check", "serve", "eval", "compare", "validate", "profile"):
        assert subcmd in root_proc.stdout
        sub_proc = subprocess.run(
            [sys.executable, "-m", "anvil_review", subcmd, "--help"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert sub_proc.returncode == 0, f"{subcmd} --help failed: {sub_proc.stderr}"


def test_harnesses_json_and_human_preserve_expanded_capabilities(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    expanded = {
        "claude": {
            "available": True,
            "binary": "claude",
            "path": "/usr/local/bin/claude",
            "version": "2.1.0",
            "read_only_mode": "plan+restricted",
            "confinement_mode": "restricted",
            "sandbox_compatible": True,
            "supports_json_schema": True,
            "supports_effort": True,
            "supports_model": True,
            "auth_status": "authenticated",
        },
        "mock": {
            "available": True,
            "binary": "(builtin)",
            "path": "builtin",
            "version": "mock-v1",
            "read_only_mode": "in-memory",
            "confinement_mode": "in-memory",
            "sandbox_compatible": False,
            "supports_json_schema": False,
            "supports_effort": False,
            "supports_model": False,
            "auth_status": "none",
        },
    }
    monkeypatch.setattr(cli, "probe_harnesses", lambda: expanded)

    rc_json = main(["harnesses", "--json"])
    assert rc_json == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed == expanded

    rc_human = main(["harnesses"])
    assert rc_human == 0
    human_out = capsys.readouterr().out
    assert "claude" in human_out
    assert "available=True" in human_out
    assert "version=2.1.0" in human_out
    assert "path=/usr/local/bin/claude" in human_out
    assert "read_only_mode=plan+restricted" in human_out
    assert "sandbox_compatible=True" in human_out


def test_run_omits_stages_for_auto_tier_and_forwards_sandbox_and_public_base_url(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo, base_sha = _init_sample_repo(tmp_path)
    out_dir = tmp_path / "case-out"
    captured: dict[str, Any] = {}

    def fake_run_pipeline(**kwargs: Any) -> dict[str, Any]:
        captured.update(kwargs)
        case = load_or_create_case(
            out_dir,
            repo=str(repo),
            base_ref=base_sha,
            title=str(kwargs.get("title") or ""),
        )
        rnd = RoundRecord(
            round_number=1,
            created_at="2026-12-05T00:00:00+00:00",
            base_sha=base_sha,
            head_sha="deadbeef1234",
            prior_head_sha=None,
            harness=str(kwargs["harness_name"]),
            summary=ReviewSummary(recommendation="Approve"),
            status="completed",
            tier="light",
            review_tier=str(kwargs["tier"]),
            sandbox_backend=str(kwargs["sandbox_backend"]),
        )
        case.rounds.append(rnd)
        save_case(out_dir, case)
        outputs = render_case_bundle(out_dir, case)
        return {
            "ok": True,
            "case_id": case.case_id,
            "round_number": 1,
            "head_sha": "deadbeef1234",
            "base_sha": base_sha,
            "status": "completed",
            "tier": "light",
            "sandbox_backend": kwargs["sandbox_backend"],
            "summary": rnd.summary.to_dict(),
            "outputs": outputs,
        }

    monkeypatch.setattr(cli, "run_review_pipeline", fake_run_pipeline)

    rc = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(out_dir),
            "--harness",
            "codex",
            "--stage-harness",
            "verifier_judge=claude",
            "--tier",
            "auto",
            "--sandbox-backend",
            "openshell",
            "--openshell-binary",
            "/usr/local/bin/openshell",
            "--openshell-gateway",
            "gw-main",
            "--openshell-from",
            "python:3.13-slim",
            "--openshell-policy",
            "/etc/openshell/ro.yaml",
            "--openshell-provider",
            "anthropic",
            "--openshell-provider",
            "openai",
            "--openshell-cpu",
            "2",
            "--openshell-memory",
            "4Gi",
            "--public-base-url",
            "https://reviews.example.test/",
            "--no-language-hints",
            "--strict-specialists",
            "--json",
        ]
    )
    assert rc == 0
    assert captured["specialists"] is None
    assert captured["tier"] == "auto"
    assert captured["sandbox_backend"] == "openshell"
    assert captured["stage_harnesses"] == {"verifier_judge": "claude"}
    assert captured["include_language_hints"] is False
    assert captured["strict_specialists"] is True

    cfg = captured["sandbox_config"]
    assert isinstance(cfg, SandboxConfig)
    assert cfg.backend == "openshell"
    assert cfg.openshell_binary == "/usr/local/bin/openshell"
    assert cfg.gateway == "gw-main"
    assert cfg.from_image == "python:3.13-slim"
    assert cfg.policy_path == "/etc/openshell/ro.yaml"
    assert cfg.providers == ("anthropic", "openai")
    assert cfg.cpu == "2"
    assert cfg.memory == "4Gi"

    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["tier"] == "light"
    pr_comment_md = Path(payload["outputs"]["pr_comment_md"]).read_text(encoding="utf-8")
    assert f"https://reviews.example.test/cases/{payload['case_id']}/case.html" in pr_comment_md


def test_run_explicit_stages_human_output_and_failure_exit_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    captured: dict[str, Any] = {}

    def fake_run_pipeline(**kwargs: Any) -> dict[str, Any]:
        captured.update(kwargs)
        return {
            "ok": False,
            "case_id": "c-fail",
            "round_number": 1,
            "head_sha": "abc123456789",
            "status": "failed",
            "tier": "standard",
            "summary": {
                "recommendation": "Error",
                "blockers": 0,
                "should_fix": 0,
                "subtract": 0,
                "nits": 0,
                "dropped": 0,
            },
            "outputs": {
                "case_html": str(tmp_path / "case.html"),
                "pr_comment_md": str(tmp_path / "pr-comment.md"),
            },
        }

    monkeypatch.setattr(cli, "run_review_pipeline", fake_run_pipeline)

    rc = main(
        [
            "run",
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--out",
            str(tmp_path / "out"),
            "--stages",
            "subtraction, code_correctness",
        ]
    )
    assert rc == 1
    assert captured["specialists"] == ("subtraction", "code_correctness")
    out = capsys.readouterr().out
    assert "tier=standard" in out
    assert "failed" in out
    assert "Error" in out
    assert "Case HTML:" in out
    assert "PR Comment:" in out


def test_run_rejects_invalid_public_base_url_and_conflicting_openshell_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    called = False

    def fail_if_called(**kwargs: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr(cli, "run_review_pipeline", fail_if_called)

    rc_url = main(
        [
            "run",
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--out",
            str(tmp_path / "out"),
            "--public-base-url",
            "javascript:alert(1)",
        ]
    )
    assert rc_url == 2
    assert not called
    err_url = json.loads(capsys.readouterr().err)
    assert err_url["ok"] is False

    rc_os = main(
        [
            "run",
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--out",
            str(tmp_path / "out"),
            "--sandbox-backend",
            "openshell",
            "--openshell-template",
            "tpl",
            "--openshell-cpu",
            "4",
        ]
    )
    assert rc_os == 2
    assert not called
    err_os = json.loads(capsys.readouterr().err)
    assert err_os["ok"] is False

    rc_os_both = main(
        [
            "run",
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--out",
            str(tmp_path / "out"),
            "--sandbox-backend",
            "openshell",
            "--openshell-template",
            "tpl",
            "--openshell-from",
            "python:3.13-slim",
        ]
    )
    assert rc_os_both == 2
    assert not called
    err_os_both = json.loads(capsys.readouterr().err)
    assert err_os_both["ok"] is False

    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_from_test")
    rc_srv_from = main(
        [
            "serve",
            "--sandbox-backend",
            "openshell",
            "--openshell-from",
            "python:3.13-slim",
            "--harness",
            "mock",
            "--cases-dir",
            str(tmp_path / "cases-from"),
            "--db-path",
            ":memory:",
            "--check-config",
            "--json",
        ]
    )
    assert rc_srv_from == 0
    capsys.readouterr()

    rc_stage = main(
        [
            "run",
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--out",
            str(tmp_path / "out"),
            "--stage-harness",
            "missing_equals",
        ]
    )
    assert rc_stage == 2
    assert not called
    assert json.loads(capsys.readouterr().err)["ok"] is False


def test_render_emits_json_and_applies_public_base_url(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    case_dir = tmp_path / "case"
    case = CaseRecord(
        case_id="case-ren-1",
        title="Render Test",
        repo="org/repo",
        base_ref="main",
        created_at="2026-12-05T00:00:00+00:00",
        rounds=[
            RoundRecord(
                round_number=1,
                created_at="2026-12-05T00:00:00+00:00",
                base_sha="0000aaaa",
                head_sha="1111bbbb",
                prior_head_sha=None,
                harness="mock",
                summary=ReviewSummary(recommendation="Approve"),
            )
        ],
    )
    save_case(case_dir, case)

    rc = main(
        [
            "render",
            "--case-dir",
            str(case_dir),
            "--public-base-url",
            "https://cases.example.test",
        ]
    )
    assert rc == 0
    outs = json.loads(capsys.readouterr().out)
    assert Path(outs["case_html"]).is_file()
    pr_md = Path(outs["pr_comment_md"]).read_text(encoding="utf-8")
    assert "https://cases.example.test/cases/case-ren-1/case.html" in pr_md

    rc_json = main(["render", "--case-dir", str(case_dir), "--json"])
    assert rc_json == 0
    assert "case_html" in json.loads(capsys.readouterr().out)

    rc_bad = main(
        [
            "render",
            "--case-dir",
            str(case_dir),
            "--public-base-url",
            "ftp://bad.example.test",
        ]
    )
    assert rc_bad == 2
    assert json.loads(capsys.readouterr().err)["ok"] is False


def test_webhook_check_verifies_hmac_routes_custom_tags_and_never_prints_secret(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret_val = "super-secret-webhook-value-never-print"
    monkeypatch.setenv("TEST_WH_SECRET", secret_val)

    payload_obj = {
        "action": "created",
        "repository": {"full_name": "org/repo"},
        "sender": {"login": "alice", "type": "User"},
        "issue": {"number": 7, "pull_request": {"url": "https://api.github.com/repos/org/repo/pulls/7"}},
        "comment": {"body": "Please @custom-bot review this!"},
    }
    payload_bytes = json.dumps(payload_obj).encode("utf-8")
    payload_file = tmp_path / "event.json"
    payload_file.write_bytes(payload_bytes)
    sig = _sign(secret_val, payload_bytes)

    rc = main(
        [
            "webhook-check",
            "--event",
            "issue_comment",
            "--payload",
            str(payload_file),
            "--signature",
            sig,
            "--secret-env",
            "TEST_WH_SECRET",
            "--bot-mention",
            "@custom-bot",
            "--opt-out-tag",
            "#skip-review",
            "--json",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert secret_val not in captured.out
    assert secret_val not in captured.err
    res = json.loads(captured.out)
    assert res["signature_valid"] is True
    assert res["action"] == "trigger_review"
    assert res["pr_number"] == 7

    # Invalid signature returns signature_valid=False
    rc_bad_sig = main(
        [
            "webhook-check",
            "--event",
            "issue_comment",
            "--payload",
            str(payload_file),
            "--signature",
            "sha256=deadbeef",
            "--secret-env",
            "TEST_WH_SECRET",
        ]
    )
    assert rc_bad_sig == 0
    assert json.loads(capsys.readouterr().out)["signature_valid"] is False

    # Missing file -> exit 1
    rc_missing = main(["webhook-check", "--event", "pull_request", "--payload", str(tmp_path / "nope.json")])
    assert rc_missing == 1
    assert json.loads(capsys.readouterr().err)["ok"] is False

    # Bad JSON -> exit 2
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{broken", encoding="utf-8")
    rc_bad_json = main(["webhook-check", "--event", "pull_request", "--payload", str(bad_json)])
    assert rc_bad_json == 2
    assert json.loads(capsys.readouterr().err)["ok"] is False


def test_serve_security_defaults_and_secret_hygiene(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    parser = build_parser()
    serve_args = parser.parse_args(["serve"])
    assert serve_args.bind_host == "127.0.0.1"
    assert serve_args.allow_unsandboxed_reviews is False

    # Legacy --allow-unsandboxed-forks flag must fail loudly without alias
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["serve", "--allow-unsandboxed-forks"])
    assert exc_info.value.code == 2
    assert "--allow-unsandboxed-forks" in capsys.readouterr().err

    # Ensure no literal secret flags exist on `serve`
    option_strings = {
        opt
        for action in parser._subparsers._group_actions[0].choices["serve"]._actions  # type: ignore[union-attr]
        for opt in action.option_strings
    }
    assert "--webhook-secret" not in option_strings
    assert "--private-key" not in option_strings
    assert "--token" not in option_strings

    # Missing webhook secret -> exit 2
    monkeypatch.delenv("ANVIL_REVIEW_WEBHOOK_SECRET", raising=False)
    rc_no_secret = main(["serve", "--check-config"])
    assert rc_no_secret == 2
    assert json.loads(capsys.readouterr().err)["ok"] is False

    # Reject localhost and non-loopback without --allow-non-loopback
    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_test_123")
    for bad_host in ("localhost", "0.0.0.0"):
        rc_host = main(
            [
                "serve",
                "--bind-host",
                bad_host,
                "--cases-dir",
                str(tmp_path / "cases"),
                "--db-path",
                str(tmp_path / "queue.sqlite3"),
                "--check-config",
            ]
        )
        assert rc_host == 2
        assert json.loads(capsys.readouterr().err)["ok"] is False

    # Partial GitHub App config (app-id without private key) -> exit 2
    rc_partial = main(
        [
            "serve",
            "--app-id",
            "12345",
            "--cases-dir",
            str(tmp_path / "cases"),
            "--db-path",
            str(tmp_path / "queue.sqlite3"),
            "--check-config",
        ]
    )
    assert rc_partial == 2
    assert json.loads(capsys.readouterr().err)["ok"] is False

    # Unreadable private key path -> exit 1
    rc_missing_pem = main(
        [
            "serve",
            "--app-id",
            "12345",
            "--private-key-path",
            str(tmp_path / "missing.pem"),
            "--cases-dir",
            str(tmp_path / "cases"),
            "--db-path",
            str(tmp_path / "queue.sqlite3"),
            "--check-config",
        ]
    )
    assert rc_missing_pem == 1
    assert json.loads(capsys.readouterr().err)["ok"] is False


def test_serve_check_config_and_runtime_wiring(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    wh_secret = "whsec_do_not_expose_me"
    pem_secret = "-----BEGIN RSA PRIVATE KEY-----\nMIIFAKEKEYDATA\n-----END RSA PRIVATE KEY-----\n"
    pem_file = tmp_path / "app.pem"
    pem_file.write_text(pem_secret, encoding="utf-8")

    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", wh_secret)
    monkeypatch.setenv("ANVIL_REVIEW_APP_ID", "4242")
    monkeypatch.setenv("ANVIL_REVIEW_PRIVATE_KEY_PATH", str(pem_file))

    rc = main(
        [
            "serve",
            "--model",
            "claude-test-model",
            "--sandbox-backend",
            "openshell",
            "--cases-dir",
            str(tmp_path / "cases"),
            "--db-path",
            str(tmp_path / "queue.sqlite3"),
            "--cases-bind-port",
            "0",
            "--public-base-url",
            "https://reviews.example.test",
            "--check-config",
            "--json",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert wh_secret not in captured.out
    assert "MIIFAKEKEYDATA" not in captured.out
    summary = json.loads(captured.out)
    assert summary["ok"] is True
    assert summary["mode"] == "split"
    assert summary["bind_host"] == "127.0.0.1"
    assert summary["sandbox_backend"] == "openshell"
    assert summary["allow_unsandboxed_reviews"] is False
    assert summary["github_configured"] is True
    assert summary["app_id"] == "4242"

    # Unsandboxed non-mock serve --check-config fails closed with exit 2 unless overridden or openshell
    rc_unsandboxed = main(
        [
            "serve",
            "--model",
            "claude-test-model",
            "--cases-dir",
            str(tmp_path / "cases-unsandboxed"),
            "--db-path",
            ":memory:",
            "--check-config",
        ]
    )
    assert rc_unsandboxed == 2
    assert "external_review_requires_openshell" in json.loads(capsys.readouterr().err)["error"]

    # Mixed mock + claude stage override is NOT exempt and fails with exit 2
    rc_mixed = main(
        [
            "serve",
            "--harness",
            "mock",
            "--stage-harness",
            "verifier_judge=claude",
            "--stage-model",
            "verifier_judge=claude-test-model",
            "--cases-dir",
            str(tmp_path / "cases-mixed"),
            "--db-path",
            ":memory:",
            "--check-config",
        ]
    )
    assert rc_mixed == 2
    assert "external_review_requires_openshell" in json.loads(capsys.readouterr().err)["error"]

    # All-mock configuration (with tier=auto) is exempt and passes without openshell
    rc_mock = main(
        [
            "serve",
            "--harness",
            "mock",
            "--cases-dir",
            str(tmp_path / "cases-mock"),
            "--db-path",
            ":memory:",
            "--check-config",
            "--json",
        ]
    )
    assert rc_mock == 0
    mock_summary = json.loads(capsys.readouterr().out)
    assert mock_summary["sandbox_backend"] == "local"
    assert mock_summary["allow_unsandboxed_reviews"] is False

    # Explicit --allow-unsandboxed-reviews permits local serve --check-config
    rc_override = main(
        [
            "serve",
            "--model",
            "claude-test-model",
            "--allow-unsandboxed-reviews",
            "--cases-dir",
            str(tmp_path / "cases-override"),
            "--db-path",
            ":memory:",
            "--check-config",
            "--json",
        ]
    )
    assert rc_override == 0
    assert json.loads(capsys.readouterr().out)["allow_unsandboxed_reviews"] is True

    # Verify build_serve_runtime directly with and without GitHub credentials
    args_with_gh = build_parser().parse_args(
        [
            "serve",
            "--model",
            "claude-test-model",
            "--sandbox-backend",
            "openshell",
            "--cases-dir",
            str(tmp_path / "cases2"),
            "--db-path",
            str(tmp_path / "queue2.sqlite3"),
        ]
    )
    rt_gh = build_serve_runtime(args_with_gh)
    try:
        assert rt_gh.github_configured is True
        assert isinstance(rt_gh.publisher, GitHubReviewPublisher)
        assert rt_gh.coordinator_config.allow_unsandboxed_reviews is False
    finally:
        rt_gh.store.close()

    monkeypatch.delenv("ANVIL_REVIEW_APP_ID")
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH")
    args_no_gh = build_parser().parse_args(
        [
            "serve",
            "--model",
            "claude-test-model",
            "--sandbox-backend",
            "openshell",
            "--cases-dir",
            str(tmp_path / "cases3"),
            "--db-path",
            str(tmp_path / "queue3.sqlite3"),
        ]
    )
    rt_no_gh = build_serve_runtime(args_no_gh)
    try:
        assert rt_no_gh.github_configured is False
        assert isinstance(rt_no_gh.publisher, NoOpPublisher)
        assert rt_no_gh.client is None
    finally:
        rt_no_gh.store.close()


def test_serve_live_ephemeral_loopback_split_ports_and_supersede_wiring(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wh_secret = "whsec_live_loopback_test"
    monkeypatch.setenv("TEST_SERVE_WH_SECRET", wh_secret)
    monkeypatch.delenv("ANVIL_REVIEW_APP_ID", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PEM", raising=False)

    cases_dir = tmp_path / "cases"
    case = CaseRecord(
        case_id="live-case-1",
        title="Live Case",
        repo="org/repo",
        base_ref="main",
        created_at="2026-12-05T00:00:00+00:00",
        rounds=[
            RoundRecord(
                round_number=1,
                created_at="2026-12-05T00:00:00+00:00",
                base_sha="00001111",
                head_sha="22223333",
                prior_head_sha=None,
                harness="mock",
                summary=ReviewSummary(recommendation="Approve"),
            )
        ],
    )
    save_case(cases_dir / "live-case-1", case)
    render_case_bundle(cases_dir / "live-case-1", case)

    args = build_parser().parse_args(
        [
            "serve",
            "--model",
            "claude-test-model",
            "--allow-unsandboxed-reviews",
            "--bind-host",
            "127.0.0.1",
            "--bind-port",
            "0",
            "--cases-bind-port",
            "0",
            "--cases-dir",
            str(cases_dir),
            "--db-path",
            str(tmp_path / "queue.sqlite3"),
            "--debounce-seconds",
            "60.0",
            "--webhook-secret-env",
            "TEST_SERVE_WH_SECRET",
        ]
    )
    runtime = build_serve_runtime(args)
    stop_event = threading.Event()
    observed: dict[str, Any] = {}
    superseded_calls: list[tuple[str, int, str | None]] = []

    def spy_supersede(repo: str, pr_num: int, *, active_job_id: str | None = None) -> list[str]:
        superseded_calls.append((repo, pr_num, active_job_id))
        return []

    monkeypatch.setattr(runtime.coordinator, "supersede_in_flight", spy_supersede)

    def _on_ready(servers: Any) -> None:
        try:
            wh_port = int(servers.webhook_server.server_address[1])
            cases_port = int(servers.cases_server.server_address[1])
            observed["wh_port"] = wh_port
            observed["cases_port"] = cases_port

            # 1. Healthz on both listeners
            conn_wh = http.client.HTTPConnection("127.0.0.1", wh_port, timeout=5)
            try:
                conn_wh.request("GET", "/healthz")
                resp = conn_wh.getresponse()
                observed["wh_health_status"] = resp.status
                observed["wh_health_body"] = json.loads(resp.read().decode("utf-8"))
            finally:
                conn_wh.close()

            conn_cases = http.client.HTTPConnection("127.0.0.1", cases_port, timeout=5)
            try:
                conn_cases.request("GET", "/healthz")
                resp = conn_cases.getresponse()
                observed["cases_health_status"] = resp.status
                observed["cases_health_body"] = json.loads(resp.read().decode("utf-8"))

                # 2. Static Case File served with CSP on cases port
                conn_cases.request("GET", "/cases/live-case-1/case.html")
                c_resp = conn_cases.getresponse()
                observed["case_status"] = c_resp.status
                observed["case_csp"] = c_resp.getheader("Content-Security-Policy")
                c_resp.read()

                # 3. /webhook is NOT exposed on cases port
                conn_cases.request("POST", "/webhook", body=b"{}", headers={"Content-Length": "2"})
                wh_on_cases = conn_cases.getresponse()
                observed["wh_on_cases_status"] = wh_on_cases.status
                wh_on_cases.read()
            finally:
                conn_cases.close()

            # 4. Signed webhook POST on webhook port enqueues & calls supersede_in_flight
            wh_payload = json.dumps(
                {
                    "action": "opened",
                    "repository": {"full_name": "org/repo"},
                    "pull_request": {
                        "number": 12,
                        "title": "Test PR",
                        "head": {"sha": "abc1234", "ref": "feat"},
                        "base": {"ref": "main", "sha": "0000", "repo": {"full_name": "org/repo"}},
                        "user": {"login": "alice"},
                    },
                }
            ).encode("utf-8")
            conn_post = http.client.HTTPConnection("127.0.0.1", wh_port, timeout=5)
            try:
                conn_post.request(
                    "POST",
                    "/webhook",
                    body=wh_payload,
                    headers={
                        "Content-Type": "application/json",
                        "Content-Length": str(len(wh_payload)),
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "deliv-live-1",
                        "X-Hub-Signature-256": _sign(wh_secret, wh_payload),
                    },
                )
                post_resp = conn_post.getresponse()
                observed["post_status"] = post_resp.status
                observed["post_body"] = json.loads(post_resp.read().decode("utf-8"))
            finally:
                conn_post.close()
        finally:
            stop_event.set()

    with patch.object(
        runtime.coordinator,
        "enqueue_pr_event",
        side_effect=AssertionError("enqueue_pr_event must not be called in on_job_enqueued"),
    ):
        rc = run_serve_loop(runtime, stop_event=stop_event, on_ready=_on_ready, emit_json=True)

    assert rc == 0
    assert observed["wh_health_status"] == 200
    assert observed["wh_health_body"] == {"ok": True, "mode": "webhook"}
    assert observed["cases_health_status"] == 200
    assert observed["cases_health_body"] == {"ok": True, "mode": "cases"}
    assert observed["case_status"] == 200
    assert "default-src 'none'" in str(observed["case_csp"])
    assert observed["wh_on_cases_status"] == 404
    assert observed["post_status"] == 202
    assert observed["post_body"]["action"] == "trigger_review"
    job_id = observed["post_body"]["job_id"]
    assert superseded_calls == [("org/repo", 12, job_id)]


def test_eval_single_and_ablation_and_error_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    manifest_path = _write_eval_manifest(tmp_path)
    single_out = tmp_path / "receipt-single.json"

    rc_single = main(
        [
            "eval",
            "--manifest",
            str(manifest_path),
            "--profile",
            "light_2spec",
            "--harness",
            "mock",
            "--out",
            str(single_out),
            "--json",
        ]
    )
    assert rc_single == 0
    single_receipt = json.loads(capsys.readouterr().out)
    assert single_receipt["selected_profile"]["profile"] == "light_2spec"
    assert single_receipt["selected_profile"]["clean_pr_fpr_pct"] == 0
    assert single_out.is_file()
    assert json.loads(single_out.read_text(encoding="utf-8")) == single_receipt

    # Ablation with receipt + markdown output + human stdout
    ablation_out = tmp_path / "receipt-ablation.json"
    markdown_out = tmp_path / "ablation.md"
    rc_ab = main(
        [
            "eval",
            "--manifest",
            str(manifest_path),
            "--ablation",
            "--profiles",
            "single_pass,light_2spec",
            "--select-profile",
            "light_2spec",
            "--harness",
            "mock",
            "--out",
            str(ablation_out),
            "--markdown-out",
            str(markdown_out),
        ]
    )
    assert rc_ab == 0
    human_eval_out = capsys.readouterr().out
    assert "profile=light_2spec" in human_eval_out
    assert ablation_out.is_file()
    assert markdown_out.is_file()
    md_text = markdown_out.read_text(encoding="utf-8")
    assert "`single_pass`" in md_text
    assert "`light_2spec`" in md_text

    # Self-judging rejection -> exit 2
    rc_self_judge = main(
        [
            "eval",
            "--manifest",
            str(manifest_path),
            "--harness",
            "claude",
            "--judge-harness",
            "claude",
        ]
    )
    assert rc_self_judge == 2
    err_self = json.loads(capsys.readouterr().err)
    assert err_self["ok"] is False
    assert "Self-judging" in err_self["error"]

    # --no-independent-judge disables self-judging guard
    seen_eval_kwargs: dict[str, Any] = {}

    def fake_run_eval(*args: Any, **kwargs: Any) -> dict[str, Any]:
        seen_eval_kwargs.update(kwargs)
        return {
            "status": "failed",
            "selected_profile": {
                "profile": "standard_3spec",
                "precision_pct": 0,
                "recall_pct": 0,
                "f1_pct": 0,
                "clean_pr_fpr_pct": 0,
                "p50_latency_s": 0,
                "p95_latency_s": 0,
            },
        }

    monkeypatch.setattr(cli, "run_evaluation", fake_run_eval)
    rc_no_indep = main(
        [
            "eval",
            "--manifest",
            str(manifest_path),
            "--harness",
            "claude",
            "--judge-harness",
            "claude",
            "--no-independent-judge",
            "--json",
        ]
    )
    assert rc_no_indep == 1  # status=="failed" maps to exit 1
    assert seen_eval_kwargs["independent_judge"] is False

    # --markdown-out without --ablation or --profiles -> exit 2
    rc_bad_md = main(
        [
            "eval",
            "--manifest",
            str(manifest_path),
            "--markdown-out",
            str(tmp_path / "bad.md"),
        ]
    )
    assert rc_bad_md == 2
    assert json.loads(capsys.readouterr().err)["ok"] is False


def test_real_run_tier_skip_and_serve_pem_env_and_interrupt_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Real git repo end-to-end with --tier skip (zero external CLI calls)
    repo, base_sha = _init_sample_repo(tmp_path)
    out_dir = tmp_path / "skip-case"
    rc_skip = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(out_dir),
            "--tier",
            "skip",
            "--public-base-url",
            "https://reviews.example.test",
            "--json",
        ]
    )
    assert rc_skip == 0
    skip_data = json.loads(capsys.readouterr().out)
    assert skip_data["ok"] is True
    assert skip_data["tier"] == "skip"
    assert skip_data["status"] == "skipped"
    assert Path(skip_data["outputs"]["case_html"]).is_file()

    # serve: --allow-non-loopback and ANVIL_REVIEW_PRIVATE_KEY_PEM env fallback
    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_env_test")
    monkeypatch.setenv("ANVIL_REVIEW_APP_ID", "777")
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.setenv(
        "ANVIL_REVIEW_PRIVATE_KEY_PEM",
        "-----BEGIN PRIVATE KEY-----\nENV_PEM_BODY\n-----END PRIVATE KEY-----\n",
    )
    rc_non_loopback = main(
        [
            "serve",
            "--model",
            "claude-test-model",
            "--sandbox-backend",
            "openshell",
            "--bind-host",
            "0.0.0.0",
            "--allow-non-loopback",
            "--cases-dir",
            str(tmp_path / "cases-nl"),
            "--db-path",
            str(tmp_path / "queue-nl.sqlite3"),
            "--check-config",
            "--json",
        ]
    )
    assert rc_non_loopback == 0
    nl_out = capsys.readouterr().out
    assert "ENV_PEM_BODY" not in nl_out
    nl_json = json.loads(nl_out)
    assert nl_json["bind_host"] == "0.0.0.0"
    assert nl_json["github_configured"] is True

    # run_serve_loop cleans up cleanly on KeyboardInterrupt
    monkeypatch.delenv("ANVIL_REVIEW_APP_ID")
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PEM")
    args = build_parser().parse_args(
        [
            "serve",
            "--model",
            "claude-test-model",
            "--allow-unsandboxed-reviews",
            "--bind-port",
            "0",
            "--cases-dir",
            str(tmp_path / "cases-ki"),
            "--db-path",
            str(tmp_path / "queue-ki.sqlite3"),
        ]
    )
    rt = build_serve_runtime(args)

    def _raise_interrupt(_servers: Any) -> None:
        raise KeyboardInterrupt()

    assert run_serve_loop(rt, on_ready=_raise_interrupt) == 0

    # Verify QueueStore was closed in finally
    with pytest.raises(RuntimeError, match="closed"):
        rt.store.stats()


def test_run_serve_loop_unwinds_without_deadlock_if_thread_start_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_thread_start_fail")
    monkeypatch.delenv("ANVIL_REVIEW_APP_ID", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PEM", raising=False)

    events: list[str] = []

    class _FakeServer:
        def __init__(self, name: str, port: int) -> None:
            self.name = name
            self.server_address = ("127.0.0.1", port)

        def serve_forever(self) -> None:
            events.append(f"{self.name}:serve_forever")

        def shutdown(self) -> None:
            events.append(f"{self.name}:shutdown")

        def server_close(self) -> None:
            events.append(f"{self.name}:server_close")

    from anvil_review.github_app import AppServers

    fake_servers = AppServers(
        webhook_server=_FakeServer("wh", 9001),  # type: ignore[arg-type]
        cases_server=_FakeServer("cases", 9002),  # type: ignore[arg-type]
    )
    monkeypatch.setattr(cli, "create_app_servers", lambda *_a, **_kw: fake_servers)

    real_thread_cls = threading.Thread

    def _make_thread_factory(fail_on_name: str) -> Any:
        def _factory(*args: Any, **kwargs: Any) -> Any:
            name = kwargs.get("name", "")
            if name == fail_on_name:
                class _FailingThread:
                    def start(self) -> None:
                        raise RuntimeError(f"cannot start {name}")

                    def join(self, timeout: float | None = None) -> None:
                        events.append(f"unexpected_join:{name}")

                    def is_alive(self) -> bool:
                        return False

                return _FailingThread()
            if name in ("anvil-review-webhook-http", "anvil-review-cases-http"):
                class _TrackedThread:
                    def start(self) -> None:
                        events.append(f"start:{name}")

                    def join(self, timeout: float | None = None) -> None:
                        events.append(f"join:{name}")

                    def is_alive(self) -> bool:
                        return False

                return _TrackedThread()
            return real_thread_cls(*args, **kwargs)

        return _factory

    # Case 1: first HTTP thread.start() raises before either server runs serve_forever
    args1 = build_parser().parse_args(
        [
            "serve",
            "--model",
            "claude-test-model",
            "--allow-unsandboxed-reviews",
            "--bind-port",
            "0",
            "--cases-bind-port",
            "0",
            "--cases-dir",
            str(tmp_path / "cases1"),
            "--db-path",
            str(tmp_path / "q1.sqlite3"),
        ]
    )
    rt1 = build_serve_runtime(args1)

    with patch.object(cli.threading, "Thread", side_effect=_make_thread_factory("anvil-review-webhook-http")):
        with pytest.raises(RuntimeError, match="cannot start anvil-review-webhook-http"):
            run_serve_loop(rt1)

    assert "wh:shutdown" not in events
    assert "cases:shutdown" not in events
    assert "wh:server_close" in events
    assert "cases:server_close" in events
    assert not any(ev.startswith("unexpected_join") for ev in events)
    with pytest.raises(RuntimeError, match="closed"):
        rt1.store.stats()

    # Case 2: webhook thread starts, second (cases) thread.start() raises
    events.clear()
    args2 = build_parser().parse_args(
        [
            "serve",
            "--model",
            "claude-test-model",
            "--allow-unsandboxed-reviews",
            "--bind-port",
            "0",
            "--cases-bind-port",
            "0",
            "--cases-dir",
            str(tmp_path / "cases2"),
            "--db-path",
            str(tmp_path / "q2.sqlite3"),
        ]
    )
    rt2 = build_serve_runtime(args2)

    with patch.object(cli.threading, "Thread", side_effect=_make_thread_factory("anvil-review-cases-http")):
        with pytest.raises(RuntimeError, match="cannot start anvil-review-cases-http"):
            run_serve_loop(rt2)

    assert "wh:shutdown" in events
    assert "wh:server_close" in events
    assert "cases:shutdown" not in events
    assert "cases:server_close" in events
    assert "join:anvil-review-webhook-http" in events
    assert not any(ev.startswith("unexpected_join") for ev in events)
    with pytest.raises(RuntimeError, match="closed"):
        rt2.store.stats()


def test_run_serve_loop_terminates_cleanly_on_sigterm(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_sigterm_test")
    monkeypatch.delenv("ANVIL_REVIEW_APP_ID", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PEM", raising=False)

    args = build_parser().parse_args(
        [
            "serve",
            "--model",
            "claude-test-model",
            "--allow-unsandboxed-reviews",
            "--bind-port",
            "0",
            "--cases-dir",
            str(tmp_path / "cases-sigterm"),
            "--db-path",
            str(tmp_path / "queue-sigterm.sqlite3"),
        ]
    )
    rt = build_serve_runtime(args)
    stop_ev = threading.Event()
    prev_handler = signal.getsignal(signal.SIGTERM)

    def _send_sigterm(_servers: Any) -> None:
        os.kill(os.getpid(), signal.SIGTERM)

    rc = run_serve_loop(rt, stop_event=stop_ev, on_ready=_send_sigterm)
    assert rc == 0
    assert stop_ev.is_set()
    assert signal.getsignal(signal.SIGTERM) == prev_handler
    with pytest.raises(RuntimeError, match="closed"):
        rt.store.stats()


def test_main_redacts_subprocess_and_sqlite_errors_on_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. subprocess.CalledProcessError with synthetic GitHub token
    def raise_subproc(**_kwargs: Any) -> dict[str, Any]:
        raise subprocess.CalledProcessError(
            128,
            ["git", "fetch"],
            stderr="fatal: Bearer ghp_secret1234567890abcdef failed",
        )

    monkeypatch.setattr(cli, "run_review_pipeline", raise_subproc)
    rc_sub = main(
        [
            "run",
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--out",
            str(tmp_path / "out"),
        ]
    )
    assert rc_sub == 1
    captured_sub = capsys.readouterr()
    assert "Traceback" not in captured_sub.err
    assert "ghp_secret1234567890abcdef" not in captured_sub.err
    err_sub = json.loads(captured_sub.err)
    assert err_sub["ok"] is False

    def raise_subproc_msg(**_kwargs: Any) -> dict[str, Any]:
        raise subprocess.SubprocessError(
            "git failed with Authorization: Bearer secret_bearer_token_123456 and ghp_secret123456"
        )

    monkeypatch.setattr(cli, "run_review_pipeline", raise_subproc_msg)
    rc_sub2 = main(
        [
            "run",
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--out",
            str(tmp_path / "out"),
        ]
    )
    assert rc_sub2 == 1
    captured_sub2 = capsys.readouterr()
    assert "secret_bearer_token_123456" not in captured_sub2.err
    assert "ghp_secret123456" not in captured_sub2.err
    err_sub2 = json.loads(captured_sub2.err)
    assert err_sub2["ok"] is False
    assert "[REDACTED" in err_sub2["error"]

    # 2. sqlite3.DatabaseError with synthetic token
    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_sqlite_err")

    def raise_sqlite(*_args: Any, **_kwargs: Any) -> Any:
        raise sqlite3.DatabaseError("file is not a database; token=ghp_secret123456")

    monkeypatch.setattr(cli, "QueueStore", raise_sqlite)
    rc_sql = main(
        [
            "serve",
            "--cases-dir",
            str(tmp_path / "cases-sql"),
            "--db-path",
            str(tmp_path / "corrupt.sqlite3"),
            "--check-config",
        ]
    )
    assert rc_sql == 1
    captured_sql = capsys.readouterr()
    assert "Traceback" not in captured_sql.err
    assert "ghp_secret123456" not in captured_sql.err
    err_sql = json.loads(captured_sql.err)
    assert err_sql["ok"] is False
    assert "[REDACTED" in err_sql["error"]


def test_eval_rejects_select_profile_without_ablation(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    manifest_path = _write_eval_manifest(tmp_path)
    rc = main(
        [
            "eval",
            "--manifest",
            str(manifest_path),
            "--select-profile",
            "light_2spec",
        ]
    )
    assert rc == 2
    err = json.loads(capsys.readouterr().err)
    assert err["ok"] is False
    assert "--select-profile" in err["error"]


def test_cli_model_pinning_flags_envvars_and_fail_closed_exit_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo, base_sha = _init_sample_repo(tmp_path)
    manifest_path = _write_eval_manifest(tmp_path)

    # Clear env first
    for env_key in (
        "ANVIL_REVIEW_MODEL",
        "ANVIL_REVIEW_MODEL_CLAUDE",
        "ANVIL_REVIEW_MODEL_CODEX",
        "ANVIL_REVIEW_MODEL_AGY",
        "ANVIL_REVIEW_MODEL_PI",
    ):
        monkeypatch.delenv(env_key, raising=False)

    # 1. Fail closed (exit 2) when run/serve/eval omit explicit model for non-mock harness
    rc_run_fail = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(tmp_path / "out-fail"),
            "--harness",
            "claude",
        ]
    )
    assert rc_run_fail == 2
    assert "Explicit model selection is required" in json.loads(capsys.readouterr().err)["error"]

    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_fail_closed")
    rc_srv_fail = main(
        [
            "serve",
            "--cases-dir",
            str(tmp_path / "cases-srv-fail"),
            "--db-path",
            ":memory:",
            "--check-config",
        ]
    )
    assert rc_srv_fail == 2
    assert "Explicit model selection is required" in json.loads(capsys.readouterr().err)["error"]

    rc_eval_fail = main(
        [
            "eval",
            "--manifest",
            str(manifest_path),
            "--profile",
            "single_pass",
            "--harness",
            "claude",
            "--judge-harness",
            "codex",
        ]
    )
    assert rc_eval_fail == 2
    assert "Explicit model selection is required" in json.loads(capsys.readouterr().err)["error"]

    # 2. Env fallback + CLI precedence exposed in serve --check-config --json
    monkeypatch.setenv("ANVIL_REVIEW_MODEL", "env-default-model")
    monkeypatch.setenv("ANVIL_REVIEW_MODEL_CLAUDE", "env-claude-model")
    monkeypatch.setenv("ANVIL_REVIEW_MODEL_CODEX", "env-codex-model")
    rc_srv_env = main(
        [
            "serve",
            "--sandbox-backend",
            "openshell",
            "--cases-dir",
            str(tmp_path / "cases-srv-ok"),
            "--db-path",
            ":memory:",
            "--harness-model",
            "claude=cli-claude-pin",
            "--stage-harness",
            "verifier_judge=codex",
            "--stage-model",
            "verifier_judge=cli-judge-pin",
            "--stage-effort",
            "verifier_judge=high",
            "--check-config",
            "--json",
        ]
    )
    assert rc_srv_env == 0
    srv_summary = json.loads(capsys.readouterr().out)
    assert srv_summary["model"] == "env-default-model"
    assert srv_summary["harness_models"] == {
        "claude": "cli-claude-pin",
        "codex": "env-codex-model",
    }
    assert srv_summary["stage_models"] == {"verifier_judge": "cli-judge-pin"}
    assert srv_summary["stage_efforts"] == {"verifier_judge": "high"}
    assert srv_summary["allow_default_model"] is False

    # 3. `run` and `eval` forward new model/effort flags accurately
    captured_run: dict[str, Any] = {}

    def fake_run_pipeline(**kwargs: Any) -> dict[str, Any]:
        captured_run.update(kwargs)
        return {
            "ok": True,
            "case_id": "c-ok",
            "round_number": 1,
            "head_sha": "abc123",
            "status": "completed",
            "tier": "light",
            "summary": {
                "recommendation": "Approve",
                "blockers": 0,
                "should_fix": 0,
                "subtract": 0,
                "nits": 0,
                "dropped": 0,
            },
            "outputs": {
                "case_html": str(tmp_path / "case.html"),
                "pr_comment_md": str(tmp_path / "pr.md"),
            },
        }

    monkeypatch.setattr(cli, "run_review_pipeline", fake_run_pipeline)
    rc_run_flags = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(tmp_path / "out-ok"),
            "--harness-model",
            "claude=cli-claude-pin",
            "--stage-model",
            "verifier_judge=cli-judge-pin",
            "--stage-effort",
            "verifier_judge=high",
            "--allow-default-model",
            "--json",
        ]
    )
    assert rc_run_flags == 0
    capsys.readouterr()
    assert captured_run["model"] == "env-default-model"
    assert captured_run["harness_models"]["claude"] == "cli-claude-pin"
    assert captured_run["stage_models"] == {"verifier_judge": "cli-judge-pin"}
    assert captured_run["stage_efforts"] == {"verifier_judge": "high"}
    assert captured_run["allow_default_model"] is True

    captured_eval: dict[str, Any] = {}

    def fake_eval(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        captured_eval.update(kwargs)
        return {
            "status": "mock",
            "selected_profile": {
                "profile": "single_pass",
                "precision_pct": 100,
                "recall_pct": 100,
                "f1_pct": 100,
                "clean_pr_fpr_pct": 0,
                "p50_latency_s": 1,
                "p95_latency_s": 1,
            },
        }

    monkeypatch.setattr(cli, "run_evaluation", fake_eval)
    rc_eval_flags = main(
        [
            "eval",
            "--manifest",
            str(manifest_path),
            "--profile",
            "single_pass",
            "--harness",
            "claude",
            "--stage-model",
            "verifier_judge=eval-judge-pin",
            "--stage-effort",
            "verifier_judge=high",
            "--judge-harness",
            "codex",
            "--judge-model",
            "gpt-6-astra",
            "--judge-effort",
            "medium",
            "--adjudicate-unmatched",
            "--json",
        ]
    )
    assert rc_eval_flags == 0
    capsys.readouterr()
    assert captured_eval["review_model"] == "env-default-model"
    assert captured_eval["harness_models"]["codex"] == "env-codex-model"
    assert captured_eval["stage_models"] == {"verifier_judge": "eval-judge-pin"}
    assert captured_eval["stage_efforts"] == {"verifier_judge": "high"}
    assert captured_eval["judge_harness"] == "codex"
    assert captured_eval["judge_model"] == "gpt-6-astra"
    assert captured_eval["judge_effort"] == "medium"
    assert captured_eval["adjudicate_unmatched"] is True
    assert captured_eval["allow_default_model"] is False


def test_cli_compare_and_validate_subcommands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import anvil_review.cli as cli
    from anvil_review.cli import main

    # 1. validate subcommand over an eval receipt + corpus manifest via CLI
    corpus_path = Path(__file__).resolve().parents[1] / "benchmarks" / "corpus.json"
    receipt_path = Path(__file__).resolve().parents[1] / "benchmarks" / "v1-ablation-receipt.json"
    rc_val = main(
        [
            "validate",
            "--manifest",
            str(corpus_path),
            "--eval-receipt",
            str(receipt_path),
            "--json",
        ]
    )
    assert rc_val == 0
    val_out = json.loads(capsys.readouterr().out)
    assert val_out["ok"] is True
    assert val_out["target_count"] == 2

    # 2. compare subcommand parses candidates and strict flag cleanly
    monkeypatch.setattr(
        cli,
        "run_diff_comparison",
        lambda **_k: {
            "schema_version": "1.0",
            "kind": "diff_comparison",
            "status": "measured",
            "title": "Test Diff Compare",
            "baseline": "base",
            "target": {"repo_name": "repo", "base_ref": "main", "head_ref": "HEAD", "base_sha": "abc", "head_sha": "def"},
            "candidates": [
                {"name": "base", "harness": "claude", "model": "m1", "effort": "medium", "round_status": "completed", "recommendation": "Approve", "wall_time_s": 5.0, "counts": {}, "stages": {}, "pairwise_vs_baseline": {}},
                {"name": "chal", "harness": "pi", "model": "m2", "effort": "high", "round_status": "degraded", "recommendation": "Comment", "wall_time_s": 60.0, "counts": {}, "stages": {}, "pairwise_vs_baseline": {}},
            ],
            "finding_overlap": {"total_clusters": 0, "clusters": [], "pairwise_vs_baseline": {}},
            "decision": {"status": "degraded_candidates", "baseline": "base", "gate_passed": False},
        },
    )
    out_dir = tmp_path / "cli-cmp"
    rc_cmp = main(
        [
            "compare",
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--candidate",
            "name=base,harness=claude,model=m1",
            "--candidate",
            "name=chal,harness=pi,model=m2",
            "--out-dir",
            str(out_dir),
            "--json",
        ]
    )
    assert rc_cmp == 0
    cmp_out = json.loads(capsys.readouterr().out)
    assert cmp_out["kind"] == "diff_comparison"
    assert (out_dir / "comparison.json").is_file()

    # --strict returns exit 1 when gate_passed is False
    rc_strict = main(
        [
            "compare",
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--candidate",
            "name=base,harness=claude,model=m1",
            "--candidate",
            "name=chal,harness=pi,model=m2",
            "--strict",
            "--json",
        ]
    )
    assert rc_strict == 1
    capsys.readouterr()

    # --baseline-receipt in diff mode fails cleanly with exit 2
    rc_bad_diff = main(
        [
            "compare",
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--baseline-receipt",
            str(receipt_path),
            "--candidate",
            "name=chal,harness=mock",
        ]
    )
    assert rc_bad_diff == 2
    assert json.loads(capsys.readouterr().err)["ok"] is False

    # --baseline-receipt forwarding in corpus mode passes through to run_corpus_comparison
    captured_corpus: dict[str, Any] = {}

    def fake_corpus_cmp(manifest: Any, **kwargs: Any) -> dict[str, Any]:
        captured_corpus["manifest"] = str(manifest)
        captured_corpus.update(kwargs)
        return {
            "schema_version": "1.0",
            "kind": "corpus_comparison",
            "status": "mock",
            "title": "Corpus vs Frozen Opus",
            "corpus": {"corpus_id": "anvil-family-public-v2.1", "version": "2.1", "defect_pr_count": 15, "clean_control_count": 6, "digest": "a" * 64},
            "baseline": kwargs["baseline"] or "opus-frozen",
            "baseline_receipt": {"path": "v1-ablation-receipt.json", "profile": "no_explorer_ablation", "corpus_digest": "a" * 64},
            "candidates": [
                {"name": "opus-frozen", "harness": "claude", "model": "claude-opus-5-5", "effort": "medium", "precision_pct": 96, "strict_precision_pct": 61, "recall_pct": 61, "f1_pct": 74, "clean_pr_fpr_pct": 0, "p50_latency_s": 130, "p95_latency_s": 277, "gate_passed": True, "deltas_vs_baseline": {"f1_pct": 0, "p50_latency_s": 0}},
                {"name": "mock-chal", "harness": "mock", "model": None, "effort": None, "precision_pct": 80, "strict_precision_pct": 80, "recall_pct": 55, "f1_pct": 65, "clean_pr_fpr_pct": 0, "p50_latency_s": 20, "p95_latency_s": 40, "gate_passed": True, "deltas_vs_baseline": {"f1_pct": -9, "p50_latency_s": -110}},
            ],
            "decision": {"status": "baseline_retains", "recommended_candidate": "opus-frozen", "gate_passed": True, "reasons": ["Baseline leads."]},
        }

    monkeypatch.setattr(cli, "run_corpus_comparison", fake_corpus_cmp)
    rc_corpus = main(
        [
            "compare",
            "--manifest",
            str(corpus_path),
            "--baseline-receipt",
            str(receipt_path),
            "--baseline-profile",
            "no_explorer_ablation",
            "--baseline",
            "opus-frozen",
            "--candidate",
            "name=mock-chal,harness=mock",
            "--strict",
            "--json",
        ]
    )
    assert rc_corpus == 0
    corpus_out = json.loads(capsys.readouterr().out)
    assert corpus_out["baseline_receipt"]["path"] == "v1-ablation-receipt.json"
    assert Path(captured_corpus["baseline_receipt"]).resolve() == receipt_path.resolve()
    assert captured_corpus["baseline_profile"] == "no_explorer_ablation"


def test_run_serve_loop_startup_crash_recovery_before_coordinator_start(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_crash_recovery_test")
    monkeypatch.delenv("ANVIL_REVIEW_APP_ID", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PEM", raising=False)

    db_path = tmp_path / "queue-recovery.sqlite3"
    cases_dir = tmp_path / "cases-recovery"

    # Seed DB before startup with 2 interrupted 'running' jobs (plus 1 untouched 'completed' job)
    with cli.QueueStore(db_path) as seed_store:
        j1, _ = seed_store.enqueue_job("acme/widget", 10, "sha-run-1", now_ts=10.0)
        assert seed_store.claim_next_ready_job(now_ts=10.0) is not None
        assert seed_store.set_job_check_run_id(j1.job_id, 6001) is True

        j2, _ = seed_store.enqueue_job("acme/widget", 11, "sha-run-2", now_ts=11.0)
        assert seed_store.claim_next_ready_job(now_ts=11.0) is not None
        assert seed_store.set_job_check_run_id(j2.job_id, 6002) is True

        j_done, _ = seed_store.enqueue_job("acme/widget", 12, "sha-done", now_ts=12.0)
        assert seed_store.claim_next_ready_job(now_ts=12.0) is not None
        assert seed_store.complete_job(j_done.job_id, status="completed") is True

    # serve --check-config must remain read-only and NOT transition seeded running jobs
    assert (
        main(
            [
                "serve",
                "--check-config",
                "--harness",
                "mock",
                "--db-path",
                str(db_path),
                "--cases-dir",
                str(cases_dir),
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()
    with cli.QueueStore(db_path) as verify_ro:
        assert verify_ro.get_job(j1.job_id).status == "running"  # type: ignore[union-attr]

    args = build_parser().parse_args(
        [
            "serve",
            "--harness",
            "mock",
            "--bind-port",
            "0",
            "--cases-dir",
            str(cases_dir),
            "--db-path",
            str(db_path),
        ]
    )
    runtime = build_serve_runtime(args)

    call_order: list[str] = []
    interrupted_seen: list[tuple[str, int | None]] = []

    class RecordingAndPartialFailPublisher:
        def on_queued(self, job: Any, *, details_url: str | None = None) -> dict[str, Any] | None:
            del job, details_url
            return None

        def on_in_progress(self, job: Any, *, details_url: str | None = None) -> dict[str, Any] | None:
            del job, details_url
            return None

        def on_completed(
            self, job: Any, result: Any, *, details_url: str | None = None
        ) -> dict[str, Any] | None:
            del job, result, details_url
            return None

        def on_failed(
            self,
            job: Any,
            error: str,
            *,
            result: Any = None,
            details_url: str | None = None,
        ) -> dict[str, Any] | None:
            del job, error, result, details_url
            return None

        def on_interrupted(self, job: Any) -> dict[str, Any] | None:
            call_order.append(f"on_interrupted:{job.job_id}")
            interrupted_seen.append((job.job_id, job.check_run_id))
            if job.job_id == j1.job_id:
                raise RuntimeError("Check Run closure error Bearer ghp_serve_secret_456")
            return {
                "status": "completed",
                "conclusion": "cancelled",
                "cleanup_complete": True,
            }

    runtime.publisher = RecordingAndPartialFailPublisher()
    runtime.coordinator.publisher = runtime.publisher

    orig_create_app_servers = cli.create_app_servers

    def _wrapped_create_app_servers(*args: Any, **kwargs: Any) -> Any:
        call_order.append("create_app_servers")
        return orig_create_app_servers(*args, **kwargs)

    monkeypatch.setattr(cli, "create_app_servers", _wrapped_create_app_servers)

    orig_start = runtime.coordinator.start

    def _wrapped_start() -> None:
        call_order.append("coordinator.start")
        orig_start()

    monkeypatch.setattr(runtime.coordinator, "start", _wrapped_start)

    stop_ev = threading.Event()
    redelivery_response: dict[str, Any] = {}

    def _on_ready(servers: Any) -> None:
        # Send same-SHA webhook redelivery after startup recovery & coordinator start
        body_bytes = json.dumps(
            {
                "action": "synchronize",
                "number": 10,
                "repository": {"full_name": "acme/widget", "private": True},
                "pull_request": {
                    "number": 10,
                    "title": "PR 10",
                    "head": {
                        "sha": "sha-run-1",
                        "repo": {"full_name": "acme/widget", "fork": False},
                    },
                    "base": {"ref": "main", "repo": {"full_name": "acme/widget"}},
                },
            }
        ).encode("utf-8")
        import hashlib
        import hmac
        import urllib.request

        sig = "sha256=" + hmac.new(
            b"whsec_crash_recovery_test", body_bytes, hashlib.sha256
        ).hexdigest()
        port = int(servers.webhook_server.server_address[1])
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=body_bytes,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "deliv-redelivery-run-1",
                "X-Hub-Signature-256": sig,
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            redelivery_response["status"] = resp.status
            redelivery_response["body"] = json.loads(resp.read().decode("utf-8"))
        stop_ev.set()

    with caplog.at_level("WARNING"):
        rc = run_serve_loop(runtime, stop_event=stop_ev, on_ready=_on_ready, emit_json=True)
    assert rc == 0
    capsys.readouterr()

    assert all("ghp_serve_secret_456" not in r.message for r in caplog.records)
    assert any("REDACTED" in r.message for r in caplog.records)

    # Recovery + on_interrupted ran strictly BEFORE create_app_servers() and coordinator.start()
    assert call_order == [
        f"on_interrupted:{j1.job_id}",
        f"on_interrupted:{j2.job_id}",
        "create_app_servers",
        "coordinator.start",
    ]
    assert interrupted_seen == [(j1.job_id, 6001), (j2.job_id, 6002)]
    assert redelivery_response["status"] == 202
    assert redelivery_response["body"]["ok"] is True
    assert redelivery_response["body"]["action"] == "trigger_review"

    with cli.QueueStore(db_path) as check_store:
        row1 = check_store.get_job(j1.job_id)
        row2 = check_store.get_job(j2.job_id)
        done_row = check_store.get_job(j_done.job_id)
        assert row1 is not None and row1.status == "failed"
        assert row1.error == "interrupted: server restarted"
        assert row2 is not None and row2.status == "failed"
        assert row2.error == "interrupted: server restarted"
        assert done_row is not None and done_row.status == "completed"

        # Same-SHA redelivery created a fresh job (not reusing row1)
        pr10_jobs = check_store.list_jobs(repo_full_name="acme/widget", pr_number=10)
        assert len(pr10_jobs) == 2
        assert pr10_jobs[1].job_id != j1.job_id
        assert pr10_jobs[1].head_sha == "sha-run-1"
        assert redelivery_response["body"]["job_id"] == pr10_jobs[1].job_id


def test_serve_sigterm_during_startup_recovery_stops_before_binding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not hasattr(signal, "SIGTERM"):
        pytest.skip("SIGTERM unavailable on this platform")

    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_sigterm_recovery")
    monkeypatch.delenv("ANVIL_REVIEW_APP_ID", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PEM", raising=False)

    db_path = tmp_path / "queue-sigterm-recovery.sqlite3"
    cases_dir = tmp_path / "cases-sigterm-recovery"

    with cli.QueueStore(db_path) as seed_store:
        j1, _ = seed_store.enqueue_job("acme/widget", 20, "sha-stop-1", now_ts=10.0)
        assert seed_store.claim_next_ready_job(now_ts=10.0) is not None
        assert seed_store.set_job_check_run_id(j1.job_id, 7001) is True

        j2, _ = seed_store.enqueue_job("acme/widget", 21, "sha-stop-2", now_ts=11.0)
        assert seed_store.claim_next_ready_job(now_ts=11.0) is not None
        assert seed_store.set_job_check_run_id(j2.job_id, 7002) is True

    args = build_parser().parse_args(
        [
            "serve",
            "--harness",
            "mock",
            "--bind-port",
            "0",
            "--cases-dir",
            str(cases_dir),
            "--db-path",
            str(db_path),
        ]
    )
    runtime = build_serve_runtime(args)

    interrupted_jobs: list[str] = []

    class _SigtermTriggerPublisher:
        def on_queued(self, job: Any, *, details_url: str | None = None) -> dict[str, Any] | None:
            del job, details_url
            return None

        def on_in_progress(self, job: Any, *, details_url: str | None = None) -> dict[str, Any] | None:
            del job, details_url
            return None

        def on_completed(self, job: Any, outcome: Any, *, details_url: str | None = None) -> dict[str, Any] | None:
            del job, outcome, details_url
            return None

        def on_failed(self, job: Any, error: str, *, details_url: str | None = None) -> dict[str, Any] | None:
            del job, error, details_url
            return None

        def on_interrupted(self, job: Any) -> dict[str, Any] | None:
            interrupted_jobs.append(job.job_id)
            signal.raise_signal(signal.SIGTERM)
            return {
                "status": "completed",
                "conclusion": "cancelled",
                "cleanup_complete": True,
            }

    runtime.publisher = _SigtermTriggerPublisher()
    runtime.coordinator.publisher = runtime.publisher

    def _fail_if_called(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Socket binding or coordinator start must not run after SIGTERM in recovery")

    monkeypatch.setattr(cli, "create_app_servers", _fail_if_called)
    monkeypatch.setattr(runtime.coordinator, "start", _fail_if_called)

    def _prior_sigterm_handler(signum: int, _frame: Any) -> None:
        del signum

    saved_term = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, _prior_sigterm_handler)
    try:
        rc = run_serve_loop(runtime, emit_json=True)
        assert rc == 0
        assert signal.getsignal(signal.SIGTERM) is _prior_sigterm_handler
    finally:
        signal.signal(signal.SIGTERM, saved_term)

    assert len(interrupted_jobs) == 1
    with cli.QueueStore(db_path) as check_store:
        pending_ids = {job.job_id for job in check_store.list_pending_interrupted_cleanups()}
        assert interrupted_jobs[0] not in pending_ids
        remaining = {j1.job_id, j2.job_id} - set(interrupted_jobs)
        assert remaining.issubset(pending_ids)


def test_run_serve_loop_startup_recovery_with_real_github_publisher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    from http import HTTPStatus
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_real_pub_recovery")
    monkeypatch.setenv("ANVIL_REVIEW_APP_ID", "42")
    monkeypatch.setenv("ANVIL_REVIEW_TEST_PEM", "FAKE-PEM-NOT-REAL")
    monkeypatch.setattr(
        "anvil_review.github_client.generate_app_jwt",
        lambda app_id, pem, now=None, ttl_s=540: "eyJtest.eyJclaims.sig",
    )

    patch_calls: list[tuple[str, dict[str, Any]]] = []
    fail_6001 = {"enabled": True}

    class FakeGitHubHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            if self.path == "/app/installations/999/access_tokens":
                payload = b'{"token":"ghs_loopback_tok","expires_at":"2099-01-01T00:00:00Z"}'
                self.send_response(HTTPStatus.CREATED)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_error(HTTPStatus.NOT_FOUND)

        def do_PATCH(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            patch_calls.append((self.path, body))
            if self.path == "/repos/acme/widget/check-runs/6001":
                if fail_6001["enabled"]:
                    err = json.dumps(
                        {"message": "Transient 500 Bearer ghp_gh_pub_secret_1"}
                    ).encode("utf-8")
                    self.send_response(HTTPStatus.INTERNAL_SERVER_ERROR)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return
                ok = json.dumps({"id": 6001, **body}).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(ok)))
                self.end_headers()
                self.wfile.write(ok)
                return
            if self.path == "/repos/acme/widget/check-runs/6002":
                ok = json.dumps({"id": 6002, **body}).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(ok)))
                self.end_headers()
                self.wfile.write(ok)
                return
            self.send_error(HTTPStatus.NOT_FOUND)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    gh_server = ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHubHandler)
    gh_port = int(gh_server.server_address[1])
    gh_thread = threading.Thread(target=gh_server.serve_forever, daemon=True)
    gh_thread.start()

    db_path = tmp_path / "queue-real-pub.sqlite3"
    cases_dir = tmp_path / "cases-real-pub"
    try:
        with cli.QueueStore(db_path) as seed_store:
            j1, _ = seed_store.enqueue_job(
                "acme/widget",
                10,
                "sha-gh-1",
                payload={"installation": {"id": 999}},
                now_ts=10.0,
            )
            assert seed_store.claim_next_ready_job(now_ts=10.0) is not None
            assert seed_store.set_job_check_run_id(j1.job_id, 6001) is True

            j2, _ = seed_store.enqueue_job(
                "acme/widget",
                11,
                "sha-gh-2",
                payload={"installation": {"id": 999}},
                now_ts=11.0,
            )
            assert seed_store.claim_next_ready_job(now_ts=11.0) is not None
            assert seed_store.set_job_check_run_id(j2.job_id, 6002) is True

        serve_argv = [
            "serve",
            "--harness",
            "mock",
            "--bind-port",
            "0",
            "--cases-dir",
            str(cases_dir),
            "--db-path",
            str(db_path),
            "--app-id",
            "42",
            "--private-key-env",
            "ANVIL_REVIEW_TEST_PEM",
            "--api-base-url",
            f"http://127.0.0.1:{gh_port}",
            "--bot-mention",
            "@custom-review",
        ]
        args = build_parser().parse_args(serve_argv)
        runtime = build_serve_runtime(args)
        assert runtime.github_configured is True
        assert isinstance(runtime.publisher, GitHubReviewPublisher)
        assert runtime.coordinator.publisher is runtime.publisher
        # Avoid 500 retry sleep in loopback test
        assert runtime.client is not None
        runtime.client._max_retries = 0

        stop_ev = threading.Event()
        redelivery: dict[str, Any] = {}

        def _on_ready(servers: Any) -> None:
            body_bytes = json.dumps(
                {
                    "action": "synchronize",
                    "number": 10,
                    "repository": {"full_name": "acme/widget", "private": True},
                    "pull_request": {
                        "number": 10,
                        "title": "PR 10",
                        "head": {
                            "sha": "sha-gh-1",
                            "repo": {"full_name": "acme/widget", "fork": False},
                        },
                        "base": {"ref": "main", "repo": {"full_name": "acme/widget"}},
                    },
                }
            ).encode("utf-8")
            import hashlib
            import hmac
            import urllib.request

            sig = "sha256=" + hmac.new(
                b"whsec_real_pub_recovery", body_bytes, hashlib.sha256
            ).hexdigest()
            port = int(servers.webhook_server.server_address[1])
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/webhook",
                data=body_bytes,
                headers={
                    "Content-Type": "application/json",
                    "X-GitHub-Event": "pull_request",
                    "X-GitHub-Delivery": "deliv-real-pub-redeliv-1",
                    "X-Hub-Signature-256": sig,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                redelivery["status"] = resp.status
                redelivery["body"] = json.loads(resp.read().decode("utf-8"))
            stop_ev.set()

        with caplog.at_level("WARNING"):
            rc = run_serve_loop(runtime, stop_event=stop_ev, on_ready=_on_ready, emit_json=True)
        assert rc == 0
        capsys.readouterr()

        # Verify actual Check Run PATCH calls (6001 failed with redacted log; 6002 cancelled with custom mention)
        matched_6001 = [body for path, body in patch_calls if path == "/repos/acme/widget/check-runs/6001"]
        matched_6002 = [body for path, body in patch_calls if path == "/repos/acme/widget/check-runs/6002"]
        assert len(matched_6001) == 1
        assert len(matched_6002) == 1
        assert matched_6002[0]["status"] == "completed"
        assert matched_6002[0]["conclusion"] == "cancelled"
        assert matched_6002[0]["external_id"] == j2.job_id
        assert "`@custom-review`" in matched_6002[0]["output"]["summary"]
        assert all("ghp_gh_pub_secret_1" not in r.message for r in caplog.records)
        assert any("REDACTED" in r.message for r in caplog.records)

        assert redelivery["status"] == 202
        assert redelivery["body"]["action"] == "trigger_review"

        with cli.QueueStore(db_path) as check_store:
            pr10_jobs = check_store.list_jobs(repo_full_name="acme/widget", pr_number=10)
            assert len(pr10_jobs) == 2
            assert pr10_jobs[0].status == "failed"
            assert pr10_jobs[0].error == "interrupted: server restarted"
            assert pr10_jobs[0].cleanup_pending is True
            assert check_store.get_job(j2.job_id).cleanup_pending is False  # type: ignore[union-attr]
            assert pr10_jobs[1].job_id != j1.job_id
            assert redelivery["body"]["job_id"] == pr10_jobs[1].job_id

        # Second restart recovers pending Check Run 6001 once GitHub succeeds (and does not re-PATCH 6002)
        patch_calls.clear()
        fail_6001["enabled"] = False
        runtime2 = build_serve_runtime(build_parser().parse_args(serve_argv))
        assert runtime2.client is not None
        runtime2.client._max_retries = 0
        stop_ev2 = threading.Event()
        stop_ev2.set()
        assert run_serve_loop(runtime2, stop_event=stop_ev2, emit_json=True) == 0
        capsys.readouterr()

        assert [path for path, _ in patch_calls] == ["/repos/acme/widget/check-runs/6001"]
        assert patch_calls[0][1]["conclusion"] == "cancelled"
        with cli.QueueStore(db_path) as final_store:
            assert final_store.get_job(j1.job_id).cleanup_pending is False  # type: ignore[union-attr]
            assert final_store.list_pending_interrupted_cleanups() == []
    finally:
        gh_server.shutdown()
        gh_server.server_close()
        gh_thread.join(timeout=2.0)


def test_host_harness_is_not_registered_and_rejected_outside_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from anvil_review import harnesses
    from anvil_review.compare import CompareConfigError
    from anvil_review.coordinator import CoordinatorConfig
    from anvil_review.eval_harness import EvalConfigError, run_ablation, run_evaluation
    from anvil_review.harnesses import HOST_HARNESS_RUN_ONLY_ERROR, probe_harnesses

    assert "host" not in harnesses._REGISTRY
    assert "host" not in probe_harnesses()

    monkeypatch.delenv("ANVIL_REVIEW_WEBHOOK_SECRET", raising=False)
    repo, base_sha = _init_sample_repo(tmp_path)
    manifest_path = _write_eval_manifest(tmp_path)

    # 1. serve rejects "host" across --harness, --stage-harness, and --harness-model (case/whitespace normalized)
    for extra_args in (
        ["--harness", "host"],
        ["--harness", " HOST "],
        ["--stage-harness", "verifier_judge=Host"],
        ["--harness-model", "host=claude-opus-5-5"],
    ):
        rc = main(
            [
                "serve",
                "--db-path",
                ":memory:",
                "--cases-dir",
                str(tmp_path / "cases"),
                "--check-config",
                *extra_args,
            ]
        )
        assert rc == 2
        err_payload = json.loads(capsys.readouterr().err)
        assert err_payload["error"] == HOST_HARNESS_RUN_ONLY_ERROR

    with pytest.raises(ValueError, match=HOST_HARNESS_RUN_ONLY_ERROR):
        CoordinatorConfig(harness_name="host")
    with pytest.raises(ValueError, match=HOST_HARNESS_RUN_ONLY_ERROR):
        CoordinatorConfig(harness_name="mock", stage_harnesses={"security": " HOST "})
    with pytest.raises(ValueError, match=HOST_HARNESS_RUN_ONLY_ERROR):
        CoordinatorConfig(harness_name="mock", harness_models={"HOST": "m1"})

    # 2. eval rejects "host" across --harness, --stage-harness, --judge-harness, and --harness-model
    for extra_args in (
        ["--harness", "host"],
        ["--harness", " HOST "],
        ["--stage-harness", "security=Host"],
        ["--harness", "mock", "--judge-harness", "host"],
        ["--harness", "mock", "--judge-harness", "host", "--adjudicate-unmatched"],
        ["--harness", "mock", "--harness-model", "host=opus"],
    ):
        rc = main(
            [
                "eval",
                "--manifest",
                str(manifest_path),
                "--profile",
                "single_pass",
                *extra_args,
            ]
        )
        assert rc == 2
        err_payload = json.loads(capsys.readouterr().err)
        assert err_payload["error"] == HOST_HARNESS_RUN_ONLY_ERROR

    with pytest.raises(EvalConfigError, match=HOST_HARNESS_RUN_ONLY_ERROR):
        run_evaluation(manifest_path, profile="single_pass", review_harness="host")
    with pytest.raises(EvalConfigError, match=HOST_HARNESS_RUN_ONLY_ERROR):
        run_evaluation(manifest_path, profile="single_pass", review_harness="mock", judge_harness=" HOST ")
    with pytest.raises(EvalConfigError, match=HOST_HARNESS_RUN_ONLY_ERROR):
        run_ablation(manifest_path, profiles=("single_pass",), review_harness="host")

    # 3. compare CLI rejects "host" in candidate flags, --judge-harness, and TOML matrix
    for cmp_args in (
        [
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--candidate",
            "name=bad,harness=host,model=m1",
            "--candidate",
            "name=ok,harness=mock",
        ],
        [
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--candidate",
            "name=bad,harness=mock,stage_harness=security: HOST ",
            "--candidate",
            "name=ok,harness=mock",
        ],
        [
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--candidate",
            "name=bad,harness=mock,harness_model=Host:m1",
            "--candidate",
            "name=ok,harness=mock",
        ],
        [
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--candidate",
            "name=ok1,harness=mock",
            "--candidate",
            "name=ok2,harness=mock",
            "--judge-harness",
            "host",
        ],
        [
            "--manifest",
            str(manifest_path),
            "--candidate",
            "name=ok1,harness=mock",
            "--candidate",
            "name=ok2,harness=mock",
            "--judge-harness",
            " HOST ",
        ],
    ):
        rc = main(["compare", *cmp_args])
        assert rc == 2
        err_payload = json.loads(capsys.readouterr().err)
        assert err_payload["error"] == HOST_HARNESS_RUN_ONLY_ERROR

    bad_matrix_toml = tmp_path / "bad-judge-matrix.toml"
    bad_matrix_toml.write_text(
        """
title = "Bad Matrix"
baseline = "m1"

[judge]
harness = "HOST"

[[candidates]]
name = "m1"
harness = "mock"

[[candidates]]
name = "m2"
harness = "mock"
""",
        encoding="utf-8",
    )
    rc_mat = main(
        [
            "compare",
            "--manifest",
            str(manifest_path),
            "--matrix",
            str(bad_matrix_toml),
        ]
    )
    assert rc_mat == 2
    assert json.loads(capsys.readouterr().err)["error"] == HOST_HARNESS_RUN_ONLY_ERROR
    with pytest.raises(CompareConfigError, match=HOST_HARNESS_RUN_ONLY_ERROR):
        cli.parse_candidate_spec("name=bad,harness=HOST,model=m1")


def test_run_signal_handlers_cancel_once_and_restore_on_main_thread(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo, base_sha = _init_sample_repo(tmp_path)
    out_dir = tmp_path / "case-sig"

    sentinel_hits: list[int] = []

    def prior_sigint(signum: int, _frame: Any) -> None:
        sentinel_hits.append(signum)

    def prior_sigterm(signum: int, _frame: Any) -> None:
        sentinel_hits.append(signum)

    saved_int = signal.getsignal(signal.SIGINT)
    saved_term = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, prior_sigint)
    signal.signal(signal.SIGTERM, prior_sigterm)
    try:
        captured_sigint: dict[str, Any] = {}

        def fake_pipeline_sigint(**kwargs: Any) -> dict[str, Any]:
            ev = kwargs["cancel_event"]
            captured_sigint["event"] = ev
            assert isinstance(ev, threading.Event)
            assert not ev.is_set()
            assert signal.getsignal(signal.SIGINT) is not prior_sigint
            assert signal.getsignal(signal.SIGTERM) is not prior_sigterm

            # First SIGINT sets cancel_event and immediately restores prior_sigint
            signal.raise_signal(signal.SIGINT)
            assert ev.is_set()
            assert signal.getsignal(signal.SIGINT) is prior_sigint

            # Second SIGINT invokes prior_sigint (force-interrupt path)
            signal.raise_signal(signal.SIGINT)
            assert sentinel_hits == [signal.SIGINT]

            return {
                "ok": False,
                "case_id": "c-sigint",
                "round_number": 1,
                "head_sha": "abc123",
                "status": "failed",
                "tier": "light",
                "summary": {
                    "recommendation": "Error",
                    "blockers": 0,
                    "should_fix": 0,
                    "subtract": 0,
                    "nits": 0,
                    "dropped": 0,
                },
                "outputs": {
                    "case_html": str(tmp_path / "c.html"),
                    "pr_comment_md": str(tmp_path / "p.md"),
                },
            }

        monkeypatch.setattr(cli, "run_review_pipeline", fake_pipeline_sigint)
        rc_int = main(
            [
                "run",
                "--repo",
                str(repo),
                "--base",
                base_sha,
                "--out",
                str(out_dir),
                "--harness",
                "mock",
                "--json",
            ]
        )
        assert rc_int == 1
        capsys.readouterr()
        assert signal.getsignal(signal.SIGINT) is prior_sigint
        assert signal.getsignal(signal.SIGTERM) is prior_sigterm

        # Exception path still restores both handlers cleanly
        def fake_pipeline_raises(**kwargs: Any) -> dict[str, Any]:
            assert isinstance(kwargs["cancel_event"], threading.Event)
            raise RuntimeError("boom")

        monkeypatch.setattr(cli, "run_review_pipeline", fake_pipeline_raises)
        with pytest.raises(RuntimeError, match="boom"):
            main(
                [
                    "run",
                    "--repo",
                    str(repo),
                    "--base",
                    base_sha,
                    "--out",
                    str(out_dir),
                    "--harness",
                    "mock",
                ]
            )
        assert signal.getsignal(signal.SIGINT) is prior_sigint
        assert signal.getsignal(signal.SIGTERM) is prior_sigterm

        # Non-main thread safely skips signal handler installation without raising ValueError
        thread_result: dict[str, Any] = {}

        def fake_pipeline_worker(**kwargs: Any) -> dict[str, Any]:
            thread_result["cancel_event"] = kwargs.get("cancel_event")
            assert signal.getsignal(signal.SIGINT) is prior_sigint
            assert signal.getsignal(signal.SIGTERM) is prior_sigterm
            return {
                "ok": True,
                "case_id": "c-thread",
                "round_number": 1,
                "head_sha": "abc123",
                "status": "completed",
                "tier": "light",
                "summary": {
                    "recommendation": "Approve",
                    "blockers": 0,
                    "should_fix": 0,
                    "subtract": 0,
                    "nits": 0,
                    "dropped": 0,
                },
                "outputs": {
                    "case_html": str(tmp_path / "c2.html"),
                    "pr_comment_md": str(tmp_path / "p2.md"),
                },
            }

        monkeypatch.setattr(cli, "run_review_pipeline", fake_pipeline_worker)

        def _worker() -> None:
            try:
                thread_result["rc"] = main(
                    [
                        "run",
                        "--repo",
                        str(repo),
                        "--base",
                        base_sha,
                        "--out",
                        str(out_dir),
                        "--harness",
                        "mock",
                        "--json",
                    ]
                )
            except BaseException as exc:  # pragma: no cover - assertion guard
                thread_result["exc"] = exc

        t = threading.Thread(target=_worker)
        t.start()
        t.join(timeout=5.0)
        assert not t.is_alive()
        capsys.readouterr()
        assert "exc" not in thread_result
        assert thread_result["rc"] == 0
        assert isinstance(thread_result["cancel_event"], threading.Event)
        assert signal.getsignal(signal.SIGINT) is prior_sigint
        assert signal.getsignal(signal.SIGTERM) is prior_sigterm
    finally:
        signal.signal(signal.SIGINT, saved_int)
        signal.signal(signal.SIGTERM, saved_term)


def test_run_sigterm_cancels_real_pipeline_and_restores_sig_dfl(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from anvil_review import sandbox as sbx

    repo, base_sha = _init_sample_repo(tmp_path)
    out_dir = tmp_path / "case-sigterm-real"
    executor_cancel_calls = 0
    signal_lock = threading.Lock()
    sigterm_sent = False

    class CancelObservingLocalExecutor(sbx.LocalExecutor):
        def cancel(self) -> None:
            nonlocal executor_cancel_calls
            executor_cancel_calls += 1
            super().cancel()

        def execute(
            self,
            cmd: list[str],
            *,
            cwd: Path,
            stdin_text: str | None = None,
            env: dict[str, str] | None = None,
            timeout_s: int = 300,
            head_sha: str | None = None,
            cancel_token: Any = None,
        ) -> Any:
            nonlocal sigterm_sent
            del cmd, cwd, stdin_text, env, timeout_s, head_sha
            with signal_lock:
                if not sigterm_sent:
                    sigterm_sent = True
                    signal.raise_signal(signal.SIGTERM)
            assert cancel_token is not None and cancel_token.wait(timeout=2.0)
            return sbx.SandboxReceipt(
                backend="local",
                sandbox_name=None,
                exit_code=1,
                stdout="",
                stderr="cancelled",
                duration_s=0.01,
                cancelled=True,
                custody_verified=True,
                teardown_status="cancelled",
            )

    monkeypatch.setattr(
        "anvil_review.harnesses.ClaudeHarness._probe_cli_text",
        lambda self, *a, **k: None,
    )
    monkeypatch.setattr(
        "anvil_review.pipeline.create_executor",
        lambda cfg: CancelObservingLocalExecutor(cfg),
    )

    saved_int = signal.getsignal(signal.SIGINT)
    saved_term = signal.getsignal(signal.SIGTERM)
    # Test restoration when prior handler is falsy SIG_DFL (value 0)
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    try:
        rc = main(
            [
                "run",
                "--repo",
                str(repo),
                "--base",
                base_sha,
                "--out",
                str(out_dir),
                "--harness",
                "claude",
                "--model",
                "claude-test-model",
                "--tier",
                "light",
                "--json",
            ]
        )
        assert rc == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["status"] == "failed"
        assert "cancelled" in payload["status_reason"].lower()
        assert executor_cancel_calls >= 1
        assert signal.getsignal(signal.SIGINT) is signal.SIG_DFL
        assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL
    finally:
        signal.signal(signal.SIGINT, saved_int)
        signal.signal(signal.SIGTERM, saved_term)


def test_run_host_harness_diagnostic_and_eval_judge_instance_check(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from anvil_review.eval_harness import EvalConfigError, run_evaluation
    from anvil_review.harnesses import HOST_HARNESS_RUN_ONLY_ERROR, MockHarness

    repo, base_sha = _init_sample_repo(tmp_path)
    out_dir = tmp_path / "case-host-run"
    manifest_path = _write_eval_manifest(tmp_path)

    # Unpinned host runs still fail closed on missing explicit model (exit 2).
    for extra_args in (
        ["--harness", "host"],
        ["--harness", " HOST "],
        ["--stage-harness", "correctness_invariants=Host"],
    ):
        rc = main(
            [
                "run",
                "--repo",
                str(repo),
                "--base",
                base_sha,
                "--out",
                str(out_dir),
                *extra_args,
            ]
        )
        assert rc == 2
        err_payload = json.loads(capsys.readouterr().err)
        assert "Explicit model selection is required" in err_payload["error"]

    class HostNamedHarness(MockHarness):
        name = "host"

    with pytest.raises(EvalConfigError) as exc_info:
        run_evaluation(
            manifest_path,
            profile="single_pass",
            review_harness="mock",
            judge_harness=None,
            judge_harness_instance=HostNamedHarness(),
            adjudicate_unmatched=False,
        )
    assert str(exc_info.value) == HOST_HARNESS_RUN_ONLY_ERROR


def test_run_preserves_inherited_sig_ign_and_handles_reentrant_signals(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo, base_sha = _init_sample_repo(tmp_path)
    out_dir = tmp_path / "case-sigign"

    saved_int = signal.getsignal(signal.SIGINT)
    saved_term = signal.getsignal(signal.SIGTERM)
    try:
        # 1. Inherited SIG_IGN must remain untouched across run
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)

        def fake_pipeline_sigign(**kwargs: Any) -> dict[str, Any]:
            ev = kwargs["cancel_event"]
            assert isinstance(ev, threading.Event)
            assert signal.getsignal(signal.SIGINT) is signal.SIG_IGN
            assert signal.getsignal(signal.SIGTERM) is signal.SIG_IGN
            signal.raise_signal(signal.SIGINT)
            signal.raise_signal(signal.SIGTERM)
            assert not ev.is_set()
            return {
                "ok": True,
                "case_id": "c-sigign",
                "round_number": 1,
                "head_sha": "abc123",
                "status": "completed",
                "tier": "light",
                "summary": {
                    "recommendation": "Approve",
                    "blockers": 0,
                    "should_fix": 0,
                    "subtract": 0,
                    "nits": 0,
                    "dropped": 0,
                },
                "outputs": {
                    "case_html": str(tmp_path / "ci.html"),
                    "pr_comment_md": str(tmp_path / "pi.md"),
                },
            }

        monkeypatch.setattr(cli, "run_review_pipeline", fake_pipeline_sigign)
        rc_ign = main(
            [
                "run",
                "--repo",
                str(repo),
                "--base",
                base_sha,
                "--out",
                str(out_dir),
                "--harness",
                "mock",
                "--json",
            ]
        )
        assert rc_ign == 0
        capsys.readouterr()
        assert signal.getsignal(signal.SIGINT) is signal.SIG_IGN
        assert signal.getsignal(signal.SIGTERM) is signal.SIG_IGN

        # 2. Nested SIGTERM delivered during cancel_event.set() does not deadlock
        #    and SIGINT is already restored before cancel_event.set() executes.
        def prior_sigint(signum: int, _frame: Any) -> None:
            del signum

        def prior_sigterm(signum: int, _frame: Any) -> None:
            del signum

        signal.signal(signal.SIGINT, prior_sigint)
        signal.signal(signal.SIGTERM, prior_sigterm)

        reentered = {"done": False, "set_calls": 0, "sigint_restored_before_set": False}
        RealEvent = threading.Event

        class ReentrantSignalEvent(RealEvent):
            def __init__(self) -> None:
                super().__init__()
                self._non_reentrant_lock = threading.Lock()

            def set(self) -> None:
                reentered["set_calls"] += 1
                if not self._non_reentrant_lock.acquire(blocking=False):
                    raise RuntimeError("deadlock: re-entered Event.set() while lock held")
                try:
                    if not reentered["done"]:
                        reentered["done"] = True
                        reentered["sigint_restored_before_set"] = (
                            signal.getsignal(signal.SIGINT) is prior_sigint
                        )
                        signal.raise_signal(signal.SIGTERM)
                    super().set()
                finally:
                    self._non_reentrant_lock.release()

        monkeypatch.setattr(cli.threading, "Event", ReentrantSignalEvent)

        def fake_pipeline_reentrant(**kwargs: Any) -> dict[str, Any]:
            ev = kwargs["cancel_event"]
            signal.raise_signal(signal.SIGINT)
            assert ev.is_set()
            assert reentered["done"] is True
            assert reentered["set_calls"] == 1
            assert reentered["sigint_restored_before_set"] is True
            return {
                "ok": False,
                "case_id": "c-reent",
                "round_number": 1,
                "head_sha": "abc123",
                "status": "failed",
                "tier": "light",
                "summary": {
                    "recommendation": "Error",
                    "blockers": 0,
                    "should_fix": 0,
                    "subtract": 0,
                    "nits": 0,
                    "dropped": 0,
                },
                "outputs": {
                    "case_html": str(tmp_path / "cr.html"),
                    "pr_comment_md": str(tmp_path / "pr.md"),
                },
            }

        monkeypatch.setattr(cli, "run_review_pipeline", fake_pipeline_reentrant)
        rc_reent = main(
            [
                "run",
                "--repo",
                str(repo),
                "--base",
                base_sha,
                "--out",
                str(out_dir),
                "--harness",
                "mock",
                "--json",
            ]
        )
        assert rc_reent == 1
        capsys.readouterr()
        assert signal.getsignal(signal.SIGINT) is prior_sigint
        assert signal.getsignal(signal.SIGTERM) is prior_sigterm

        # 3. Repeated SIGTERM escalates to prior_sigterm just like repeated SIGINT
        term_hits: list[int] = []

        def tracking_sigterm(signum: int, _frame: Any) -> None:
            term_hits.append(signum)

        signal.signal(signal.SIGTERM, tracking_sigterm)
        monkeypatch.setattr(cli.threading, "Event", RealEvent)

        def fake_pipeline_double_term(**kwargs: Any) -> dict[str, Any]:
            ev = kwargs["cancel_event"]
            signal.raise_signal(signal.SIGTERM)
            assert ev.is_set()
            assert signal.getsignal(signal.SIGTERM) is tracking_sigterm
            signal.raise_signal(signal.SIGTERM)
            assert term_hits == [signal.SIGTERM]
            return {
                "ok": False,
                "case_id": "c-term2",
                "round_number": 1,
                "head_sha": "abc123",
                "status": "failed",
                "tier": "light",
                "summary": {
                    "recommendation": "Error",
                    "blockers": 0,
                    "should_fix": 0,
                    "subtract": 0,
                    "nits": 0,
                    "dropped": 0,
                },
                "outputs": {
                    "case_html": str(tmp_path / "ct2.html"),
                    "pr_comment_md": str(tmp_path / "pt2.md"),
                },
            }

        monkeypatch.setattr(cli, "run_review_pipeline", fake_pipeline_double_term)
        rc_term2 = main(
            [
                "run",
                "--repo",
                str(repo),
                "--base",
                base_sha,
                "--out",
                str(out_dir),
                "--harness",
                "mock",
                "--json",
            ]
        )
        assert rc_term2 == 1
        capsys.readouterr()
        assert signal.getsignal(signal.SIGINT) is prior_sigint
        assert signal.getsignal(signal.SIGTERM) is tracking_sigterm
    finally:
        signal.signal(signal.SIGINT, saved_int)
        signal.signal(signal.SIGTERM, saved_term)


def test_package_version_parity() -> None:
    import tomllib

    import anvil_review
    from anvil_review import github_client

    pyproject_path = Path(__file__).resolve().parents[1] / "pyproject.toml"
    pyproject_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project_version = pyproject_data["project"]["version"]
    assert project_version == "0.2.5b1"
    assert anvil_review.__version__ == project_version
    assert github_client._USER_AGENT == f"anvil-review/{project_version}"


def test_cli_concurrency_preset_and_local_endpoint_warnings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo, base_sha = _init_sample_repo(tmp_path)
    out_dir = tmp_path / "case-cli-conc"
    captured_run: dict[str, Any] = {}

    def fake_run(**kwargs: Any) -> dict[str, Any]:
        captured_run.clear()
        captured_run.update(kwargs)
        return {
            "ok": True,
            "case_id": "case-conc",
            "round_number": 1,
            "head_sha": "abc123",
            "status": "completed",
            "tier": "standard",
            "summary": {
                "recommendation": "Approve",
                "blockers": 0,
                "should_fix": 0,
                "subtract": 0,
                "nits": 0,
                "dropped": 0,
            },
            "outputs": {
                "case_html": str(tmp_path / "case.html"),
                "pr_comment_md": str(tmp_path / "pr.md"),
            },
        }

    monkeypatch.setattr(cli, "run_review_pipeline", fake_run)

    # 1. --concurrency-preset local-serialized resolves max_workers=1 cleanly with no warning
    rc_seq = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(out_dir),
            "--harness",
            "pi",
            "--model",
            "anvil/llm.primary",
            "--tier",
            "standard",
            "--concurrency-preset",
            "local-serialized",
            "--json",
        ]
    )
    assert rc_seq == 0
    assert captured_run["max_workers"] == 1
    assert captured_run["concurrency_preset"] == "local-serialized"
    io_seq = capsys.readouterr()
    assert io_seq.err == ""

    # 2. Local endpoint with max_workers=4 emits stderr warning while preserving JSON stdout
    rc_warn = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(out_dir),
            "--harness",
            "pi",
            "--model",
            "anvil/llm.primary",
            "--tier",
            "standard",
            "--max-workers",
            "4",
            "--json",
        ]
    )
    assert rc_warn == 0
    assert captured_run["max_workers"] == 4
    io_warn = capsys.readouterr()
    assert "anvil/llm.primary" in io_warn.err
    assert "max_workers=4" in io_warn.err
    assert json.loads(io_warn.out)["ok"] is True

    # 3. Conflicting --concurrency-preset local-serialized --max-workers 4 exits 2
    rc_conflict = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(out_dir),
            "--harness",
            "pi",
            "--model",
            "anvil/llm.primary",
            "--concurrency-preset",
            "local-serialized",
            "--max-workers",
            "4",
        ]
    )
    assert rc_conflict == 2
    assert json.loads(capsys.readouterr().err)["ok"] is False

    # 4. eval --concurrency-preset local-serialized forwards max_workers=1
    captured_eval: dict[str, Any] = {}
    manifest_path = Path(__file__).resolve().parents[1] / "benchmarks" / "corpus.json"

    def fake_eval(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        captured_eval.clear()
        captured_eval.update(kwargs)
        return {
            "status": "mock",
            "selected_profile": {
                "profile": "standard_3spec",
                "precision_pct": 100,
                "recall_pct": 100,
                "f1_pct": 100,
                "clean_pr_fpr_pct": 0,
                "p50_latency_s": 1,
                "p95_latency_s": 1,
            },
        }

    monkeypatch.setattr(cli, "run_evaluation", fake_eval)
    rc_eval = main(
        [
            "eval",
            "--manifest",
            str(manifest_path),
            "--profile",
            "standard_3spec",
            "--harness",
            "pi",
            "--model",
            "anvil/llm.primary",
            "--concurrency-preset",
            "local-serialized",
            "--json",
        ]
    )
    assert rc_eval == 0
    assert captured_eval["max_workers"] == 1
    assert capsys.readouterr().err == ""


def test_cli_run_host_exit3_guards_validate_and_cleanup(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo, base_sha = _init_sample_repo(tmp_path)
    out_dir = tmp_path / "case-host-cli"

    # 1. Safety guards all fail closed with exit code 2
    for bad_args in (
        ["--out", str(out_dir), "--trust", "untrusted"],
        ["--out", str(out_dir), "--sandbox-backend", "openshell"],
        ["--out", str(repo / "inside-out")],
        ["--out", str(out_dir), "--host-dir", str(repo / "inside-host")],
    ):
        rc_bad = main(
            [
                "run",
                "--repo",
                str(repo),
                "--base",
                base_sha,
                "--harness",
                "host",
                "--model",
                "claude-opus-5-5",
                *bad_args,
            ]
        )
        assert rc_bad == 2
        assert json.loads(capsys.readouterr().err)["ok"] is False

    # 2. Awaiting-host exits 3 BEFORE --public-base-url rendering or case.json/round.json writes
    rc1 = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(out_dir),
            "--harness",
            "host",
            "--model",
            "claude-opus-5-5",
            "--tier",
            "light",
            "--public-base-url",
            "https://reviews.example.test",
            "--json",
        ]
    )
    assert rc1 == 3
    p1 = json.loads(capsys.readouterr().out)
    assert p1["status"] == "awaiting_host"
    assert not (out_dir / "case.json").exists()
    assert not (out_dir / "case.html").exists()
    assert not (out_dir / "rounds" / "round-01" / "round.json").exists()

    # Corrupted answer JSON fails with exit 2 (HostProtocolError)
    first_task = p1["pending_tasks"][0]
    Path(first_task["answer_abs_path"]).write_text("ok", encoding="utf-8")
    Path(first_task["answer_meta_abs_path"]).write_text("{corrupt", encoding="utf-8")
    rc_corrupt = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(out_dir),
            "--harness",
            "host",
            "--model",
            "claude-opus-5-5",
            "--tier",
            "light",
            "--json",
        ]
    )
    assert rc_corrupt == 2
    assert json.loads(capsys.readouterr().err)["ok"] is False

    # Populate valid Stage 2 answers -> Stage 3 exits 3
    for task in p1["pending_tasks"]:
        Path(task["answer_abs_path"]).write_text(
            "Clean.\n\nCANDIDATE_CLAIMS_JSON\n```json\n[]\n```\n",
            encoding="utf-8",
        )
        Path(task["answer_meta_abs_path"]).write_text(
            json.dumps(
                {
                    "model": task["required_model"],
                    "prompt_sha256": task["prompt_sha256"],
                }
            ),
            encoding="utf-8",
        )
    rc2 = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(out_dir),
            "--harness",
            "host",
            "--model",
            "claude-opus-5-5",
            "--tier",
            "light",
            "--public-base-url",
            "https://reviews.example.test",
            "--json",
        ]
    )
    assert rc2 == 3
    p2 = json.loads(capsys.readouterr().out)
    assert p2["pending_stages"] == ["verifier_judge"]
    assert not (out_dir / "case.json").exists()

    # Populate Stage 3 answer -> completes with exit 0, renders public links, purges .host
    j_task = p2["pending_tasks"][0]
    Path(j_task["answer_abs_path"]).write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "recommendation": "Approve",
                "summary_markdown": "Clean.",
                "findings": [],
                "dropped_findings": [],
            }
        ),
        encoding="utf-8",
    )
    Path(j_task["answer_meta_abs_path"]).write_text(
        json.dumps(
            {
                "model": j_task["required_model"],
                "prompt_sha256": j_task["prompt_sha256"],
            }
        ),
        encoding="utf-8",
    )
    rc3 = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(out_dir),
            "--harness",
            "host",
            "--model",
            "claude-opus-5-5",
            "--tier",
            "light",
            "--public-base-url",
            "https://reviews.example.test",
            "--json",
        ]
    )
    assert rc3 == 0
    p3 = json.loads(capsys.readouterr().out)
    assert p3["status"] == "completed"
    assert p3["execution_mode"] == "host"
    assert not (out_dir / ".host").exists()
    assert "https://reviews.example.test/cases/" in (out_dir / "pr-comment.md").read_text(
        encoding="utf-8"
    )

    # validate --case-dir fails without --allow-host-delegated and passes with it
    rc_val_fail = main(["validate", "--case-dir", str(out_dir), "--json"])
    assert rc_val_fail == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False

    rc_val_ok = main(
        ["validate", "--case-dir", str(out_dir), "--allow-host-delegated", "--json"]
    )
    assert rc_val_ok == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    # Working tree mutation under --head WORKTREE fails with exit 1 and purges .host
    wt_out = tmp_path / "case-wt-cli"
    (repo / "app.py").write_text("def hello():\n    return 'dirty'\n", encoding="utf-8")
    rc_wt1 = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--head",
            "WORKTREE",
            "--out",
            str(wt_out),
            "--harness",
            "host",
            "--model",
            "claude-opus-5-5",
            "--tier",
            "light",
            "--json",
        ]
    )
    assert rc_wt1 == 3
    _ = capsys.readouterr()
    (repo / "app.py").write_text("def hello():\n    return 'mutated'\n", encoding="utf-8")
    rc_wt2 = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--head",
            "WORKTREE",
            "--out",
            str(wt_out),
            "--harness",
            "host",
            "--model",
            "claude-opus-5-5",
            "--tier",
            "light",
            "--json",
        ]
    )
    assert rc_wt2 == 1
    wt_res = json.loads(capsys.readouterr().out)
    assert wt_res["status"] == "failed"
    assert not (wt_out / ".host").exists()


def test_cli_run_evidence_provenance_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    parser = build_parser()
    args_default = parser.parse_args(
        ["run", "--repo", ".", "--base", "HEAD~1", "--out", str(tmp_path / "o1")]
    )
    assert args_default.evidence_provenance is False

    args_enabled = parser.parse_args(
        [
            "run",
            "--repo",
            ".",
            "--base",
            "HEAD~1",
            "--out",
            str(tmp_path / "o2"),
            "--evidence-provenance",
        ]
    )
    assert args_enabled.evidence_provenance is True

    captured: dict[str, Any] = {}

    def fake_run_pipeline(**kwargs: Any) -> dict[str, Any]:
        captured.update(kwargs)
        return {
            "ok": True,
            "case_id": "c1",
            "round_number": 1,
            "head_sha": "abcdef123456",
            "status": "completed",
            "tier": "light",
            "summary": {
                "recommendation": "Approve",
                "blockers": 0,
                "should_fix": 0,
                "subtract": 0,
                "nits": 0,
                "dropped": 0,
            },
            "outputs": {"case_html": "case.html", "pr_comment_md": "pr-comment.md"},
        }

    monkeypatch.setattr(cli, "run_review_pipeline", fake_run_pipeline)
    repo, base_sha = _init_sample_repo(tmp_path)
    rc = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(tmp_path / "out"),
            "--harness",
            "mock",
            "--evidence-provenance",
            "--json",
        ]
    )
    assert rc == 0
    _ = capsys.readouterr()
    assert captured["run_evidence_provenance"] is True


def test_cli_m12_escalation_stage_model_and_verification_plan_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    parser = build_parser()
    run_args = parser.parse_args(
        [
            "run",
            "--repo",
            ".",
            "--base",
            "HEAD~1",
            "--out",
            str(tmp_path / "run-out"),
            "--escalation-stage-model",
            "claude-opus-escalated",
            "--verification-plan",
        ]
    )
    assert run_args.escalation_stage_model == "claude-opus-escalated"
    assert run_args.verification_plan is True

    captured: dict[str, Any] = {}

    def fake_run_pipeline(**kwargs: Any) -> dict[str, Any]:
        captured.update(kwargs)
        return {
            "ok": True,
            "case_id": "c-m12",
            "round_number": 1,
            "head_sha": "abcdef123456",
            "status": "completed",
            "tier": "light",
            "summary": {
                "recommendation": "Approve",
                "blockers": 0,
                "should_fix": 0,
                "subtract": 0,
                "nits": 0,
                "dropped": 0,
            },
            "outputs": {"case_html": "case.html", "pr_comment_md": "pr-comment.md"},
        }

    monkeypatch.setattr(cli, "run_review_pipeline", fake_run_pipeline)
    repo, base_sha = _init_sample_repo(tmp_path)
    rc = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(tmp_path / "out-m12"),
            "--harness",
            "mock",
            "--escalation-stage-model",
            "claude-opus-escalated",
            "--verification-plan",
            "--json",
        ]
    )
    assert rc == 0
    _ = capsys.readouterr()
    assert captured["escalation_stage_model"] == "claude-opus-escalated"
    assert captured["generate_verification_plan"] is True

    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_m12")
    monkeypatch.delenv("ANVIL_REVIEW_APP_ID", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PEM", raising=False)
    serve_rc = main(
        [
            "serve",
            "--harness",
            "claude",
            "--model",
            "claude-sonnet-base",
            "--escalation-stage-model",
            "claude-opus-escalated",
            "--sandbox-backend",
            "openshell",
            "--cases-dir",
            str(tmp_path / "cases-m12"),
            "--db-path",
            str(tmp_path / "queue-m12.sqlite3"),
            "--check-config",
            "--json",
        ]
    )
    assert serve_rc == 0
    serve_out = json.loads(capsys.readouterr().out)
    assert serve_out["escalation_stage_model"] == "claude-opus-escalated"




def test_adjudicator_shorthand_flags_and_conflict_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    captured: dict[str, Any] = {}

    def fake_run_pipeline(**kwargs: Any) -> dict[str, Any]:
        captured.update(kwargs)
        return {
            "ok": True,
            "round_number": 1,
            "status": "completed",
            "head_sha": "abc123def456",
            "tier": "standard",
            "adjudicator_independent": True,
            "convergence_guard_active": False,
            "summary": {
                "recommendation": "Approve",
                "blockers": 0,
                "should_fix": 0,
                "subtract": 0,
                "nits": 0,
                "dropped": 0,
            },
            "outputs": {"case_html": "case.html", "pr_comment_md": "pr-comment.md"},
        }

    monkeypatch.setattr(cli, "run_review_pipeline", fake_run_pipeline)
    repo, base_sha = _init_sample_repo(tmp_path)
    rc = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(tmp_path / "out-adj"),
            "--harness",
            "pi",
            "--model",
            "anvil/llm.primary",
            "--adjudicator-harness",
            "codex",
            "--adjudicator-model",
            "gpt-6-astra",
            "--adjudicator-effort",
            "high",
            "--json",
        ]
    )
    assert rc == 0
    _ = capsys.readouterr()
    assert captured["stage_harnesses"] == {"verifier_judge": "codex"}
    assert captured["stage_models"] == {"verifier_judge": "gpt-6-astra"}
    assert captured["stage_efforts"] == {"verifier_judge": "high"}

    rc_conflict = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(tmp_path / "out-adj-conflict"),
            "--harness",
            "pi",
            "--stage-harness",
            "verifier_judge=claude",
            "--adjudicator-harness",
            "codex",
        ]
    )
    assert rc_conflict == 2
    err_conflict = json.loads(capsys.readouterr().err)
    assert "Conflicting Stage 3 verifier_judge harness" in err_conflict["error"]

    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_adj")
    monkeypatch.delenv("ANVIL_REVIEW_APP_ID", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PEM", raising=False)
    rc_serve_host = main(
        [
            "serve",
            "--harness",
            "claude",
            "--model",
            "claude-sonnet-base",
            "--adjudicator-harness",
            "host",
            "--sandbox-backend",
            "openshell",
            "--cases-dir",
            str(tmp_path / "cases-adj"),
            "--db-path",
            str(tmp_path / "queue-adj.sqlite3"),
            "--check-config",
        ]
    )
    assert rc_serve_host == 2
    _ = capsys.readouterr()


def test_run_omitted_out_uses_persistent_branch_dir_and_fresh_resets_safely(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    seen_out_dirs: list[str] = []

    def fake_run_pipeline(**kwargs: Any) -> dict[str, Any]:
        out_dir = Path(str(kwargs["out_dir"]))
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "case.json").write_text('{"schema_version":"1.0"}', encoding="utf-8")
        seen_out_dirs.append(str(out_dir))
        return {
            "ok": True,
            "round_number": 1,
            "status": "completed",
            "head_sha": "abc123def456",
            "tier": "light",
            "adjudicator_independent": False,
            "convergence_guard_active": False,
            "summary": {
                "recommendation": "Approve",
                "blockers": 0,
                "should_fix": 0,
                "subtract": 0,
                "nits": 0,
                "dropped": 0,
            },
            "outputs": {"case_html": "case.html", "pr_comment_md": "pr-comment.md"},
        }

    import tempfile

    monkeypatch.setattr(cli, "run_review_pipeline", fake_run_pipeline)
    fake_tmp = tmp_path / "sys-tmp"
    fake_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(fake_tmp))
    monkeypatch.setenv("TMPDIR", str(fake_tmp))

    repo, base_sha = _init_sample_repo(tmp_path)
    rc1 = main(["run", "--repo", str(repo), "--base", base_sha, "--harness", "mock"])
    assert rc1 == 0
    _ = capsys.readouterr()

    # Subsequent commit on the same branch resolves to the same persistent dir.
    (repo / "extra.txt").write_text("more\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "extra.txt"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "second commit"], check=True)
    rc2 = main(["run", "--repo", str(repo), "--base", base_sha, "--harness", "mock"])
    assert rc2 == 0
    _ = capsys.readouterr()

    assert len(seen_out_dirs) == 2
    assert seen_out_dirs[0] == seen_out_dirs[1]
    assert Path(seen_out_dirs[0]).parent == fake_tmp / "anvil-review-cases"

    # --fresh clears existing case files cleanly.
    persisted = Path(seen_out_dirs[0])
    (persisted / "rounds" / "round-01").mkdir(parents=True)
    (persisted / "rounds" / "round-01" / "round.json").write_text("{}", encoding="utf-8")
    rc_fresh = main(
        ["run", "--repo", str(repo), "--base", base_sha, "--harness", "mock", "--fresh"]
    )
    assert rc_fresh == 0
    _ = capsys.readouterr()
    assert not (persisted / "rounds" / "round-01" / "round.json").exists()

    # --fresh refuses to wipe non-case non-empty directories.
    unrelated = tmp_path / "important-dir"
    unrelated.mkdir()
    (unrelated / "keep.txt").write_text("do not delete", encoding="utf-8")
    rc_refused = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(unrelated),
            "--harness",
            "mock",
            "--fresh",
        ]
    )
    assert rc_refused == 2
    err_refused = json.loads(capsys.readouterr().err)
    assert "--fresh refused" in err_refused["error"]
    assert (unrelated / "keep.txt").exists()


def test_cli_fallback_flags_forwarded_on_run_and_serve(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    captured_run: dict[str, Any] = {}

    def fake_run_pipeline(**kwargs: Any) -> dict[str, Any]:
        captured_run.update(kwargs)
        return {
            "ok": True,
            "round_number": 1,
            "status": "completed",
            "head_sha": "abc123def456",
            "tier": "light",
            "adjudicator_independent": True,
            "convergence_guard_active": False,
            "fallback_activated": False,
            "summary": {
                "recommendation": "Approve",
                "blockers": 0,
                "should_fix": 0,
                "subtract": 0,
                "nits": 0,
                "dropped": 0,
            },
            "outputs": {"case_html": "case.html", "pr_comment_md": "pr-comment.md"},
        }

    monkeypatch.setattr(cli, "run_review_pipeline", fake_run_pipeline)
    repo, base_sha = _init_sample_repo(tmp_path)
    rc_run = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(tmp_path / "out-fb"),
            "--harness",
            "pi",
            "--model",
            "pi-test-model",
            "--fallback-harness",
            "codex",
            "--fallback-model",
            "gpt-6.3-astra",
            "--fallback-effort",
            "medium",
            "--no-user-config",
            "--json",
        ]
    )
    assert rc_run == 0
    _ = capsys.readouterr()
    assert captured_run["fallback_harness"] == "codex"
    assert captured_run["fallback_model"] == "gpt-6.3-astra"
    assert captured_run["fallback_effort"] == "medium"

    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_fb")
    monkeypatch.delenv("ANVIL_REVIEW_APP_ID", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PEM", raising=False)
    rc_srv = main(
        [
            "serve",
            "--harness",
            "pi",
            "--model",
            "pi-test-model",
            "--fallback-harness",
            "codex",
            "--fallback-model",
            "gpt-6.3-astra",
            "--fallback-effort",
            "medium",
            "--sandbox-backend",
            "openshell",
            "--cases-dir",
            str(tmp_path / "cases-fb"),
            "--db-path",
            str(tmp_path / "queue-fb.sqlite3"),
            "--check-config",
        ]
    )
    assert rc_srv == 0
    srv_cfg = json.loads(capsys.readouterr().out)
    assert srv_cfg["fallback_harness"] == "codex"
    assert srv_cfg["fallback_model"] == "gpt-6.3-astra"
    assert srv_cfg["fallback_effort"] == "medium"


def test_cli_disabled_harnesses_from_user_config_enforced(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_path = tmp_path / "operator.toml"
    cfg_path.write_text(
        '[defaults]\n'
        'harness = "pi"\n'
        'model = "pi-test-model"\n'
        'disabled_harnesses = ["claude"]\n',
        encoding="utf-8",
    )
    monkeypatch.delenv("ANVIL_REVIEW_NO_USER_CONFIG", raising=False)
    monkeypatch.setenv("ANVIL_REVIEW_CONFIG", str(cfg_path))
    monkeypatch.setenv("ANVIL_REVIEW_WEBHOOK_SECRET", "whsec_dis")
    monkeypatch.delenv("ANVIL_REVIEW_APP_ID", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PEM", raising=False)

    # harnesses --json marks claude as disabled while preserving it in the registry.
    rc_h = main(["harnesses", "--json"])
    assert rc_h == 0
    h_data = json.loads(capsys.readouterr().out)
    assert "claude" in h_data and h_data["claude"].get("disabled") is True
    assert "pi" in h_data and "disabled" not in h_data["pi"]

    repo, base_sha = _init_sample_repo(tmp_path)
    out_dir = str(tmp_path / "out-disabled")

    for bad_argv in (
        ["run", "--repo", str(repo), "--base", base_sha, "--out", out_dir, "--harness", "claude", "--model", "m1"],
        ["run", "--repo", str(repo), "--base", base_sha, "--out", out_dir, "--stage-harness", "verifier_judge=claude", "--harness-model", "claude=m1"],
        ["run", "--repo", str(repo), "--base", base_sha, "--out", out_dir, "--fallback-harness", "claude", "--fallback-model", "m1"],
        ["serve", "--harness", "claude", "--model", "m1", "--sandbox-backend", "openshell", "--cases-dir", str(tmp_path / "cases"), "--db-path", str(tmp_path / "q.sqlite3"), "--check-config"],
        ["eval", "--manifest", "benchmarks/corpus.json", "--harness", "claude", "--model", "m1"],
        ["compare", "--repo", str(repo), "--base", base_sha, "--candidate", "name=c1,harness=claude,model=m1", "--candidate", "name=c2,harness=mock"],
    ):
        rc = main(bad_argv)
        assert rc == 2, f"Expected exit 2 for {bad_argv}"
        err = json.loads(capsys.readouterr().err)
        assert "disabled by operator config" in err["error"]

    # --no-user-config bypasses disabled_harnesses on run.
    def fake_ok(**kwargs: Any) -> dict[str, Any]:
        assert kwargs["harness_name"] == "claude"
        return {
            "ok": True,
            "round_number": 1,
            "status": "completed",
            "head_sha": "abc123def456",
            "tier": "light",
            "adjudicator_independent": False,
            "convergence_guard_active": False,
            "fallback_activated": False,
            "summary": {
                "recommendation": "Approve",
                "blockers": 0,
                "should_fix": 0,
                "subtract": 0,
                "nits": 0,
                "dropped": 0,
            },
            "outputs": {"case_html": "case.html", "pr_comment_md": "pr-comment.md"},
        }

    monkeypatch.setattr(cli, "run_review_pipeline", fake_ok)
    rc_bypass = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            out_dir,
            "--harness",
            "claude",
            "--model",
            "m1",
            "--no-user-config",
            "--json",
        ]
    )
    assert rc_bypass == 0
    _ = capsys.readouterr()

    # --no-user-config works on harnesses/serve/eval/compare as well.
    rc_h_bypass = main(["harnesses", "--no-user-config", "--json"])
    assert rc_h_bypass == 0
    h_bypass = json.loads(capsys.readouterr().out)
    assert "claude" in h_bypass and "disabled" not in h_bypass["claude"]

    rc_srv_bypass = main(
        [
            "serve",
            "--harness",
            "claude",
            "--model",
            "m1",
            "--sandbox-backend",
            "openshell",
            "--cases-dir",
            str(tmp_path / "cases"),
            "--db-path",
            str(tmp_path / "q.sqlite3"),
            "--no-user-config",
            "--check-config",
        ]
    )
    assert rc_srv_bypass == 0
    _ = capsys.readouterr()

    # Invalid fallback flags must fail before --fresh clears an existing Case File.
    keep_case = tmp_path / "keep-case"
    keep_case.mkdir()
    (keep_case / "case.json").write_text('{"schema_version":"1.0"}', encoding="utf-8")
    rc_bad_fb = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(keep_case),
            "--harness",
            "claude",
            "--model",
            "m1",
            "--fallback-model",
            "gpt-6.3-astra",
            "--fresh",
            "--no-user-config",
        ]
    )
    assert rc_bad_fb == 2
    assert "fallback_harness" in json.loads(capsys.readouterr().err)["error"]
    assert (keep_case / "case.json").is_file()

    # --fresh must also fail before wiping when fallback model pin is missing or harness is unknown.
    rc_unpinned_fb = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(keep_case),
            "--harness",
            "claude",
            "--model",
            "m1",
            "--fallback-harness",
            "codex",
            "--fresh",
            "--no-user-config",
        ]
    )
    assert rc_unpinned_fb == 2
    assert "Explicit model selection" in json.loads(capsys.readouterr().err)["error"]
    assert (keep_case / "case.json").is_file()

    rc_unknown_fb = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(keep_case),
            "--harness",
            "claude",
            "--model",
            "m1",
            "--fallback-harness",
            "nonexistent-cli",
            "--fallback-model",
            "m2",
            "--fresh",
            "--no-user-config",
        ]
    )
    assert rc_unknown_fb == 1
    assert "Unknown harness" in json.loads(capsys.readouterr().err)["error"]
    assert (keep_case / "case.json").is_file()

    # Explicit --harness-model codex=... must beat [defaults].fallback_model.
    fb_cfg = tmp_path / "fb_override.toml"
    fb_cfg.write_text(
        '[defaults]\n'
        'harness = "pi"\n'
        'model = "pi-test-model"\n'
        'fallback_harness = "codex"\n'
        'fallback_model = "config-gpt"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ANVIL_REVIEW_CONFIG", str(fb_cfg))
    seen_fb: dict[str, Any] = {}

    def fake_capture_fb(**kwargs: Any) -> dict[str, Any]:
        seen_fb.update(kwargs)
        return {
            "ok": True,
            "round_number": 1,
            "status": "completed",
            "head_sha": "abc123def456",
            "tier": "light",
            "adjudicator_independent": False,
            "convergence_guard_active": False,
            "fallback_activated": False,
            "summary": {
                "recommendation": "Approve",
                "blockers": 0,
                "should_fix": 0,
                "subtract": 0,
                "nits": 0,
                "dropped": 0,
            },
            "outputs": {"case_html": "case.html", "pr_comment_md": "pr-comment.md"},
        }

    monkeypatch.setattr(cli, "run_review_pipeline", fake_capture_fb)
    rc_override = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(tmp_path / "out-fb-override"),
            "--harness-model",
            "codex=cli-gpt",
            "--json",
        ]
    )
    assert rc_override == 0
    _ = capsys.readouterr()
    assert seen_fb["fallback_harness"] == "codex"
    assert seen_fb["fallback_model"] is None
    assert seen_fb["harness_models"] == {"codex": "cli-gpt"}

    # Mixed host stage must not auto-apply [defaults].fallback_* and must reject explicit --fallback-harness before --fresh.
    seen_fb.clear()
    rc_host_stage = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(tmp_path / "out-fb-host-stage"),
            "--stage-harness",
            "verifier_judge=host",
            "--harness-model",
            "host=h1",
            "--json",
        ]
    )
    assert rc_host_stage == 0
    _ = capsys.readouterr()
    assert seen_fb["fallback_harness"] is None
    assert seen_fb["fallback_model"] is None

    rc_host_fb_fresh = main(
        [
            "run",
            "--repo",
            str(repo),
            "--base",
            base_sha,
            "--out",
            str(keep_case),
            "--harness",
            "claude",
            "--model",
            "m1",
            "--stage-harness",
            "verifier_judge=host",
            "--harness-model",
            "host=h1",
            "--fallback-harness",
            "codex",
            "--fallback-model",
            "m2",
            "--fresh",
            "--no-user-config",
        ]
    )
    assert rc_host_fb_fresh == 2
    assert "cannot be combined with --fallback-harness" in json.loads(capsys.readouterr().err)["error"]
    assert (keep_case / "case.json").is_file()


@pytest.mark.parametrize("mode", [
    "exhausted", "fallback", "internal", "judge", "disabled", "strict", "degraded", "timeout",
])
def test_run_surfaces_pi_and_internal_failures(
    mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    from anvil_review.case_store import read_case
    from anvil_review.harnesses import MockHarness
    from anvil_review.profile import profile_case_dir
    from anvil_review.sandbox import LocalExecutor, SandboxReceipt

    repo, base = _init_sample_repo(tmp_path)
    out = tmp_path / "results"
    commands = []

    def execute(self, cmd, **kwargs):
        commands.append(cmd)
        if mode == "internal":
            raise AttributeError("private exception contents")
        judge = "Verification Judge" in kwargs["stdin_text"]
        failed = judge == (mode == "judge")
        stream = json.dumps({"type": "message_end", "message": {
            "role": "assistant", "stopReason": "length" if failed else "stop",
            "content": [{"type": "thinking", "thinking": "private thought"}] if failed else "No findings.",
            "usage": {"output": 65536, "reasoning": 65536} if failed else {"output": 7, "reasoning": 2},
        }})
        return SandboxReceipt(
            backend="local", sandbox_name=None, custody_verified=True, exit_code=124 if mode == "timeout" else 0,
            duration_s=0.01, stdout=stream,
            stderr={"disabled": "", "timeout": "timeout"}.get(
                mode, "anvil-review: thinking_budget=61440 max_tokens=65536"
            ),
        )

    monkeypatch.setattr(LocalExecutor, "execute", execute)
    verdict = json.dumps({
        "schema_version": "1.0", "recommendation": "Approve", "summary_markdown": "Checked.",
        "findings": [], "dropped_findings": [],
    })
    monkeypatch.setattr(MockHarness, "_default_response", lambda self, prompt, **kw:
                        verdict if "Verification Judge" in prompt else "No findings.")
    args = ["run", "--repo", str(repo), "--base", base, "--out", str(out), "--tier", "light",
            "--stages", "contracts_hygiene", "--harness", "pi", "--model", "anvil/llm.primary", "--no-tools"]
    if mode in {"fallback", "internal"}:
        args.extend(["--fallback-harness", "mock", "--adjudicator-harness", "mock"])
    if mode in {"strict", "degraded"}:
        args[args.index("--stages") + 1] += ",correctness_invariants"
        args.extend(["--stage-harness", "correctness_invariants=mock", "--adjudicator-harness", "mock"])
    if mode == "strict":
        args.append("--strict-specialists")
    if mode == "disabled":
        args.extend(["--pi-answer-reserve", "0"])
    if mode == "judge":
        args.append("--json")
    rc = main(args)
    captured = capsys.readouterr()
    assert rc == (0 if mode in {"fallback", "degraded"} else 1), captured
    assert commands and all("--no-extensions" in cmd and "--no-tools" in cmd for cmd in commands)
    assert all(("--extension" in cmd) == (mode != "disabled") for cmd in commands)
    case_text = (out / "case.json").read_text()
    assert "private thought" not in case_text + captured.out + captured.err
    assert "private exception" not in case_text + captured.out + captured.err
    record = read_case(out).rounds[-1]
    profile = profile_case_dir(out)
    ids = [item["id"] for item in profile["regressions"]["items"]]
    assert main(["profile", "--case-dir", str(out), "--check-regressions", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
    if mode == "timeout":
        assert "stage_timeout" in ids and "output_budget_exhausted" not in ids
        assert "budget exhausted" not in captured.err
        return
    if mode == "internal":
        assert not record.diff_summary.get("fallback_activated")
        assert "internal_error" in ids
        for detail in ("internal failure", "contracts_hygiene", "AttributeError", "test_cli.py:"):
            assert detail in record.status_reason and detail in captured.err
        return
    assert "output_budget_exhausted" in ids
    failure, = record.diff_summary["stage_failures"]
    stage = "verifier_judge" if mode == "judge" else "contracts_hygiene"
    assert failure["stage"] == stage
    assert failure["model"] == "anvil/llm.primary"
    assert failure["error_code"] == "output_budget_exhausted"
    assert failure["telemetry"]["last_reasoning_tokens"] == 65536
    assert failure["telemetry"]["thinking_budget"] == (None if mode == "disabled" else 61440)
    assert "budget exhausted" in failure["reason"]
    assert "empty output" not in case_text
    if mode == "judge":
        assert "budget exhausted" in json.loads(captured.out)["status_reason"]
    else:
        assert "budget exhausted" in captured.err
    if mode == "fallback":
        assert record.stages[stage].harness == "mock"
        assert "budget exhausted" in record.diff_summary["fallback_reason"]
    else:
        assert "budget exhausted" in record.status_reason
        assert record.stages[stage].telemetry.stop_reason == "length"
        assert record.summary.recommendation == ("Comment" if mode == "degraded" else "Error")
        assert "budget exhausted" in (out / record.stages[stage].report_relpath).read_text()


def test_cli_entrypoint_reports_unexpected_errors_without_private_details(monkeypatch, capsys):
    import runpy

    def crash():
        raise KeyError("private data")

    monkeypatch.setattr(cli, "main", crash)
    with pytest.raises(SystemExit) as stopped:
        runpy.run_module("anvil_review", run_name="__main__")
    assert stopped.value.code == 1
    captured = capsys.readouterr()
    assert not captured.out and "private data" not in captured.err
    result = json.loads(captured.err)
    assert result["error_code"] == "internal_error"
    assert "KeyError" in result["error"] and "crash" in result["error"]
