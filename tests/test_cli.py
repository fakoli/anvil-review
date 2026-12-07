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
    for subcmd in ("harnesses", "run", "render", "webhook-check", "serve", "eval"):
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
    assert serve_args.allow_unsandboxed_forks is False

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
    assert summary["allow_unsandboxed_forks"] is False
    assert summary["github_configured"] is True
    assert summary["app_id"] == "4242"

    # Verify build_serve_runtime directly with and without GitHub credentials
    args_with_gh = build_parser().parse_args(
        [
            "serve",
            "--model",
            "claude-test-model",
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
        assert rt_gh.coordinator_config.allow_unsandboxed_forks is False
    finally:
        rt_gh.store.close()

    monkeypatch.delenv("ANVIL_REVIEW_APP_ID")
    monkeypatch.delenv("ANVIL_REVIEW_PRIVATE_KEY_PATH")
    args_no_gh = build_parser().parse_args(
        [
            "serve",
            "--model",
            "claude-test-model",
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


