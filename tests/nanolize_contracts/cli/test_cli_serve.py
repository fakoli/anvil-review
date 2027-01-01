import json

import pytest

from anvil_review.cli import build_parser, build_serve_runtime, main, run_serve_loop, threading


@pytest.fixture
def serve_arguments(tmp_path, monkeypatch):
    for name in (
        "ANVIL_REVIEW_APP_ID", "ANVIL_REVIEW_PRIVATE_KEY_PATH", "ANVIL_REVIEW_PRIVATE_KEY_PEM",
        "ANVIL_REVIEW_MODEL", "ANVIL_REVIEW_MODEL_CLAUDE", "ANVIL_REVIEW_MODEL_CODEX",
        "ANVIL_REVIEW_MODEL_AGY", "ANVIL_REVIEW_MODEL_PI",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("REVIEW_TEST_WEBHOOK", "example-for-local-validation")
    return [
        "serve", "--check-config", "--harness", "mock", "--db-path", ":memory:",
        "--cases-dir", str(tmp_path / "cases"), "--webhook-secret-env", "REVIEW_TEST_WEBHOOK",
        "--no-repo-config",
    ]


def test_combined_then_split_configuration_and_model_precedence(
    serve_arguments, tmp_path, capsys, monkeypatch,
):
    assert main(serve_arguments) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    combined = {
        "ok": True,
        "mode": "combined",
        "bind_host": "127.0.0.1",
        "bind_port": 8787,
        "cases_bind_port": None,
        "public_base_url": None,
        "case_remote": None,
        "cases_dir": str(tmp_path / "cases"),
        "db_path": ":memory:",
        "sandbox_backend": "local",
        "allow_unsandboxed_reviews": False,
        "tier": "auto",
        "harness": "mock",
        "model": None,
        "effort": None,
        "fallback_harness": None,
        "fallback_model": None,
        "fallback_effort": None,
        "adjudicator_fallback_harness": None,
        "adjudicator_fallback_model": None,
        "adjudicator_fallback_effort": None,
        "max_cost_usd": None,
        "harness_models": {},
        "stage_harnesses": {},
        "stage_models": {},
        "stage_efforts": {},
        "allow_default_model": False,
        "escalation_stage_model": None,
        "no_tools": False,
        "use_repo_defaults": False,
        "github_configured": False,
        "app_id": None,
        "api_base_url": None,
    }
    assert captured.out == json.dumps(combined, indent=2) + "\n"

    monkeypatch.setenv("ANVIL_REVIEW_MODEL", "env-model")
    monkeypatch.setenv("ANVIL_REVIEW_MODEL_PI", "env-pi")
    monkeypatch.setenv("ANVIL_REVIEW_MODEL_CODEX", "env-codex")
    assert main([
        *serve_arguments, "--json", "--bind-port", "0", "--cases-bind-port", "65535",
        "--public-base-url", " https://example.test/reviews/// ", "--max-inline-comments", "0",
        "--model", "primary", "--harness-model", "pi=first", "--harness-model", " pi = last ",
        "--stage-harness", "thread_reply=mock", "--stage-model", "thread_reply=summary",
        "--stage-model", "verifier_judge=final-v2", "--adjudicator-model", "final-v2",
        "--adjudicator-harness", "mock", "--adjudicator-effort", "medium",
        "--fallback-harness", "mock", "--fallback-model", "backup",
        "--adjudicator-fallback-harness", "mock", "--adjudicator-fallback-model", "backup-judge",
        "--no-tools", "--max-cost-usd", "0",
    ]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "example-for-local-validation" not in captured.out
    assert json.loads(captured.out) == {
        **combined,
        "mode": "split",
        "bind_port": 0,
        "cases_bind_port": 65535,
        "public_base_url": "https://example.test/reviews",
        "model": "primary",
        "harness_models": {"pi": "last", "codex": "env-codex"},
        "stage_harnesses": {"thread_reply": "mock", "verifier_judge": "mock"},
        "stage_models": {"thread_reply": "summary", "verifier_judge": "final-v2"},
        "stage_efforts": {"verifier_judge": "medium"},
        "fallback_harness": "mock",
        "fallback_model": "backup",
        "adjudicator_fallback_harness": "mock",
        "adjudicator_fallback_model": "backup-judge",
        "no_tools": True,
        "max_cost_usd": pytest.approx(0.0),
    }


@pytest.mark.parametrize(("options", "message"), [
    (["--bind-port", "-1"], "bind_port must be between 0 and 65535, got -1"),
    (["--cases-bind-port", "65536"], "cases_bind_port must be between 0 and 65535, got 65536"),
    (["--cases-bind-port", "8787"], "cases_bind_port must differ from bind_port"),
    (["--max-inline-comments", "-1"], "max_inline_comments must be a non-negative integer"),
    (["--max-webhook-body-bytes", "0"], "max_webhook_body_bytes must be a positive integer"),
    (["--debounce-seconds", "nan"], "debounce_seconds must be finite and >= 0"),
    (["--app-id", "42"], "Both GitHub App ID and private key must be configured together for GitHub publishing"),
    (["--public-base-url", "https://example.test/?query"], "public_base_url must not contain query or fragment components"),
])
def test_invalid_serve_settings_raise_in_api_and_return_json_in_cli(
    serve_arguments, options, message, capsys,
):
    arguments = [*serve_arguments, *options]
    with pytest.raises(ValueError) as rejected:
        build_serve_runtime(build_parser().parse_args(arguments))
    assert str(rejected.value) == message
    assert main(arguments) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == json.dumps({"ok": False, "error": message}) + "\n"


def test_occupied_cases_path_prevents_startup_before_ready(serve_arguments, tmp_path, capsys):
    cases = tmp_path / "cases"
    cases.write_bytes(b"occupied")
    runtime = build_serve_runtime(build_parser().parse_args(serve_arguments))
    stop = threading.Event()
    stop.set()
    with pytest.raises(FileExistsError):
        run_serve_loop(runtime, stop_event=stop, emit_json=True)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    assert cases.read_bytes() == b"occupied"
