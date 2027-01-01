import argparse
import hmac
import json
from pathlib import Path
import runpy
import sys

import pytest

import anvil_review
from anvil_review.cli import build_parser, main


def test_package_version_and_run_parser_reuse(capsys):
    assert anvil_review.__version__ == "0.2.5b1"
    parser = build_parser()
    assert isinstance(parser, argparse.ArgumentParser)
    assert parser.prog == "anvil-review"
    required = ["run", "--repo", "demo", "--base", "main"]
    explicit = parser.parse_args([
        *required, "--head", "WORKTREE", "--pi-answer-reserve", "0",
        "--stage-harness", "explorer=mock", "--stage-harness", "verifier_judge=host",
        "--no-tools", "--strict-specialists", "--verification-plan",
    ])
    assert explicit.command == "run"
    assert explicit.head == "WORKTREE"
    assert explicit.pi_answer_reserve == 0
    assert isinstance(explicit.pi_answer_reserve, int)
    assert explicit.stage_harness == ["explorer=mock", "verifier_judge=host"]
    assert explicit.no_tools is True
    assert explicit.strict_specialists is True
    assert explicit.verification_plan is True

    defaults = parser.parse_args(required)
    assert (defaults.repo, defaults.base, defaults.head) == ("demo", "main", "HEAD")
    assert defaults.pi_answer_reserve is None
    assert defaults.sandbox_backend == "local"
    assert (defaults.tier, defaults.concurrency_preset) == ("auto", "auto")
    assert (defaults.max_workers, defaults.timeout) == (4, 300)
    assert defaults.stage_harness == []
    assert defaults.no_tools is False
    assert defaults.strict_specialists is False
    assert defaults.verification_plan is False

    with pytest.raises(SystemExit) as invalid:
        parser.parse_args([*required, "--pi-answer-reserve", "1.5"])
    assert invalid.value.code == 2
    diagnostic = capsys.readouterr()
    assert diagnostic.out == ""
    assert "--pi-answer-reserve" in diagnostic.err
    assert "1.5" in diagnostic.err
    assert parser.parse_args([*required, "--pi-answer-reserve=8192"]).pi_answer_reserve == 8192


def test_missing_command_reports_usage_and_exits_two(capsys):
    with pytest.raises(SystemExit) as stopped:
        main([])
    assert stopped.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "anvil-review" in captured.err
    assert "harnesses,init,run,render,webhook-check,serve,eval,compare,validate,profile" in captured.err


def test_profile_missing_case_is_a_runtime_error(tmp_path, capsys):
    missing = tmp_path / "absent"
    assert main(["profile", "--case-dir", str(missing)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(captured.err) == {
        "ok": False, "error": f"Case file not found: {missing / 'case.json'}",
    }
    assert not missing.exists()


def test_run_help_explains_local_answer_reserve_and_opt_out(capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "100")
    with pytest.raises(SystemExit) as stopped:
        main(["run", "--help"])
    assert stopped.value.code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    help_text = " ".join(captured.out.split())
    assert "--pi-answer-reserve PI_ANSWER_RESERVE" in help_text
    assert "local Pi anvil/llm.primary answer (default: 4096, 0 disables)" in help_text


def test_module_exits_with_routing_result_then_rejects_non_object(tmp_path, capsys):
    payload = tmp_path / "event.json"
    payload.write_bytes(json.dumps({
        "action": "created",
        "repository": {"full_name": "team/demo"},
        "issue": {"number": 7, "pull_request": {}},
        "comment": {"body": "Please @REVIEW test-plan!"},
        "sender": {"login": "sam", "type": "User"},
    }).encode("utf-8"))
    original_arguments = sys.argv
    try:
        sys.argv = [
            "anvil-review", "webhook-check", "--event", "issue_comment",
            "--payload", str(payload), "--bot-mention", "@review",
        ]
        with pytest.raises(SystemExit) as routed:
            runpy.run_module("anvil_review", run_name="__main__")
        assert routed.value.code == 0
        captured = capsys.readouterr()
        assert captured.err == ""
        expected = {
            "signature_valid": None,
            "action": "trigger_review",
            "reason": "issue_comment.test_plan",
            "repo_full_name": "team/demo",
            "pr_number": 7,
            "head_sha": None,
            "base_ref": None,
            "requester": "sam",
        }
        assert captured.out == json.dumps(expected, indent=2) + "\n"

        payload.write_bytes(b"[]")
        with pytest.raises(SystemExit) as rejected:
            runpy.run_module("anvil_review", run_name="__main__")
        assert rejected.value.code == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == '{"ok": false, "error": "Webhook payload must be a JSON object"}\n'
    finally:
        sys.argv = original_arguments


def test_webhook_signature_uses_original_bytes_and_routing_honors_opt_out(tmp_path, capsys, monkeypatch):
    payload = tmp_path / "event.json"
    raw = json.dumps({
        "action": "created", "repository": {"full_name": "team/demo"},
        "issue": {"number": 11, "pull_request": {}},
        "comment": {"body": "@bot please review #skip", "user": {"login": "alex"}},
    }).encode("utf-8")
    monkeypatch.setenv("LOCAL_WEBHOOK_TEST", "example-only")
    signature = hmac.digest(b"example-only", raw, "sha256").hex()
    arguments = [
        "webhook-check", "--event", "issue_comment", "--payload", str(payload),
        "--secret-env", "LOCAL_WEBHOOK_TEST", "--signature", f"sha256={signature}",
        "--bot-mention", "@bot", "--opt-out-tag", "#skip",
    ]
    for body, valid in [(raw, True), (raw + b" ", False)]:
        payload.write_bytes(body)
        assert main(arguments) == 0
        captured = capsys.readouterr()
        assert captured.err == ""
        assert captured.out == json.dumps({
            "signature_valid": valid, "action": "ignore", "reason": "opt-out marker #skip present",
            "repo_full_name": "team/demo", "pr_number": 11, "head_sha": None, "base_ref": None,
            "requester": "alex",
        }, indent=2) + "\n"


def test_incomplete_case_propagates_to_python_but_module_reports_safe_location(tmp_path, capsys):
    case_file = tmp_path / "case.json"
    case_file.write_bytes(b'{"schema_version": "1.0", "title": "unpublished draft"}')
    arguments = ["render", "--case-dir", str(tmp_path)]
    with pytest.raises(KeyError) as failure:
        main(arguments)
    assert failure.value.args == ("case_id",)
    # Match the location visible to the Python caller even if the source moves.
    origin = failure.traceback[-1]
    location = f"{Path(origin.path).name}:{origin.lineno + 1} in {origin.name}"

    original_arguments = sys.argv
    try:
        sys.argv = ["anvil-review", *arguments]
        with pytest.raises(SystemExit) as stopped:
            runpy.run_module("anvil_review", run_name="__main__")
    finally:
        sys.argv = original_arguments
    assert stopped.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    error = json.loads(captured.err)
    assert set(error) == {"ok", "error_code", "error"}
    assert error["ok"] is False
    assert error["error_code"] == "internal_error"
    assert error["error"] == f"Anvil Review internal failure during CLI execution (KeyError at {location})."
    assert "case_id" not in captured.err
    assert "unpublished draft" not in captured.err
    assert str(tmp_path) not in captured.err


def test_known_configuration_error_redacts_input_and_returns_two(tmp_path, capsys):
    (tmp_path / "case.json").write_bytes(b'{"schema_version":"ghp_exampleonly"}')
    assert main(["render", "--case-dir", str(tmp_path), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(captured.err) == {
        "ok": False,
        "error": "Unsupported case.json schema_version '[REDACTED:GITHUB_TOKEN]'; expected '1.0'",
    }
