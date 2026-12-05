"""Tests for GitHub App webhook HMAC verification, routing, and HTTP handler."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import urllib.error
import urllib.request

from anvil_review.github_app import (
    GitHubAppConfig,
    create_webhook_server,
    route_github_event,
    verify_webhook_signature,
)


def _sign(secret: str, payload: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def test_verify_webhook_signature() -> None:
    payload = b'{"action":"opened"}'
    sig = _sign("topsecret", payload)
    assert verify_webhook_signature("topsecret", payload, sig) is True
    assert verify_webhook_signature("wrong", payload, sig) is False
    assert verify_webhook_signature("topsecret", payload, None) is False
    assert verify_webhook_signature("topsecret", payload, "sha1=deadbeef") is False
    assert verify_webhook_signature("", payload, sig) is False


def test_route_github_pr_events() -> None:
    base_payload = {
        "action": "synchronize",
        "repository": {"full_name": "org/repo"},
        "pull_request": {
            "number": 42,
            "draft": False,
            "body": "Fixes capture sizing.",
            "head": {"sha": "abc123"},
            "base": {"ref": "main"},
            "user": {"login": "alice"},
        },
    }
    res = route_github_event("pull_request", base_payload)
    assert res.action == "trigger_review"
    assert (res.repo_full_name, res.pr_number, res.head_sha) == ("org/repo", 42, "abc123")

    draft_payload = json.loads(json.dumps(base_payload))
    draft_payload["pull_request"]["draft"] = True
    assert route_github_event("pull_request", draft_payload).action == "ignore"

    opt_out = json.loads(json.dumps(base_payload))
    opt_out["pull_request"]["body"] = "WIP #anvil-review:ignore"
    assert route_github_event("pull_request", opt_out).action == "ignore"


def test_route_github_comment_mentions_and_bot_suppression() -> None:
    payload = {
        "action": "created",
        "repository": {"full_name": "org/repo"},
        "issue": {"number": 7, "pull_request": {"url": "https://api.github.com/..."}},
        "comment": {"body": "Please re-run @anvil-review"},
        "sender": {"login": "alice", "type": "User"},
    }
    assert route_github_event("issue_comment", payload).action == "trigger_review"

    bot_payload = json.loads(json.dumps(payload))
    bot_payload["sender"] = {"login": "anvil-review[bot]", "type": "Bot"}
    assert route_github_event("issue_comment", bot_payload).action == "ignore"

    non_pr = json.loads(json.dumps(payload))
    del non_pr["issue"]["pull_request"]
    assert route_github_event("issue_comment", non_pr).action == "ignore"


def test_webhook_http_server_loopback() -> None:
    received: list[str] = []
    cfg = GitHubAppConfig(app_id="1", webhook_secret="sec123", bind_port=0)
    srv = create_webhook_server(cfg, on_action=lambda act, _p: received.append(act.reason))
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        raw = json.dumps(
            {
                "action": "opened",
                "repository": {"full_name": "org/repo"},
                "pull_request": {
                    "number": 1,
                    "draft": False,
                    "body": "",
                    "head": {"sha": "deadbeef"},
                    "base": {"ref": "main"},
                    "user": {"login": "alice"},
                },
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=raw,
            method="POST",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": _sign("sec123", raw),
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 202
            body = json.loads(resp.read().decode("utf-8"))
            assert body["action"] == "trigger_review"
        assert received == ["pull_request.opened"]

        bad_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=raw,
            method="POST",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": "sha256=bad",
            },
        )
        try:
            urllib.request.urlopen(bad_req, timeout=5)
            raise AssertionError("expected 401")
        except urllib.error.HTTPError as err:
            assert err.code == 401
    finally:
        srv.shutdown()
        srv.server_close()
