"""Bare-bones GitHub App webhook verification, routing, and HTTP handler."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from typing import Any, Callable

from .models import WebhookAction


TRIGGER_PR_ACTIONS = frozenset({"opened", "synchronize", "reopened", "ready_for_review"})


@dataclass(slots=True)
class GitHubAppConfig:
    """Configuration for running ``anvil-review`` as a GitHub App listener."""

    app_id: str
    webhook_secret: str
    bot_mention: str = "@anvil-review"
    opt_out_tag: str = "#anvil-review:ignore"
    bind_host: str = "127.0.0.1"
    bind_port: int = 8787


def verify_webhook_signature(
    secret: str, payload_bytes: bytes, signature_header: str | None
) -> bool:
    """Verify GitHub ``X-Hub-Signature-256`` header using constant-time HMAC."""
    if not secret or not signature_header:
        return False
    if not signature_header.startswith("sha256="):
        return False
    expected_hex = hmac.new(
        secret.encode("utf-8"), payload_bytes, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(signature_header[7:], expected_hex)


def route_github_event(
    event_name: str,
    payload: dict[str, Any],
    *,
    bot_mention: str = "@anvil-review",
    opt_out_tag: str = "#anvil-review:ignore",
) -> WebhookAction:
    """Classify an incoming GitHub webhook event into ``trigger_review`` or ``ignore``."""
    repo_info = payload.get("repository") or {}
    repo_full_name = repo_info.get("full_name")

    if event_name == "pull_request":
        action = str(payload.get("action", ""))
        pr = payload.get("pull_request") or {}
        pr_num = pr.get("number")
        pr_body = str(pr.get("body") or "")
        head = (pr.get("head") or {}).get("sha")
        base_ref = (pr.get("base") or {}).get("ref")
        user = ((pr.get("user") or {}).get("login")) or None

        if action not in TRIGGER_PR_ACTIONS:
            return WebhookAction("ignore", f"pull_request action {action!r} is non-trigger", repo_full_name, pr_num, head, base_ref, user)
        if pr.get("draft"):
            return WebhookAction("ignore", "pull request is marked draft", repo_full_name, pr_num, head, base_ref, user)
        if opt_out_tag in pr_body:
            return WebhookAction("ignore", f"opt-out marker {opt_out_tag} present", repo_full_name, pr_num, head, base_ref, user)
        return WebhookAction("trigger_review", f"pull_request.{action}", repo_full_name, pr_num, head, base_ref, user)

    if event_name == "issue_comment":
        action = str(payload.get("action", ""))
        issue = payload.get("issue") or {}
        comment = payload.get("comment") or {}
        sender = payload.get("sender") or {}
        commenter_type = str(sender.get("type") or (comment.get("user") or {}).get("type") or "")
        requester = sender.get("login") or (comment.get("user") or {}).get("login")
        pr_num = issue.get("number")
        body = str(comment.get("body") or "")

        if action != "created":
            return WebhookAction("ignore", f"issue_comment action {action!r} is non-trigger", repo_full_name, pr_num, requester=requester)
        if "pull_request" not in issue:
            return WebhookAction("ignore", "comment is on an issue, not a pull request", repo_full_name, pr_num, requester=requester)
        if commenter_type.lower() == "bot" or (requester and str(requester).endswith("[bot]")):
            return WebhookAction("ignore", "ignoring bot-authored comment", repo_full_name, pr_num, requester=requester)
        if opt_out_tag in body:
            return WebhookAction("ignore", f"opt-out marker {opt_out_tag} present", repo_full_name, pr_num, requester=requester)
        if bot_mention.lower() not in body.lower():
            return WebhookAction("ignore", f"comment does not mention {bot_mention}", repo_full_name, pr_num, requester=requester)
        return WebhookAction("trigger_review", "issue_comment.mention", repo_full_name, pr_num, requester=requester)

    return WebhookAction("ignore", f"unsupported event {event_name!r}", repo_full_name)


def create_webhook_server(
    config: GitHubAppConfig,
    on_action: Callable[[WebhookAction, dict[str, Any]], None] | None = None,
) -> ThreadingHTTPServer:
    """Create a configured stdlib HTTP webhook server bound to ``config``."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/webhook":
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            sig = self.headers.get("X-Hub-Signature-256")
            if not verify_webhook_signature(config.webhook_secret, raw, sig):
                self.send_error(HTTPStatus.UNAUTHORIZED, "Invalid signature")
                return
            event_name = self.headers.get("X-GitHub-Event", "")
            payload = json.loads(raw.decode("utf-8"))
            decision = route_github_event(
                event_name,
                payload,
                bot_mention=config.bot_mention,
                opt_out_tag=config.opt_out_tag,
            )
            if decision.action == "trigger_review" and on_action is not None:
                on_action(decision, payload)
            resp = json.dumps(decision.to_dict()).encode("utf-8")
            self.send_response(HTTPStatus.ACCEPTED if decision.action == "trigger_review" else HTTPStatus.OK)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    return ThreadingHTTPServer((config.bind_host, config.bind_port), Handler)
