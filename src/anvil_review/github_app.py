"""Hardened loopback GitHub App webhook listener and static Case File web server."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
import math
from pathlib import Path
import re
import socket
import sys
import time
from typing import Any, NamedTuple
import urllib.parse

from .models import WebhookAction
from .queue_store import (
    REPLY_FINDING_REASON,
    QueueStore,
    ReplyConcurrencyLimitError,
    ReviewJob,
)
from .repo_index import RepoIndex


_LOGGER = logging.getLogger(__name__)

TRIGGER_PR_ACTIONS = frozenset({"opened", "synchronize", "reopened", "ready_for_review"})
DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1_048_576  # 1 MiB
_READ_CHUNK_BYTES = 65_536
_MAX_CHUNK_LINE_BYTES = 8_192
_MAX_TRAILER_LINES = 64
_REQUEST_TIMEOUT_S = 30.0
# ponytail: bounded lingering close; a client still uploading past these caps sees a reset.
_LINGER_MAX_BYTES = 16 * 1_048_576
_LINGER_MAX_SECONDS = 2.0

_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_CHUNK_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
_FINDING_MARKER_RE = re.compile(r"<!--\s*anvil-review:finding=([^\s<>]+?)\s*-->")

_STATIC_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    (
        "Content-Security-Policy",
        "default-src 'none'; style-src 'self'; img-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "private, no-store"),
    ("X-Frame-Options", "DENY"),
)

_STATIC_CONTENT_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".md": "text/plain; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".json": "application/json; charset=utf-8",
}


class _BadRequestError(ValueError):
    """Raised when an incoming HTTP request violates framing or encoding rules."""


class _PayloadTooLargeError(ValueError):
    """Raised when an incoming webhook body exceeds ``max_webhook_body_bytes``."""


def validate_bind_host(bind_host: str, *, allow_non_loopback: bool = False) -> str:
    """Validate that ``bind_host`` is a loopback IP unless explicitly opted in."""
    if not isinstance(bind_host, str) or not bind_host.strip():
        raise ValueError("bind_host must be a non-empty IP address string")
    host = bind_host.strip()
    if _CONTROL_CHAR_RE.search(host) or any(ch.isspace() for ch in host):
        raise ValueError("bind_host must not contain whitespace or control characters")
    if allow_non_loopback:
        return host
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(
            f"bind_host {host!r} must be a loopback IP address (127.0.0.1 or ::1) "
            "unless allow_non_loopback=True"
        ) from exc
    if not addr.is_loopback:
        raise ValueError(
            f"bind_host {host!r} is non-loopback; use 127.0.0.1/::1 or set "
            "allow_non_loopback=True"
        )
    return host


def _validate_port(port: int, name: str) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"{name} must be an integer, not {type(port).__name__}")
    if port < 0 or port > 65535:
        raise ValueError(f"{name} must be between 0 and 65535, got {port}")
    return port


def _validate_public_base_url(public_base_url: str | None) -> str | None:
    if public_base_url is None:
        return None
    if not isinstance(public_base_url, str):
        raise ValueError("public_base_url must be a string or None")
    cleaned = public_base_url.strip()
    if not cleaned:
        return None
    if _CONTROL_CHAR_RE.search(cleaned) or any(ch.isspace() for ch in cleaned):
        raise ValueError("public_base_url must not contain whitespace or control characters")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("public_base_url must be a valid http:// or https:// URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("public_base_url must not contain userinfo credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("public_base_url must not contain query or fragment components")
    return cleaned.rstrip("/")


@dataclass(slots=True)
class GitHubAppConfig:
    """Configuration for running ``anvil-review`` as a GitHub App listener."""

    app_id: str
    webhook_secret: str
    bot_mention: str = "@anvil-review"
    opt_out_tag: str = "#anvil-review:ignore"
    bind_host: str = "127.0.0.1"
    bind_port: int = 8787
    cases_bind_port: int | None = None
    public_base_url: str | None = None
    cases_dir: Path | None = None
    debounce_seconds: float = 15.0
    max_webhook_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES
    private_key_pem: str | None = None
    harness: str = "claude"
    allow_non_loopback: bool = False

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        """Validate bind host, ports, limits, and optional paths/URLs."""
        self.bind_host = validate_bind_host(
            self.bind_host, allow_non_loopback=self.allow_non_loopback
        )
        self.bind_port = _validate_port(self.bind_port, "bind_port")
        if self.cases_bind_port is not None:
            self.cases_bind_port = _validate_port(self.cases_bind_port, "cases_bind_port")
            if (
                self.bind_port != 0
                and self.cases_bind_port != 0
                and self.cases_bind_port == self.bind_port
            ):
                raise ValueError("cases_bind_port must differ from bind_port")

        if self.cases_dir is not None and not isinstance(self.cases_dir, Path):
            raw_dir = str(self.cases_dir).strip()
            if not raw_dir:
                raise ValueError("cases_dir must not be empty when provided")
            self.cases_dir = Path(raw_dir)

        self.public_base_url = _validate_public_base_url(self.public_base_url)

        if isinstance(self.debounce_seconds, bool) or not isinstance(
            self.debounce_seconds, (int, float)
        ):
            raise ValueError("debounce_seconds must be a finite non-negative number")
        debounce = float(self.debounce_seconds)
        if not math.isfinite(debounce) or debounce < 0.0:
            raise ValueError("debounce_seconds must be finite and >= 0")
        self.debounce_seconds = debounce

        if (
            isinstance(self.max_webhook_body_bytes, bool)
            or not isinstance(self.max_webhook_body_bytes, int)
            or self.max_webhook_body_bytes <= 0
        ):
            raise ValueError("max_webhook_body_bytes must be a positive integer")


@dataclass(slots=True)
class WebhookPRMetadata:
    """Extracted and validated pull request metadata from a GitHub webhook."""

    installation_id: int | None
    repo: str
    pr_number: int
    base_ref: str
    base_sha: str | None
    head_ref: str | None
    head_sha: str
    title: str
    action: str
    is_fork: bool
    requester: str | None = None


@dataclass(slots=True)
class WebhookReviewCommentMetadata:
    """Extracted and validated PR review comment metadata from a GitHub webhook."""

    installation_id: int | None
    repo: str
    pr_number: int
    comment_id: int
    body: str
    in_reply_to_id: int | None = None
    finding_fingerprint: str | None = None
    head_sha: str | None = None
    base_ref: str | None = None
    is_fork: bool = False
    requester: str | None = None
    is_bot: bool = False


class AppServers(NamedTuple):
    """Configured HTTP server handles for combined or split-port deployment."""

    webhook_server: ThreadingHTTPServer
    cases_server: ThreadingHTTPServer | None = None

    def shutdown_all(self) -> None:
        """Shut down and close all servers in this bundle."""
        try:
            self.webhook_server.shutdown()
        finally:
            try:
                self.webhook_server.server_close()
            finally:
                if self.cases_server is not None:
                    try:
                        self.cases_server.shutdown()
                    finally:
                        self.cases_server.server_close()


def _validate_repo_full_name(repo_full_name: Any) -> str:
    if not isinstance(repo_full_name, str) or not repo_full_name:
        raise ValueError("repository.full_name must be a non-empty 'owner/repo' string")
    if _CONTROL_CHAR_RE.search(repo_full_name) or any(ch.isspace() for ch in repo_full_name):
        raise ValueError(f"Invalid repository.full_name: {repo_full_name!r}")
    parts = repo_full_name.split("/")
    if len(parts) != 2:
        raise ValueError(f"Expected 'owner/repo' repository name, got {repo_full_name!r}")
    for seg in parts:
        if not seg or seg in (".", "..") or not _REPO_SEGMENT_RE.fullmatch(seg):
            raise ValueError(f"Invalid repository segment in {repo_full_name!r}")
    return f"{parts[0]}/{parts[1]}"


def _validate_pr_number(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"pull_request/issue number must be a positive integer, got {value!r}")
    return value


def _detect_is_fork(pr: Mapping[str, Any], *, repo_full_name: str | None) -> bool:
    """Accurately detect whether a PR originates from an external fork."""
    head = pr.get("head")
    base = pr.get("base")
    if not isinstance(head, Mapping):
        return False

    # Explicit null head.repo indicates a deleted external fork.
    if "repo" in head and head["repo"] is None:
        return True

    head_repo = head.get("repo")
    if not isinstance(head_repo, Mapping):
        return False

    base_repo = base.get("repo") if isinstance(base, Mapping) else None
    base_repo_map = base_repo if isinstance(base_repo, Mapping) else {}

    head_full = head_repo.get("full_name")
    base_full = base_repo_map.get("full_name") or repo_full_name
    if isinstance(head_full, str) and head_full and isinstance(base_full, str) and base_full:
        if head_full.casefold() != base_full.casefold():
            return True
        return False

    head_owner_map = head_repo.get("owner")
    base_owner_map = base_repo_map.get("owner")
    head_owner = (
        head_owner_map.get("login")
        if isinstance(head_owner_map, Mapping)
        else (head_full.split("/", 1)[0] if isinstance(head_full, str) and "/" in head_full else None)
    )
    base_owner = (
        base_owner_map.get("login")
        if isinstance(base_owner_map, Mapping)
        else (base_full.split("/", 1)[0] if isinstance(base_full, str) and "/" in base_full else None)
    )
    if (
        isinstance(head_owner, str)
        and head_owner
        and isinstance(base_owner, str)
        and base_owner
        and head_owner.casefold() != base_owner.casefold()
    ):
        return True

    if bool(head_repo.get("fork")) and not bool(base_repo_map.get("fork")):
        return True

    return False


def _extract_installation_id(payload: Mapping[str, Any]) -> int | None:
    inst = payload.get("installation")
    if not isinstance(inst, Mapping):
        return None
    inst_id = inst.get("id")
    if inst_id is None:
        return None
    if isinstance(inst_id, bool) or not isinstance(inst_id, int) or inst_id <= 0:
        raise ValueError(f"installation.id must be a positive integer, got {inst_id!r}")
    return inst_id


def extract_pr_metadata(payload: Mapping[str, Any]) -> WebhookPRMetadata:
    """Extract and validate pull request metadata from a GitHub webhook payload."""
    if not isinstance(payload, Mapping):
        raise ValueError("Webhook payload must be a JSON object")

    repo_info = payload.get("repository")
    if not isinstance(repo_info, Mapping):
        raise ValueError("Missing required 'repository' object")
    repo = _validate_repo_full_name(repo_info.get("full_name"))

    pr = payload.get("pull_request")
    if not isinstance(pr, Mapping):
        raise ValueError("Missing required 'pull_request' object")
    pr_number = _validate_pr_number(pr.get("number"))

    head = pr.get("head")
    if not isinstance(head, Mapping):
        raise ValueError("Missing required 'pull_request.head' object")
    head_sha = head.get("sha")
    if not isinstance(head_sha, str) or not head_sha.strip():
        raise ValueError("Missing required 'pull_request.head.sha'")
    head_sha = head_sha.strip()
    raw_head_ref = head.get("ref")
    head_ref = str(raw_head_ref) if isinstance(raw_head_ref, str) and raw_head_ref else None

    base = pr.get("base")
    if not isinstance(base, Mapping):
        raise ValueError("Missing required 'pull_request.base' object")
    base_ref = base.get("ref")
    if not isinstance(base_ref, str) or not base_ref.strip():
        raise ValueError("Missing required 'pull_request.base.ref'")
    base_ref = base_ref.strip()
    raw_base_sha = base.get("sha")
    base_sha = str(raw_base_sha) if isinstance(raw_base_sha, str) and raw_base_sha else None

    user = pr.get("user")
    sender = payload.get("sender")
    requester: str | None = None
    if isinstance(user, Mapping) and isinstance(user.get("login"), str) and user.get("login"):
        requester = str(user["login"])
    elif isinstance(sender, Mapping) and isinstance(sender.get("login"), str) and sender.get("login"):
        requester = str(sender["login"])

    return WebhookPRMetadata(
        installation_id=_extract_installation_id(payload),
        repo=repo,
        pr_number=pr_number,
        base_ref=base_ref,
        base_sha=base_sha,
        head_ref=head_ref,
        head_sha=head_sha,
        title=str(pr.get("title") or ""),
        action=str(payload.get("action") or ""),
        is_fork=_detect_is_fork(pr, repo_full_name=repo),
        requester=requester,
    )


def extract_finding_fingerprint(text: Any) -> str | None:
    """Extract a sanitized ``<!-- anvil-review:finding=<fp> -->`` marker fingerprint."""
    if not isinstance(text, str) or not text:
        return None
    for match in _FINDING_MARKER_RE.finditer(text):
        fp = match.group(1).strip()
        if fp and "--" not in fp:
            return fp
    return None


def _is_bot_actor(sender_map: Mapping[str, Any], user_map: Mapping[str, Any]) -> bool:
    for actor in (sender_map, user_map):
        actor_type = str(actor.get("type") or "").strip().lower()
        if actor_type == "bot":
            return True
        login = actor.get("login")
        if isinstance(login, str) and login.strip().lower().endswith("[bot]"):
            return True
    return False


def is_trusted_bot_comment_author(
    comment_obj: Any,
    *,
    bot_mention: str = "@anvil-review",
) -> bool:
    """Return ``True`` when ``comment_obj`` was authored by the configured App bot account."""
    if not isinstance(comment_obj, Mapping):
        return False
    user = comment_obj.get("user")
    if not isinstance(user, Mapping):
        return False
    user_type = str(user.get("type") or "").strip().lower()
    login = str(user.get("login") or "").strip().lower()
    if user_type != "bot" or not login:
        return False
    slug = (bot_mention or "@anvil-review").lstrip("@").strip().lower() or "anvil-review"
    return login in {slug, f"{slug}[bot]"}


def _validate_positive_int_field(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def extract_review_comment_metadata(
    payload: Mapping[str, Any],
    *,
    bot_mention: str = "@anvil-review",
) -> WebhookReviewCommentMetadata:
    """Extract and validate ``pull_request_review_comment`` metadata from a webhook payload."""
    if not isinstance(payload, Mapping):
        raise ValueError("Webhook payload must be a JSON object")

    repo_info = payload.get("repository")
    if not isinstance(repo_info, Mapping):
        raise ValueError("Missing required 'repository' object")
    repo = _validate_repo_full_name(repo_info.get("full_name"))

    pr = payload.get("pull_request")
    if not isinstance(pr, Mapping):
        raise ValueError("Missing required 'pull_request' object")
    pr_number = _validate_pr_number(pr.get("number"))

    comment = payload.get("comment")
    if not isinstance(comment, Mapping):
        raise ValueError("Missing required 'comment' object for pull_request_review_comment")
    comment_id = _validate_positive_int_field(comment.get("id"), "comment.id")

    raw_in_reply_to = comment.get("in_reply_to_id")
    in_reply_to_id = (
        _validate_positive_int_field(raw_in_reply_to, "comment.in_reply_to_id")
        if raw_in_reply_to is not None
        else None
    )

    body = str(comment.get("body") or "")
    parent_comment = payload.get("parent_comment")
    # Only trust a marker from the thread parent comment when inside an existing thread
    # authored by this App's bot account, preventing human-forged marker threads.
    finding_fingerprint = (
        extract_finding_fingerprint(parent_comment.get("body"))
        if in_reply_to_id is not None
        and is_trusted_bot_comment_author(parent_comment, bot_mention=bot_mention)
        else None
    )

    head = pr.get("head") if isinstance(pr.get("head"), Mapping) else {}
    base = pr.get("base") if isinstance(pr.get("base"), Mapping) else {}
    raw_commit_id = comment.get("commit_id")
    commit_id = (
        raw_commit_id.strip()
        if isinstance(raw_commit_id, str) and raw_commit_id.strip()
        else None
    )
    raw_head_sha = head.get("sha")
    head_sha = (
        raw_head_sha.strip()
        if isinstance(raw_head_sha, str) and raw_head_sha.strip()
        else commit_id
    )
    raw_base_ref = base.get("ref")
    base_ref = (
        raw_base_ref.strip()
        if isinstance(raw_base_ref, str) and raw_base_ref.strip()
        else None
    )

    sender = payload.get("sender")
    sender_map = sender if isinstance(sender, Mapping) else {}
    comment_user = comment.get("user")
    comment_user_map = comment_user if isinstance(comment_user, Mapping) else {}
    requester_raw = sender_map.get("login") or comment_user_map.get("login")
    requester = (
        str(requester_raw)
        if isinstance(requester_raw, str) and requester_raw
        else None
    )

    return WebhookReviewCommentMetadata(
        installation_id=_extract_installation_id(payload),
        repo=repo,
        pr_number=pr_number,
        comment_id=comment_id,
        body=body,
        in_reply_to_id=in_reply_to_id,
        finding_fingerprint=finding_fingerprint,
        head_sha=head_sha,
        base_ref=base_ref,
        is_fork=_detect_is_fork(pr, repo_full_name=repo),
        requester=requester,
        is_bot=_is_bot_actor(sender_map, comment_user_map),
    )


def verify_webhook_signature(
    secret: str, payload_bytes: bytes, signature_header: str | None
) -> bool:
    """Verify GitHub ``X-Hub-Signature-256`` header using constant-time HMAC."""
    if not secret or not isinstance(signature_header, str) or not signature_header:
        return False
    if not signature_header.startswith("sha256=") or not signature_header.isascii():
        return False
    expected_bytes = (
        hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256)
        .hexdigest()
        .encode("ascii")
    )
    return hmac.compare_digest(signature_header[7:].encode("ascii"), expected_bytes)


def route_github_event(
    event_name: str,
    payload: dict[str, Any],
    *,
    bot_mention: str = "@anvil-review",
    opt_out_tag: str = "#anvil-review:ignore",
) -> WebhookAction:
    """Classify an incoming GitHub webhook event into ``trigger_review`` or ``ignore``."""
    if not isinstance(payload, Mapping):
        raise ValueError("Webhook payload must be a JSON object")

    repo_info = payload.get("repository")
    repo_full_name = (
        repo_info.get("full_name")
        if isinstance(repo_info, Mapping) and isinstance(repo_info.get("full_name"), str)
        else None
    )

    if event_name == "pull_request":
        action = str(payload.get("action", ""))
        pr = payload.get("pull_request")
        pr_map = pr if isinstance(pr, Mapping) else {}
        pr_num = pr_map.get("number")
        pr_body = str(pr_map.get("body") or "")
        head_map = pr_map.get("head") if isinstance(pr_map.get("head"), Mapping) else {}
        base_map = pr_map.get("base") if isinstance(pr_map.get("base"), Mapping) else {}
        head = head_map.get("sha")
        base_ref = base_map.get("ref")
        user_map = pr_map.get("user") if isinstance(pr_map.get("user"), Mapping) else {}
        user = user_map.get("login") or None

        if action not in TRIGGER_PR_ACTIONS:
            return WebhookAction(
                "ignore",
                f"pull_request action {action!r} is non-trigger",
                repo_full_name,
                pr_num if isinstance(pr_num, int) and not isinstance(pr_num, bool) else None,
                head if isinstance(head, str) else None,
                base_ref if isinstance(base_ref, str) else None,
                user if isinstance(user, str) else None,
            )

        meta = extract_pr_metadata(payload)
        if pr_map.get("draft"):
            return WebhookAction(
                "ignore",
                "pull request is marked draft",
                meta.repo,
                meta.pr_number,
                meta.head_sha,
                meta.base_ref,
                meta.requester,
            )
        if opt_out_tag in pr_body:
            return WebhookAction(
                "ignore",
                f"opt-out marker {opt_out_tag} present",
                meta.repo,
                meta.pr_number,
                meta.head_sha,
                meta.base_ref,
                meta.requester,
            )
        return WebhookAction(
            "trigger_review",
            f"pull_request.{action}",
            meta.repo,
            meta.pr_number,
            meta.head_sha,
            meta.base_ref,
            meta.requester,
        )

    if event_name == "issue_comment":
        action = str(payload.get("action", ""))
        issue = payload.get("issue")
        if not isinstance(issue, Mapping):
            raise ValueError("Missing required 'issue' object for issue_comment")
        comment = payload.get("comment")
        comment_map = comment if isinstance(comment, Mapping) else {}
        sender = payload.get("sender")
        sender_map = sender if isinstance(sender, Mapping) else {}
        comment_user = (
            comment_map.get("user") if isinstance(comment_map.get("user"), Mapping) else {}
        )
        commenter_type = str(sender_map.get("type") or comment_user.get("type") or "")
        requester_raw = sender_map.get("login") or comment_user.get("login")
        requester = str(requester_raw) if isinstance(requester_raw, str) and requester_raw else None
        raw_pr_num = issue.get("number")
        pr_num_opt = (
            raw_pr_num
            if isinstance(raw_pr_num, int) and not isinstance(raw_pr_num, bool)
            else None
        )
        body = str(comment_map.get("body") or "")

        if action != "created":
            return WebhookAction(
                "ignore",
                f"issue_comment action {action!r} is non-trigger",
                repo_full_name,
                pr_num_opt,
                requester=requester,
            )
        if not isinstance(issue.get("pull_request"), Mapping):
            return WebhookAction(
                "ignore",
                "comment is on an issue, not a pull request",
                repo_full_name,
                pr_num_opt,
                requester=requester,
            )

        repo_validated = _validate_repo_full_name(repo_full_name)
        pr_num = _validate_pr_number(raw_pr_num)

        if commenter_type.lower() == "bot" or (requester and requester.endswith("[bot]")):
            return WebhookAction(
                "ignore",
                "ignoring bot-authored comment",
                repo_validated,
                pr_num,
                requester=requester,
            )
        if opt_out_tag in body:
            return WebhookAction(
                "ignore",
                f"opt-out marker {opt_out_tag} present",
                repo_validated,
                pr_num,
                requester=requester,
            )
        if bot_mention.lower() not in body.lower():
            return WebhookAction(
                "ignore",
                f"comment does not mention {bot_mention}",
                repo_validated,
                pr_num,
                requester=requester,
            )
        if re.search(
            rf"(?<!\S){re.escape(bot_mention)}\s+test-plan(?=$|[\s.,:;!?])",
            body,
            re.IGNORECASE,
        ):
            return WebhookAction(
                "trigger_review",
                "issue_comment.test_plan",
                repo_validated,
                pr_num,
                requester=requester,
            )
        return WebhookAction(
            "trigger_review",
            "issue_comment.mention",
            repo_validated,
            pr_num,
            requester=requester,
        )

    if event_name == "pull_request_review_comment":
        action = str(payload.get("action") or "")
        pr = payload.get("pull_request")
        pr_map = pr if isinstance(pr, Mapping) else {}
        raw_pr_num = pr_map.get("number")
        pr_num_opt = (
            raw_pr_num
            if isinstance(raw_pr_num, int) and not isinstance(raw_pr_num, bool) and raw_pr_num > 0
            else None
        )
        head_map = pr_map.get("head") if isinstance(pr_map.get("head"), Mapping) else {}
        base_map = pr_map.get("base") if isinstance(pr_map.get("base"), Mapping) else {}
        head_sha_opt = head_map.get("sha") if isinstance(head_map.get("sha"), str) else None
        base_ref_opt = base_map.get("ref") if isinstance(base_map.get("ref"), str) else None
        sender_map = payload.get("sender") if isinstance(payload.get("sender"), Mapping) else {}
        comment_map = payload.get("comment") if isinstance(payload.get("comment"), Mapping) else {}
        comment_user_map = (
            comment_map.get("user") if isinstance(comment_map.get("user"), Mapping) else {}
        )
        requester_raw = sender_map.get("login") or comment_user_map.get("login")
        requester_opt = (
            str(requester_raw) if isinstance(requester_raw, str) and requester_raw else None
        )

        if action != "created":
            return WebhookAction(
                "ignore",
                f"pull_request_review_comment action {action!r} is non-trigger",
                repo_full_name,
                pr_num_opt,
                head_sha_opt,
                base_ref_opt,
                requester_opt,
            )

        meta = extract_review_comment_metadata(payload, bot_mention=bot_mention)
        if meta.is_bot:
            return WebhookAction(
                "ignore",
                "ignoring bot-authored review comment",
                meta.repo,
                meta.pr_number,
                meta.head_sha,
                meta.base_ref,
                meta.requester,
            )
        if opt_out_tag and opt_out_tag in meta.body:
            return WebhookAction(
                "ignore",
                f"opt-out marker {opt_out_tag} present",
                meta.repo,
                meta.pr_number,
                meta.head_sha,
                meta.base_ref,
                meta.requester,
            )

        if meta.in_reply_to_id is None:
            return WebhookAction(
                "ignore",
                "review comment is not a reply inside an anvil-review thread",
                meta.repo,
                meta.pr_number,
                meta.head_sha,
                meta.base_ref,
                meta.requester,
            )

        has_parent_marker = meta.finding_fingerprint is not None
        has_mention = bool(bot_mention) and bot_mention.lower() in meta.body.lower()
        if not has_parent_marker and not has_mention:
            return WebhookAction(
                "ignore",
                "review comment does not reference an anvil-review finding",
                meta.repo,
                meta.pr_number,
                meta.head_sha,
                meta.base_ref,
                meta.requester,
            )

        return WebhookAction(
            "reply_finding",
            REPLY_FINDING_REASON,
            meta.repo,
            meta.pr_number,
            meta.head_sha,
            meta.base_ref,
            meta.requester,
        )

    return WebhookAction("ignore", f"unsupported event {event_name!r}", repo_full_name)


def _get_header(headers: Mapping[str, str], name: str) -> str | None:
    direct = headers.get(name)
    if direct is not None:
        return direct
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val
    return None


def _enqueue_triggered_action(
    config: GitHubAppConfig,
    queue_store: QueueStore,
    event_name: str,
    decision: WebhookAction,
    payload: dict[str, Any],
) -> tuple[ReviewJob, list[str]]:
    if event_name == "pull_request":
        meta = extract_pr_metadata(payload)
        return queue_store.enqueue_job(
            meta.repo,
            meta.pr_number,
            meta.head_sha,
            base_ref=meta.base_ref,
            action_reason=decision.reason,
            requester=meta.requester,
            is_fork=meta.is_fork,
            payload=payload,
            debounce_seconds=config.debounce_seconds,
            allow_rerun=False,
        )

    if event_name == "pull_request_review_comment" or decision.action == "reply_finding":
        rc_meta = extract_review_comment_metadata(payload, bot_mention=config.bot_mention)
        head_sha = rc_meta.head_sha
        base_ref = rc_meta.base_ref or "main"
        is_fork = rc_meta.is_fork
        if not head_sha or not rc_meta.base_ref:
            prior_jobs = queue_store.list_jobs(
                repo_full_name=rc_meta.repo,
                pr_number=rc_meta.pr_number,
            )
            if prior_jobs:
                latest = prior_jobs[-1]
                if not head_sha:
                    head_sha = latest.head_sha
                if not rc_meta.base_ref:
                    base_ref = latest.base_ref
                is_fork = is_fork or latest.is_fork
        if not head_sha:
            head_sha = "HEAD"

        return queue_store.enqueue_job(
            rc_meta.repo,
            rc_meta.pr_number,
            head_sha,
            base_ref=base_ref,
            action_reason=decision.reason,
            requester=rc_meta.requester,
            is_fork=is_fork,
            payload=payload,
            debounce_seconds=0.0,
            allow_rerun=True,
            allow_concurrent=True,
        )

    # issue_comment.mention re-run: reuse latest known SHA/base/fork if present in QueueStore.
    assert decision.repo_full_name is not None and decision.pr_number is not None
    head_sha = decision.head_sha
    base_ref = decision.base_ref or "main"
    is_fork = False
    if not head_sha:
        prior_jobs = queue_store.list_jobs(
            repo_full_name=decision.repo_full_name,
            pr_number=decision.pr_number,
        )
        if prior_jobs:
            latest = prior_jobs[-1]
            head_sha = latest.head_sha
            base_ref = latest.base_ref
            is_fork = latest.is_fork
        else:
            head_sha = "HEAD"

    return queue_store.enqueue_job(
        decision.repo_full_name,
        decision.pr_number,
        head_sha,
        base_ref=base_ref,
        action_reason=decision.reason,
        requester=decision.requester,
        is_fork=is_fork,
        payload=payload,
        debounce_seconds=config.debounce_seconds,
        allow_rerun=True,
    )


def handle_webhook_request(
    config: GitHubAppConfig,
    headers: Mapping[str, str],
    body_bytes: bytes,
    *,
    queue_store: QueueStore | None = None,
    on_action: Callable[[WebhookAction, dict[str, Any]], None] | None = None,
    on_job_enqueued: Callable[[ReviewJob], None] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Validate, verify, deduplicate, route, and enqueue one webhook request."""
    if len(body_bytes) > config.max_webhook_body_bytes:
        return (
            int(HTTPStatus.REQUEST_ENTITY_TOO_LARGE),
            {"ok": False, "error": "Payload exceeds maximum webhook body size"},
        )

    sig = _get_header(headers, "X-Hub-Signature-256")
    if not verify_webhook_signature(config.webhook_secret, body_bytes, sig):
        return (
            int(HTTPStatus.UNAUTHORIZED),
            {"ok": False, "error": "Invalid signature"},
        )

    raw_event = _get_header(headers, "X-GitHub-Event")
    event_name = raw_event.strip() if isinstance(raw_event, str) else ""
    if not event_name:
        return (
            int(HTTPStatus.BAD_REQUEST),
            {"ok": False, "error": "Missing X-GitHub-Event header"},
        )

    try:
        decoded_text = body_bytes.decode("utf-8")
        payload = json.loads(decoded_text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return (
            int(HTTPStatus.BAD_REQUEST),
            {"ok": False, "error": "Malformed JSON payload"},
        )
    if not isinstance(payload, dict):
        return (
            int(HTTPStatus.BAD_REQUEST),
            {"ok": False, "error": "Webhook JSON payload must be an object"},
        )

    try:
        decision = route_github_event(
            event_name,
            payload,
            bot_mention=config.bot_mention,
            opt_out_tag=config.opt_out_tag,
        )
    except ValueError as exc:
        return (
            int(HTTPStatus.BAD_REQUEST),
            {"ok": False, "error": str(exc)},
        )

    raw_delivery = _get_header(headers, "X-GitHub-Delivery")
    delivery_id = raw_delivery.strip() if isinstance(raw_delivery, str) else ""
    try:
        if queue_store is not None and delivery_id:
            is_new = queue_store.record_delivery_if_new(delivery_id, event_name)
            if not is_new:
                return (
                    int(HTTPStatus.OK),
                    {
                        "ok": True,
                        "duplicate": True,
                        "delivery_id": delivery_id,
                        "action": "ignore",
                        "reason": "duplicate delivery",
                    },
                )

        response: dict[str, Any] = {
            "ok": True,
            "duplicate": False,
            **decision.to_dict(),
        }
        if delivery_id:
            response["delivery_id"] = delivery_id

        if event_name == "pull_request" and queue_store is not None and decision.pr_number is not None:
            pr_action = str(payload.get("action") or "").strip().lower()
            if pr_action in {"closed", "reopened"}:
                try:
                    pr_obj = payload.get("pull_request")
                    pr_map = pr_obj if isinstance(pr_obj, Mapping) else {}
                    if pr_action == "closed":
                        new_state = "merged" if pr_map.get("merged") is True else "closed"
                    else:
                        new_state = "open"
                    raw_title = pr_map.get("title")
                    title_val = (
                        raw_title.strip()
                        if isinstance(raw_title, str) and raw_title.strip()
                        else None
                    )
                    head_map = (
                        pr_map.get("head") if isinstance(pr_map.get("head"), Mapping) else {}
                    )
                    raw_sha = head_map.get("sha")
                    sha_val = (
                        raw_sha.strip() if isinstance(raw_sha, str) and raw_sha.strip() else None
                    )
                    RepoIndex(queue_store).update_pr_state(
                        decision.repo_full_name,
                        decision.pr_number,
                        state=new_state,
                        title=title_val,
                        head_sha=sha_val,
                    )
                except Exception as exc:
                    _LOGGER.warning(
                        "Failed to update %s PR state in repo index: %s",
                        pr_action,
                        type(exc).__name__,
                    )

        if decision.action not in {"trigger_review", "reply_finding"}:
            return (int(HTTPStatus.OK), response)

        if queue_store is not None:
            try:
                job, superseded_ids = _enqueue_triggered_action(
                    config, queue_store, event_name, decision, payload
                )
            except ReplyConcurrencyLimitError as limit_exc:
                if delivery_id:
                    queue_store.release_delivery(delivery_id)
                limit_response = {
                    **response,
                    "action": "ignore",
                    "reason": str(limit_exc),
                    "superseded_job_ids": [],
                }
                return (int(HTTPStatus.OK), limit_response)
            response["job_id"] = job.job_id
            response["job_status"] = job.status
            response["is_fork"] = job.is_fork
            response["superseded_job_ids"] = superseded_ids
            if on_job_enqueued is not None and decision.action == "trigger_review":
                try:
                    on_job_enqueued(job)
                except Exception:
                    _LOGGER.warning("on_job_enqueued callback failed for job %s", job.job_id)

        if on_action is not None:
            on_action(decision, payload)

        return (int(HTTPStatus.ACCEPTED), response)
    except Exception as exc:
        _LOGGER.warning("Unhandled webhook processing error: %s", type(exc).__name__)
        return (
            int(HTTPStatus.INTERNAL_SERVER_ERROR),
            {"ok": False, "error": "Internal server error"},
        )


def _read_exact_bounded(rfile: Any, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = rfile.read(min(_READ_CHUNK_BYTES, remaining))
        if not chunk:
            raise _BadRequestError("Incomplete request body")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_chunked_bounded(rfile: Any, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        raw_line = rfile.readline(_MAX_CHUNK_LINE_BYTES + 1)
        if not raw_line or len(raw_line) > _MAX_CHUNK_LINE_BYTES or not raw_line.endswith(b"\n"):
            raise _BadRequestError("Malformed chunked encoding size line")
        line = raw_line.rstrip(b"\r\n").split(b";", 1)[0].strip(b" \t")
        if not line or not line.isascii():
            raise _BadRequestError("Invalid chunk size")
        line_str = line.decode("ascii")
        if not _CHUNK_HEX_RE.fullmatch(line_str):
            raise _BadRequestError("Invalid chunk size")
        chunk_size = int(line_str, 16)

        if chunk_size == 0:
            for _ in range(_MAX_TRAILER_LINES):
                trailer = rfile.readline(_MAX_CHUNK_LINE_BYTES + 1)
                if not trailer:
                    raise _BadRequestError("Unterminated chunked trailers")
                if len(trailer) > _MAX_CHUNK_LINE_BYTES or not trailer.endswith(b"\n"):
                    raise _BadRequestError("Oversized or unterminated chunked trailer line")
                if trailer in (b"\r\n", b"\n"):
                    return b"".join(chunks)
            raise _BadRequestError("Too many chunked trailer lines")

        if total + chunk_size > max_bytes:
            raise _PayloadTooLargeError("Chunked webhook body exceeds maximum size")

        data = _read_exact_bounded(rfile, chunk_size)
        crlf = rfile.read(2)
        if crlf != b"\r\n":
            raise _BadRequestError("Missing CRLF after chunk payload")
        chunks.append(data)
        total += chunk_size


def _read_bounded_body(handler: BaseHTTPRequestHandler, max_bytes: int) -> bytes:
    raw_cls = handler.headers.get_all("Content-Length") or []
    raw_tes = handler.headers.get_all("Transfer-Encoding") or []
    if len(raw_cls) > 1:
        raise _BadRequestError("Multiple Content-Length headers are not allowed")
    if raw_cls and raw_tes:
        raise _BadRequestError("Conflicting Content-Length and Transfer-Encoding headers")

    if raw_tes:
        encodings = [
            part.strip().lower()
            for header_val in raw_tes
            for part in header_val.split(",")
            if part.strip()
        ]
        if encodings != ["chunked"]:
            raise _BadRequestError("Unsupported Transfer-Encoding")
        return _read_chunked_bounded(handler.rfile, max_bytes)

    if raw_cls:
        cl_str = raw_cls[0].strip()
        if not cl_str or not cl_str.isascii() or not cl_str.isdigit():
            raise _BadRequestError("Invalid Content-Length header")
        content_length = int(cl_str)
        if content_length > max_bytes:
            raise _PayloadTooLargeError("Content-Length exceeds maximum webhook body size")
        return _read_exact_bounded(handler.rfile, content_length)

    conn_hdr = (handler.headers.get("Connection") or "").lower()
    if conn_hdr == "close" or handler.request_version == "HTTP/1.0":
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(_READ_CHUNK_BYTES, max_bytes - total + 1)
            chunk = handler.rfile.read(to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _PayloadTooLargeError("Streamed webhook body exceeds maximum size")
            chunks.append(chunk)
        return b"".join(chunks)

    return b""


def _split_target_path(raw_target: str) -> str:
    """Safely extract the path component from an HTTP request target."""
    if not isinstance(raw_target, str) or not raw_target:
        raise _BadRequestError("Malformed request URI")
    try:
        return urllib.parse.urlsplit(raw_target).path
    except ValueError as exc:
        raise _BadRequestError("Malformed request URI") from exc


def _resolve_static_case_file(
    cases_root: Path, raw_target: str
) -> tuple[int, Path | str | None]:
    """Validate and resolve a read-only ``/cases/<case_id>/...`` request path.

    Returns ``(status_code, path_or_redirect_location)``:
    - ``(200, Path)`` when a regular contained file is ready to serve.
    - ``(302, location)`` for ``/cases/<case_id>`` -> ``/cases/<case_id>/case.html``.
    - ``(400, None)`` for malformed request URIs.
    - ``(403, None)`` for path traversal, dotfiles, encoded slashes/nulls, or symlink escapes.
    - ``(404, None)`` when ``cases_root`` or target file does not exist.
    """
    if "\x00" in raw_target or "\\" in raw_target or _CONTROL_CHAR_RE.search(raw_target):
        return (int(HTTPStatus.FORBIDDEN), None)

    try:
        raw_path = _split_target_path(raw_target)
    except _BadRequestError:
        return (int(HTTPStatus.BAD_REQUEST), None)
    low_raw = raw_path.lower()
    if "%00" in low_raw or "%5c" in low_raw or "%2f" in low_raw:
        return (int(HTTPStatus.FORBIDDEN), None)

    if raw_path == "/cases" or raw_path == "/cases/":
        return (int(HTTPStatus.NOT_FOUND), None)
    if not raw_path.startswith("/cases/"):
        return (int(HTTPStatus.NOT_FOUND), None)

    rel_raw = raw_path[len("/cases/") :]
    raw_segments = rel_raw.split("/")

    decoded_segments: list[str] = []
    for idx, raw_seg in enumerate(raw_segments):
        once = urllib.parse.unquote(raw_seg)
        twice = urllib.parse.unquote(once)
        for candidate in (raw_seg, once, twice):
            if "\x00" in candidate or "\\" in candidate or "/" in candidate:
                return (int(HTTPStatus.FORBIDDEN), None)
            if _CONTROL_CHAR_RE.search(candidate):
                return (int(HTTPStatus.FORBIDDEN), None)
            if candidate in (".", ".."):
                return (int(HTTPStatus.FORBIDDEN), None)
        if once.startswith(".") or twice.startswith("."):
            return (int(HTTPStatus.FORBIDDEN), None)
        # Allow a single trailing slash only right after <case_id> (e.g. /cases/<id>/).
        if once == "":
            if idx == 1 and len(raw_segments) == 2:
                decoded_segments.append("case.html")
                continue
            return (int(HTTPStatus.NOT_FOUND), None)
        decoded_segments.append(once)

    if not decoded_segments:
        return (int(HTTPStatus.NOT_FOUND), None)

    resolved_root = cases_root.resolve()
    if not resolved_root.is_dir():
        return (int(HTTPStatus.NOT_FOUND), None)

    case_id = decoded_segments[0]
    case_dir_raw = resolved_root / case_id
    if case_dir_raw.is_symlink():
        resolved_case_check = case_dir_raw.resolve()
        if not resolved_case_check.is_relative_to(resolved_root) or resolved_case_check == resolved_root:
            return (int(HTTPStatus.FORBIDDEN), None)
    if not case_dir_raw.exists() or not case_dir_raw.is_dir():
        return (int(HTTPStatus.NOT_FOUND), None)
    resolved_case_root = case_dir_raw.resolve()
    if not resolved_case_root.is_relative_to(resolved_root) or resolved_case_root == resolved_root:
        return (int(HTTPStatus.FORBIDDEN), None)

    if len(decoded_segments) == 1:
        case_html = resolved_case_root / "case.html"
        if case_html.is_symlink():
            resolved_case_html = case_html.resolve()
            if (
                not resolved_case_html.is_relative_to(resolved_case_root)
                or resolved_case_html.name.startswith(".")
            ):
                return (int(HTTPStatus.FORBIDDEN), None)
        if not case_html.is_file():
            return (int(HTTPStatus.NOT_FOUND), None)
        quoted_id = urllib.parse.quote(case_id, safe="")
        return (int(HTTPStatus.FOUND), f"/cases/{quoted_id}/case.html")

    cur = resolved_case_root
    for seg in decoded_segments[1:]:
        cur = cur / seg
        if cur.is_symlink():
            resolved_cur = cur.resolve()
            if (
                not resolved_cur.is_relative_to(resolved_case_root)
                or not resolved_cur.is_relative_to(resolved_root)
            ):
                return (int(HTTPStatus.FORBIDDEN), None)

    resolved_target = cur.resolve()
    if (
        not resolved_target.is_relative_to(resolved_case_root)
        or not resolved_target.is_relative_to(resolved_root)
        or resolved_target == resolved_case_root
    ):
        return (int(HTTPStatus.FORBIDDEN), None)

    if resolved_target.name.startswith(".") or any(
        part.startswith(".")
        for part in resolved_target.relative_to(resolved_case_root).parts
    ):
        return (int(HTTPStatus.FORBIDDEN), None)

    if not resolved_target.exists():
        return (int(HTTPStatus.NOT_FOUND), None)
    if not resolved_target.is_file():
        return (int(HTTPStatus.NOT_FOUND), None)

    return (int(HTTPStatus.OK), resolved_target)


class _LoopbackHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError, OSError)):
            return
        _LOGGER.warning(
            "Unhandled HTTP server error for client %s: %s",
            client_address[0] if isinstance(client_address, tuple) and client_address else "unknown",
            type(exc).__name__ if exc is not None else "unknown",
        )


class _LoopbackHTTPServerV6(_LoopbackHTTPServer):
    address_family = socket.AF_INET6


def _instantiate_loopback_server(
    bind_host: str, bind_port: int, handler_cls: type[BaseHTTPRequestHandler]
) -> ThreadingHTTPServer:
    try:
        is_v6 = ipaddress.ip_address(bind_host).version == 6
    except ValueError:
        is_v6 = ":" in bind_host
    cls = _LoopbackHTTPServerV6 if is_v6 else _LoopbackHTTPServer
    return cls((bind_host, bind_port), handler_cls)


def _build_http_handler(
    config: GitHubAppConfig,
    *,
    mode: str,
    allow_webhook: bool,
    allow_cases: bool,
    cases_root: Path | None,
    queue_store: QueueStore | None,
    on_action: Callable[[WebhookAction, dict[str, Any]], None] | None,
    on_job_enqueued: Callable[[ReviewJob], None] | None,
) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            self.request.settimeout(_REQUEST_TIMEOUT_S)

        def _send_json(
            self,
            status_code: int,
            payload: dict[str, Any],
            *,
            close_conn: bool = False,
            head_only: bool = False,
            extra_headers: Mapping[str, str] | None = None,
            discard_unread_body: bool = False,
        ) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("X-Frame-Options", "DENY")
            if extra_headers is not None:
                for header_name, header_val in extra_headers.items():
                    self.send_header(header_name, header_val)
            if close_conn:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            if not head_only:
                self.wfile.write(body)
            if discard_unread_body:
                self._linger_discard_unread_body()

        def _linger_discard_unread_body(self) -> None:
            # Closing a socket with unread request bytes makes the kernel send RST,
            # so a client still uploading would get EPIPE/ECONNRESET instead of the
            # response. Half-close, then discard input (bounded) until the peer stops.
            try:
                self.wfile.flush()
                self.request.shutdown(socket.SHUT_WR)
                deadline = time.monotonic() + _LINGER_MAX_SECONDS
                drained = 0
                while drained < _LINGER_MAX_BYTES:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self.request.settimeout(remaining)
                    chunk = self.request.recv(_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    drained += len(chunk)
            except OSError:
                pass

        def send_error(
            self,
            code: int,
            message: str | None = None,
            explain: str | None = None,
        ) -> None:
            try:
                phrase = message or HTTPStatus(code).phrase
            except ValueError:
                phrase = "Error"
            head_only = getattr(self, "command", None) == "HEAD"
            try:
                self._send_json(
                    int(code),
                    {"ok": False, "error": phrase},
                    close_conn=True,
                    head_only=head_only,
                )
            except OSError:
                self.close_connection = True

        def _send_static_bytes(
            self,
            status_code: int,
            content_type: str,
            body: bytes,
            *,
            head_only: bool = False,
        ) -> None:
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for header_name, header_val in _STATIC_SECURITY_HEADERS:
                self.send_header(header_name, header_val)
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _send_internal_error(self, *, head_only: bool = False) -> None:
            try:
                self._send_json(
                    int(HTTPStatus.INTERNAL_SERVER_ERROR),
                    {"ok": False, "error": "Internal server error"},
                    close_conn=True,
                    head_only=head_only,
                )
            except OSError:
                self.close_connection = True

        def _allowed_methods_for_current_path(self) -> str:
            try:
                path_only = _split_target_path(self.path)
            except _BadRequestError:
                return "GET, HEAD"
            if path_only == "/healthz":
                return "GET, HEAD"
            if allow_webhook and path_only == "/webhook":
                return "POST"
            if allow_cases and (path_only == "/cases" or path_only.startswith("/cases/")):
                return "GET, HEAD"
            return "GET, HEAD, POST" if allow_webhook else "GET, HEAD"

        def _handle_get_or_head(self, *, head_only: bool) -> None:
            try:
                try:
                    path_only = _split_target_path(self.path)
                except _BadRequestError as exc:
                    self._send_json(
                        int(HTTPStatus.BAD_REQUEST),
                        {"ok": False, "error": str(exc)},
                        close_conn=True,
                        head_only=head_only,
                    )
                    return

                if path_only == "/healthz":
                    self._send_json(
                        int(HTTPStatus.OK),
                        {"ok": True, "mode": mode},
                        head_only=head_only,
                    )
                    return

                if allow_cases and cases_root is not None and (
                    path_only == "/cases" or path_only.startswith("/cases/")
                ):
                    status, resolved = _resolve_static_case_file(cases_root, self.path)
                    if status == int(HTTPStatus.FOUND) and isinstance(resolved, str):
                        self.send_response(HTTPStatus.FOUND)
                        self.send_header("Location", resolved)
                        self.send_header("Content-Length", "0")
                        for header_name, header_val in _STATIC_SECURITY_HEADERS:
                            self.send_header(header_name, header_val)
                        self.end_headers()
                        return
                    if status == int(HTTPStatus.OK) and isinstance(resolved, Path):
                        try:
                            data = resolved.read_bytes()
                        except OSError:
                            self._send_json(
                                int(HTTPStatus.NOT_FOUND),
                                {"ok": False, "error": "Case file not found"},
                                head_only=head_only,
                            )
                            return
                        content_type = _STATIC_CONTENT_TYPES.get(
                            resolved.suffix.lower(), "application/octet-stream"
                        )
                        self._send_static_bytes(
                            int(HTTPStatus.OK),
                            content_type,
                            data,
                            head_only=head_only,
                        )
                        return
                    if status == int(HTTPStatus.BAD_REQUEST):
                        msg = "Malformed request URI"
                    elif status == int(HTTPStatus.FORBIDDEN):
                        msg = "Forbidden"
                    else:
                        msg = "Not found"
                    self._send_json(status, {"ok": False, "error": msg}, head_only=head_only)
                    return

                self._send_json(
                    int(HTTPStatus.NOT_FOUND),
                    {"ok": False, "error": "Not found"},
                    head_only=head_only,
                )
            except Exception as exc:
                _LOGGER.warning("Unhandled GET/HEAD error: %s", type(exc).__name__)
                self._send_internal_error(head_only=head_only)

        def do_GET(self) -> None:  # noqa: N802
            self._handle_get_or_head(head_only=False)

        def do_HEAD(self) -> None:  # noqa: N802
            self._handle_get_or_head(head_only=True)

        def do_POST(self) -> None:  # noqa: N802
            try:
                try:
                    path_only = _split_target_path(self.path)
                except _BadRequestError as exc:
                    self._send_json(
                        int(HTTPStatus.BAD_REQUEST),
                        {"ok": False, "error": str(exc)},
                        close_conn=True,
                        discard_unread_body=True,
                    )
                    return

                if not allow_webhook or path_only != "/webhook":
                    self._send_json(
                        int(HTTPStatus.NOT_FOUND),
                        {"ok": False, "error": "Not found"},
                        close_conn=True,
                        discard_unread_body=True,
                    )
                    return

                try:
                    raw = _read_bounded_body(self, config.max_webhook_body_bytes)
                except _PayloadTooLargeError as exc:
                    self._send_json(
                        int(HTTPStatus.REQUEST_ENTITY_TOO_LARGE),
                        {"ok": False, "error": str(exc)},
                        close_conn=True,
                        discard_unread_body=True,
                    )
                    return
                except _BadRequestError as exc:
                    self._send_json(
                        int(HTTPStatus.BAD_REQUEST),
                        {"ok": False, "error": str(exc)},
                        close_conn=True,
                        discard_unread_body=True,
                    )
                    return

                status_code, resp_payload = handle_webhook_request(
                    config,
                    self.headers,
                    raw,
                    queue_store=queue_store,
                    on_action=on_action,
                    on_job_enqueued=on_job_enqueued,
                )
                self._send_json(status_code, resp_payload)
            except Exception as exc:
                _LOGGER.warning("Unhandled POST error: %s", type(exc).__name__)
                self._send_internal_error()

        def do_PUT(self) -> None:  # noqa: N802
            self._send_json(
                int(HTTPStatus.METHOD_NOT_ALLOWED),
                {"ok": False, "error": "Method not allowed"},
                close_conn=True,
                extra_headers={"Allow": self._allowed_methods_for_current_path()},
            )

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_json(
                int(HTTPStatus.METHOD_NOT_ALLOWED),
                {"ok": False, "error": "Method not allowed"},
                close_conn=True,
                extra_headers={"Allow": self._allowed_methods_for_current_path()},
            )

        def do_PATCH(self) -> None:  # noqa: N802
            self._send_json(
                int(HTTPStatus.METHOD_NOT_ALLOWED),
                {"ok": False, "error": "Method not allowed"},
                close_conn=True,
                extra_headers={"Allow": self._allowed_methods_for_current_path()},
            )

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    return Handler


def create_webhook_server(
    config: GitHubAppConfig,
    on_action: Callable[[WebhookAction, dict[str, Any]], None] | None = None,
    *,
    queue_store: QueueStore | None = None,
    on_job_enqueued: Callable[[ReviewJob], None] | None = None,
    cases_dir: Path | str | None = None,
) -> ThreadingHTTPServer:
    """Create a hardened loopback HTTP server for webhooks (and optional combined Case Files)."""
    config.validate()
    split_mode = config.cases_bind_port is not None
    raw_cases_dir = cases_dir if cases_dir is not None else config.cases_dir
    resolved_cases_root = Path(raw_cases_dir) if raw_cases_dir is not None else None
    allow_cases = (not split_mode) and (resolved_cases_root is not None)
    mode = "webhook" if split_mode else "combined"

    handler_cls = _build_http_handler(
        config,
        mode=mode,
        allow_webhook=True,
        allow_cases=allow_cases,
        cases_root=resolved_cases_root,
        queue_store=queue_store,
        on_action=on_action,
        on_job_enqueued=on_job_enqueued,
    )
    return _instantiate_loopback_server(config.bind_host, config.bind_port, handler_cls)


def create_cases_server(
    config: GitHubAppConfig,
    *,
    cases_dir: Path | str | None = None,
    bind_port: int | None = None,
) -> ThreadingHTTPServer:
    """Create a dedicated read-only loopback Case File server (no ``/webhook`` route)."""
    config.validate()
    raw_cases_dir = cases_dir if cases_dir is not None else config.cases_dir
    if raw_cases_dir is None or not str(raw_cases_dir).strip():
        raise ValueError("cases_dir must be configured to create the Case File server")
    resolved_cases_root = Path(raw_cases_dir)

    port = (
        _validate_port(bind_port, "bind_port")
        if bind_port is not None
        else (config.cases_bind_port if config.cases_bind_port is not None else 0)
    )
    handler_cls = _build_http_handler(
        config,
        mode="cases",
        allow_webhook=False,
        allow_cases=True,
        cases_root=resolved_cases_root,
        queue_store=None,
        on_action=None,
        on_job_enqueued=None,
    )
    return _instantiate_loopback_server(config.bind_host, port, handler_cls)


def create_app_servers(
    config: GitHubAppConfig,
    on_action: Callable[[WebhookAction, dict[str, Any]], None] | None = None,
    *,
    queue_store: QueueStore | None = None,
    on_job_enqueued: Callable[[ReviewJob], None] | None = None,
    cases_dir: Path | str | None = None,
) -> AppServers:
    """Create combined or split-port loopback servers according to ``config.cases_bind_port``."""
    config.validate()
    webhook_srv = create_webhook_server(
        config,
        on_action=on_action,
        queue_store=queue_store,
        on_job_enqueued=on_job_enqueued,
        cases_dir=cases_dir,
    )
    if config.cases_bind_port is None:
        return AppServers(webhook_server=webhook_srv, cases_server=None)
    try:
        cases_srv = create_cases_server(
            config,
            cases_dir=cases_dir,
            bind_port=config.cases_bind_port,
        )
    except BaseException:
        webhook_srv.server_close()
        raise
    return AppServers(webhook_server=webhook_srv, cases_server=cases_srv)
