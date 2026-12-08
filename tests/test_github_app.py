"""Tests for GitHub App webhook HMAC verification, routing, and hardened HTTP servers."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
from pathlib import Path
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

from anvil_review.case_store import case_lock, save_case
from anvil_review.github_app import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    GitHubAppConfig,
    create_app_servers,
    create_cases_server,
    create_webhook_server,
    extract_finding_fingerprint,
    extract_pr_metadata,
    extract_review_comment_metadata,
    handle_webhook_request,
    route_github_event,
    verify_webhook_signature,
)
from anvil_review.models import CaseRecord, ReviewSummary, RoundRecord
from anvil_review.queue_store import QueueStore
from anvil_review.render import render_case_bundle


def _sign(secret: str, payload: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _make_pr_payload(
    *,
    action: str = "opened",
    repo: str = "org/repo",
    pr_number: int = 1,
    head_sha: str = "deadbeef1234",
    base_ref: str = "main",
    base_sha: str = "0000cafe",
    head_ref: str = "feature/test",
    title: str = "Test PR",
    installation_id: int = 999,
    head_repo_full_name: str | None = None,
    head_repo_fork: bool = False,
    head_owner: str | None = None,
    base_repo_fork: bool = False,
    base_owner: str | None = None,
    deleted_head_repo: bool = False,
    body: str = "",
    draft: bool = False,
    user_login: str = "alice",
) -> dict[str, object]:
    head_obj: dict[str, object] = {"sha": head_sha, "ref": head_ref}
    if deleted_head_repo:
        head_obj["repo"] = None
    elif head_repo_full_name is not None or head_repo_fork or head_owner is not None:
        head_repo: dict[str, object] = {"fork": head_repo_fork}
        if head_repo_full_name is not None:
            head_repo["full_name"] = head_repo_full_name
        if head_owner is not None:
            head_repo["owner"] = {"login": head_owner}
        head_obj["repo"] = head_repo

    base_repo: dict[str, object] = {"full_name": repo, "fork": base_repo_fork}
    if base_owner is not None:
        base_repo["owner"] = {"login": base_owner}

    return {
        "action": action,
        "installation": {"id": installation_id},
        "repository": {"full_name": repo},
        "pull_request": {
            "number": pr_number,
            "title": title,
            "draft": draft,
            "body": body,
            "head": head_obj,
            "base": {"ref": base_ref, "sha": base_sha, "repo": base_repo},
            "user": {"login": user_login},
        },
    }


def _http_get_raw_path(host: str, port: int, raw_path: str) -> tuple[int, dict[str, str], bytes]:
    """Send a raw HTTP/1.1 GET without client-side dot-segment normalization."""
    with socket.create_connection((host, port), timeout=5.0) as sock:
        req = (
            f"GET {raw_path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        chunks: list[bytes] = []
        while True:
            buf = sock.recv(65536)
            if not buf:
                break
            chunks.append(buf)
    raw_resp = b"".join(chunks)
    head_bytes, _, body = raw_resp.partition(b"\r\n\r\n")
    lines = head_bytes.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


def _make_rendered_case(cases_root: Path, case_id: str = "case-abc") -> Path:
    case_dir = cases_root / case_id
    case = CaseRecord(
        case_id=case_id,
        title="Hardened Web Test",
        repo="org/repo",
        base_ref="main",
        created_at="2026-12-05T00:00:00Z",
        rounds=[
            RoundRecord(
                round_number=1,
                created_at="2026-12-05T00:01:00Z",
                base_sha="000011112222",
                head_sha="aaaabbbbcccc",
                prior_head_sha=None,
                harness="claude",
                summary=ReviewSummary(recommendation="Approve"),
            )
        ],
    )
    with case_lock(case_dir):
        save_case(case_dir, case)
    render_case_bundle(case_dir, case, public_base_url="https://reviews.example.test")
    assert (case_dir / ".case.lock").exists()
    return case_dir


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
            try:
                assert err.code == 401
            finally:
                err.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_config_loopback_and_port_validation(tmp_path: Path) -> None:
    cfg = GitHubAppConfig(app_id="10", webhook_secret="sec", cases_dir=tmp_path)
    assert cfg.bind_host == "127.0.0.1"
    assert cfg.bind_port == 8787
    assert cfg.max_webhook_body_bytes == DEFAULT_MAX_WEBHOOK_BODY_BYTES
    assert cfg.debounce_seconds == 15.0

    # IPv6 loopback is valid
    cfg_v6 = GitHubAppConfig(app_id="10", webhook_secret="sec", bind_host="::1")
    assert cfg_v6.bind_host == "::1"

    for bad_host in ("0.0.0.0", "::", "192.168.1.25", "localhost", "example.com", ""):
        with pytest.raises(ValueError):
            GitHubAppConfig(app_id="10", webhook_secret="sec", bind_host=bad_host)

    # Explicit opt-in allows non-loopback bind_host
    cfg_opt = GitHubAppConfig(
        app_id="10", webhook_secret="sec", bind_host="0.0.0.0", allow_non_loopback=True
    )
    assert cfg_opt.bind_host == "0.0.0.0"

    # Port bounds and collision checks
    with pytest.raises(ValueError):
        GitHubAppConfig(app_id="10", webhook_secret="sec", bind_port=70000)
    with pytest.raises(ValueError):
        GitHubAppConfig(
            app_id="10", webhook_secret="sec", bind_port=8787, cases_bind_port=8787
        )
    # Ephemeral port 0 allowed for both
    ephem = GitHubAppConfig(
        app_id="10", webhook_secret="sec", bind_port=0, cases_bind_port=0
    )
    assert ephem.cases_bind_port == 0

    with pytest.raises(ValueError):
        GitHubAppConfig(app_id="10", webhook_secret="sec", max_webhook_body_bytes=0)
    with pytest.raises(ValueError):
        GitHubAppConfig(app_id="10", webhook_secret="sec", debounce_seconds=-1.0)


def test_extract_pr_metadata_fork_detection_and_validation() -> None:
    # Same-repo PR
    same = _make_pr_payload(
        repo="org/repo",
        pr_number=12,
        head_repo_full_name="org/repo",
        head_owner="org",
        base_owner="org",
    )
    meta_same = extract_pr_metadata(same)
    assert meta_same.installation_id == 999
    assert meta_same.repo == "org/repo"
    assert meta_same.pr_number == 12
    assert meta_same.base_ref == "main"
    assert meta_same.base_sha == "0000cafe"
    assert meta_same.head_ref == "feature/test"
    assert meta_same.head_sha == "deadbeef1234"
    assert meta_same.title == "Test PR"
    assert meta_same.action == "opened"
    assert meta_same.is_fork is False

    # Base repo itself is a fork, internal branch PR within that same fork -> NOT external fork
    internal_on_fork = _make_pr_payload(
        repo="forkorg/repo",
        head_repo_full_name="forkorg/repo",
        head_repo_fork=True,
        base_repo_fork=True,
        head_owner="forkorg",
        base_owner="forkorg",
    )
    assert extract_pr_metadata(internal_on_fork).is_fork is False

    # External fork across different repo/owner
    external_fork = _make_pr_payload(
        repo="org/repo",
        head_repo_full_name="outsider/repo",
        head_repo_fork=True,
        head_owner="outsider",
        base_owner="org",
    )
    assert extract_pr_metadata(external_fork).is_fork is True

    # Different full_name even if fork boolean omitted
    cross_repo = _make_pr_payload(
        repo="org/repo",
        head_repo_full_name="other/repo",
        head_repo_fork=False,
    )
    assert extract_pr_metadata(cross_repo).is_fork is True

    # Deleted fork repo (head.repo is null)
    deleted_fork = _make_pr_payload(repo="org/repo", deleted_head_repo=True)
    assert extract_pr_metadata(deleted_fork).is_fork is True

    # Missing required fields raise ValueError
    missing_sha = _make_pr_payload()
    missing_sha["pull_request"]["head"] = {"ref": "feature"}  # type: ignore[index]
    with pytest.raises(ValueError):
        extract_pr_metadata(missing_sha)
    with pytest.raises(ValueError):
        route_github_event("pull_request", missing_sha)

    bad_repo = _make_pr_payload(repo="../escape")
    with pytest.raises(ValueError):
        route_github_event("pull_request", bad_repo)

    # Ping event returns ignore cleanly
    assert route_github_event("ping", {"zen": "keep calm"}).action == "ignore"


def test_oversized_body_client_receives_413_not_connection_reset(tmp_path: Path) -> None:
    # A body far larger than loopback socket buffers forces the client to still be
    # uploading when the server rejects it. Closing without draining would RST the
    # connection and the client would see EPIPE/ECONNRESET instead of the 413.
    store = QueueStore(tmp_path / "queue.db")
    cfg = GitHubAppConfig(app_id="1", webhook_secret="sec123", bind_port=0)
    srv = create_webhook_server(cfg, queue_store=store)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        oversized = b"{" + b" " * (8 * DEFAULT_MAX_WEBHOOK_BODY_BYTES) + b"}"
        req = urllib.request.Request(
            f"http://127.0.0.1:{srv.server_address[1]}/webhook",
            data=oversized,
            method="POST",
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=00"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req, timeout=10)
        try:
            assert exc_info.value.code == 413
        finally:
            exc_info.value.close()
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()


def test_webhook_limits_malformed_json_idempotency_and_async_enqueue(
    tmp_path: Path,
) -> None:
    store = QueueStore(tmp_path / "queue.db")
    enqueued_ids: list[str] = []

    def _notify(job: object) -> None:
        enqueued_ids.append(job.job_id)  # type: ignore[attr-defined]
        raise RuntimeError("best-effort callback error must not fail HTTP 202")

    cfg = GitHubAppConfig(
        app_id="1",
        webhook_secret="sec123",
        bind_port=0,
        debounce_seconds=10.0,
        max_webhook_body_bytes=DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    )
    srv = create_webhook_server(cfg, queue_store=store, on_job_enqueued=_notify)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        # 1. Oversized Content-Length (> 1 MiB) via urllib.request AND http.client -> 413
        oversized = b"{" + b" " * DEFAULT_MAX_WEBHOOK_BODY_BYTES + b"}"
        assert len(oversized) > DEFAULT_MAX_WEBHOOK_BODY_BYTES
        req_big = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=oversized,
            method="POST",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": _sign("sec123", oversized),
            },
        )
        with pytest.raises(urllib.error.HTTPError) as exc_big:
            urllib.request.urlopen(req_big, timeout=5)
        try:
            assert exc_big.value.code == 413
        finally:
            exc_big.value.close()

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.putrequest("POST", "/webhook")
            conn.putheader("Content-Length", str(len(oversized)))
            conn.putheader("X-GitHub-Event", "pull_request")
            conn.putheader("X-Hub-Signature-256", "sha256=00")
            conn.endheaders()
            resp = conn.getresponse()
            assert resp.status == 413
        finally:
            conn.close()

        # 2. Oversized chunked/streamed body -> 413
        small_cfg = GitHubAppConfig(
            app_id="1", webhook_secret="sec123", bind_port=0, max_webhook_body_bytes=1024
        )
        small_srv = create_webhook_server(small_cfg, queue_store=store)
        small_port = small_srv.server_address[1]
        small_thread = threading.Thread(target=small_srv.serve_forever, daemon=True)
        small_thread.start()
        try:
            chunk_conn = http.client.HTTPConnection("127.0.0.1", small_port, timeout=5)
            try:
                chunk_conn.request(
                    "POST",
                    "/webhook",
                    body=iter([b"a" * 600, b"b" * 600]),
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-Hub-Signature-256": "sha256=00",
                    },
                    encode_chunked=True,
                )
                chunk_resp = chunk_conn.getresponse()
                assert chunk_resp.status == 413
            finally:
                chunk_conn.close()

            # Valid chunked body under limit succeeds
            ok_payload = json.dumps(_make_pr_payload(pr_number=55, head_sha="c0ffee")).encode("utf-8")
            assert len(ok_payload) <= 1024
            ok_sig = _sign("sec123", ok_payload)
            ok_chunk_conn = http.client.HTTPConnection("127.0.0.1", small_port, timeout=5)
            try:
                ok_chunk_conn.request(
                    "POST",
                    "/webhook",
                    body=iter([ok_payload[:80], ok_payload[80:]]),
                    headers={
                        "X-GitHub-Event": "pull_request",
                        "X-GitHub-Delivery": "deliv-chunk-ok",
                        "X-Hub-Signature-256": ok_sig,
                    },
                    encode_chunked=True,
                )
                ok_resp = ok_chunk_conn.getresponse()
                assert ok_resp.status == 202
            finally:
                ok_chunk_conn.close()
        finally:
            small_srv.shutdown()
            small_srv.server_close()

        # 3. Malformed JSON (signed) -> 400
        bad_json = b"{not-json"
        req_bad_json = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=bad_json,
            method="POST",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": _sign("sec123", bad_json),
            },
        )
        with pytest.raises(urllib.error.HTTPError) as exc_bad:
            urllib.request.urlopen(req_bad_json, timeout=5)
        try:
            assert exc_bad.value.code == 400
        finally:
            exc_bad.value.close()

        # Non-object JSON -> 400; missing X-GitHub-Event -> 400
        arr_json = b"[1, 2, 3]"
        status_arr, body_arr = handle_webhook_request(
            cfg,
            {"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": _sign("sec123", arr_json)},
            arr_json,
            queue_store=store,
        )
        assert status_arr == 400
        assert body_arr["ok"] is False

        status_no_ev, _ = handle_webhook_request(
            cfg,
            {"X-Hub-Signature-256": _sign("sec123", b"{}")},
            b"{}",
            queue_store=store,
        )
        assert status_no_ev == 400

        # 4. Valid signed fork PR webhook -> 202 Accepted in < 500 ms & enqueued
        pr_body = json.dumps(
            _make_pr_payload(
                repo="org/repo",
                pr_number=77,
                head_sha="sha777",
                head_repo_full_name="forker/repo",
                head_repo_fork=True,
                head_owner="forker",
                base_owner="org",
            )
        ).encode("utf-8")
        pr_headers = {
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": "deliv-unique-77",
            "X-Hub-Signature-256": _sign("sec123", pr_body),
            "Content-Type": "application/json",
        }
        t0 = time.monotonic()
        req_ok = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=pr_body,
            method="POST",
            headers=pr_headers,
        )
        with urllib.request.urlopen(req_ok, timeout=5) as resp:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            assert resp.status == 202
            assert elapsed_ms < 500.0
            data = json.loads(resp.read().decode("utf-8"))
            assert data["ok"] is True
            assert data["duplicate"] is False
            assert data["is_fork"] is True
            first_job_id = data["job_id"]

        jobs = store.list_jobs(repo_full_name="org/repo", pr_number=77)
        assert len(jobs) == 1
        assert jobs[0].job_id == first_job_id
        assert jobs[0].is_fork is True
        assert jobs[0].status == "debouncing"
        assert enqueued_ids.count(first_job_id) == 1

        # 5. Duplicate X-GitHub-Delivery -> 200 idempotently, no double-enqueue
        req_dup = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=pr_body,
            method="POST",
            headers=pr_headers,
        )
        with urllib.request.urlopen(req_dup, timeout=5) as dup_resp:
            assert dup_resp.status == 200
            dup_data = json.loads(dup_resp.read().decode("utf-8"))
            assert dup_data["ok"] is True
            assert dup_data["duplicate"] is True
        assert len(store.list_jobs(repo_full_name="org/repo", pr_number=77)) == 1
        assert enqueued_ids.count(first_job_id) == 1

        # 6. issue_comment @anvil-review reuses PR SHA & fork status and supersedes prior job
        comment_body = json.dumps(
            {
                "action": "created",
                "repository": {"full_name": "org/repo"},
                "issue": {"number": 77, "pull_request": {"url": "https://api.github.com/..."}},
                "comment": {"body": "@anvil-review please re-check"},
                "sender": {"login": "bob", "type": "User"},
            }
        ).encode("utf-8")
        req_comment = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=comment_body,
            method="POST",
            headers={
                "X-GitHub-Event": "issue_comment",
                "X-GitHub-Delivery": "deliv-comment-77",
                "X-Hub-Signature-256": _sign("sec123", comment_body),
            },
        )
        with urllib.request.urlopen(req_comment, timeout=5) as c_resp:
            assert c_resp.status == 202
            c_data = json.loads(c_resp.read().decode("utf-8"))
            assert c_data["superseded_job_ids"] == [first_job_id]
        assert store.is_superseded(first_job_id) is True

        # 7. Non-trigger action -> 200 ignored
        labeled_body = json.dumps(_make_pr_payload(action="labeled", pr_number=78)).encode("utf-8")
        req_labeled = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=labeled_body,
            method="POST",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "deliv-labeled-78",
                "X-Hub-Signature-256": _sign("sec123", labeled_body),
            },
        )
        with urllib.request.urlopen(req_labeled, timeout=5) as l_resp:
            assert l_resp.status == 200
            assert json.loads(l_resp.read().decode("utf-8"))["action"] == "ignore"
        assert store.list_jobs(repo_full_name="org/repo", pr_number=78) == []
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()


def test_static_case_file_headers_traversal_and_symlink_containment(
    tmp_path: Path,
) -> None:
    cases_root = tmp_path / "cases"
    case_dir = _make_rendered_case(cases_root, "case-abc")
    other_case = _make_rendered_case(cases_root, "case-other")

    outside_dir = tmp_path / "outside"
    outside_dir.mkdir(parents=True, exist_ok=True)
    outside_secret = outside_dir / "secret.txt"
    outside_secret.write_text("TOP_SECRET_DATA", encoding="utf-8")

    # Symlink escapes inside case_dir
    (case_dir / "escape-file.html").symlink_to(outside_secret)
    (case_dir / "escape-dir").symlink_to(outside_dir)
    (case_dir / "dangling-escape.html").symlink_to(tmp_path / "nonexistent-outside.txt")
    (case_dir / "cross-case.html").symlink_to(other_case / "case.html")

    cfg = GitHubAppConfig(
        app_id="1",
        webhook_secret="sec123",
        bind_port=0,
        cases_dir=cases_root,
    )
    servers = create_app_servers(cfg)
    assert servers.cases_server is None
    port = servers.webhook_server.server_address[1]
    thread = threading.Thread(target=servers.webhook_server.serve_forever, daemon=True)
    thread.start()
    try:
        # /healthz in combined mode
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as hz:
            assert hz.status == 200
            hz_data = json.loads(hz.read().decode("utf-8"))
            assert hz_data == {"ok": True, "mode": "combined"}
            assert "sec123" not in json.dumps(hz_data)

        # Static HTML + strict security headers
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/cases/case-abc/case.html", timeout=5
        ) as resp:
            assert resp.status == 200
            assert resp.headers["Content-Type"] == "text/html; charset=utf-8"
            assert (
                resp.headers["Content-Security-Policy"]
                == "default-src 'none'; style-src 'self'; img-src 'self'; "
                "frame-ancestors 'none'; base-uri 'none'"
            )
            assert resp.headers["X-Content-Type-Options"] == "nosniff"
            assert resp.headers["Referrer-Policy"] == "no-referrer"
            assert resp.headers["Cache-Control"] == "private, no-store"
            assert resp.headers["X-Frame-Options"] == "DENY"
            assert b"Hardened Web Test" in resp.read()

        # Trailing slash /cases/<id>/ serves case.html directly
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/cases/case-abc/", timeout=5
        ) as idx_resp:
            assert idx_resp.status == 200
            assert idx_resp.headers["Content-Type"] == "text/html; charset=utf-8"
            assert b"Hardened Web Test" in idx_resp.read()

        # CSS, MD, JSON Content-Types
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/cases/case-abc/assets/style.css", timeout=5
        ) as css_resp:
            assert css_resp.status == 200
            assert css_resp.headers["Content-Type"] == "text/css; charset=utf-8"
            assert css_resp.headers["X-Content-Type-Options"] == "nosniff"

        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/cases/case-abc/case.md", timeout=5
        ) as md_resp:
            assert md_resp.status == 200
            assert md_resp.headers["Content-Type"] == "text/plain; charset=utf-8"

        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/cases/case-abc/case.json", timeout=5
        ) as js_resp:
            assert js_resp.status == 200
            assert js_resp.headers["Content-Type"] == "application/json; charset=utf-8"

        # Path traversal, encoded tricks, dotfiles, and symlink escapes -> 403/404
        blocked_paths = (
            "/cases/case-abc/../../outside/secret.txt",
            "/cases/case-abc/%2e%2e/%2e%2e/outside/secret.txt",
            "/cases/case-abc/%252e%252e/case-other/case.html",
            "/cases/case-abc/..\\..\\outside\\secret.txt",
            "/cases/case-abc/%5c..%5coutside%5csecret.txt",
            "/cases/case-abc/case.html%00.png",
            "/cases/case-abc/.case.lock",
            "/cases/case-abc/%2ecase.lock",
            "/cases/case-abc/escape-file.html",
            "/cases/case-abc/escape-dir/secret.txt",
            "/cases/case-abc/dangling-escape.html",
            "/cases/case-abc/cross-case.html",
        )
        for bad_path in blocked_paths:
            status, _hdrs, body = _http_get_raw_path("127.0.0.1", port, bad_path)
            assert status in (403, 404), f"expected 403/404 for {bad_path}, got {status}"
            assert b"TOP_SECRET_DATA" not in body

        # Non-existent file -> 404
        miss_status, _, _ = _http_get_raw_path(
            "127.0.0.1", port, "/cases/case-abc/missing.html"
        )
        assert miss_status == 404
    finally:
        servers.shutdown_all()


def test_split_port_mode_separates_webhook_and_cases_listeners(tmp_path: Path) -> None:
    cases_root = tmp_path / "cases"
    _make_rendered_case(cases_root, "case-split")
    store = QueueStore(tmp_path / "queue.db")

    cfg = GitHubAppConfig(
        app_id="1",
        webhook_secret="sec-split",
        bind_port=0,
        cases_bind_port=0,
        cases_dir=cases_root,
    )
    servers = create_app_servers(cfg, queue_store=store)
    assert servers.cases_server is not None
    wh_port = servers.webhook_server.server_address[1]
    cases_port = servers.cases_server.server_address[1]
    assert wh_port != cases_port

    t_wh = threading.Thread(target=servers.webhook_server.serve_forever, daemon=True)
    t_cs = threading.Thread(target=servers.cases_server.serve_forever, daemon=True)
    t_wh.start()
    t_cs.start()
    try:
        # Webhook port: /healthz -> mode=webhook, /webhook -> 202, /cases/... -> 404
        with urllib.request.urlopen(f"http://127.0.0.1:{wh_port}/healthz", timeout=5) as hz:
            assert json.loads(hz.read().decode("utf-8")) == {"ok": True, "mode": "webhook"}

        with pytest.raises(urllib.error.HTTPError) as exc_wh_case:
            urllib.request.urlopen(
                f"http://127.0.0.1:{wh_port}/cases/case-split/case.html", timeout=5
            )
        try:
            assert exc_wh_case.value.code == 404
        finally:
            exc_wh_case.value.close()

        pr_body = json.dumps(_make_pr_payload(pr_number=9, head_sha="split999")).encode("utf-8")
        wh_req = urllib.request.Request(
            f"http://127.0.0.1:{wh_port}/webhook",
            data=pr_body,
            method="POST",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "deliv-split-9",
                "X-Hub-Signature-256": _sign("sec-split", pr_body),
            },
        )
        with urllib.request.urlopen(wh_req, timeout=5) as wh_resp:
            assert wh_resp.status == 202

        # Cases port: /healthz -> mode=cases, /cases/... -> 200 with CSP, POST /webhook -> 404
        with urllib.request.urlopen(f"http://127.0.0.1:{cases_port}/healthz", timeout=5) as chz:
            assert json.loads(chz.read().decode("utf-8")) == {"ok": True, "mode": "cases"}

        with urllib.request.urlopen(
            f"http://127.0.0.1:{cases_port}/cases/case-split/case.html", timeout=5
        ) as cs_resp:
            assert cs_resp.status == 200
            assert "default-src 'none'" in cs_resp.headers["Content-Security-Policy"]
            assert cs_resp.headers["Cache-Control"] == "private, no-store"

        cases_wh_req = urllib.request.Request(
            f"http://127.0.0.1:{cases_port}/webhook",
            data=pr_body,
            method="POST",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": _sign("sec-split", pr_body),
            },
        )
        with pytest.raises(urllib.error.HTTPError) as exc_cases_wh:
            urllib.request.urlopen(cases_wh_req, timeout=5)
        try:
            assert exc_cases_wh.value.code in (404, 405)
        finally:
            exc_cases_wh.value.close()
    finally:
        servers.shutdown_all()
        store.close()


def test_create_cases_server_requires_cases_dir() -> None:
    cfg = GitHubAppConfig(app_id="1", webhook_secret="sec", bind_port=0, cases_bind_port=0)
    with pytest.raises(ValueError):
        create_cases_server(cfg)


def test_ipv6_loopback_and_streamed_close_limit(tmp_path: Path) -> None:
    cases_root = tmp_path / "cases"
    _make_rendered_case(cases_root, "case-v6")
    cfg = GitHubAppConfig(
        app_id="1",
        webhook_secret="sec-v6",
        bind_host="::1",
        bind_port=0,
        cases_dir=cases_root,
        max_webhook_body_bytes=128,
    )
    try:
        srv = create_webhook_server(cfg)
    except OSError:
        pytest.skip("IPv6 loopback ::1 unavailable in test environment")
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://[::1]:{port}/healthz", timeout=5) as hz:
            assert hz.status == 200
            assert json.loads(hz.read().decode("utf-8")) == {"ok": True, "mode": "combined"}

        # Streamed HTTP/1.0 / Connection: close body exceeding max_webhook_body_bytes -> 413
        with socket.create_connection(("::1", port), timeout=5.0) as sock:
            body = b"{" + b"x" * 200 + b"}"
            req = (
                b"POST /webhook HTTP/1.0\r\n"
                b"Host: [::1]\r\n"
                b"Connection: close\r\n"
                b"X-GitHub-Event: pull_request\r\n"
                b"\r\n"
                + body
            )
            sock.sendall(req)
            sock.shutdown(socket.SHUT_WR)
            resp_raw = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                resp_raw += chunk
        status_line = resp_raw.split(b"\r\n", 1)[0].decode("ascii")
        assert " 413 " in status_line
    finally:
        srv.shutdown()
        srv.server_close()


def _raw_http_request(host: str, port: int, raw_request: bytes) -> tuple[int, dict[str, str], bytes]:
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(raw_request)
        chunks: list[bytes] = []
        while True:
            buf = sock.recv(65536)
            if not buf:
                break
            chunks.append(buf)
    raw_resp = b"".join(chunks)
    head_bytes, _, body = raw_resp.partition(b"\r\n\r\n")
    lines = head_bytes.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


def test_review_hardening_regressions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cases_root = tmp_path / "cases"
    case_dir = _make_rendered_case(cases_root, "case-hardened")
    _make_rendered_case(cases_root, "case with spaces")
    # Symlink to dotfile .case.lock inside case_dir -> must be blocked with 403
    (case_dir / "lock-link.txt").symlink_to(case_dir / ".case.lock")

    store = QueueStore(tmp_path / "queue.db")
    cfg = GitHubAppConfig(
        app_id="1",
        webhook_secret="sec-reg",
        bind_port=0,
        cases_dir=cases_root,
    )
    srv = create_webhook_server(cfg, queue_store=store)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        # 1. Non-ASCII X-Hub-Signature-256 (sha256=\xff) -> 401 JSON cleanly
        assert verify_webhook_signature("sec-reg", b"{}", "sha256=\xff") is False
        raw_non_ascii_req = (
            b"POST /webhook HTTP/1.1\r\n"
            + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
            + b"Connection: close\r\n"
            + b"X-GitHub-Event: pull_request\r\n"
            + b"X-Hub-Signature-256: sha256=\xff\r\n"
            + b"Content-Length: 2\r\n\r\n{}"
        )
        st_sig, hdr_sig, body_sig = _raw_http_request("127.0.0.1", port, raw_non_ascii_req)
        assert st_sig == 401
        assert hdr_sig["content-type"].startswith("application/json")
        assert json.loads(body_sig.decode("utf-8"))["ok"] is False

        # 2. Malformed payload with X-GitHub-Delivery -> 400 and does NOT poison delivery_id
        incomplete_pr = json.dumps(
            {
                "action": "opened",
                "repository": {"full_name": "org/repo"},
                "pull_request": {"number": 88, "head": {}},
            }
        ).encode("utf-8")
        bad_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=incomplete_pr,
            method="POST",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "deliv-retry-88",
                "X-Hub-Signature-256": _sign("sec-reg", incomplete_pr),
            },
        )
        with pytest.raises(urllib.error.HTTPError) as exc_incomplete:
            urllib.request.urlopen(bad_req, timeout=5)
        try:
            assert exc_incomplete.value.code == 400
        finally:
            exc_incomplete.value.close()

        valid_pr = json.dumps(_make_pr_payload(pr_number=88, head_sha="retry88")).encode("utf-8")
        retry_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=valid_pr,
            method="POST",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "deliv-retry-88",
                "X-Hub-Signature-256": _sign("sec-reg", valid_pr),
            },
        )
        with urllib.request.urlopen(retry_req, timeout=5) as retry_resp:
            assert retry_resp.status == 202
            retry_data = json.loads(retry_resp.read().decode("utf-8"))
            assert retry_data["duplicate"] is False
        assert len(store.list_jobs(repo_full_name="org/repo", pr_number=88)) == 1

        # 3. Malformed IPv6 URI -> 400 JSON cleanly
        st_uri, _, body_uri = _raw_http_request(
            "127.0.0.1",
            port,
            b"GET http://[bad/cases/a HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert st_uri == 400
        assert json.loads(body_uri.decode("utf-8"))["ok"] is False

        # 4. Strict RFC 9112 hex chunk size (+5, 0x5) & >8KiB trailer rejection
        for bad_chunk in (b"+5\r\nhello\r\n0\r\n\r\n", b"0x5\r\nhello\r\n0\r\n\r\n"):
            chunk_req = (
                b"POST /webhook HTTP/1.1\r\n"
                + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
                + b"Connection: close\r\n"
                + b"Transfer-Encoding: chunked\r\n"
                + b"X-GitHub-Event: pull_request\r\n\r\n"
                + bad_chunk
            )
            st_chk, _, _ = _raw_http_request("127.0.0.1", port, chunk_req)
            assert st_chk == 400

        oversized_trailer = b"0\r\nX-Big: " + (b"a" * 9000) + b"\r\n\r\n"
        trailer_req = (
            b"POST /webhook HTTP/1.1\r\n"
            + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
            + b"Connection: close\r\n"
            + b"Transfer-Encoding: chunked\r\n"
            + b"X-GitHub-Event: pull_request\r\n\r\n"
            + oversized_trailer
        )
        st_trl, _, _ = _raw_http_request("127.0.0.1", port, trailer_req)
        assert st_trl == 400

        # 5. PUT/DELETE/PATCH -> 405 + Allow header
        for method in ("PUT", "DELETE", "PATCH"):
            req_m = urllib.request.Request(
                f"http://127.0.0.1:{port}/webhook", data=b"{}", method=method
            )
            with pytest.raises(urllib.error.HTTPError) as exc_m:
                urllib.request.urlopen(req_m, timeout=5)
            try:
                assert exc_m.value.code == 405
                assert exc_m.value.headers.get("Allow") == "POST"
            finally:
                exc_m.value.close()

        # 6. /cases/case%20with%20spaces -> 302 to /cases/case%20with%20spaces/case.html
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/cases/case%20with%20spaces")
            r_redir = conn.getresponse()
            r_redir.read()
            assert r_redir.status == 302
            assert r_redir.getheader("Location") == "/cases/case%20with%20spaces/case.html"

            # 7. HEAD /healthz and HEAD /cases/...
            conn.request("HEAD", "/healthz")
            r_h1 = conn.getresponse()
            assert r_h1.status == 200
            assert r_h1.read() == b""

            conn.request("HEAD", "/cases/case-hardened/case.html")
            r_h2 = conn.getresponse()
            assert r_h2.status == 200
            assert int(r_h2.getheader("Content-Length") or "0") > 0
            assert r_h2.read() == b""
        finally:
            conn.close()

        # 8. Symlink to .case.lock -> 403
        st_lock, _, _ = _raw_http_request(
            "127.0.0.1",
            port,
            b"GET /cases/case-hardened/lock-link.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert st_lock == 403

        # 9. "pull_request": null on issue_comment -> ignored cleanly
        issue_null_pr = {
            "action": "created",
            "repository": {"full_name": "org/repo"},
            "issue": {"number": 5, "pull_request": None},
            "comment": {"body": "Hey @anvil-review"},
            "sender": {"login": "alice", "type": "User"},
        }
        res_null = route_github_event("issue_comment", issue_null_pr)
        assert res_null.action == "ignore"
        assert "not a pull request" in res_null.reason

        # 10. Unhandled queue_store error -> clean 500 JSON without stderr traceback
        store.close()
        err_pr = json.dumps(_make_pr_payload(pr_number=90, head_sha="err90")).encode("utf-8")
        err_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook",
            data=err_pr,
            method="POST",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "deliv-err-90",
                "X-Hub-Signature-256": _sign("sec-reg", err_pr),
            },
        )
        with pytest.raises(urllib.error.HTTPError) as exc_500:
            urllib.request.urlopen(err_req, timeout=5)
        try:
            assert exc_500.value.code == 500
            err_payload = json.loads(exc_500.value.read().decode("utf-8"))
        finally:
            exc_500.value.close()
        assert err_payload == {"ok": False, "error": "Internal server error"}
        captured = capsys.readouterr()
        assert "Traceback" not in captured.err
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()


def test_closed_pr_webhook_updates_repo_index_state_without_enqueueing(tmp_path: Path) -> None:
    from anvil_review.repo_index import RepoIndex

    store = QueueStore(tmp_path / "closed-pr.db")
    try:
        idx = RepoIndex(store)
        idx.upsert_pr(
            "org/repo",
            42,
            state="open",
            title="WIP feature",
            head_sha="sha42",
            files=["src/app.py"],
        )
        assert len(idx.find_overlapping_open_prs("org/repo", ["src/app.py"], exclude_pr_number=99)) == 1

        cfg = GitHubAppConfig(
            app_id="1",
            webhook_secret="sec-closed",
            bind_host="127.0.0.1",
            bind_port=0,
            cases_dir=tmp_path / "cases",
        )
        payload = {
            "action": "closed",
            "repository": {"full_name": "org/repo"},
            "pull_request": {
                "number": 42,
                "state": "closed",
                "merged": True,
                "title": "WIP feature (merged)",
                "body": "",
                "head": {"sha": "sha42"},
                "base": {"ref": "main"},
                "user": {"login": "alice", "type": "User"},
            },
        }
        raw_body = json.dumps(payload).encode("utf-8")
        headers = {
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": "deliv-closed-42",
            "X-Hub-Signature-256": _sign("sec-closed", raw_body),
        }
        status_code, resp = handle_webhook_request(cfg, headers, raw_body, queue_store=store)
        assert status_code == 200
        assert resp["action"] == "ignore"
        assert store.list_jobs() == []
        row = store._conn.execute(
            "SELECT state, title FROM pr_index WHERE repo_full_name = ? AND pr_number = ?",
            ("org/repo", 42),
        ).fetchone()
        assert row is not None and tuple(row) == ("merged", "WIP feature (merged)")
        assert idx.find_overlapping_open_prs("org/repo", ["src/app.py"], exclude_pr_number=99) == []

        # Reopened webhook immediately transitions state back to open at intake.
        reopen_payload = {
            "action": "reopened",
            "repository": {"full_name": "org/repo"},
            "pull_request": {
                "number": 42,
                "state": "open",
                "merged": False,
                "title": "WIP feature (reopened)",
                "body": "",
                "head": {"sha": "sha42-reopen"},
                "base": {"ref": "main"},
                "user": {"login": "alice", "type": "User"},
            },
        }
        raw_reopen = json.dumps(reopen_payload).encode("utf-8")
        reopen_headers = {
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": "deliv-reopen-42",
            "X-Hub-Signature-256": _sign("sec-closed", raw_reopen),
        }
        status_reopen, resp_reopen = handle_webhook_request(
            cfg, reopen_headers, raw_reopen, queue_store=store
        )
        assert status_reopen == 202
        assert resp_reopen["action"] == "trigger_review"
        row_reopen = store._conn.execute(
            "SELECT state, title FROM pr_index WHERE repo_full_name = ? AND pr_number = ?",
            ("org/repo", 42),
        ).fetchone()
        assert row_reopen is not None and tuple(row_reopen) == ("open", "WIP feature (reopened)")
        assert len(idx.find_overlapping_open_prs("org/repo", ["src/app.py"], exclude_pr_number=99)) == 1
    finally:
        store.close()


def _make_review_comment_payload(
    *,
    action: str = "created",
    repo: str = "org/repo",
    pr_number: int = 42,
    head_sha: str = "deadbeef1234",
    base_ref: str = "main",
    comment_id: int = 9001,
    body: str = "Why is this a bug?",
    in_reply_to_id: int | None = 8001,
    parent_body: str | None = None,
    parent_user_login: str = "anvil-review[bot]",
    parent_user_type: str = "Bot",
    sender_login: str = "alice",
    sender_type: str = "User",
    comment_user_login: str = "alice",
    comment_user_type: str = "User",
) -> dict[str, object]:
    comment: dict[str, object] = {
        "id": comment_id,
        "body": body,
        "path": "src/app.py",
        "line": 12,
        "commit_id": head_sha,
        "user": {"login": comment_user_login, "type": comment_user_type},
    }
    if in_reply_to_id is not None:
        comment["in_reply_to_id"] = in_reply_to_id
    payload: dict[str, object] = {
        "action": action,
        "installation": {"id": 999},
        "repository": {"full_name": repo},
        "pull_request": {
            "number": pr_number,
            "head": {"sha": head_sha, "ref": "feat"},
            "base": {"ref": base_ref, "sha": "0000base", "repo": {"full_name": repo}},
        },
        "comment": comment,
        "sender": {"login": sender_login, "type": sender_type},
    }
    if parent_body is not None:
        payload["parent_comment"] = {
            "id": in_reply_to_id or 8001,
            "body": parent_body,
            "user": {"login": parent_user_login, "type": parent_user_type},
        }
    return payload


def test_route_pull_request_review_comment_bot_guard_and_markers() -> None:
    # 1. Non-created actions are ignored.
    edited = _make_review_comment_payload(
        action="edited",
        body="<!-- anvil-review:finding=fp123 --> check",
    )
    assert route_github_event("pull_request_review_comment", edited).action == "ignore"

    # 2. Bot-loop guard rejects Bot type or [bot] suffix on EITHER sender or comment.user.
    bot_cases = [
        {"sender_type": "Bot", "sender_login": "human"},
        {"comment_user_type": "Bot", "comment_user_login": "human"},
        {"sender_login": "anvil-review[bot]"},
        {"comment_user_login": "Anvil-Review[BOT]"},
    ]
    for overrides in bot_cases:
        bot_payload = _make_review_comment_payload(
            body="<!-- anvil-review:finding=fp123 --> @anvil-review",
            **overrides,  # type: ignore[arg-type]
        )
        res = route_github_event("pull_request_review_comment", bot_payload)
        assert res.action == "ignore", f"Expected bot ignore for {overrides}"

    # 3. Top-level comments (in_reply_to_id=None) are ignored even with a pasted marker.
    with_body_marker_top = _make_review_comment_payload(
        body="<!-- anvil-review:finding=abc123def456 --> This is guarded.",
        in_reply_to_id=None,
    )
    res_body_top = route_github_event("pull_request_review_comment", with_body_marker_top)
    assert res_body_top.action == "ignore"

    # In-thread reply without parent marker or bot mention ignores self-pasted marker;
    # parent marker wins over any marker pasted in the reply body.
    with_self_marker_reply = _make_review_comment_payload(
        body="<!-- anvil-review:finding=hijack_fp --> check",
        in_reply_to_id=8001,
        parent_body=None,
    )
    assert extract_review_comment_metadata(with_self_marker_reply).finding_fingerprint is None
    assert route_github_event("pull_request_review_comment", with_self_marker_reply).action == "ignore"

    with_parent_marker = _make_review_comment_payload(
        body="<!-- anvil-review:finding=hijack_fp --> Not reachable because x > 0.",
        in_reply_to_id=8001,
        parent_body="<!-- anvil-review:finding=fp_parent_99 -->\n**[blocker]** `F1`",
    )
    meta_parent = extract_review_comment_metadata(with_parent_marker)
    assert meta_parent.finding_fingerprint == "fp_parent_99"
    res_parent = route_github_event("pull_request_review_comment", with_parent_marker)
    assert res_parent.action == "reply_finding"
    assert res_parent.reason == "pull_request_review_comment.created"

    # Human-authored or third-party bot parent carrying copied marker must not be trusted.
    human_parent_marker = _make_review_comment_payload(
        body="Not reachable.",
        in_reply_to_id=8001,
        parent_body="<!-- anvil-review:finding=fp_parent_99 --> copied marker",
        parent_user_login="mallory",
        parent_user_type="User",
    )
    assert extract_review_comment_metadata(human_parent_marker).finding_fingerprint is None
    assert route_github_event("pull_request_review_comment", human_parent_marker).action == "ignore"

    other_bot_parent_marker = _make_review_comment_payload(
        body="Not reachable.",
        in_reply_to_id=8001,
        parent_body="<!-- anvil-review:finding=fp_parent_99 --> copied marker",
        parent_user_login="other-bot[bot]",
        parent_user_type="Bot",
    )
    assert extract_review_comment_metadata(other_bot_parent_marker).finding_fingerprint is None
    assert route_github_event("pull_request_review_comment", other_bot_parent_marker).action == "ignore"

    # 4. in_reply_to_id + bot_mention (without marker in payload) triggers reply_finding.
    reply_mention = _make_review_comment_payload(
        body="@anvil-review please re-check line 12",
        in_reply_to_id=8001,
        parent_body=None,
    )
    assert route_github_event("pull_request_review_comment", reply_mention).action == "reply_finding"

    # 5. Missing both parent marker and (in_reply_to_id + bot_mention) -> ignore.
    no_marker_no_mention = _make_review_comment_payload(
        body="Looks good to me!",
        in_reply_to_id=8001,
    )
    assert route_github_event("pull_request_review_comment", no_marker_no_mention).action == "ignore"

    mention_no_reply = _make_review_comment_payload(
        body="@anvil-review top-level comment",
        in_reply_to_id=None,
    )
    assert route_github_event("pull_request_review_comment", mention_no_reply).action == "ignore"

    opt_out = _make_review_comment_payload(
        body="<!-- anvil-review:finding=fp1 --> #anvil-review:ignore"
    )
    assert route_github_event("pull_request_review_comment", opt_out).action == "ignore"
    assert extract_finding_fingerprint("<!-- anvil-review:finding=abc--def -->") is None


def test_handle_webhook_request_enqueues_reply_finding_concurrently(tmp_path: Path) -> None:
    store = QueueStore(tmp_path / "queue.sqlite3")
    try:
        cfg = GitHubAppConfig(
            app_id="1",
            webhook_secret="sec-rc",
            bind_host="127.0.0.1",
            bind_port=0,
            cases_dir=tmp_path / "cases",
            debounce_seconds=15.0,
        )
        # Seed an active PR review job first.
        pr_job, _ = store.enqueue_job(
            "org/repo", 42, "deadbeef1234", action_reason="pull_request.opened"
        )
        seen_on_enqueued: list[str] = []
        created_reply_ids: list[str] = []

        for idx, cid in enumerate((9001, 9002), start=1):
            payload = _make_review_comment_payload(
                comment_id=cid,
                body=f"@anvil-review check finding {idx}",
                in_reply_to_id=8000 + idx,
            )
            raw_body = json.dumps(payload).encode("utf-8")
            headers = {
                "X-GitHub-Event": "pull_request_review_comment",
                "X-GitHub-Delivery": f"deliv-rc-{cid}",
                "X-Hub-Signature-256": _sign("sec-rc", raw_body),
            }
            status_code, resp = handle_webhook_request(
                cfg,
                headers,
                raw_body,
                queue_store=store,
                on_job_enqueued=lambda j: seen_on_enqueued.append(j.job_id),
            )
            assert status_code == 202
            assert resp["action"] == "reply_finding"
            assert resp["superseded_job_ids"] == []
            assert resp["job_status"] == "queued"
            created_reply_ids.append(str(resp["job_id"]))

        # Same comment_id with a new delivery ID deduplicates cleanly to existing reply job.
        dup_payload = _make_review_comment_payload(
            comment_id=9001,
            body="@anvil-review check finding 1",
            in_reply_to_id=8001,
        )
        dup_raw = json.dumps(dup_payload).encode("utf-8")
        dup_status, dup_resp = handle_webhook_request(
            cfg,
            {
                "X-GitHub-Event": "pull_request_review_comment",
                "X-GitHub-Delivery": "deliv-rc-9001-retry",
                "X-Hub-Signature-256": _sign("sec-rc", dup_raw),
            },
            dup_raw,
            queue_store=store,
        )
        assert dup_status == 202
        assert dup_resp["job_id"] == created_reply_ids[0]

        # Fill remaining capacity up to 5 active reply jobs, then verify 6th is capped cleanly.
        for cid in (9003, 9004, 9005):
            extra_raw = json.dumps(
                _make_review_comment_payload(
                    comment_id=cid,
                    body="@anvil-review check extra",
                    in_reply_to_id=8000 + cid,
                )
            ).encode("utf-8")
            st, _ = handle_webhook_request(
                cfg,
                {
                    "X-GitHub-Event": "pull_request_review_comment",
                    "X-GitHub-Delivery": f"deliv-rc-{cid}",
                    "X-Hub-Signature-256": _sign("sec-rc", extra_raw),
                },
                extra_raw,
                queue_store=store,
            )
            assert st == 202

        capped_raw = json.dumps(
            _make_review_comment_payload(
                comment_id=9006,
                body="@anvil-review spam",
                in_reply_to_id=8999,
            )
        ).encode("utf-8")
        cap_status, cap_resp = handle_webhook_request(
            cfg,
            {
                "X-GitHub-Event": "pull_request_review_comment",
                "X-GitHub-Delivery": "deliv-rc-9006",
                "X-Hub-Signature-256": _sign("sec-rc", capped_raw),
            },
            capped_raw,
            queue_store=store,
        )
        assert cap_status == 200
        assert cap_resp["action"] == "ignore"
        assert "limit" in cap_resp["reason"].lower()

        # Throttled delivery_id was released; once a slot frees up, redelivery succeeds.
        while True:
            claimed = store.claim_next_ready_job()
            assert claimed is not None
            if claimed.job_id == created_reply_ids[0]:
                break
        assert store.complete_job(created_reply_ids[0], status="completed") is True
        retry_status, retry_resp = handle_webhook_request(
            cfg,
            {
                "X-GitHub-Event": "pull_request_review_comment",
                "X-GitHub-Delivery": "deliv-rc-9006",
                "X-Hub-Signature-256": _sign("sec-rc", capped_raw),
            },
            capped_raw,
            queue_store=store,
        )
        assert retry_status == 202
        assert retry_resp["duplicate"] is False
        assert retry_resp["action"] == "reply_finding"

        jobs = store.list_jobs(repo_full_name="org/repo", pr_number=42)
        assert len(jobs) == 7
        assert jobs[0].job_id == pr_job.job_id
        assert seen_on_enqueued == []

        # Non-default bot_mention propagates through extract_review_comment_metadata and routing.
        custom_payload = _make_review_comment_payload(
            comment_id=9010,
            body="Not reachable.",
            in_reply_to_id=8010,
            parent_body="<!-- anvil-review:finding=fp_custom --> finding",
            parent_user_login="custom-bot[bot]",
            parent_user_type="Bot",
        )
        assert (
            extract_review_comment_metadata(
                custom_payload, bot_mention="@custom-bot"
            ).finding_fingerprint
            == "fp_custom"
        )
        assert (
            route_github_event(
                "pull_request_review_comment",
                custom_payload,
                bot_mention="@custom-bot",
            ).action
            == "reply_finding"
        )
        assert (
            route_github_event(
                "pull_request_review_comment",
                custom_payload,
                bot_mention="@anvil-review",
            ).action
            == "ignore"
        )
    finally:
        store.close()


def test_issue_comment_test_plan_routing_and_coordinator_wiring(tmp_path: Path) -> None:
    from anvil_review.coordinator import CoordinatorConfig, ReviewCoordinator

    payload_plan = {
        "action": "created",
        "repository": {"full_name": "org/repo"},
        "issue": {"number": 55, "pull_request": {"url": "https://api.github.com/repos/org/repo/pulls/55"}},
        "comment": {"body": "Please run @anvil-review test-plan after merge checks."},
        "sender": {"login": "alice", "type": "User"},
    }
    decision_plan = route_github_event("issue_comment", payload_plan)
    assert decision_plan.action == "trigger_review"
    assert decision_plan.reason == "issue_comment.test_plan"

    # Regular mention stays issue_comment.mention (not test_plan).
    payload_regular = {
        **payload_plan,
        "comment": {"body": "Hey @anvil-review please re-review"},
    }
    decision_regular = route_github_event("issue_comment", payload_regular)
    assert decision_regular.action == "trigger_review"
    assert decision_regular.reason == "issue_comment.mention"

    # Substring like test-planner must NOT match test-plan trigger.
    payload_partial = {
        **payload_plan,
        "comment": {"body": "Hey @anvil-review test-planner"},
    }
    decision_partial = route_github_event("issue_comment", payload_partial)
    assert decision_partial.reason == "issue_comment.mention"

    # Webhook -> QueueStore -> ReviewCoordinator sets generate_verification_plan=True + escalation_stage_model.
    store = QueueStore(tmp_path / "coord.db")
    cfg = GitHubAppConfig(
        app_id="1",
        webhook_secret="sec-tp",
        bind_port=0,
        cases_dir=tmp_path / "cases",
    )
    raw_body = json.dumps(payload_plan).encode("utf-8")
    headers = {
        "X-GitHub-Event": "issue_comment",
        "X-GitHub-Delivery": "deliv-tp-55",
        "X-Hub-Signature-256": _sign("sec-tp", raw_body),
    }
    status_code, resp = handle_webhook_request(cfg, headers, raw_body, queue_store=store)
    assert status_code == 202
    assert resp["reason"] == "issue_comment.test_plan"

    jobs = store.list_jobs(repo_full_name="org/repo", pr_number=55)
    assert len(jobs) == 1
    assert jobs[0].action_reason == "issue_comment.test_plan"

    # Prepare a tiny bare git repo so ReviewCoordinator can run its mock runner.
    repo = tmp_path / "origin"
    repo.mkdir()
    import subprocess

    def _git(cwd: Path, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-m", "base")
    _git(repo, "checkout", "-b", "pr-55")
    (repo / "a.py").write_text("x = 2\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-m", "head")
    head_sha = _git(repo, "rev-parse", "HEAD")

    store.update_job_status(jobs[0].job_id, "failed") if False else None
    job_run, _ = store.enqueue_job(
        "org/repo",
        56,
        head_sha,
        base_ref="main",
        action_reason="issue_comment.test_plan",
        allow_rerun=True,
    )
    seen_kwargs: list[dict[str, Any]] = []

    def _fake_runner(**kwargs: Any) -> dict[str, Any]:
        seen_kwargs.append(kwargs)
        return {
            "ok": True,
            "case_id": "c-tp-56",
            "round_number": 1,
            "status": "completed",
            "summary": {"recommendation": "Approve", "blockers": 0},
        }

    coord_cfg = CoordinatorConfig(
        cases_dir=tmp_path / "cases",
        sandbox_backend="local",
        allow_unsandboxed_reviews=True,
        harness_name="mock",
        escalation_stage_model="opus-escalated",
        repos_dir=tmp_path,
    )
    coord = ReviewCoordinator(
        store,
        config=coord_cfg,
        review_runner=_fake_runner,
        repo_resolver=lambda _j: repo,
    )
    try:
        coord._execute_job(job_run)
        assert len(seen_kwargs) == 1
        assert seen_kwargs[0]["generate_verification_plan"] is True
        assert seen_kwargs[0]["escalation_stage_model"] == "opus-escalated"
    finally:
        store.close()
