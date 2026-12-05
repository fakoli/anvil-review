"""Tests for optional ``[github]`` extra, RS256 JWT generation, and REST client."""

from __future__ import annotations

import base64
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib
import importlib.abc
import json
import logging
import sys
import threading
import tomllib
from pathlib import Path
from typing import Any

import pytest

from anvil_review import github_client
from anvil_review.github_client import (
    GitHubAPIError,
    GitHubAppClient,
    GitHubAuthError,
    HTTPResponse,
    generate_app_jwt,
    load_private_key_pem,
)


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


class _BlockCryptographyFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> Any:
        if fullname == "cryptography" or fullname.startswith("cryptography."):
            raise ModuleNotFoundError("blocked cryptography for stdlib test")
        return None


def test_pyproject_keeps_core_dependencies_empty_and_declares_github_extra() -> None:
    pyproject_path = Path(__file__).resolve().parents[1] / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data["project"]
    assert project["dependencies"] == []
    assert project["optional-dependencies"]["github"] == ["cryptography>=42"]


def test_core_modules_import_cleanly_without_cryptography(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for mod_name in list(sys.modules):
        if mod_name == "cryptography" or mod_name.startswith("cryptography."):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)
    monkeypatch.setitem(sys.modules, "cryptography", None)
    monkeypatch.setattr(sys, "meta_path", [_BlockCryptographyFinder(), *sys.meta_path])

    core_modules = (
        "anvil_review.models",
        "anvil_review.git_context",
        "anvil_review.harnesses",
        "anvil_review.prompts",
        "anvil_review.case_store",
        "anvil_review.render",
        "anvil_review.pipeline",
        "anvil_review.github_app",
        "anvil_review.github_client",
        "anvil_review.cli",
    )
    for mod_name in core_modules:
        sys.modules.pop(mod_name, None)
        imported = importlib.import_module(mod_name)
        assert imported is not None


def test_missing_cryptography_raises_actionable_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for mod_name in list(sys.modules):
        if mod_name == "cryptography" or mod_name.startswith("cryptography."):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)
    monkeypatch.setitem(sys.modules, "cryptography", None)
    monkeypatch.setattr(sys, "meta_path", [_BlockCryptographyFinder(), *sys.meta_path])

    secret_pem = "-----BEGIN PRIVATE KEY-----\nSUPER_SECRET_PEM_MATERIAL\n-----END PRIVATE KEY-----"
    with pytest.raises(GitHubAuthError) as exc_info:
        generate_app_jwt("12345", secret_pem, now=1_700_000_000)

    msg = str(exc_info.value)
    assert "anvil-review[github]" in msg
    assert "SUPER_SECRET_PEM_MATERIAL" not in msg


def test_generate_app_jwt_claims_and_ttl_clamping_with_stub_signer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_inputs: list[bytes] = []

    def fake_sign(signing_input: bytes, pem: str) -> bytes:
        seen_inputs.append(signing_input)
        assert "FAKE_PEM" in pem
        return b"stub-signature"

    monkeypatch.setattr(github_client, "_sign_rs256", fake_sign)

    token = generate_app_jwt("98765", "FAKE_PEM", now=1_700_000_000, ttl_s=1200)
    parts = token.split(".")
    assert len(parts) == 3
    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    assert header == {"alg": "RS256", "typ": "JWT"}
    assert claims == {
        "iat": 1_700_000_000 - 60,
        "exp": 1_700_000_000 + 600,
        "iss": "98765",
    }
    assert _b64url_decode(parts[2]) == b"stub-signature"
    assert seen_inputs == [f"{parts[0]}.{parts[1]}".encode("ascii")]

    with pytest.raises(GitHubAuthError):
        generate_app_jwt("", "FAKE_PEM")
    with pytest.raises(GitHubAuthError):
        generate_app_jwt("98765", "   ")
    with pytest.raises(GitHubAuthError):
        generate_app_jwt("98765", "FAKE_PEM", ttl_s=0)


def test_generate_app_jwt_real_cryptography_rs256_roundtrip(tmp_path: Path) -> None:
    cryptography = pytest.importorskip("cryptography")
    assert cryptography is not None

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_text = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    pem_file = tmp_path / "app.pem"
    pem_file.write_text(pem_text, encoding="utf-8")
    loaded_pem = load_private_key_pem(pem_file)

    jwt_token = generate_app_jwt("4242", loaded_pem, now=1_700_000_500, ttl_s=300)
    header_b64, claims_b64, sig_b64 = jwt_token.split(".")
    signing_input = f"{header_b64}.{claims_b64}".encode("ascii")
    signature = _b64url_decode(sig_b64)

    public_key = private_key.public_key()
    public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())

    claims = json.loads(_b64url_decode(claims_b64).decode("utf-8"))
    assert claims == {"iat": 1_700_000_440, "exp": 1_700_000_800, "iss": "4242"}

    bad_pem = "-----BEGIN PRIVATE KEY-----\nCORRUPT_KEY_BYTES\n-----END PRIVATE KEY-----"
    with pytest.raises(GitHubAuthError) as exc_info:
        generate_app_jwt("4242", bad_pem)
    assert "CORRUPT_KEY_BYTES" not in str(exc_info.value)


def test_installation_token_caching_and_proactive_expiry_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")

    now = [1_700_000_000.0]
    token_mint_calls: list[str] = []

    def transport(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        if url.endswith("/app/installations/77/access_tokens"):
            token_mint_calls.append(headers["Authorization"])
            idx = len(token_mint_calls)
            exp_ts = now[0] + 600.0
            payload = {"token": f"ghs_tok_{idx}", "expires_at": exp_ts}
            return HTTPResponse(201, {}, json.dumps(payload).encode("utf-8"))
        raise AssertionError(f"Unexpected call {method} {url}")

    client = GitHubAppClient(
        "101",
        "PEM",
        transport=transport,
        time_fn=lambda: now[0],
    )

    t1 = client.get_installation_token(77)
    assert t1 == "ghs_tok_1"
    assert len(token_mint_calls) == 1

    now[0] += 500.0  # 100s left (> 60s margin) -> cached
    assert client.get_installation_token(77) == "ghs_tok_1"
    assert len(token_mint_calls) == 1

    now[0] += 40.0  # 60s left (== 60s margin) -> proactive refresh
    t2 = client.get_installation_token(77)
    assert t2 == "ghs_tok_2"
    assert len(token_mint_calls) == 2

    # ISO-8601 string parsing path
    assert github_client._parse_expires_at("2026-12-05T12:00:00Z", fallback_now=0.0) > 0


def test_automatic_401_single_retry_and_invalidation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")

    mint_count = [0]
    seen_auth_headers: list[str] = []
    always_401 = [False]

    def transport(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        if url.endswith("/app/installations/9/access_tokens"):
            mint_count[0] += 1
            return HTTPResponse(
                201,
                {},
                json.dumps({"token": f"ghs_refresh_{mint_count[0]}"}).encode("utf-8"),
            )
        seen_auth_headers.append(headers["Authorization"])
        if always_401[0] or headers["Authorization"] == "Bearer ghs_refresh_1":
            return HTTPResponse(401, {}, b'{"message":"Bad credentials"}')
        return HTTPResponse(200, {}, b'{"ok":true}')

    client = GitHubAppClient("101", "PEM", transport=transport, time_fn=lambda: 1000.0)
    res = client.request("GET", "/repos/org/repo/issues/1/comments", installation_id=9)
    assert res == {"ok": True}
    assert mint_count[0] == 2
    assert seen_auth_headers == ["Bearer ghs_refresh_1", "Bearer ghs_refresh_2"]

    # Second scenario: persistent 401 should stop after single refresh retry
    always_401[0] = True
    seen_auth_headers.clear()
    with pytest.raises(GitHubAPIError) as exc_info:
        client.request("GET", "/repos/org/repo/issues/1/comments", installation_id=9)
    assert exc_info.value.status_code == 401
    assert len(seen_auth_headers) == 2
    assert 9 not in client._tokens


def test_transient_429_and_5xx_retry_backoff_and_secret_redaction(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")

    sleeps: list[float] = []
    attempts = [0]
    secret_pem = "-----BEGIN PRIVATE KEY-----\nTOP_SECRET_PEM_BODY\n-----END PRIVATE KEY-----"

    def transport(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        if url.endswith("/app/installations/5/access_tokens"):
            return HTTPResponse(201, {}, b'{"token":"ghs_live_secret_token"}')
        attempts[0] += 1
        if attempts[0] == 1:
            return HTTPResponse(429, {"Retry-After": "120"}, b'{"message":"rate limited"}')
        if attempts[0] == 2:
            return HTTPResponse(503, {}, b'{"message":"upstream unavailable"}')
        return HTTPResponse(200, {}, b'{"id":99}')

    client = GitHubAppClient(
        "101",
        secret_pem,
        transport=transport,
        time_fn=lambda: 1000.0,
        sleep_fn=sleeps.append,
        max_retries=3,
        backoff_base_s=0.5,
        max_retry_after_s=4.0,
    )
    with caplog.at_level(logging.DEBUG, logger="anvil_review.github_client"):
        data = client.request("POST", "/repos/org/repo/check-runs", installation_id=5, json_body={"a": 1})
    assert data == {"id": 99}
    assert sleeps == [4.0, 1.0]

    # Exhausted retries + verify zero token/PEM leakage in error or logs or repr
    def failing_transport(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        if url.endswith("/app/installations/5/access_tokens"):
            return HTTPResponse(201, {}, b'{"token":"ghs_live_secret_token"}')
        leak_body = json.dumps(
            {
                "message": (
                    f"failed with {headers['Authorization']} and ghs_live_secret_token "
                    f"and {secret_pem}"
                )
            }
        ).encode("utf-8")
        return HTTPResponse(502, {}, leak_body)

    sleeps.clear()
    failing_client = GitHubAppClient(
        "101",
        secret_pem,
        transport=failing_transport,
        time_fn=lambda: 1000.0,
        sleep_fn=sleeps.append,
        max_retries=2,
        backoff_base_s=0.25,
    )
    with caplog.at_level(logging.DEBUG, logger="anvil_review.github_client"):
        with pytest.raises(GitHubAPIError) as exc_info:
            failing_client.request("GET", "/repos/org/repo/issues/1/comments", installation_id=5)

    assert exc_info.value.status_code == 502
    assert len(sleeps) == 2
    combined = f"{exc_info.value} | {repr(failing_client)} | {caplog.text}"
    assert "ghs_live_secret_token" not in combined
    assert "TOP_SECRET_PEM_BODY" not in combined
    assert "Bearer ghs_" not in combined


def test_rest_endpoint_methods_build_expected_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")

    recorded: list[tuple[str, str, dict[str, Any] | None]] = []

    def transport(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        if url.endswith("/app/installations/12/access_tokens"):
            return HTTPResponse(201, {}, b'{"token":"ghs_methods"}')
        assert headers["Accept"] == "application/vnd.github+json"
        assert headers["X-GitHub-Api-Version"] == "2022-11-28"
        assert headers["Authorization"] == "Bearer ghs_methods"
        parsed = json.loads(body.decode("utf-8")) if body else None
        recorded.append((method, url, parsed))
        if method == "GET":
            return HTTPResponse(200, {}, b'[{"id":1,"body":"hi"}]')
        return HTTPResponse(200, {}, b'{"id":777}')

    client = GitHubAppClient(
        "55",
        "PEM",
        api_base_url="https://api.github.example/",
        transport=transport,
        time_fn=lambda: 1000.0,
    )

    client.create_check_run(
        12,
        "org/repo",
        name="Anvil Review",
        head_sha="abc123",
        status="in_progress",
        details_url="https://cases.example.test/cases/1",
    )
    client.update_check_run(
        12,
        "org/repo",
        777,
        status="completed",
        conclusion="success",
        output={"title": "Clean", "summary": "0 blockers"},
    )
    client.create_issue_comment(12, "org/repo", 42, body="Summary")
    client.update_issue_comment(12, "org/repo", 9001, body="Updated summary")
    comments = client.list_issue_comments(12, "org/repo", 42, per_page=50, page=2)
    assert comments == [{"id": 1, "body": "hi"}]
    client.create_pull_request_review(
        12,
        "org/repo",
        42,
        commit_id="abc123",
        body="Review body",
        event="COMMENT",
        comments=[{"path": "src/a.py", "line": 10, "body": "Fix me"}],
    )

    assert recorded == [
        (
            "POST",
            "https://api.github.example/repos/org/repo/check-runs",
            {
                "name": "Anvil Review",
                "head_sha": "abc123",
                "status": "in_progress",
                "details_url": "https://cases.example.test/cases/1",
            },
        ),
        (
            "PATCH",
            "https://api.github.example/repos/org/repo/check-runs/777",
            {
                "status": "completed",
                "conclusion": "success",
                "output": {"title": "Clean", "summary": "0 blockers"},
            },
        ),
        (
            "POST",
            "https://api.github.example/repos/org/repo/issues/42/comments",
            {"body": "Summary"},
        ),
        (
            "PATCH",
            "https://api.github.example/repos/org/repo/issues/comments/9001",
            {"body": "Updated summary"},
        ),
        (
            "GET",
            "https://api.github.example/repos/org/repo/issues/42/comments?per_page=50&page=2",
            None,
        ),
        (
            "POST",
            "https://api.github.example/repos/org/repo/pulls/42/reviews",
            {
                "event": "COMMENT",
                "commit_id": "abc123",
                "body": "Review body",
                "comments": [{"path": "src/a.py", "line": 10, "body": "Fix me"}],
            },
        ),
    ]


def test_default_urllib_transport_against_loopback_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/app/installations/3/access_tokens":
                payload = b'{"token":"ghs_loopback"}'
                self.send_response(HTTPStatus.CREATED)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_error(HTTPStatus.NOT_FOUND)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/repos/org/repo/issues/5/comments?per_page=100&page=1":
                payload = b"[]"
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            err = b'{"message":"Not Found"}'
            self.send_response(HTTPStatus.NOT_FOUND)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(err)))
            self.end_headers()
            self.wfile.write(err)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        client = GitHubAppClient(
            "7",
            "PEM",
            api_base_url=f"http://127.0.0.1:{port}",
            max_retries=0,
        )
        assert client.list_issue_comments(3, "org/repo", 5) == []
        with pytest.raises(GitHubAPIError) as exc_info:
            client.request("GET", "/repos/org/repo/missing", installation_id=3)
        assert exc_info.value.status_code == 404
        assert exc_info.value.message == "Not Found"
    finally:
        srv.shutdown()
        srv.server_close()
