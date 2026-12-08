"""Tests for optional ``[github]`` extra, RS256 JWT generation, and REST client."""

from __future__ import annotations

import base64
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.abc
import json
import logging
import os
from pathlib import Path
import subprocess
import sys
import threading
import tomllib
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


def test_core_modules_import_cleanly_without_cryptography() -> None:
    src_root = str(Path(__file__).resolve().parents[1] / "src")
    script = """
import importlib
import importlib.abc
import sys

class BlockCrypto(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "cryptography" or fullname.startswith("cryptography."):
            raise ModuleNotFoundError("blocked")
        return None

sys.modules["cryptography"] = None
sys.meta_path.insert(0, BlockCrypto())

for mod in (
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
):
    importlib.import_module(mod)
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = src_root
    proc = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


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
        "exp": 1_700_000_000 + 540,
        "iss": "98765",
    }
    assert claims["exp"] - claims["iat"] <= 600
    assert _b64url_decode(parts[2]) == b"stub-signature"
    assert seen_inputs == [f"{parts[0]}.{parts[1]}".encode("ascii")]

    short_token = generate_app_jwt("98765", "FAKE_PEM", now=1_700_000_000, ttl_s=120)
    short_claims = json.loads(_b64url_decode(short_token.split(".")[1]).decode("utf-8"))
    assert short_claims["exp"] == 1_700_000_000 + 120
    assert short_claims["exp"] - short_claims["iat"] == 180

    with pytest.raises(GitHubAuthError):
        generate_app_jwt("", "FAKE_PEM")
    with pytest.raises(GitHubAuthError):
        generate_app_jwt("98765", "   ")
    with pytest.raises(GitHubAuthError):
        generate_app_jwt("98765", "FAKE_PEM", ttl_s=0)
    with pytest.raises(GitHubAuthError):
        generate_app_jwt("98765", "FAKE_PEM", ttl_s=True)  # type: ignore[arg-type]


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
    assert claims["exp"] - claims["iat"] <= 600

    bad_pem = "-----BEGIN PRIVATE KEY-----\nCORRUPT_KEY_BYTES\n-----END PRIVATE KEY-----"
    with pytest.raises(GitHubAuthError) as exc_info:
        generate_app_jwt("4242", bad_pem)
    assert "CORRUPT_KEY_BYTES" not in str(exc_info.value)


def test_load_private_key_pem_handles_non_utf8(tmp_path: Path) -> None:
    bad_file = tmp_path / "binary.pem"
    bad_file.write_bytes(b"\xff\xfe\x00\x80")
    with pytest.raises(GitHubAuthError):
        load_private_key_pem(bad_file)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "ftp://api.github.com",
        "http://api.github.com",
        "http://localhost:8080",
        "https://user:pass@api.github.com",
        "https://api.github.com?foo=bar",
        "https://api.github.com#frag",
        "https://api.github.com\n",
        "https:///missing-host",
    ],
)
def test_api_base_url_validation_rejects_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        GitHubAppClient("1", "PEM", api_base_url=bad_url)


def test_api_base_url_permits_https_and_explicit_loopback_http() -> None:
    assert GitHubAppClient("1", "PEM", api_base_url="https://api.github.com/").api_base_url == "https://api.github.com"
    assert GitHubAppClient("1", "PEM", api_base_url="http://127.0.0.1:8080/").api_base_url == "http://127.0.0.1:8080"
    assert GitHubAppClient("1", "PEM", api_base_url="http://[::1]:8080").api_base_url == "http://[::1]:8080"


def test_repo_path_and_integer_validation_rejects_injection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")
    client = GitHubAppClient("1", "PEM", transport=lambda *_a: HTTPResponse(200, {}, b"{}"))

    for bad_repo in (".", "..", "../evil", "org/..", "org/repo?x=1", "org/repo#f", "org/repo%20", "org/repo/extra", "org/repo\n"):
        with pytest.raises(ValueError):
            client.list_issue_comments(1, bad_repo, 1)

    for bad_path in ("//evil.example/a", "/repos/org/../secret", "/repos/org/%2e%2e/secret", "/a\r\nb", "/a#frag", ""):
        with pytest.raises(ValueError):
            client.request("GET", bad_path, installation_id=1)

    with pytest.raises(ValueError):
        client.request("GET\r\nX: 1", "/repos/org/repo", installation_id=1)

    for bad_id in (0, -1, True, False):
        with pytest.raises(ValueError):
            client.get_installation_token(bad_id)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            client.list_issue_comments(1, "org/repo", bad_id)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            client.update_check_run(1, "org/repo", bad_id, status="completed")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            client.update_issue_comment(1, "org/repo", bad_id, body="x")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            client.create_pull_request_review(1, "org/repo", bad_id, body="x")  # type: ignore[arg-type]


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

    assert github_client._parse_expires_at("2026-12-05T12:00:00Z", fallback_now=0.0) > 0
    assert github_client._parse_expires_at(True, fallback_now=42.0) == 3642.0


def test_concurrent_token_refresh_and_compare_and_evict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")

    mint_calls = [0]
    mint_lock = threading.Lock()

    def transport(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        if url.endswith("/app/installations/88/access_tokens"):
            with mint_lock:
                mint_calls[0] += 1
                idx = mint_calls[0]
            return HTTPResponse(
                201,
                {},
                json.dumps({"token": f"ghs_conc_{idx}", "expires_at": 2_000_000_000.0}).encode("utf-8"),
            )
        raise AssertionError(f"Unexpected {method} {url}")

    client = GitHubAppClient("101", "PEM", transport=transport, time_fn=lambda: 1000.0)
    barrier = threading.Barrier(6)
    results: list[str] = []
    res_lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        tok = client.get_installation_token(88)
        with res_lock:
            results.append(tok)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert mint_calls[0] == 1
    assert results == ["ghs_conc_1"] * 6

    # Compare-and-evict: stale 401 from Thread B must not evict fresh token from Thread A
    thread_a_entered_get = threading.Event()
    allow_thread_b_401 = threading.Event()
    api_calls: list[str] = []

    def race_transport(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        if url.endswith("/app/installations/88/access_tokens"):
            with mint_lock:
                mint_calls[0] += 1
                idx = mint_calls[0]
            return HTTPResponse(
                201,
                {},
                json.dumps({"token": f"ghs_conc_{idx}", "expires_at": 2_000_000_000.0}).encode("utf-8"),
            )
        auth = headers["Authorization"]
        api_calls.append(auth)
        if auth == "Bearer ghs_conc_1":
            if len(api_calls) == 1:
                thread_a_entered_get.set()
                return HTTPResponse(401, {}, b'{"message":"expired"}')
            allow_thread_b_401.wait(timeout=2.0)
            return HTTPResponse(401, {}, b'{"message":"expired"}')
        return HTTPResponse(200, {}, b'{"ok":true}')

    client._transport = race_transport
    out: list[Any] = []

    def run_a() -> None:
        out.append(client.request("GET", "/repos/org/repo/issues/1/comments", installation_id=88))

    def run_b() -> None:
        thread_a_entered_get.wait(timeout=2.0)
        out.append(client.request("GET", "/repos/org/repo/issues/1/comments", installation_id=88))

    ta = threading.Thread(target=run_a)
    tb = threading.Thread(target=run_b)
    ta.start()
    tb.start()
    # Let Thread A finish refreshing to ghs_conc_2 before Thread B observes 401
    ta.join(timeout=2.0)
    allow_thread_b_401.set()
    tb.join(timeout=2.0)

    assert out == [{"ok": True}, {"ok": True}]
    assert mint_calls[0] == 2


def test_automatic_401_single_retry_and_401_then_429_no_redundant_mint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")

    mint_count = [0]
    seen_auth_headers: list[str] = []
    sleeps: list[float] = []
    mode = ["401_then_429"]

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
        if mode[0] == "401_then_429":
            if len(seen_auth_headers) == 1:
                return HTTPResponse(401, {}, b'{"message":"Bad credentials"}')
            if len(seen_auth_headers) == 2:
                return HTTPResponse(429, {"Retry-After": "1"}, b'{"message":"slow down"}')
            return HTTPResponse(200, {}, b'{"ok":true}')
        return HTTPResponse(401, {}, b'{"message":"Bad credentials"}')

    client = GitHubAppClient(
        "101",
        "PEM",
        transport=transport,
        time_fn=lambda: 1000.0,
        sleep_fn=sleeps.append,
    )
    res = client.request("GET", "/repos/org/repo/issues/1/comments", installation_id=9)
    assert res == {"ok": True}
    assert mint_count[0] == 2
    assert seen_auth_headers == ["Bearer ghs_refresh_1", "Bearer ghs_refresh_2", "Bearer ghs_refresh_2"]
    assert sleeps == [1.0]

    mode[0] = "always_401"
    seen_auth_headers.clear()
    with pytest.raises(GitHubAPIError) as exc_info:
        client.request("GET", "/repos/org/repo/issues/1/comments", installation_id=9)
    assert exc_info.value.status_code == 401
    assert len(seen_auth_headers) == 2
    assert 9 not in client._tokens


def test_non_idempotent_post_retries_429_only_and_fails_closed_on_5xx(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")

    sleeps: list[float] = []
    calls = [0]

    def transport_502(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        if url.endswith("/app/installations/5/access_tokens"):
            return HTTPResponse(201, {}, b'{"token":"ghs_post_tok"}')
        calls[0] += 1
        return HTTPResponse(502, {}, b'{"message":"bad gateway"}')

    client = GitHubAppClient(
        "101",
        "PEM",
        transport=transport_502,
        time_fn=lambda: 1000.0,
        sleep_fn=sleeps.append,
        max_retries=3,
    )
    with pytest.raises(GitHubAPIError) as exc_info:
        client.create_issue_comment(5, "org/repo", 1, body="hello")
    assert exc_info.value.status_code == 502
    assert calls[0] == 1
    assert sleeps == []

    # Idempotent PATCH retries 502
    calls[0] = 0
    with pytest.raises(GitHubAPIError):
        client.update_issue_comment(5, "org/repo", 10, body="edit")
    assert calls[0] == 4
    assert len(sleeps) == 3

    # Non-idempotent POST retries 429
    calls[0] = 0
    sleeps.clear()

    def transport_429(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        if url.endswith("/app/installations/5/access_tokens"):
            return HTTPResponse(201, {}, b'{"token":"ghs_post_tok"}')
        calls[0] += 1
        if calls[0] == 1:
            return HTTPResponse(429, {"Retry-After": "1"}, b'{"message":"rate limit"}')
        return HTTPResponse(201, {}, b'{"id":42}')

    client._transport = transport_429
    assert client.create_check_run(5, "org/repo", name="AR", head_sha="abc") == {"id": 42}
    assert calls[0] == 2
    assert sleeps == [1.0]


def test_secret_redaction_and_invalid_json_drops_cause(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")

    secret_pem = "-----BEGIN PRIVATE KEY-----\nTOP_SECRET_PEM_BODY\n-----END PRIVATE KEY-----"
    raw_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIxIn0.c2lnbmF0dXJl"

    def failing_transport(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        if url.endswith("/app/installations/5/access_tokens"):
            return HTTPResponse(201, {}, b'{"token":"ghs_live_secret_token"}')
        leak_body = json.dumps(
            {
                "message": (
                    f"failed with {headers['Authorization']} and ghs_live_secret_token "
                    f"and {raw_jwt} and {secret_pem}"
                )
            }
        ).encode("utf-8")
        return HTTPResponse(502, {}, leak_body)

    client = GitHubAppClient(
        "101",
        secret_pem,
        transport=failing_transport,
        time_fn=lambda: 1000.0,
        max_retries=0,
    )
    with caplog.at_level(logging.DEBUG, logger="anvil_review.github_client"):
        with pytest.raises(GitHubAPIError) as exc_info:
            client.request("GET", "/repos/org/repo/issues/1/comments", installation_id=5)

    combined = f"{exc_info.value} | {repr(client)} | {caplog.text}"
    assert "ghs_live_secret_token" not in combined
    assert "TOP_SECRET_PEM_BODY" not in combined
    assert raw_jwt not in combined

    # Invalid JSON 2xx response must not leak raw body via __cause__
    client._transport = lambda m, u, h, b: (
        HTTPResponse(201, {}, b'{"token":"ghs_ok"}')
        if u.endswith("/access_tokens")
        else HTTPResponse(200, {}, b"not-json-ghs_secret")
    )
    with pytest.raises(GitHubAPIError) as json_exc:
        client.request("GET", "/repos/org/repo/issues/1/comments", installation_id=5)
    assert json_exc.value.__cause__ is None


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


def test_default_urllib_transport_loopback_and_redirect_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")

    redirect_target_hits: list[str] = []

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
            if self.path == "/redirect":
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", "/leak-target")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/leak-target":
                redirect_target_hits.append(self.headers.get("Authorization", ""))
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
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

        with pytest.raises(GitHubAPIError) as redir_exc:
            client.request("GET", "/redirect", installation_id=3)
        assert redir_exc.value.status_code == 302
        assert redirect_target_hits == []

        with pytest.raises(GitHubAPIError) as exc_info:
            client.request("GET", "/repos/org/repo/missing", installation_id=3)
        assert exc_info.value.status_code == 404
        assert exc_info.value.message == "Not Found"
    finally:
        srv.shutdown()
        srv.server_close()


def test_list_check_runs_single_page_pagination_validation_and_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(github_client, "_sign_rs256", lambda _in, _pem: b"sig")

    seen_urls: list[str] = []
    seen_auth_headers: list[str | None] = []
    mode = {"case": "single"}

    def fake_transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HTTPResponse:
        del body
        seen_urls.append(f"{method} {url}")
        if method == "GET":
            seen_auth_headers.append(headers.get("Authorization"))
        if method == "POST" and url.endswith("/access_tokens"):
            return HTTPResponse(
                201,
                {},
                json.dumps(
                    {
                        "token": "ghs_check_runs_token",
                        "expires_at": "2099-01-01T00:00:00Z",
                    }
                ).encode("utf-8"),
            )
        if mode["case"] == "single":
            return HTTPResponse(
                200,
                {},
                json.dumps(
                    {
                        "total_count": 1,
                        "check_runs": [
                            {
                                "id": 501,
                                "name": "Anvil Review",
                                "status": "in_progress",
                                "external_id": "job-501",
                                "app": {"id": 12345},
                            }
                        ],
                    }
                ).encode("utf-8"),
            )
        if mode["case"] == "paged":
            if url.endswith("&page=1"):
                runs = [
                    {"id": 1, "external_id": "j1", "status": "in_progress", "app": {"id": 12345}},
                    {"id": 2, "external_id": "j2", "status": "completed", "app": {"id": 12345}},
                ]
            elif url.endswith("&page=2"):
                runs = [
                    {"id": 3, "external_id": "j3", "status": "queued", "app": {"id": 12345}},
                    {"id": 4, "external_id": None, "status": "in_progress", "app": {"id": 12345}},
                ]
            else:
                runs = [
                    {"id": 5, "external_id": "j5", "status": "in_progress", "app": {"id": 99999}},
                ]
            return HTTPResponse(200, {}, json.dumps({"total_count": 5, "check_runs": runs}).encode("utf-8"))
        if mode["case"] == "exact_multiple":
            runs = (
                [
                    {"id": 10, "external_id": "j10", "status": "in_progress", "app": {"id": 12345}},
                    {"id": 11, "external_id": "j11", "status": "in_progress", "app": {"id": 12345}},
                ]
                if url.endswith("&page=1")
                else []
            )
            return HTTPResponse(200, {}, json.dumps({"total_count": 2, "check_runs": runs}).encode("utf-8"))
        if mode["case"] == "error":
            return HTTPResponse(
                403,
                {},
                json.dumps(
                    {"message": "Forbidden Bearer ghp_secret_leak_check_runs eyJabc.def.ghi"}
                ).encode("utf-8"),
            )
        if mode["case"] == "malformed_missing":
            return HTTPResponse(200, {}, json.dumps({"bad": "shape"}).encode("utf-8"))
        if mode["case"] == "malformed_non_list":
            return HTTPResponse(200, {}, json.dumps({"check_runs": "bad"}).encode("utf-8"))
        if mode["case"] == "malformed_entry":
            return HTTPResponse(200, {}, json.dumps({"check_runs": ["bad-entry"]}).encode("utf-8"))
        return HTTPResponse(200, {}, json.dumps(["not-an-object"]).encode("utf-8"))

    client = GitHubAppClient(
        "12345",
        "PEM",
        api_base_url="https://api.github.example",
        transport=fake_transport,
        max_retries=0,
    )
    assert client.numeric_app_id == 12345
    assert (
        GitHubAppClient("0", "PEM", transport=fake_transport).numeric_app_id is None
    )
    assert (
        GitHubAppClient("not-an-int", "PEM", transport=fake_transport).numeric_app_id
        is None
    )
    assert (
        GitHubAppClient("²", "PEM", transport=fake_transport).numeric_app_id is None
    )

    # 1. Single page with URL-encoded check_name and app_id + auth header
    single = client.list_check_runs(
        42,
        "org/repo",
        "abc123def",
        check_name="Anvil Review",
        app_id=12345,
    )
    assert single == [
        {
            "id": 501,
            "name": "Anvil Review",
            "status": "in_progress",
            "external_id": "job-501",
            "app": {"id": 12345},
        }
    ]
    assert (
        "GET https://api.github.example/repos/org/repo/commits/abc123def/check-runs"
        "?check_name=Anvil%20Review&app_id=12345&filter=all&per_page=100&page=1"
        in seen_urls
    )
    assert seen_auth_headers == ["Bearer ghs_check_runs_token"]

    # Special characters in check_name are safely percent-encoded & filter_mode="latest" works
    seen_urls.clear()
    client.list_check_runs(
        42,
        "org/repo",
        "abc123def",
        check_name="Review #1?a=1&b=2/x%",
        filter_mode="latest",
    )
    assert (
        "GET https://api.github.example/repos/org/repo/commits/abc123def/check-runs"
        "?check_name=Review%20%231%3Fa%3D1%26b%3D2%2Fx%25&filter=latest&per_page=100&page=1"
        in seen_urls
    )

    # 2. Multi-page pagination, exact-multiple empty-page stop, & max_pages cap
    seen_urls.clear()
    mode["case"] = "paged"
    all_pages = client.list_check_runs(42, "org/repo", "deadbeef", per_page=2, max_pages=10)
    assert [r["id"] for r in all_pages] == [1, 2, 3, 4, 5]
    assert len(seen_urls) == 3

    seen_urls.clear()
    capped = client.list_check_runs(42, "org/repo", "deadbeef", per_page=2, max_pages=2)
    assert [r["id"] for r in capped] == [1, 2, 3, 4]
    assert len(seen_urls) == 2

    seen_urls.clear()
    mode["case"] = "exact_multiple"
    exact = client.list_check_runs(42, "org/repo", "deadbeef", per_page=2, max_pages=10)
    assert [r["id"] for r in exact] == [10, 11]
    assert len(seen_urls) == 2

    # 3. Validation errors
    with pytest.raises(ValueError, match="repo_full_name|owner/repo|repository path segment"):
        client.list_check_runs(42, "../bad", "abc123")
    with pytest.raises(ValueError, match="head_sha"):
        client.list_check_runs(42, "org/repo", "../evil")
    with pytest.raises(ValueError, match="head_sha"):
        client.list_check_runs(42, "org/repo", "abc 123")
    with pytest.raises(ValueError, match="filter_mode"):
        client.list_check_runs(42, "org/repo", "abc123", filter_mode="bogus")
    with pytest.raises(ValueError, match="check_name"):
        client.list_check_runs(42, "org/repo", "abc123", check_name="   ")
    with pytest.raises(ValueError, match="check_name"):
        client.list_check_runs(42, "org/repo", "abc123", check_name="bad\nname")
    with pytest.raises(ValueError, match="app_id"):
        client.list_check_runs(42, "org/repo", "abc123", app_id=0)
    with pytest.raises(ValueError, match="per_page"):
        client.list_check_runs(42, "org/repo", "abc123", per_page=0)
    with pytest.raises(ValueError, match="per_page"):
        client.list_check_runs(42, "org/repo", "abc123", per_page=101)
    with pytest.raises(ValueError, match="max_pages"):
        client.list_check_runs(42, "org/repo", "abc123", max_pages=False)  # type: ignore[arg-type]

    # 4. Redacted API error responses
    mode["case"] = "error"
    with pytest.raises(GitHubAPIError) as api_err:
        client.list_check_runs(42, "org/repo", "abc123")
    assert api_err.value.status_code == 403
    assert "ghp_secret_leak_check_runs" not in api_err.value.message
    assert "eyJabc.def.ghi" not in api_err.value.message
    assert "[REDACTED" in api_err.value.message

    # 5. Malformed response shapes fail closed with GitHubAPIError(502)
    for bad_mode in ("malformed_missing", "malformed_non_list", "malformed_entry", "malformed_root"):
        mode["case"] = bad_mode
        with pytest.raises(GitHubAPIError) as bad_err:
            client.list_check_runs(42, "org/repo", "abc123")
        assert bad_err.value.status_code == 502


def test_review_comment_client_methods_and_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def transport(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> HTTPResponse:
        del headers
        payload = json.loads(body.decode("utf-8")) if body else None
        calls.append((method, url, payload))
        if method == "POST" and url.endswith("/access_tokens"):
            return HTTPResponse(
                201,
                {},
                json.dumps(
                    {
                        "token": "ghs_tok_review_comment",
                        "expires_at": "2099-01-01T00:00:00Z",
                    }
                ).encode("utf-8"),
            )
        if method == "GET" and url.endswith("/repos/org/repo/pulls/comments/555"):
            return HTTPResponse(
                200,
                {},
                json.dumps({"id": 555, "body": "<!-- anvil-review:finding=fp1 -->"}).encode("utf-8"),
            )
        if method == "POST" and url.endswith("/repos/org/repo/pulls/12/comments/555/replies"):
            return HTTPResponse(
                201,
                {},
                json.dumps({"id": 556, "body": (payload or {}).get("body", "")}).encode("utf-8"),
            )
        return HTTPResponse(404, {}, json.dumps({"message": "Not Found"}).encode("utf-8"))

    monkeypatch.setattr(
        "anvil_review.github_client.generate_app_jwt",
        lambda app_id, pem, now=None, ttl_s=540: "eyJtest.eyJclaims.sig",
    )
    client = GitHubAppClient(
        app_id="42",
        private_key_pem="FAKE-PEM-NOT-REAL",
        transport=transport,
        max_retries=0,
    )

    fetched = client.get_pull_request_review_comment(42, "org/repo", 555)
    assert fetched["id"] == 555
    reply = client.create_pull_request_review_comment_reply(
        42, "org/repo", 12, 555, body="Maintained after check."
    )
    assert reply["id"] == 556
    assert calls[-1] == (
        "POST",
        "https://api.github.com/repos/org/repo/pulls/12/comments/555/replies",
        {"body": "Maintained after check."},
    )

    with pytest.raises(ValueError, match="repo_full_name|owner/repo|repository path segment"):
        client.get_pull_request_review_comment(42, "../bad", 555)
    with pytest.raises(ValueError, match="comment_id"):
        client.get_pull_request_review_comment(42, "org/repo", 0)
    with pytest.raises(ValueError, match="pull_number"):
        client.create_pull_request_review_comment_reply(42, "org/repo", -1, 555, body="hi")
    with pytest.raises(ValueError, match="comment_id"):
        client.create_pull_request_review_comment_reply(42, "org/repo", 12, 0, body="hi")
    with pytest.raises(ValueError, match="body"):
        client.create_pull_request_review_comment_reply(42, "org/repo", 12, 555, body="   ")
