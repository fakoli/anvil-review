"""Stdlib GitHub App REST client with optional ``cryptography`` RS256 JWT auth."""

from __future__ import annotations

import base64
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import http.client
import json
import logging
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request


_LOGGER = logging.getLogger(__name__)

_API_VERSION = "2022-11-28"
_USER_AGENT = "anvil-review/0.2.4b1"
_TOKEN_REFRESH_MARGIN_S = 60.0
_MAX_JWT_TTL_S = 600
_JWT_CLOCK_SKEW_S = 60
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH"})
_RETRYABLE_5XX_CODES = frozenset({500, 502, 503, 504})
_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})

_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_METHOD_RE = re.compile(r"^[A-Z]+$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

_BEARER_RE = re.compile(r"(Bearer\s+)[^\s\"']+", re.IGNORECASE)
_GH_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)


class GitHubAuthError(RuntimeError):
    """Raised when GitHub App JWT signing or installation auth fails."""


class GitHubAPIError(RuntimeError):
    """Raised when a GitHub REST API request returns a non-success response."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        self.message = _sanitize_error_text(message)
        super().__init__(f"GitHub API error {status_code}: {self.message}")


@dataclass(slots=True)
class HTTPResponse:
    """Minimal HTTP response returned by a transport callable."""

    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(slots=True)
class _CachedToken:
    """Cached installation access token with its expiration epoch timestamp."""

    token: str
    expires_at: float


TransportFn = Callable[
    [str, str, dict[str, str], bytes | None],
    HTTPResponse | tuple[int, dict[str, str], bytes],
]


class _RejectRedirectsHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that refuses to follow redirects with auth headers."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP {code} redirect rejected by GitHubAppClient",
            headers,
            fp,
        )


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sanitize_error_text(text: str, *, extra_secrets: tuple[str, ...] = ()) -> str:
    sanitized = _PEM_RE.sub("[REDACTED_PEM]", text)
    sanitized = _BEARER_RE.sub(r"\1[REDACTED]", sanitized)
    sanitized = _GH_TOKEN_RE.sub("[REDACTED_TOKEN]", sanitized)
    sanitized = _JWT_RE.sub("[REDACTED_JWT]", sanitized)
    for secret in extra_secrets:
        if secret:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    return sanitized


def _has_control_or_whitespace(value: str, *, allow_space: bool = False) -> bool:
    if _CONTROL_CHAR_RE.search(value):
        return True
    if allow_space:
        return any(ch.isspace() and ch != " " for ch in value)
    return any(ch.isspace() for ch in value)


def _validate_positive_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _validate_api_base_url(api_base_url: str) -> str:
    if not isinstance(api_base_url, str) or not api_base_url:
        raise ValueError("api_base_url must be a non-empty URL")
    if _has_control_or_whitespace(api_base_url):
        raise ValueError("api_base_url must not contain whitespace or control characters")
    if "?" in api_base_url or "#" in api_base_url:
        raise ValueError("api_base_url must not contain query or fragment components")

    parts = urllib.parse.urlsplit(api_base_url)
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"Unsupported api_base_url scheme {parts.scheme!r}; expected https")
    if parts.username is not None or parts.password is not None:
        raise ValueError("api_base_url must not contain userinfo credentials")
    hostname = parts.hostname
    if not hostname:
        raise ValueError("api_base_url must include a valid hostname")
    if scheme == "http" and hostname not in _ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            "api_base_url with http scheme is permitted only for loopback 127.0.0.1 or ::1"
        )
    if parts.query or parts.fragment:
        raise ValueError("api_base_url must not contain query or fragment components")
    return api_base_url.rstrip("/")


def _validate_repo_full_name(repo_full_name: str) -> str:
    if not isinstance(repo_full_name, str) or not repo_full_name:
        raise ValueError("repo_full_name must be a non-empty 'owner/repo' string")
    if _has_control_or_whitespace(repo_full_name) or any(ch in repo_full_name for ch in "?#%"):
        raise ValueError(f"Invalid characters in repo_full_name: {repo_full_name!r}")
    parts = repo_full_name.split("/")
    if len(parts) != 2:
        raise ValueError(f"Expected 'owner/repo' repository name, got {repo_full_name!r}")
    for seg in parts:
        if not seg or seg in (".", "..") or not _REPO_SEGMENT_RE.fullmatch(seg):
            raise ValueError(f"Invalid repository path segment in {repo_full_name!r}")
    return f"{parts[0]}/{parts[1]}"


def _validate_ref_segment(ref: str, name: str = "head_sha") -> str:
    if not isinstance(ref, str) or not ref:
        raise ValueError(f"{name} must be a non-empty string")
    if _has_control_or_whitespace(ref) or any(ch in ref for ch in "/?#%\\"):
        raise ValueError(f"Invalid characters in {name}")
    if ref in (".", "..") or ".." in ref:
        raise ValueError(f"{name} must not contain '..' segments")
    return ref


def _validate_request_path(path: str) -> str:
    if not isinstance(path, str) or not path:
        raise ValueError("Request path must be a non-empty string")
    if _has_control_or_whitespace(path) or "#" in path:
        raise ValueError("Request path must not contain control chars, whitespace, or fragments")
    normalized = path if path.startswith("/") else f"/{path}"
    if normalized.startswith("//"):
        raise ValueError("Request path must not start with '//'")
    parsed = urllib.parse.urlsplit(normalized)
    if parsed.scheme or parsed.netloc or parsed.fragment:
        raise ValueError("Request path must be relative without scheme, authority, or fragment")
    for seg in parsed.path.split("/"):
        decoded = urllib.parse.unquote(seg)
        if seg == ".." or decoded == "..":
            raise ValueError("Request path must not contain '..' traversal segments")
    return normalized


def _validate_token_value(token: str) -> str:
    if not token or _has_control_or_whitespace(token):
        raise GitHubAuthError("GitHub installation token is empty or contains invalid characters")
    return token


def _sign_rs256(signing_input: bytes, private_key_pem: str) -> bytes:
    """Sign ``signing_input`` with PKCS#1 v1.5 SHA-256 using lazy ``cryptography``."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError as exc:
        raise GitHubAuthError(
            "GitHub App RS256 JWT signing requires the optional 'cryptography' package; "
            "install optional extra: pip install 'anvil-review[github]'"
        ) from exc

    try:
        private_key = serialization.load_pem_private_key(
            private_key_pem.encode("utf-8"),
            password=None,
        )
    except Exception as exc:
        raise GitHubAuthError("Failed to parse GitHub App RSA private key PEM") from exc

    if not hasattr(private_key, "sign"):
        raise GitHubAuthError("Loaded GitHub App key does not support signing")

    try:
        return private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    except Exception as exc:
        raise GitHubAuthError("Failed to sign GitHub App JWT with RSA private key") from exc


def generate_app_jwt(
    app_id: str,
    private_key_pem: str,
    *,
    now: int | None = None,
    ttl_s: int = 540,
) -> str:
    """Create a short-lived ``RS256`` JWT for authenticating as a GitHub App."""
    app_id_str = str(app_id).strip()
    if not app_id_str:
        raise GitHubAuthError("GitHub App app_id must not be empty")
    if not private_key_pem or not private_key_pem.strip():
        raise GitHubAuthError("GitHub App private_key_pem must not be empty")
    if isinstance(ttl_s, bool) or ttl_s <= 0:
        raise GitHubAuthError("GitHub App JWT ttl_s must be positive")

    current_ts = int(time.time()) if now is None else int(now)
    iat = current_ts - _JWT_CLOCK_SKEW_S
    exp = min(current_ts + int(ttl_s), iat + _MAX_JWT_TTL_S)
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iat": iat,
        "exp": exp,
        "iss": app_id_str,
    }
    header_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    claims_b64 = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{claims_b64}".encode("ascii")
    signature = _sign_rs256(signing_input, private_key_pem)
    return f"{header_b64}.{claims_b64}.{_b64url(signature)}"


def load_private_key_pem(path: str | Path) -> str:
    """Read a PEM private key file from disk without exposing contents on error."""
    pem_path = Path(path)
    try:
        content = pem_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise GitHubAuthError(f"Unable to read GitHub App private key file: {pem_path}") from exc
    if not content.strip():
        raise GitHubAuthError(f"GitHub App private key file is empty: {pem_path}")
    return content


def _parse_expires_at(value: Any, *, fallback_now: float) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str) and value.strip():
        normalized = value.strip()
        if normalized.endswith("Z"):
            normalized = normalized[:-1] + "+00:00"
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return fallback_now + 3600.0


def _header_get(headers: dict[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


class GitHubAppClient:
    """Thread-safe stdlib REST client for GitHub App authentication and PR publishing."""

    def __init__(
        self,
        app_id: str,
        private_key_pem: str,
        *,
        api_base_url: str = "https://api.github.com",
        transport: TransportFn | None = None,
        time_fn: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        max_retries: int = 3,
        backoff_base_s: float = 0.5,
        max_retry_after_s: float = 5.0,
        timeout_s: float = 30.0,
    ) -> None:
        self.app_id = str(app_id).strip()
        self._private_key_pem = private_key_pem
        self.api_base_url = _validate_api_base_url(api_base_url)
        self._transport = transport if transport is not None else self._default_transport
        self._opener = urllib.request.build_opener(_RejectRedirectsHandler())
        self._time_fn = time_fn if time_fn is not None else time.time
        self._sleep_fn = sleep_fn if sleep_fn is not None else time.sleep
        self._max_retries = max(0, int(max_retries))
        self._backoff_base_s = max(0.0, float(backoff_base_s))
        self._max_retry_after_s = max(0.0, float(max_retry_after_s))
        self._timeout_s = max(1.0, float(timeout_s))
        self._lock = threading.Lock()
        self._refresh_locks: dict[int, threading.Lock] = {}
        self._tokens: dict[int, _CachedToken] = {}

    @property
    def numeric_app_id(self) -> int | None:
        """Return positive integer GitHub App ID when ``self.app_id`` is numeric."""
        if self.app_id.isascii() and self.app_id.isdigit():
            parsed = int(self.app_id)
            if parsed > 0:
                return parsed
        return None

    def __repr__(self) -> str:
        with self._lock:
            cached_count = len(self._tokens)
        return (
            f"GitHubAppClient(app_id={self.app_id!r}, "
            f"api_base_url={self.api_base_url!r}, "
            f"cached_installations={cached_count})"
        )

    def _get_refresh_lock(self, installation_id: int) -> threading.Lock:
        with self._lock:
            lock = self._refresh_locks.get(installation_id)
            if lock is None:
                lock = threading.Lock()
                self._refresh_locks[installation_id] = lock
            return lock

    def _default_transport(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HTTPResponse:
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self._timeout_s) as resp:
                return HTTPResponse(
                    status=int(resp.status),
                    headers={k: v for k, v in resp.headers.items()},
                    body=resp.read(),
                )
        except urllib.error.HTTPError as err:
            try:
                err_body = err.read()
            finally:
                err.close()
            err_headers = {k: v for k, v in err.headers.items()} if err.headers else {}
            if not err_body and err.reason:
                err_body = json.dumps({"message": str(err.reason)}).encode("utf-8")
            return HTTPResponse(status=int(err.code), headers=err_headers, body=err_body)
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as err:
            reason = getattr(err, "reason", str(err))
            raise GitHubAPIError(0, f"Network error contacting GitHub API: {reason}") from None

    def _invoke_transport(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> HTTPResponse:
        raw = self._transport(method, url, headers, body)
        if isinstance(raw, HTTPResponse):
            return raw
        if isinstance(raw, tuple) and len(raw) == 3:
            status, resp_headers, resp_body = raw
            return HTTPResponse(status=int(status), headers=dict(resp_headers), body=bytes(resp_body))
        raise TypeError("transport must return HTTPResponse or (status, headers, body)")

    def _active_secrets(self) -> tuple[str, ...]:
        with self._lock:
            secrets = [self._private_key_pem]
            secrets.extend(cached.token for cached in self._tokens.values())
            return tuple(secrets)

    def _extract_error_message(self, resp: HTTPResponse, extra_secrets: tuple[str, ...]) -> str:
        raw_msg = f"HTTP {resp.status}"
        if resp.body:
            try:
                parsed = json.loads(resp.body.decode("utf-8"))
                if isinstance(parsed, dict) and parsed.get("message"):
                    raw_msg = str(parsed["message"])
            except Exception:
                raw_msg = resp.body.decode("utf-8", errors="replace").strip() or raw_msg
        return _sanitize_error_text(raw_msg, extra_secrets=extra_secrets)

    def _retry_delay_s(self, resp: HTTPResponse, attempt: int) -> float:
        retry_after = _header_get(resp.headers, "Retry-After")
        if retry_after is not None:
            try:
                return min(max(0.0, float(retry_after.strip())), self._max_retry_after_s)
            except ValueError:
                pass
        return min(self._backoff_base_s * (2**attempt), self._max_retry_after_s)

    def get_installation_token(
        self,
        installation_id: int,
        *,
        force_refresh: bool = False,
    ) -> str:
        """Return a valid installation access token, refreshing near expiry."""
        inst_id = _validate_positive_int(installation_id, "installation_id")
        now = float(self._time_fn())
        with self._lock:
            cached = self._tokens.get(inst_id)
            if (
                not force_refresh
                and cached is not None
                and now < (cached.expires_at - _TOKEN_REFRESH_MARGIN_S)
            ):
                return cached.token

        refresh_lock = self._get_refresh_lock(inst_id)
        with refresh_lock:
            now = float(self._time_fn())
            with self._lock:
                cached = self._tokens.get(inst_id)
                if (
                    not force_refresh
                    and cached is not None
                    and now < (cached.expires_at - _TOKEN_REFRESH_MARGIN_S)
                ):
                    return cached.token

            data = self.request(
                "POST",
                f"/app/installations/{inst_id}/access_tokens",
                use_jwt=True,
                idempotent=True,
            )
            if not isinstance(data, dict) or not data.get("token"):
                raise GitHubAuthError(
                    f"GitHub installation token response missing 'token' for installation {inst_id}"
                )
            token = _validate_token_value(str(data["token"]))
            expires_at = _parse_expires_at(data.get("expires_at"), fallback_now=now)
            with self._lock:
                self._tokens[inst_id] = _CachedToken(token=token, expires_at=expires_at)
            return token

    def request(
        self,
        method: str,
        path: str,
        *,
        installation_id: int | None = None,
        json_body: dict[str, Any] | None = None,
        use_jwt: bool = False,
        idempotent: bool | None = None,
    ) -> Any:
        """Send an authenticated GitHub REST API request with 401 refresh and retry."""
        if not use_jwt and installation_id is None:
            raise GitHubAuthError("Either installation_id or use_jwt=True must be provided")

        inst_id: int | None = None
        if installation_id is not None:
            inst_id = _validate_positive_int(installation_id, "installation_id")

        if not isinstance(method, str) or _has_control_or_whitespace(method):
            raise ValueError("HTTP method must not contain whitespace or control characters")
        normalized_method = method.upper()
        if not _METHOD_RE.fullmatch(normalized_method):
            raise ValueError(f"Invalid HTTP method: {method!r}")

        normalized_path = _validate_request_path(path)
        url = f"{self.api_base_url}{normalized_path}"
        body_bytes = (
            json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            if json_body is not None
            else None
        )
        is_idempotent = (
            bool(idempotent)
            if idempotent is not None
            else normalized_method in _IDEMPOTENT_METHODS
        )

        auth_retried = False
        transient_attempt = 0
        seen_secrets: set[str] = set()

        while True:
            seen_secrets.update(self._active_secrets())
            if use_jwt:
                bearer = generate_app_jwt(
                    self.app_id,
                    self._private_key_pem,
                    now=int(self._time_fn()),
                )
            else:
                assert inst_id is not None
                bearer = self.get_installation_token(inst_id)

            seen_secrets.add(bearer)
            headers: dict[str, str] = {
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {bearer}",
                "X-GitHub-Api-Version": _API_VERSION,
                "User-Agent": _USER_AGENT,
            }
            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            resp = self._invoke_transport(normalized_method, url, headers, body_bytes)
            _LOGGER.debug("GitHub API %s %s -> %d", normalized_method, normalized_path, resp.status)

            if 200 <= resp.status < 300:
                if resp.status == 204 or not resp.body.strip():
                    return None
                try:
                    return json.loads(resp.body.decode("utf-8"))
                except Exception:
                    raise GitHubAPIError(
                        resp.status,
                        "Invalid JSON response returned by GitHub API",
                    ) from None

            if resp.status == 401 and not use_jwt and inst_id is not None:
                with self._lock:
                    cached = self._tokens.get(inst_id)
                    if cached is not None and cached.token == bearer:
                        self._tokens.pop(inst_id, None)
                if not auth_retried:
                    auth_retried = True
                    continue

            can_retry_transient = resp.status == 429 or (
                is_idempotent and resp.status in _RETRYABLE_5XX_CODES
            )
            if can_retry_transient and transient_attempt < self._max_retries:
                delay = self._retry_delay_s(resp, transient_attempt)
                transient_attempt += 1
                if delay > 0:
                    self._sleep_fn(delay)
                continue

            msg = self._extract_error_message(resp, tuple(seen_secrets))
            raise GitHubAPIError(resp.status, msg)

    def create_check_run(
        self,
        installation_id: int,
        repo_full_name: str,
        *,
        name: str,
        head_sha: str,
        status: str = "in_progress",
        conclusion: str | None = None,
        details_url: str | None = None,
        external_id: str | None = None,
        output: dict[str, Any] | None = None,
        started_at: str | None = None,
        completed_at: str | None = None,
    ) -> dict[str, Any]:
        """Create a GitHub Check Run on ``head_sha``."""
        repo = _validate_repo_full_name(repo_full_name)
        payload: dict[str, Any] = {
            "name": name,
            "head_sha": head_sha,
            "status": status,
        }
        optional_fields = {
            "conclusion": conclusion,
            "details_url": details_url,
            "external_id": external_id,
            "output": output,
            "started_at": started_at,
            "completed_at": completed_at,
        }
        for key, value in optional_fields.items():
            if value is not None:
                payload[key] = value
        return self.request(
            "POST",
            f"/repos/{repo}/check-runs",
            installation_id=installation_id,
            json_body=payload,
        )

    def update_check_run(
        self,
        installation_id: int,
        repo_full_name: str,
        check_run_id: int,
        *,
        status: str | None = None,
        conclusion: str | None = None,
        details_url: str | None = None,
        external_id: str | None = None,
        output: dict[str, Any] | None = None,
        completed_at: str | None = None,
    ) -> dict[str, Any]:
        """Update an existing GitHub Check Run."""
        repo = _validate_repo_full_name(repo_full_name)
        run_id = _validate_positive_int(check_run_id, "check_run_id")
        payload: dict[str, Any] = {}
        optional_fields = {
            "status": status,
            "conclusion": conclusion,
            "details_url": details_url,
            "external_id": external_id,
            "output": output,
            "completed_at": completed_at,
        }
        for key, value in optional_fields.items():
            if value is not None:
                payload[key] = value
        return self.request(
            "PATCH",
            f"/repos/{repo}/check-runs/{run_id}",
            installation_id=installation_id,
            json_body=payload,
        )

    def list_check_runs(
        self,
        installation_id: int,
        repo_full_name: str,
        head_sha: str,
        *,
        check_name: str | None = None,
        app_id: int | None = None,
        filter_mode: str = "all",
        per_page: int = 100,
        max_pages: int = 10,
    ) -> list[dict[str, Any]]:
        """List GitHub Check Runs for ``head_sha`` with optional filtering and pagination."""
        repo = _validate_repo_full_name(repo_full_name)
        ref = _validate_ref_segment(head_sha, "head_sha")
        if filter_mode not in {"all", "latest"}:
            raise ValueError("filter_mode must be 'all' or 'latest'")
        pp = _validate_positive_int(per_page, "per_page")
        if pp > 100:
            raise ValueError("per_page must be <= 100")
        mp = _validate_positive_int(max_pages, "max_pages")

        validated_app_id: int | None = None
        if app_id is not None:
            validated_app_id = _validate_positive_int(app_id, "app_id")

        encoded_check_name: str | None = None
        if check_name is not None:
            if (
                not isinstance(check_name, str)
                or not check_name.strip()
                or _CONTROL_CHAR_RE.search(check_name)
            ):
                raise ValueError(
                    "check_name must be a non-empty string without control characters"
                )
            encoded_check_name = urllib.parse.quote(check_name, safe="")

        base_query_parts: list[str] = []
        if encoded_check_name is not None:
            base_query_parts.append(f"check_name={encoded_check_name}")
        if validated_app_id is not None:
            base_query_parts.append(f"app_id={validated_app_id}")
        base_query_parts.append(f"filter={filter_mode}")
        base_query_parts.append(f"per_page={pp}")
        query_prefix = "&".join(base_query_parts)

        encoded_ref = urllib.parse.quote(ref, safe="")
        collected: list[dict[str, Any]] = []
        for page in range(1, mp + 1):
            data = self.request(
                "GET",
                f"/repos/{repo}/commits/{encoded_ref}/check-runs?{query_prefix}&page={page}",
                installation_id=installation_id,
            )
            if not isinstance(data, dict):
                raise GitHubAPIError(
                    502, "GitHub check-runs response must be a JSON object"
                )
            raw_runs = data.get("check_runs")
            if not isinstance(raw_runs, list):
                raise GitHubAPIError(
                    502, "GitHub check-runs response field 'check_runs' must be a list"
                )
            for item in raw_runs:
                if not isinstance(item, dict):
                    raise GitHubAPIError(
                        502, "GitHub check-runs response entries must be JSON objects"
                    )
                collected.append(item)
            if len(raw_runs) < pp:
                break
        return collected

    def create_issue_comment(
        self,
        installation_id: int,
        repo_full_name: str,
        issue_number: int,
        *,
        body: str,
    ) -> dict[str, Any]:
        """Create a PR/issue comment."""
        repo = _validate_repo_full_name(repo_full_name)
        issue_num = _validate_positive_int(issue_number, "issue_number")
        return self.request(
            "POST",
            f"/repos/{repo}/issues/{issue_num}/comments",
            installation_id=installation_id,
            json_body={"body": body},
        )

    def add_issue_labels(
        self,
        installation_id: int,
        repo_full_name: str,
        issue_number: int,
        *,
        labels: Sequence[str],
    ) -> list[dict[str, Any]]:
        """Add labels to a PR/issue via ``POST /repos/{repo}/issues/{issue_number}/labels``."""
        repo = _validate_repo_full_name(repo_full_name)
        issue_num = _validate_positive_int(issue_number, "issue_number")
        if isinstance(labels, (str, bytes)) or not isinstance(labels, Sequence):
            raise ValueError("labels must be a non-empty sequence of strings")
        validated_labels: list[str] = []
        seen: set[str] = set()
        for raw_label in labels:
            if not isinstance(raw_label, str) or _CONTROL_CHAR_RE.search(raw_label):
                raise ValueError(
                    "labels entries must be strings without control characters"
                )
            cleaned = raw_label.strip()
            if not cleaned or len(cleaned) > 50:
                raise ValueError(
                    "labels entries must be non-empty strings of length <= 50"
                )
            if cleaned not in seen:
                seen.add(cleaned)
                validated_labels.append(cleaned)
        if not validated_labels:
            raise ValueError("labels must be a non-empty sequence of valid label strings")
        resp = self.request(
            "POST",
            f"/repos/{repo}/issues/{issue_num}/labels",
            installation_id=installation_id,
            json_body={"labels": validated_labels},
        )
        return list(resp) if isinstance(resp, list) else []

    def update_issue_comment(
        self,
        installation_id: int,
        repo_full_name: str,
        comment_id: int,
        *,
        body: str,
    ) -> dict[str, Any]:
        """Update an existing PR/issue comment."""
        repo = _validate_repo_full_name(repo_full_name)
        cid = _validate_positive_int(comment_id, "comment_id")
        return self.request(
            "PATCH",
            f"/repos/{repo}/issues/comments/{cid}",
            installation_id=installation_id,
            json_body={"body": body},
        )

    def list_issue_comments(
        self,
        installation_id: int,
        repo_full_name: str,
        issue_number: int,
        *,
        per_page: int = 100,
        page: int = 1,
    ) -> list[dict[str, Any]]:
        """List comments on a PR/issue."""
        repo = _validate_repo_full_name(repo_full_name)
        issue_num = _validate_positive_int(issue_number, "issue_number")
        pp = _validate_positive_int(per_page, "per_page")
        pg = _validate_positive_int(page, "page")
        return self.request(
            "GET",
            f"/repos/{repo}/issues/{issue_num}/comments?per_page={pp}&page={pg}",
            installation_id=installation_id,
        )

    def create_pull_request_review(
        self,
        installation_id: int,
        repo_full_name: str,
        pull_number: int,
        *,
        commit_id: str | None = None,
        body: str | None = None,
        event: str = "COMMENT",
        comments: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Submit a pull request review with optional inline comments."""
        repo = _validate_repo_full_name(repo_full_name)
        pr_num = _validate_positive_int(pull_number, "pull_number")
        payload: dict[str, Any] = {"event": event}
        if commit_id is not None:
            payload["commit_id"] = commit_id
        if body is not None:
            payload["body"] = body
        if comments is not None:
            payload["comments"] = comments
        return self.request(
            "POST",
            f"/repos/{repo}/pulls/{pr_num}/reviews",
            installation_id=installation_id,
            json_body=payload,
        )

    def create_pull_request_review_comment_reply(
        self,
        installation_id: int,
        repo_full_name: str,
        pull_number: int,
        comment_id: int,
        *,
        body: str,
    ) -> dict[str, Any]:
        """Create a reply to an existing pull request review comment thread."""
        repo = _validate_repo_full_name(repo_full_name)
        pr_num = _validate_positive_int(pull_number, "pull_number")
        cid = _validate_positive_int(comment_id, "comment_id")
        if not isinstance(body, str) or not body.strip():
            raise ValueError("body must be a non-empty string")
        return self.request(
            "POST",
            f"/repos/{repo}/pulls/{pr_num}/comments/{cid}/replies",
            installation_id=installation_id,
            json_body={"body": body},
        )

    def get_pull_request_review_comment(
        self,
        installation_id: int,
        repo_full_name: str,
        comment_id: int,
    ) -> dict[str, Any]:
        """Fetch a single pull request review comment by ID."""
        repo = _validate_repo_full_name(repo_full_name)
        cid = _validate_positive_int(comment_id, "comment_id")
        return self.request(
            "GET",
            f"/repos/{repo}/pulls/comments/{cid}",
            installation_id=installation_id,
        )
