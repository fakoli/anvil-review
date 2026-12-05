"""Deterministic linear-time secret redaction for Case Files and artifacts."""

from __future__ import annotations

from collections.abc import Mapping
import re
from typing import Any


_DEFAULT_MAX_DEPTH = 64

_SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "aws_secret_access_key",
        "aws_session_token",
        "github_token",
        "gh_token",
        "anthropic_api_key",
        "openai_api_key",
        "authorization",
        "proxy_authorization",
        "private_key",
        "webhook_secret",
        "client_secret",
        "access_token",
        "installation_token",
        "x_access_token",
        "api_key",
        "secret_key",
        "session_token",
    }
)

_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 -]{0,40}PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 -]{0,40}PRIVATE KEY-----")

_URL_USERINFO_RE = re.compile(
    r"(?i)\b((?:https?|git|ssh)://)(?!\[REDACTED\b)([^\s/@\"'<>`]+@)"
)

_AUTH_HEADER_RE = re.compile(
    r"(?i)((?:Proxy-)?Authorization[\"']?[ \t]*[:=][ \t]*[\"']?(?:Bearer|Basic|Token)[ \t]+)"
    r"(?!\[REDACTED\b)([^\s\"',;}\]\\]+)"
)
_BEARER_TOKEN_RE = re.compile(
    r"(?i)(\bBearer[ \t]+)(?!\[REDACTED\b)"
    r"("
    r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+"
    r"|[A-Za-z.~-]*[0-9][A-Za-z0-9._~+/=-]*"
    r"|[.~-]*[A-Za-z][A-Za-z.~-]*[_+/=][A-Za-z0-9._~+/=-]*"
    r"|[_+/=]+[A-Za-z0-9][A-Za-z0-9._~+/=-]*"
    r"|[A-Za-z0-9][A-Za-z0-9._~+/=-]{15,}"
    r")"
)

_GITHUB_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{6,}|github_pat_[A-Za-z0-9_]{6,})\b"
)
_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_API_KEY_RE = re.compile(
    r"\b(?:sk-ant-[A-Za-z0-9_-]{8,}|sk-proj-[A-Za-z0-9_-]{8,}|"
    r"sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{20,})\b"
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"
)

_ENV_NAMES = (
    "AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|"
    "GITHUB_TOKEN|GH_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY"
)
_ENV_QUOTED_RE = re.compile(
    rf"(?i)\b({_ENV_NAMES})([\"']?[ \t]*[:=](?!=)[ \t]*)([\"'])"
    r"(?!\$|\$\{|\[REDACTED\b)([^\"'\r\n]{3,})\3"
)
_ENV_UNQUOTED_RE = re.compile(
    rf"(?i)\b({_ENV_NAMES})([ \t]*[:=](?!=)[ \t]*)"
    r"(?![\"'\s\r\n]|\[REDACTED\b|\$|\b(?:None|null|true|false|str|int|bool|float|Any)\b)"
    r"([^\s\"',;}\]\\()\[\]]{3,})(?=$|[\s,;}\]#])"
)


def _redact_pem_blocks(text: str) -> str:
    """Replace complete PEM private key blocks in strictly O(N) time."""
    if "-----BEGIN " not in text or "PRIVATE KEY-----" not in text:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        begin_match = _PEM_BEGIN_RE.search(text, pos)
        if begin_match is None:
            out.append(text[pos:])
            break
        end_match = _PEM_END_RE.search(text, begin_match.end())
        if end_match is None:
            # No closing END marker exists anywhere later in text; stop immediately.
            out.append(text[pos:])
            break
        # If another BEGIN marker appears before this END, preserve prefix up to the inner BEGIN.
        inner_begin = _PEM_BEGIN_RE.search(text, begin_match.end(), end_match.start())
        while inner_begin is not None:
            begin_match = inner_begin
            inner_begin = _PEM_BEGIN_RE.search(text, begin_match.end(), end_match.start())
        out.append(text[pos : begin_match.start()])
        out.append("[REDACTED:PEM_PRIVATE_KEY]")
        pos = end_match.end()
    return "".join(out)


def redact_text(text: str) -> str:
    """Scrub credentials, tokens, API keys, URL userinfo, and PEM keys from ``text``."""
    if not isinstance(text, str):
        raise TypeError(f"redact_text expects str, got {type(text).__name__}")
    if not text:
        return text

    scrubbed = _redact_pem_blocks(text)
    scrubbed = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", scrubbed)
    scrubbed = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _GITHUB_TOKEN_RE.sub("[REDACTED:GITHUB_TOKEN]", scrubbed)
    scrubbed = _AWS_ACCESS_KEY_RE.sub("[REDACTED:AWS_ACCESS_KEY]", scrubbed)
    scrubbed = _API_KEY_RE.sub("[REDACTED:API_KEY]", scrubbed)
    scrubbed = _JWT_RE.sub("[REDACTED:JWT]", scrubbed)
    scrubbed = _ENV_QUOTED_RE.sub(r"\1\2\3[REDACTED]\3", scrubbed)
    scrubbed = _ENV_UNQUOTED_RE.sub(r"\1\2[REDACTED]", scrubbed)
    return scrubbed


def _is_already_redacted_or_env_ref(value: str) -> bool:
    stripped = value.strip()
    return not stripped or stripped.startswith("[REDACTED") or stripped.startswith("$")


def _normalize_sensitive_key(key: str) -> str:
    return key.strip().lower().replace("-", "_")


def _redact_recursive(
    obj: Any,
    *,
    depth: int,
    max_depth: int,
    seen: set[int],
) -> Any:
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, str):
        return redact_text(obj)

    if depth >= max_depth:
        return "[REDACTED:DEPTH_LIMIT]"

    if isinstance(obj, Mapping):
        obj_id = id(obj)
        if obj_id in seen:
            return "[REDACTED:CIRCULAR_REF]"
        seen.add(obj_id)
        try:
            out: dict[Any, Any] = {}
            for key, val in obj.items():
                red_key = redact_text(key) if isinstance(key, str) else key
                if (
                    isinstance(key, str)
                    and _normalize_sensitive_key(key) in _SENSITIVE_KEY_NAMES
                    and isinstance(val, str)
                    and not _is_already_redacted_or_env_ref(val)
                ):
                    out[red_key] = "[REDACTED]"
                else:
                    out[red_key] = _redact_recursive(
                        val, depth=depth + 1, max_depth=max_depth, seen=seen
                    )
            return out
        finally:
            seen.remove(obj_id)

    if isinstance(obj, list):
        obj_id = id(obj)
        if obj_id in seen:
            return "[REDACTED:CIRCULAR_REF]"
        seen.add(obj_id)
        try:
            return [
                _redact_recursive(item, depth=depth + 1, max_depth=max_depth, seen=seen)
                for item in obj
            ]
        finally:
            seen.remove(obj_id)

    if isinstance(obj, tuple):
        obj_id = id(obj)
        if obj_id in seen:
            return "[REDACTED:CIRCULAR_REF]"
        seen.add(obj_id)
        try:
            return tuple(
                _redact_recursive(item, depth=depth + 1, max_depth=max_depth, seen=seen)
                for item in obj
            )
        finally:
            seen.remove(obj_id)

    return obj


def redact_data(obj: Any, *, max_depth: int = _DEFAULT_MAX_DEPTH) -> Any:
    """Return a deep redacted copy of ``obj`` without mutating the caller's input."""
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError("max_depth must be a positive integer")
    return _redact_recursive(obj, depth=0, max_depth=max_depth, seen=set())
