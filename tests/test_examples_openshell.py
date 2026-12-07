"""Offline stdlib-only tests for OpenShell policy and L7 provider templates."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from anvil_review.redact import redact_text
from anvil_review.sandbox import OpenShellExecutor, SandboxConfig

REPO_ROOT = Path(__file__).resolve().parents[1]
OPENSHELL_EXAMPLES_DIR = REPO_ROOT / "examples" / "openshell"

_CLOUD_API_KEY_NAMES = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "AZURE_OPENAI_API_KEY",
    }
)

_FORBIDDEN_PATH_FRAGMENTS = (
    "/home",
    "/root",
    "/Users",
    ".claude",
    ".codex",
    ".ssh",
    ".aws",
    ".git",
)

_HYGIENE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("personal_linux_home", re.compile(r"(?i)/home/[A-Za-z0-9._-]+")),
    (
        "personal_root_path",
        re.compile(r"(?i)(?<![A-Za-z0-9._/-])/root(?:/[^\s\"']*|(?=$|\s|[\"']))"),
    ),
    ("personal_macos_home", re.compile(r"(?i)/Users/[A-Za-z0-9._-]+")),
    ("personal_windows_home", re.compile(r"(?i)[A-Z]:\\Users\\[A-Za-z0-9._-]+")),
    ("tailnet_hostname", re.compile(r"(?i)\b[A-Za-z0-9-]+\.ts\.net\b")),
    (
        "private_lan_hostname",
        re.compile(r"(?i)\b[A-Za-z0-9.-]+\.(?:local|internal|lan|home\.arpa)\b"),
    ),
    ("localhost_hostname", re.compile(r"(?i)\blocalhost\b")),
    (
        "cgnat_tailnet_ip",
        re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
    ),
    (
        "rfc1918_private_ip",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
    (
        "deployment_durable_name",
        re.compile(r"(?i)\b[a-z0-9-]+-durable-[a-z0-9-]+\b"),
    ),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("sk_token", re.compile(r"\bsk-[A-Za-z0-9_-]{10,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{10,}\b")),
    (
        "misc_service_token",
        re.compile(
            r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{10,}|"
            r"hf_[A-Za-z0-9]{10,}|npm_[A-Za-z0-9]{10,})\b"
        ),
    ),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)?\b")),
    ("google_api_key", re.compile(r"\bAIza[A-Za-z0-9_-]{10,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 -]*PRIVATE KEY-----")),
    (
        "provider_credential_literal",
        re.compile(
            r"(?i)\b(?:CLAUDE_CODE_OAUTH_TOKEN|ANVIL_ROUTER_TOKEN|CODEX_ACCESS_TOKEN|CODEX_REFRESH_TOKEN)"
            r"[ \t]*[:=](?!=)[ \t]*(?!\$|\[REDACTED\b|\"\"|''|<|\s*$)\S+"
        ),
    ),
)


class _NotMappingEntry(ValueError):
    """Raised when a YAML line lacks an unquoted `key:` mapping separator."""


def _strip_yaml_comment(line: str) -> str:
    """Strip unquoted `#` comments while ignoring apostrophes inside plain scalars."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        prev_is_sep = idx == 0 or line[idx - 1].isspace() or line[idx - 1] in "[:,[{"
        if ch == "'" and not in_double and (in_single or prev_is_sep):
            in_single = not in_single
        elif ch == '"' and not in_single and (in_double or prev_is_sep):
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    text = raw.strip()
    if text == "{}":
        return {}
    if text == "[]":
        return []
    if text == "true":
        return True
    if text == "false":
        return False
    if text in {"null", "~"}:
        return None
    if text.startswith('"'):
        if len(text) < 2 or not text.endswith('"'):
            raise ValueError(f"Unterminated double-quoted YAML scalar: {raw!r}")
        chars: list[str] = []
        i = 1
        end = len(text) - 1
        while i < end:
            ch = text[i]
            if ch == "\\":
                if i + 1 >= end:
                    raise ValueError(f"Unterminated double-quoted YAML scalar: {raw!r}")
                nxt = text[i + 1]
                if nxt in {'"', "\\"}:
                    chars.append(nxt)
                    i += 2
                    continue
                if nxt == "n":
                    chars.append("\n")
                    i += 2
                    continue
            elif ch == '"':
                raise ValueError(f"Unescaped quote inside double-quoted YAML scalar: {raw!r}")
            chars.append(ch)
            i += 1
        return "".join(chars)
    if text.startswith("'"):
        if len(text) < 2 or not text.endswith("'"):
            raise ValueError(f"Unterminated single-quoted YAML scalar: {raw!r}")
        chars = []
        i = 1
        end = len(text) - 1
        while i < end:
            ch = text[i]
            if ch == "'":
                if i + 1 < end and text[i + 1] == "'":
                    chars.append("'")
                    i += 2
                    continue
                raise ValueError(f"Unescaped quote inside single-quoted YAML scalar: {raw!r}")
            chars.append(ch)
            i += 1
        return "".join(chars)
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def _split_yaml_key_value(content: str, *, line_no: int) -> tuple[str, str]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(content):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        prev_is_sep = idx == 0 or content[idx - 1].isspace() or content[idx - 1] in "[:,[{"
        if ch == "'" and not in_double and (in_single or prev_is_sep):
            in_single = not in_single
        elif ch == '"' and not in_single and (in_double or prev_is_sep):
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                key = content[:idx].strip()
                if not key or any(c.isspace() for c in key):
                    raise ValueError(f"Line {line_no}: invalid YAML key {key!r}")
                return key, content[idx + 1 :].strip()
    raise _NotMappingEntry(
        f"Line {line_no}: expected 'key: value' mapping entry, got {content!r}"
    )


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse strict indentation-based YAML subset without third-party packages."""
    raw_lines = text.splitlines()
    tokens: list[tuple[int, int, int, str]] = []
    for line_no, raw_line in enumerate(raw_lines, start=1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ValueError(f"Line {line_no}: tabs are forbidden in YAML indentation")
        stripped = _strip_yaml_comment(raw_line)
        if not stripped.strip():
            continue
        if stripped.strip() in {"---", "..."}:
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        tokens.append((line_no, indent, len(stripped), stripped.strip()))

    if not tokens:
        raise ValueError("Empty YAML document")

    def parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        line_no, first_indent, _, first_content = tokens[index]
        if first_indent != expected_indent:
            raise ValueError(
                f"Line {line_no}: expected indent {expected_indent}, got {first_indent}"
            )
        if first_content == "-" or first_content.startswith("- "):
            return parse_list(index, expected_indent)
        return parse_dict(index, expected_indent)

    def parse_list(index: int, expected_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        n = len(tokens)
        while index < n:
            line_no, indent, _, content = tokens[index]
            if indent < expected_indent:
                break
            if indent > expected_indent:
                raise ValueError(f"Line {line_no}: unexpected list indentation {indent}")
            if not (content == "-" or content.startswith("- ")):
                break
            after_dash = content[1:]
            rest = after_dash.strip()
            key_offset = len(after_dash) - len(after_dash.lstrip(" "))
            dict_indent = indent + 1 + (key_offset if rest else 1)
            index += 1
            if not rest:
                if index >= n or tokens[index][1] <= expected_indent:
                    raise ValueError(f"Line {line_no}: empty YAML list item without nested block")
                val, index = parse_block(index, tokens[index][1])
                items.append(val)
                continue
            try:
                key, val_part = _split_yaml_key_value(rest, line_no=line_no)
            except _NotMappingEntry:
                items.append(_parse_yaml_scalar(rest))
                continue

            entry: dict[str, Any] = {}
            if val_part == "":
                if index < n:
                    sub_indent = tokens[index][1]
                    sub_content = tokens[index][3]
                    is_nested_list = sub_indent == dict_indent and (
                        sub_content == "-" or sub_content.startswith("- ")
                    )
                    if sub_indent > dict_indent or is_nested_list:
                        entry[key], index = parse_block(index, sub_indent)
                    else:
                        raise ValueError(f"Line {line_no}: missing value for key {key!r}")
                else:
                    raise ValueError(f"Line {line_no}: missing value for key {key!r}")
            else:
                entry[key] = _parse_yaml_scalar(val_part)

            while index < n and tokens[index][1] >= dict_indent:
                sub_line, sub_indent, _, sub_content = tokens[index]
                if sub_indent != dict_indent:
                    raise ValueError(
                        f"Line {sub_line}: mismatched indent {sub_indent} (expected {dict_indent})"
                    )
                if sub_content == "-" or sub_content.startswith("- "):
                    break
                sub_key, sub_val = _split_yaml_key_value(sub_content, line_no=sub_line)
                if sub_key in entry:
                    raise ValueError(f"Line {sub_line}: duplicate YAML key {sub_key!r}")
                index += 1
                if sub_val == "":
                    if index >= n or tokens[index][1] <= sub_indent:
                        raise ValueError(f"Line {sub_line}: missing value for key {sub_key!r}")
                    entry[sub_key], index = parse_block(index, tokens[index][1])
                else:
                    entry[sub_key] = _parse_yaml_scalar(sub_val)
            items.append(entry)
        return items, index

    def parse_dict(index: int, expected_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        n = len(tokens)
        while index < n:
            line_no, indent, _, content = tokens[index]
            if indent < expected_indent:
                break
            if indent > expected_indent:
                raise ValueError(f"Line {line_no}: unexpected mapping indentation {indent}")
            if content == "-" or content.startswith("- "):
                break
            key, val_part = _split_yaml_key_value(content, line_no=line_no)
            if key in mapping:
                raise ValueError(f"Line {line_no}: duplicate YAML key {key!r}")
            index += 1
            if val_part == "":
                if index >= n or tokens[index][1] <= expected_indent:
                    raise ValueError(f"Line {line_no}: missing nested block for key {key!r}")
                mapping[key], index = parse_block(index, tokens[index][1])
            else:
                mapping[key] = _parse_yaml_scalar(val_part)
        return mapping, index

    root, next_idx = parse_block(0, 0)
    if next_idx != len(tokens):
        raise ValueError(f"Line {tokens[next_idx][0]}: trailing unparsed YAML tokens")
    if not isinstance(root, dict):
        raise ValueError("Top-level OpenShell YAML document must be a mapping")
    return root


def _find_hygiene_violations(text: str) -> list[str]:
    violations: list[str] = []
    for label, pattern in _HYGIENE_PATTERNS:
        if pattern.search(text):
            violations.append(label)
    extra = os.environ.get("ANVIL_REVIEW_FORBIDDEN_NAMES", "")
    for token in (part.strip() for part in extra.split(",") if part.strip()):
        if token in text:
            violations.append(f"env_forbidden_name:{token}")
    if redact_text(text) != text:
        violations.append("redact_text_changed")
    return violations


def test_simple_yaml_parser_handles_nested_structures_and_rejects_malformed() -> None:
    parsed = _parse_simple_yaml(
        """
# comment
version: 1
desc: Operator's plain text # inline comment
empty_map: {}
items:
  - name: first
    nested:
      strategy: oauth2-refresh-token
      count: 10
    enabled: true
"""
    )
    assert parsed == {
        "version": 1,
        "desc": "Operator's plain text",
        "empty_map": {},
        "items": [
            {
                "name": "first",
                "nested": {"strategy": "oauth2-refresh-token", "count": 10},
                "enabled": True,
            }
        ],
    }
    for bad in (
        "",
        'key: "unterminated',
        'key: "abc\\"',
        'key: "a"b"',
        "key: '''",
        "a: 1\n\tb: 2",
        "not_a_mapping",
        "items:\n  - bad key: val",
        "items:\n  - nested:\n    sibling: 1",
    ):
        with pytest.raises(ValueError):
            _parse_simple_yaml(bad)


def test_hygiene_scanner_catches_forbidden_patterns() -> None:
    samples = {
        "personal_linux_home": "path=" + "/home/alice/.claude",
        "personal_root_path": "path=" + "/root/.codex/auth.json",
        "personal_macos_home": "path=" + "/Users/bob/repo",
        "personal_windows_home": r"path=C:\Users\alice\repo",
        "tailnet_hostname": "host: box-1.example.ts.net",
        "private_lan_hostname": "host: builder.internal",
        "localhost_hostname": "host: local" + "host",
        "cgnat_tailnet_ip": "host: 100.64.0.10",
        "rfc1918_private_ip": "host: 192.168.1.50",
        "deployment_durable_name": "sandbox: my-durable-agent",
        "email_address": "contact: dev@" + "example.org",
        "sk_token": "token=" + "sk-ant-api03-" + "secretvalue12345",
        "github_token": "token=" + "ghp_" + "1234567890abcdef123456",
        "misc_service_token": "token=" + "glpat-" + "1234567890abcdef",
        "jwt_token": "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "sig",
        "google_api_key": "key=" + "AIza" + "SyDummySecretValue12345",
        "aws_access_key": "AKIA" + "IOSFODNN7EXAMPLE",
        "private_key_block": "-----BEGIN " + "PKCS8 PRIVATE KEY-----",
        "provider_credential_literal": "CLAUDE_CODE_OAUTH_TOKEN: " + "real-opaque-value",
    }
    for expected_label, sample in samples.items():
        found = _find_hygiene_violations(sample)
        assert expected_label in found, (expected_label, found)


def test_openshell_review_policy_template() -> None:
    policy_path = OPENSHELL_EXAMPLES_DIR / "review-policy.yaml"
    policy = _parse_simple_yaml(policy_path.read_text(encoding="utf-8"))

    assert policy["version"] == 1
    fs = policy["filesystem_policy"]
    assert fs["include_workdir"] is False
    read_only = fs["read_only"]
    read_write = fs["read_write"]
    assert {"/app", "/bin", "/usr", "/lib", "/etc"}.issubset(set(read_only))
    assert "/" not in read_only
    assert set(read_write) == {"/sandbox", "/tmp", "/dev/null"}
    assert not (set(read_only) & set(read_write))

    for path_entry in [*read_only, *read_write]:
        for fragment in _FORBIDDEN_PATH_FRAGMENTS:
            assert fragment not in path_entry, (path_entry, fragment)

    assert policy["landlock"]["compatibility"] in {"best_effort", "hard_requirement"}
    assert policy["network_policies"] == {}


def test_claude_subscription_provider_template() -> None:
    path = OPENSHELL_EXAMPLES_DIR / "claude-subscription-provider.yaml"
    profile = _parse_simple_yaml(path.read_text(encoding="utf-8"))

    assert profile["category"] == "inference"
    assert profile["inference_capable"] is True

    creds = profile["credentials"]
    assert len(creds) == 1
    assert creds[0]["name"] == "CLAUDE_CODE_OAUTH_TOKEN"
    assert creds[0]["env_vars"] == ["CLAUDE_CODE_OAUTH_TOKEN"]
    assert creds[0]["required"] is True
    assert creds[0]["auth_style"] == "bearer"
    assert creds[0]["header_name"] == "authorization"
    assert creds[0]["query_param"] == ""
    assert profile["discovery"]["credentials"] == ["CLAUDE_CODE_OAUTH_TOKEN"]

    endpoints = profile["endpoints"]
    assert len(endpoints) == 1
    assert endpoints[0]["host"] == "api.anthropic.com"
    assert endpoints[0]["port"] == 443
    assert endpoints[0]["protocol"] == "rest"
    assert endpoints[0]["access"] == "read-write"
    assert endpoints[0]["allow_uninspected_credentials"] is False
    assert endpoints[0]["enforcement"] == "enforce"

    assert profile["binaries"] == ["/usr/local/bin/claude"]


def test_local_router_provider_template() -> None:
    path = OPENSHELL_EXAMPLES_DIR / "local-router-provider.yaml"
    text = path.read_text(encoding="utf-8")
    assert "router.example.test" in text
    assert "127.0.0.1" in text
    profile = _parse_simple_yaml(text)

    assert profile["category"] == "inference"
    assert profile["inference_capable"] is True

    creds = profile["credentials"]
    assert len(creds) == 1
    assert creds[0]["required"] is False
    assert creds[0]["auth_style"] == "bearer"
    assert creds[0]["header_name"] == "authorization"
    assert creds[0]["query_param"] == ""
    assert creds[0]["name"] not in _CLOUD_API_KEY_NAMES
    for env_var in creds[0]["env_vars"]:
        assert env_var not in _CLOUD_API_KEY_NAMES
    assert profile["discovery"]["credentials"] == [creds[0]["name"]]

    endpoints = profile["endpoints"]
    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep["host"] in {"router.example.test", "127.0.0.1"}
    assert ep["port"] in {443, 30000}
    assert ep["protocol"] == "rest"
    assert ep["access"] == "read-write"
    assert ep["allow_uninspected_credentials"] is False
    assert ep["enforcement"] == "enforce"

    assert "/usr/local/bin/pi" in profile["binaries"]


def test_codex_subscription_provider_template() -> None:
    path = OPENSHELL_EXAMPLES_DIR / "codex-subscription-provider.yaml"
    profile = _parse_simple_yaml(path.read_text(encoding="utf-8"))

    assert profile["category"] == "inference"
    assert profile["inference_capable"] is True

    creds = profile["credentials"]
    assert len(creds) == 1
    cred = creds[0]
    assert cred["name"] == "CODEX_ACCESS_TOKEN"
    assert cred["env_vars"] == []
    assert cred["required"] is True
    assert cred["auth_style"] == "bearer"
    assert cred["header_name"] == "authorization"
    assert cred["query_param"] == ""
    assert profile["discovery"]["credentials"] == ["CODEX_ACCESS_TOKEN"]

    refresh = cred["refresh"]
    assert refresh["strategy"] == "oauth2-refresh-token"
    assert refresh["token_url"] == "https://auth.openai.com/oauth/token"
    assert refresh["refresh_before_seconds"] > 0
    assert refresh["max_lifetime_seconds"] > refresh["refresh_before_seconds"]

    endpoints = profile["endpoints"]
    hosts = {ep["host"] for ep in endpoints}
    # Gateway-only refresh host `auth.openai.com` is intentionally excluded here.
    assert hosts == {"chatgpt.com", "api.openai.com"}
    for ep in endpoints:
        assert ep["port"] == 443
        assert ep["protocol"] == "rest"
        assert ep["websocket_credential_rewrite"] is True
        assert ep["access"] == "read-write"
        assert ep["allow_uninspected_credentials"] is False
        assert ep["enforcement"] == "enforce"

    assert profile["binaries"] == ["/usr/local/bin/codex"]


def test_codex_auth_stub_template() -> None:
    path = OPENSHELL_EXAMPLES_DIR / "codex-auth-stub.json"
    stub = json.loads(path.read_text(encoding="utf-8"))

    assert stub["auth_mode"] == "chatgpt"
    assert stub["OPENAI_API_KEY"] is None
    tokens = stub["tokens"]
    assert tokens["refresh_token"] == ""
    for placeholder_key in ("id_token", "access_token", "account_id"):
        val = tokens[placeholder_key]
        assert isinstance(val, str) and val.startswith("<") and val.endswith(">")
    assert stub["last_refresh"].startswith("<") and stub["last_refresh"].endswith(">")


def test_all_openshell_examples_pass_hygiene_and_redaction() -> None:
    files = sorted(p for p in OPENSHELL_EXAMPLES_DIR.iterdir() if p.is_file())
    assert files
    for file_path in files:
        content = file_path.read_text(encoding="utf-8")
        violations = _find_hygiene_violations(content)
        assert not violations, f"{file_path.name}: hygiene violations: {violations}"


@pytest.mark.skipif(
    os.environ.get("ANVIL_REVIEW_LIVE_OPENSHELL") != "1",
    reason="Set ANVIL_REVIEW_LIVE_OPENSHELL=1 to lint OpenShell provider profiles live",
)
def test_openshell_provider_profiles_pass_live_lint() -> None:
    profiles = sorted(OPENSHELL_EXAMPLES_DIR.glob("*-provider.yaml"))
    assert profiles
    for profile_path in profiles:
        proc = subprocess.run(
            ["openshell", "provider", "profile", "lint", "--file", str(profile_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"{profile_path.name}: {proc.stdout}\n{proc.stderr}"


@pytest.mark.skipif(
    os.environ.get("ANVIL_REVIEW_LIVE_OPENSHELL") != "1",
    reason="Set ANVIL_REVIEW_LIVE_OPENSHELL=1 to run live OpenShell policy smoke test",
)
def test_openshell_review_policy_live_smoke(tmp_path: Path) -> None:
    repo = tmp_path / "policy-repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "ci@example.test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True)
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "init"],
        cwd=repo,
        check=True,
        capture_output=True,
    )

    probe_script = (
        "import pathlib, socket\n"
        "cwd = pathlib.Path.cwd()\n"
        "assert cwd == pathlib.Path('/sandbox/workspace'), cwd\n"
        "assert not (cwd / '.git').exists(), 'unexpected .git'\n"
        "pathlib.Path('/tmp/anvil-review-probe').write_text('ok', encoding='utf-8')\n"
        "pathlib.Path('/sandbox/workspace/probe.txt').write_text('ok', encoding='utf-8')\n"
        "var_tmp = pathlib.Path('/var/tmp')\n"
        "if var_tmp.exists():\n"
        "    try:\n"
        "        (var_tmp / 'anvil-review-probe').write_text('x', encoding='utf-8')\n"
        "    except OSError:\n"
        "        pass\n"
        "    else:\n"
        "        raise AssertionError('unexpected write access to /var/tmp')\n"
        "try:\n"
        "    with socket.create_connection(('1.1.1.1', 443), timeout=2):\n"
        "        pass\n"
        "except OSError:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('unexpected outbound network access under default-deny policy')\n"
        "print('POLICY_LIVE_OK')\n"
    )

    from_img = os.environ.get("ANVIL_REVIEW_OPENSHELL_FROM", "").strip() or "python:3.13-slim"
    gateway = os.environ.get("ANVIL_REVIEW_OPENSHELL_GATEWAY", "").strip() or None
    rec = OpenShellExecutor(
        SandboxConfig(
            backend="openshell",
            gateway=gateway,
            from_image=from_img,
            policy_path=str(OPENSHELL_EXAMPLES_DIR / "review-policy.yaml"),
        )
    ).execute(["python3", "-c", probe_script], cwd=repo)

    assert rec.exit_code == 0, f"stderr={rec.stderr!r} stdout={rec.stdout!r}"
    assert "POLICY_LIVE_OK" in rec.stdout
    assert rec.custody_verified is True
    assert rec.teardown_status in {"deleted", "stopped"}
