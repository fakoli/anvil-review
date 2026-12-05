"""Tests for direct read-only CLI harness adapters."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from anvil_review.harnesses import (
    AgyHarness,
    ClaudeHarness,
    CodexHarness,
    HarnessError,
    MockHarness,
    PiHarness,
    build_sanitized_env,
    get_harness,
    probe_harnesses,
)
from anvil_review.models import HarnessResult


def test_build_sanitized_env_strips_ambient_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setenv("HOME", "/home/tester")
    monkeypatch.setenv("LC_MESSAGES", "en_US.UTF-8")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "/home/tester/.claude")
    monkeypatch.setenv("CODEX_HOME", "/home/tester/.codex")
    monkeypatch.setenv("PI_CODING_AGENT_DIR", "/home/tester/.pi")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_123")
    monkeypatch.setenv("GH_TOKEN", "gho_secret_456")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", "pem-secret")
    monkeypatch.setenv("WEBHOOK_SECRET", "whsec_secret")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA12345")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret")

    env = build_sanitized_env({"CUSTOM_SAFE": "1"})

    assert env["PATH"] == "/usr/bin:/bin"
    assert env["HOME"] == "/home/tester"
    assert env["LC_MESSAGES"] == "en_US.UTF-8"
    assert env["CLAUDE_CONFIG_DIR"] == "/home/tester/.claude"
    assert env["CODEX_HOME"] == "/home/tester/.codex"
    assert env["PI_CODING_AGENT_DIR"] == "/home/tester/.pi"
    assert env["CUSTOM_SAFE"] == "1"
    for secret_key in (
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITHUB_APP_PRIVATE_KEY",
        "WEBHOOK_SECRET",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "ANTHROPIC_API_KEY",
    ):
        assert secret_key not in env


def test_claude_command_restricted_and_fallback_and_schema() -> None:
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}}
    cmd = ClaudeHarness(supports_restricted=True).build_command(
        prompt="HUGE_DIFF_PAYLOAD",
        system_prompt="role text",
        cwd="/tmp/repo",
        model="sonnet",
        effort="high",
        json_schema=schema,
    )
    assert cmd[0] == "claude"
    assert "--bare" not in cmd
    assert "--restricted" in cmd
    assert "--setting-sources" not in cmd
    assert cmd[cmd.index("--permission-mode") + 1] == "plan"
    assert cmd[cmd.index("--tools") + 1] == "Read,Glob,Grep"
    assert "--strict-mcp-config" in cmd
    assert cmd[cmd.index("--mcp-config") + 1] == '{"mcpServers":{}}'
    assert "--no-session-persistence" in cmd
    assert "--disable-slash-commands" in cmd
    assert json.loads(cmd[cmd.index("--json-schema") + 1]) == schema
    assert cmd[cmd.index("--append-system-prompt") + 1] == "role text"
    assert cmd[cmd.index("--model") + 1] == "sonnet"
    assert cmd[cmd.index("--effort") + 1] == "high"
    assert all("HUGE_DIFF_PAYLOAD" not in arg for arg in cmd)

    fallback_cmd = ClaudeHarness(supports_restricted=False).build_command(
        prompt="check diff",
        system_prompt="role text",
        cwd="/tmp/repo",
    )
    assert "--restricted" not in fallback_cmd
    assert fallback_cmd[fallback_cmd.index("--setting-sources") + 1] == "user"


def test_claude_probes_restricted_from_help(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("anvil_review.harnesses.shutil.which", lambda b: f"/usr/bin/{b}")

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if "--help" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout="Usage: claude --setting-sources user --json-schema", stderr=""
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="2.0.0", stderr="")

    monkeypatch.setattr("anvil_review.harnesses.subprocess.run", fake_run)
    cmd = ClaudeHarness().build_command(
        prompt="diff", system_prompt="role", cwd="/tmp/repo"
    )
    assert "--restricted" not in cmd
    assert cmd[cmd.index("--setting-sources") + 1] == "user"


def test_codex_command_read_only_untrusted_and_schema(tmp_path: Path) -> None:
    cmd = CodexHarness().build_command(
        prompt="HUGE_DIFF_PAYLOAD",
        system_prompt="role text",
        cwd="/tmp/repo",
        model="gpt-5.4",
        effort="medium",
        output_file="/tmp/out.md",
        schema_file="/tmp/schema.json",
    )
    assert cmd[:4] == ["codex", "exec", "--sandbox", "read-only"]
    assert "--ephemeral" in cmd
    assert "project_doc_max_bytes=0" in cmd
    assert cmd[cmd.index("-o") + 1] == "/tmp/out.md"
    assert cmd[cmd.index("--output-schema") + 1] == "/tmp/schema.json"
    assert cmd[cmd.index("-C") + 1] == "/tmp/repo"
    assert cmd[cmd.index("-m") + 1] == "gpt-5.4"
    assert 'model_reasoning_effort="medium"' in cmd
    assert cmd[-1] == "-"
    assert all("HUGE_DIFF_PAYLOAD" not in arg for arg in cmd)

    captured: dict[str, object] = {}

    def fake_exec(
        exec_cmd: list[str],
        stdin_text: str | None,
        cwd: Path,
        timeout_s: int,
        env: dict[str, str],
    ) -> tuple[int, str, str]:
        schema_path = Path(exec_cmd[exec_cmd.index("--output-schema") + 1])
        captured["cmd"] = exec_cmd
        captured["schema_path"] = schema_path
        captured["schema_content"] = json.loads(schema_path.read_text(encoding="utf-8"))
        captured["stdin"] = stdin_text
        captured["env"] = env
        out_path = Path(exec_cmd[exec_cmd.index("-o") + 1])
        out_path.write_text('{"verdict": "Approve"}', encoding="utf-8")
        return 0, "", ""

    res = CodexHarness().run(
        prompt="BIG_DIFF",
        system_prompt="SYS_ROLE",
        cwd=tmp_path,
        json_schema={"type": "object"},
        executor=fake_exec,
    )
    assert res.exit_code == 0
    assert res.stdout == '{"verdict": "Approve"}'
    assert captured["schema_content"] == {"type": "object"}
    assert not Path(captured["schema_path"]).exists()
    assert "SYS_ROLE" in str(captured["stdin"])
    assert "BIG_DIFF" in str(captured["stdin"])


def test_agy_uses_stdin_ndjson_and_extracts_stream_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "secret-gh-token")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret-aws-key")

    schema = {"type": "object", "properties": {"summary": {"type": "string"}}}
    harness = AgyHarness()
    cmd = harness.build_command(
        prompt="LARGE_PROMPT_NEVER_IN_ARGV",
        system_prompt="SYS_PROMPT_NEVER_IN_ARGV",
        cwd=tmp_path,
        model="gemini-3-pro",
        effort="high",
        json_schema=schema,
    )
    assert cmd[0] == "agy"
    assert cmd[cmd.index("--mode") + 1] == "plan"
    assert "--sandbox" in cmd
    assert cmd[cmd.index("--input-format") + 1] == "stream-json"
    assert cmd[cmd.index("--output-format") + 1] == "stream-json"
    assert "--disable-slash-commands" in cmd
    assert json.loads(cmd[cmd.index("--json-schema") + 1]) == schema
    assert all("LARGE_PROMPT_NEVER_IN_ARGV" not in arg for arg in cmd)
    assert all("SYS_PROMPT_NEVER_IN_ARGV" not in arg for arg in cmd)
    assert not any(arg.startswith("-p=") for arg in cmd)

    seen: dict[str, object] = {}

    def fake_exec(
        exec_cmd: list[str],
        stdin_text: str | None,
        cwd: Path,
        timeout_s: int,
        env: dict[str, str],
    ) -> tuple[int, str, str]:
        seen["cmd"] = exec_cmd
        seen["stdin"] = stdin_text
        seen["env"] = env
        ndjson = "\n".join(
            [
                json.dumps({"type": "init"}),
                json.dumps({"type": "step_update", "step_type": "thinking"}),
                json.dumps(
                    {
                        "type": "result",
                        "status": "SUCCESS",
                        "structured_output": {"summary": "clean"},
                    }
                ),
            ]
        )
        return 0, ndjson, ""

    res = harness.run(
        prompt="LARGE_PROMPT_NEVER_IN_ARGV",
        system_prompt="SYS_PROMPT_NEVER_IN_ARGV",
        cwd=tmp_path,
        json_schema=schema,
        executor=fake_exec,
    )
    assert res.exit_code == 0
    assert json.loads(res.stdout) == {"summary": "clean"}
    payload = json.loads(str(seen["stdin"]))
    assert payload == {
        "type": "user",
        "message": {
            "role": "user",
            "content": "SYS_PROMPT_NEVER_IN_ARGV\n\nLARGE_PROMPT_NEVER_IN_ARGV",
        },
    }
    env = dict(seen["env"])  # type: ignore[arg-type]
    assert "GITHUB_TOKEN" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env


def test_pi_command_hardened_and_schema_prompt_fallback(tmp_path: Path) -> None:
    cmd = PiHarness().build_command(
        prompt="HUGE_DIFF",
        system_prompt="role",
        cwd=tmp_path,
        model="provider/id",
        effort="high",
        json_schema={"type": "object"},
    )
    assert cmd[0] == "pi"
    assert "-p" in cmd
    assert "--no-session" in cmd
    assert cmd[cmd.index("--mode") + 1] == "text"
    assert cmd[cmd.index("--tools") + 1] == "read,grep,find,ls"
    assert "--no-extensions" in cmd
    assert "--no-skills" in cmd
    assert cmd[cmd.index("--append-system-prompt") + 1] == "role"
    assert cmd[cmd.index("--model") + 1] == "provider/id"
    assert cmd[cmd.index("--thinking") + 1] == "high"
    assert all("HUGE_DIFF" not in arg for arg in cmd)
    assert "--json-schema" not in cmd

    seen_stdin: list[str | None] = []

    def fake_exec(
        exec_cmd: list[str],
        stdin_text: str | None,
        cwd: Path,
        timeout_s: int,
        env: dict[str, str],
    ) -> tuple[int, str, str]:
        seen_stdin.append(stdin_text)
        return 0, '```json\n{"ok": true}\n```', ""

    res = PiHarness().run(
        prompt="HUGE_DIFF",
        system_prompt="role",
        cwd=tmp_path,
        json_schema={"type": "object", "required": ["ok"]},
        executor=fake_exec,
    )
    assert res.exit_code == 0
    assert seen_stdin[0] is not None
    assert "HUGE_DIFF" in seen_stdin[0]
    assert "```json" in seen_stdin[0]
    assert '"required":["ok"]' in seen_stdin[0]


def test_mock_harness_schema_and_custom_executor(tmp_path: Path) -> None:
    seen: list[str] = []

    def responder(sys_prompt: str, user_prompt: str) -> str:
        seen.append(user_prompt)
        return '```json\n{"decision": "Approve"}\n```'

    res = MockHarness(responder=responder).run(
        prompt="review this",
        system_prompt="judge",
        cwd=tmp_path,
        json_schema={"type": "object"},
    )
    assert res.exit_code == 0
    assert "```json" in seen[0]
    assert '"type":"object"' in seen[0]

    default_json = MockHarness().run(
        prompt="review this",
        system_prompt="judge",
        cwd=tmp_path,
        json_schema={"type": "object"},
    )
    assert "```json" in default_json.stdout

    custom_res = HarnessResult(
        harness="claude",
        model="custom",
        command=["openshell", "exec"],
        exit_code=0,
        stdout="sandboxed",
        stderr="",
        duration_s=0.1,
    )
    injected = ClaudeHarness(supports_restricted=True, executor=lambda *_: custom_res).run(
        prompt="p", system_prompt="s", cwd=tmp_path
    )
    assert injected is custom_res


def test_default_subprocess_runner_strips_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_should_not_leak")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws_should_not_leak")
    captured_env: dict[str, str] = {}

    def fake_subproc_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured_env.update(kwargs["env"])  # type: ignore[arg-type]
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr("anvil_review.harnesses.subprocess.run", fake_subproc_run)
    res = ClaudeHarness(supports_restricted=True).run(
        prompt="diff text", system_prompt="sys", cwd=tmp_path
    )
    assert res.exit_code == 0
    assert res.stdout == "ok"
    assert "GITHUB_TOKEN" not in captured_env
    assert "AWS_SECRET_ACCESS_KEY" not in captured_env


def test_registry_lookup_and_probe_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    assert isinstance(get_harness("mock"), MockHarness)
    with pytest.raises(HarnessError):
        get_harness("nonexistent")

    def fake_which(binary: str) -> str | None:
        return f"/usr/local/bin/{binary}" if binary in {"claude", "codex", "pi"} else None

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        exe = Path(cmd[0]).name
        if "--version" in cmd:
            versions = {"claude": "2.1.325 (Claude Code)", "codex": "codex-cli 0.153.4", "pi": "0.85.1"}
            return subprocess.CompletedProcess(cmd, 0, stdout=versions[exe], stderr="")
        if exe == "claude" and "--help" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="--restricted --json-schema", stderr="")
        if exe == "codex" and cmd[1:3] == ["exec", "--help"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="--sandbox --output-schema", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr("anvil_review.harnesses.shutil.which", fake_which)
    monkeypatch.setattr("anvil_review.harnesses.subprocess.run", fake_run)

    probe = probe_harnesses()
    assert {"claude", "codex", "agy", "pi", "mock"} <= set(probe)
    required_keys = {
        "available",
        "binary",
        "path",
        "version",
        "supports_json_schema",
        "confinement_mode",
    }
    for info in probe.values():
        assert required_keys <= set(info)

    assert probe["claude"]["available"] is True
    assert probe["claude"]["version"] == "2.1.325 (Claude Code)"
    assert probe["claude"]["supports_json_schema"] is True
    assert probe["claude"]["confinement_mode"] == "restricted"

    assert probe["codex"]["available"] is True
    assert probe["codex"]["supports_json_schema"] is True
    assert probe["codex"]["confinement_mode"] == "sandbox-read-only"

    assert probe["agy"]["available"] is False
    assert probe["agy"]["version"] is None
    assert probe["agy"]["supports_json_schema"] is False
    assert probe["agy"]["confinement_mode"] == "plan-sandbox"

    assert probe["pi"]["available"] is True
    assert probe["pi"]["supports_json_schema"] is False
    assert probe["pi"]["confinement_mode"] == "tools-allowlist"

    assert probe["mock"]["available"] is True
    assert probe["mock"]["version"] == "mock-v1"
    assert probe["mock"]["confinement_mode"] == "in-memory"
