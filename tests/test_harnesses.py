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


def test_claude_command_confinement_stdin_and_json_output(tmp_path: Path) -> None:
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}}
    harness = ClaudeHarness(supports_restricted=True, supports_safe_mode=True)
    cmd = harness.build_command(
        prompt="HUGE_DIFF_PAYLOAD",
        system_prompt="SYS_ROLE_SECRET",
        cwd="/tmp/repo",
        model="sonnet",
        effort="high",
        json_schema=schema,
    )
    assert cmd[0] == "claude"
    assert "--bare" not in cmd
    assert "--safe-mode" in cmd
    assert "--restricted" in cmd
    assert "--setting-sources" not in cmd
    assert cmd[cmd.index("--output-format") + 1] == "json"
    assert cmd[cmd.index("--permission-mode") + 1] == "plan"
    assert cmd[cmd.index("--tools") + 1] == "Read,Glob,Grep"
    assert "--strict-mcp-config" in cmd
    assert cmd[cmd.index("--mcp-config") + 1] == '{"mcpServers":{}}'
    assert "--no-session-persistence" in cmd
    assert "--disable-slash-commands" in cmd
    assert "--append-system-prompt" not in cmd
    assert json.loads(cmd[cmd.index("--json-schema") + 1]) == schema
    assert cmd[cmd.index("--model") + 1] == "sonnet"
    assert cmd[cmd.index("--effort") + 1] == "high"
    assert all("HUGE_DIFF_PAYLOAD" not in arg for arg in cmd)
    assert all("SYS_ROLE_SECRET" not in arg for arg in cmd)

    seen_stdin: list[str | None] = []

    def exec_structured(
        exec_cmd: list[str],
        stdin_text: str | None,
        cwd: Path,
        timeout_s: int,
        env: dict[str, str],
    ) -> tuple[int, str, str]:
        seen_stdin.append(stdin_text)
        return (
            0,
            json.dumps(
                {
                    "type": "result",
                    "result": "preamble ignored",
                    "structured_output": {"ok": True},
                }
            ),
            "",
        )

    res = harness.run(
        prompt="HUGE_DIFF_PAYLOAD",
        system_prompt="SYS_ROLE_SECRET",
        cwd=tmp_path,
        json_schema=schema,
        executor=exec_structured,
    )
    assert res.exit_code == 0
    assert json.loads(res.stdout) == {"ok": True}
    assert seen_stdin[0] is not None
    assert "## System Role\n\nSYS_ROLE_SECRET" in seen_stdin[0]
    assert "HUGE_DIFF_PAYLOAD" in seen_stdin[0]

    # Fallback to "result" field when structured_output is absent
    res_fallback = harness.run(
        prompt="diff",
        system_prompt="role",
        cwd=tmp_path,
        json_schema=schema,
        executor=lambda *_: (0, json.dumps({"type": "result", "result": "plain body"}), ""),
    )
    assert res_fallback.stdout == "plain body"

    # Plain-text JSON without Claude result envelope must not be unwrapped
    raw_json_text = '{"result": "not-an-envelope"}'
    res_plain_json = harness.run(
        prompt="diff",
        system_prompt="role",
        cwd=tmp_path,
        executor=lambda *_: (0, raw_json_text, ""),
    )
    assert res_plain_json.stdout == raw_json_text

    fallback_cmd = ClaudeHarness(
        supports_restricted=False, supports_safe_mode=False
    ).build_command(
        prompt="check diff",
        system_prompt="role text",
        cwd="/tmp/repo",
    )
    assert fallback_cmd[fallback_cmd.index("--output-format") + 1] == "text"
    assert "--safe-mode" not in fallback_cmd
    assert "--restricted" not in fallback_cmd
    assert fallback_cmd[fallback_cmd.index("--setting-sources") + 1] == "user"


def test_claude_probes_flags_and_does_not_cache_transient_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("anvil_review.harnesses.shutil.which", lambda b: f"/usr/bin/{b}")
    calls = {"n": 0}

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)
        if "--help" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="Usage: claude --safe-mode --setting-sources user --json-schema",
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="2.0.0", stderr="")

    monkeypatch.setattr("anvil_review.harnesses.subprocess.run", fake_run)
    harness = ClaudeHarness()
    # Transient timeout falls back safely without poisoning instance cache
    cmd1 = harness.build_command(prompt="diff", system_prompt="role", cwd="/tmp/repo")
    assert "--restricted" not in cmd1
    assert "--safe-mode" not in cmd1
    assert cmd1[cmd1.index("--setting-sources") + 1] == "user"

    # Next call probes again and caches successful help output
    cmd2 = harness.build_command(prompt="diff", system_prompt="role", cwd="/tmp/repo")
    assert "--safe-mode" in cmd2
    assert "--restricted" not in cmd2
    assert cmd2[cmd2.index("--setting-sources") + 1] == "user"


def test_codex_command_hardened_and_run_tempfiles_and_executor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cmd = CodexHarness().build_command(
        prompt="HUGE_DIFF_PAYLOAD",
        system_prompt="SYS_ROLE",
        cwd="/tmp/repo",
        model="gpt-5.4",
        effort='high"quote',
        output_file="/tmp/out.md",
        schema_file="/tmp/schema.json",
    )
    assert cmd[:4] == ["codex", "exec", "--sandbox", "read-only"]
    assert "--ephemeral" in cmd
    assert "--json" in cmd
    assert "--skip-git-repo-check" not in cmd
    assert "--ignore-rules" in cmd
    assert "project_doc_max_bytes=0" in cmd
    assert "features.hooks=false" in cmd
    assert "features.plugins=false" in cmd
    assert "features.memories=false" in cmd
    assert "mcp_servers={}" in cmd
    assert cmd[cmd.index("-o") + 1] == "/tmp/out.md"
    assert cmd[cmd.index("--output-schema") + 1] == "/tmp/schema.json"
    assert cmd[cmd.index("-C") + 1] == "/tmp/repo"
    assert cmd[cmd.index("-m") + 1] == "gpt-5.4"
    assert 'model_reasoning_effort="high\\"quote"' in cmd
    assert cmd[-1] == "-"
    assert all("HUGE_DIFF_PAYLOAD" not in arg for arg in cmd)
    assert all("SYS_ROLE" not in arg for arg in cmd)

    # Custom executor skips host -o temp file and reads stdout cleanly
    seen_exec: dict[str, object] = {}

    def fake_exec(
        exec_cmd: list[str],
        stdin_text: str | None,
        cwd: Path,
        timeout_s: int,
        env: dict[str, str],
    ) -> tuple[int, str, str]:
        schema_path = Path(exec_cmd[exec_cmd.index("--output-schema") + 1])
        seen_exec["cmd"] = exec_cmd
        seen_exec["schema_path"] = schema_path
        seen_exec["schema_content"] = json.loads(schema_path.read_text(encoding="utf-8"))
        seen_exec["stdin"] = stdin_text
        return 0, '{"verdict": "Approve"}', ""

    res = CodexHarness().run(
        prompt="BIG_DIFF",
        system_prompt="SYS_ROLE",
        cwd=tmp_path,
        json_schema={"type": "object"},
        executor=fake_exec,
    )
    assert res.exit_code == 0
    assert res.stdout == '{"verdict": "Approve"}'
    assert "-o" not in list(seen_exec["cmd"])  # type: ignore[arg-type]
    assert seen_exec["schema_content"] == {"type": "object"}
    assert not Path(seen_exec["schema_path"]).exists()  # type: ignore[arg-type]
    assert "SYS_ROLE" in str(seen_exec["stdin"])
    assert "BIG_DIFF" in str(seen_exec["stdin"])

    # Existing schema file path is preserved and NOT deleted in finally
    existing_schema = tmp_path / "existing-schema.json"
    existing_schema.write_text('{"type": "object"}', encoding="utf-8")
    seen_local: dict[str, Path] = {}

    def fake_subproc(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        out_p = Path(cmd[cmd.index("-o") + 1])
        seen_local["out"] = out_p
        seen_local["schema"] = Path(cmd[cmd.index("--output-schema") + 1])
        out_p.write_text("from-output-file", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr("anvil_review.harnesses.subprocess.run", fake_subproc)
    local_res = CodexHarness().run(
        prompt="diff",
        system_prompt="role",
        cwd=tmp_path,
        json_schema=str(existing_schema),
    )
    assert local_res.stdout == "from-output-file"
    assert not seen_local["out"].exists()
    assert seen_local["schema"] == existing_schema
    assert existing_schema.exists()

    # OpenShell container_cwd and skip_git_repo_check override -C while keeping host cwd for staging
    captured_os: dict[str, object] = {}

    def fake_os_exec(
        exec_cmd: list[str],
        stdin_text: str | None,
        cwd: Path,
        timeout_s: int,
        env: dict[str, str],
    ) -> tuple[int, str, str]:
        captured_os["cmd"] = exec_cmd
        captured_os["cwd"] = cwd
        return 0, "ok", ""

    os_res = CodexHarness().run(
        prompt="diff",
        system_prompt="role",
        cwd=tmp_path,
        executor=fake_os_exec,
        container_cwd="/sandbox/workspace",
        skip_git_repo_check=True,
    )
    assert os_res.exit_code == 0
    os_cmd = list(captured_os["cmd"])  # type: ignore[arg-type]
    assert "--skip-git-repo-check" in os_cmd
    assert os_cmd[os_cmd.index("-C") + 1] == "/sandbox/workspace"
    assert captured_os["cwd"] == tmp_path.resolve()


def test_agy_uses_real_stream_json_wire_format(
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
    assert cmd[cmd.index("--settings") + 1] == '{"enableTerminalSandbox":true,"permissions":{"deny":["command(*)"]}}'
    assert json.loads(cmd[cmd.index("--json-schema") + 1]) == schema
    assert all("LARGE_PROMPT_NEVER_IN_ARGV" not in arg for arg in cmd)
    assert all("SYS_PROMPT_NEVER_IN_ARGV" not in arg for arg in cmd)
    assert not any(arg.startswith("-p=") for arg in cmd)
    assert "-p" not in cmd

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
                json.dumps({"event": "init"}),
                json.dumps({"event": "step_update", "step_update": {"step_type": "thinking"}}),
                json.dumps(
                    {
                        "event": "result",
                        "result": {
                            "status": "SUCCESS",
                            "structured_output": {"summary": "clean"},
                        },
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
    assert payload["event"] == "user"
    content = payload["message"]["content"]
    assert "LARGE_PROMPT_NEVER_IN_ARGV" in content
    assert "SYS_PROMPT_NEVER_IN_ARGV" in content
    assert "Do NOT invoke run_command" in content
    env = dict(seen["env"])  # type: ignore[arg-type]
    assert "GITHUB_TOKEN" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env

    # Verify fallback to nested "response" and legacy "type": "result"
    resp_only = harness.run(
        prompt="p",
        system_prompt="",
        cwd=tmp_path,
        executor=lambda *_: (
            0,
            json.dumps({"event": "result", "result": {"status": "SUCCESS", "response": "ok text"}}),
            "",
        ),
    )
    assert resp_only.stdout == "ok text"

    # When a result event has empty response (e.g., auto-denied action) and no
    # structured_output, _extract_stdout must return "" rather than raw NDJSON.
    denied_ndjson = "\n".join(
        [
            json.dumps({"event": "init", "model": "gemini-4-neon-high"}),
            json.dumps(
                {
                    "event": "result",
                    "result": {
                        "status": "SUCCESS",
                        "response": "",
                        "denied_actions": [{"action": "command", "display_name": "Bash"}],
                    },
                }
            ),
        ]
    )
    assert harness._extract_stdout(denied_ndjson) == ""


def test_pi_command_hardened_stdin_and_schema_prompt_fallback(tmp_path: Path) -> None:
    cmd = PiHarness().build_command(
        prompt="HUGE_DIFF",
        system_prompt="SYS_ROLE_SECRET",
        cwd=tmp_path,
        model="provider/id",
        effort="high",
        json_schema={"type": "object"},
    )
    assert cmd[0] == "pi"
    assert "-p" in cmd
    assert "--no-session" in cmd
    assert cmd[cmd.index("--mode") + 1] == "json"
    assert cmd[cmd.index("--tools") + 1] == "read,grep,ls"
    assert "find" not in cmd[cmd.index("--tools") + 1].split(",")
    assert "--no-extensions" in cmd
    assert "--no-skills" in cmd
    assert "--no-context-files" in cmd
    assert "--no-prompt-templates" in cmd
    assert "--no-approve" in cmd
    assert "--append-system-prompt" not in cmd
    assert cmd[cmd.index("--model") + 1] == "provider/id"
    assert cmd[cmd.index("--thinking") + 1] == "high"
    assert all("HUGE_DIFF" not in arg for arg in cmd)
    assert all("SYS_ROLE_SECRET" not in arg for arg in cmd)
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
        system_prompt="SYS_ROLE_SECRET",
        cwd=tmp_path,
        json_schema={"type": "object", "required": ["ok"]},
        executor=fake_exec,
    )
    assert res.exit_code == 0
    assert seen_stdin[0] is not None
    assert "## System Role\n\nSYS_ROLE_SECRET" in seen_stdin[0]
    assert "HUGE_DIFF" in seen_stdin[0]
    assert "```json" in seen_stdin[0]
    assert '"required":["ok"]' in seen_stdin[0]

    # PiHarness extracts final assistant text, resolved_model, and token/cache telemetry from --mode json
    pi_ndjson = "\n".join(
        [
            json.dumps({"type": "session", "id": "s1"}),
            json.dumps({"type": "turn_start"}),
            json.dumps({"type": "tool_execution_start", "toolName": "read"}),
            json.dumps({"type": "tool_execution_end", "toolName": "read"}),
            json.dumps(
                {
                    "type": "message_end",
                    "message": {
                        "role": "assistant",
                        "provider": "anvil",
                        "model": "llm.primary",
                        "stopReason": "toolUse",
                        "content": [{"type": "text", "text": "checking files"}],
                        "usage": {"input": 1000, "cacheRead": 500, "output": 80},
                    },
                }
            ),
            json.dumps({"type": "turn_start"}),
            json.dumps(
                {
                    "type": "message_end",
                    "message": {
                        "role": "assistant",
                        "provider": "anvil",
                        "model": "llm.primary",
                        "stopReason": "stop",
                        "content": [{"type": "text", "text": "No issues.\n\nCANDIDATE_CLAIMS_JSON\n```json\n[]\n```"}],
                        "usage": {"input": 200, "cacheRead": 1500, "output": 120},
                    },
                }
            ),
            json.dumps({"type": "agent_end"}),
        ]
    )
    pi_json_res = PiHarness().run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (0, pi_ndjson, ""),
    )
    assert pi_json_res.exit_code == 0
    assert pi_json_res.stdout.startswith("No issues.")
    assert pi_json_res.resolved_model == "anvil/llm.primary"
    assert pi_json_res.telemetry is not None
    assert pi_json_res.telemetry.turn_count == 2
    assert pi_json_res.telemetry.tool_call_count == 1
    assert pi_json_res.telemetry.input_tokens == 3200
    assert pi_json_res.telemetry.cached_input_tokens == 2000
    assert pi_json_res.telemetry.output_tokens == 200

    # Split cacheWrite accounting and OpenAI-inclusive non-double-counting
    pi_split_and_openai = "\n".join(
        [
            json.dumps({"type": "session", "version": 3}),
            json.dumps({"type": "turn_start"}),
            json.dumps(
                {
                    "type": "message_end",
                    "message": {
                        "role": "assistant",
                        "content": [{"type": "text", "text": "ok"}],
                        "usage": {
                            "input": 100,
                            "cacheRead": 500,
                            "cacheWrite": 400,
                            "output": 50,
                        },
                    },
                }
            ),
            json.dumps(
                {
                    "type": "message_end",
                    "message": {
                        "role": "assistant",
                        "content": [{"type": "text", "text": "ok"}],
                        "usage": {
                            "input_tokens": 1000,
                            "cached_input_tokens": 800,
                            "output_tokens": 25,
                        },
                    },
                }
            ),
        ]
    )
    pi_split_res = PiHarness().run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (0, pi_split_and_openai, ""),
    )
    assert pi_split_res.telemetry is not None
    assert pi_split_res.telemetry.input_tokens == 2000
    assert pi_split_res.telemetry.cached_input_tokens == 1300
    assert pi_split_res.telemetry.output_tokens == 75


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
    injected = ClaudeHarness(
        supports_restricted=True, supports_safe_mode=True, executor=lambda *_: custom_res
    ).run(prompt="p", system_prompt="s", cwd=tmp_path)
    assert injected is custom_res


def test_default_subprocess_runner_strips_secrets_and_handles_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_should_not_leak")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws_should_not_leak")
    captured_env: dict[str, str] = {}

    def fake_subproc_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured_env.update(kwargs["env"])  # type: ignore[arg-type]
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr("anvil_review.harnesses.subprocess.run", fake_subproc_run)
    res = ClaudeHarness(supports_restricted=True, supports_safe_mode=True).run(
        prompt="diff text", system_prompt="sys", cwd=tmp_path
    )
    assert res.exit_code == 0
    assert res.stdout == "ok"
    assert "GITHUB_TOKEN" not in captured_env
    assert "AWS_SECRET_ACCESS_KEY" not in captured_env

    def raise_timeout(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5, output=b"partial", stderr=b"err")

    monkeypatch.setattr("anvil_review.harnesses.subprocess.run", raise_timeout)
    timed_out = PiHarness().run(prompt="p", system_prompt="s", cwd=tmp_path, timeout_s=5)
    assert timed_out.exit_code == 124
    assert timed_out.stdout == "partial"
    assert "[timed out after 5s]" in timed_out.stderr

    def raise_missing(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("not found")

    monkeypatch.setattr("anvil_review.harnesses.subprocess.run", raise_missing)
    missing = PiHarness().run(prompt="p", system_prompt="s", cwd=tmp_path)
    assert missing.exit_code == 127
    assert "not found" in missing.stderr


def test_probe_ignores_nonzero_exit_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("anvil_review.harnesses.shutil.which", lambda b: f"/usr/bin/{b}")

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        exe = Path(cmd[0]).name
        if exe == "claude":
            return subprocess.CompletedProcess(
                cmd, 1, stdout="", stderr="unknown option --restricted"
            )
        if exe == "codex":
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr("anvil_review.harnesses.subprocess.run", fake_run)
    probe = probe_harnesses()
    assert probe["claude"]["version"] is None
    assert probe["claude"]["supports_json_schema"] is False
    assert probe["claude"]["confinement_mode"] == "setting-sources"
    assert probe["codex"]["version"] is None
    assert probe["codex"]["supports_json_schema"] is False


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
            return subprocess.CompletedProcess(
                cmd, 0, stdout="--safe-mode --restricted --json-schema", stderr=""
            )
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


def test_claude_harness_strips_top_level_dollar_schema_without_mutation() -> None:
    from anvil_review.prompts import JUDGE_VERDICT_SCHEMA

    h = ClaudeHarness(supports_restricted=True, supports_safe_mode=True)
    cmd = h.build_command(
        prompt="p",
        system_prompt="s",
        cwd="/tmp/repo",
        json_schema=JUDGE_VERDICT_SCHEMA,
    )
    emitted = json.loads(cmd[cmd.index("--json-schema") + 1])
    assert "$schema" not in emitted
    assert emitted["type"] == "object"
    assert emitted["required"] == JUDGE_VERDICT_SCHEMA["required"]
    assert emitted["properties"] == JUDGE_VERDICT_SCHEMA["properties"]
    assert JUDGE_VERDICT_SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"

    raw_schema = json.dumps(
        {"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object"}
    )
    cmd_raw = h.build_command(
        prompt="p",
        system_prompt="s",
        cwd="/tmp/repo",
        json_schema=raw_schema,
    )
    emitted_raw = json.loads(cmd_raw[cmd_raw.index("--json-schema") + 1])
    assert emitted_raw == {"type": "object"}


def test_model_and_effort_token_validation_and_resolved_model_extraction(
    tmp_path: Path,
) -> None:
    from anvil_review.harnesses import (
        validate_effort_name,
        validate_model_name,
        validate_stage_value_map,
    )

    assert validate_model_name(None) is None
    assert validate_model_name("  claude-test-1  ") == "claude-test-1"
    assert validate_effort_name("  high ") == "high"
    for bad in ("", "   ", "-flag", "bad model", "bad\nmodel", "bad\x00id"):
        with pytest.raises(ValueError):
            validate_model_name(bad)
        with pytest.raises(ValueError):
            validate_effort_name(bad)

    cleaned = validate_stage_value_map(
        {" claude ": " m-1 ", "codex": "m-2"},
        field_name="harness_models",
        validator=validate_model_name,
    )
    assert cleaned == {"claude": "m-1", "codex": "m-2"}
    with pytest.raises(ValueError):
        validate_stage_value_map(
            {"claude": "-bad"},
            field_name="harness_models",
            validator=validate_model_name,
        )

    # ClaudeHarness extracts highest-token primary key from modelUsage or falls back to model
    claude = ClaudeHarness(supports_restricted=True, supports_safe_mode=True)
    res_usage = claude.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (
            0,
            json.dumps(
                {
                    "type": "result",
                    "result": "ok",
                    "modelUsage": {
                        "claude-aux": {"inputTokens": 10, "outputTokens": 5},
                        "claude-primary-x": {"inputTokens": 200, "outputTokens": 50},
                    },
                }
            ),
            "",
        ),
    )
    assert res_usage.model is None
    assert res_usage.resolved_model == "claude-primary-x"

    res_fallback = claude.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (
            0,
            json.dumps({"type": "result", "result": "ok", "model": "claude-explicit-fallback"}),
            "",
        ),
    )
    assert res_fallback.resolved_model == "claude-explicit-fallback"

    # CodexHarness extracts `model:` header from stderr
    codex = CodexHarness()
    res_codex = codex.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (0, "done", "OpenAI Codex\nmodel: gpt-codex-test\nsession: 123\n"),
    )
    assert res_codex.resolved_model == "gpt-codex-test"

    # AgyHarness extracts resolved_model / modelUsage from NDJSON events
    agy = AgyHarness()
    ndjson = "\n".join(
        [
            json.dumps({"event": "init", "model": "agy-init-model"}),
            json.dumps(
                {
                    "event": "result",
                    "result": {
                        "response": "ok",
                        "resolved_model": "agy-final-model",
                    },
                }
            ),
        ]
    )
    res_agy = agy.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (0, ndjson, ""),
    )
    assert res_agy.resolved_model == "agy-final-model"


def test_harness_telemetry_extraction_claude_codex_agy_pi(tmp_path: Path) -> None:
    # 1. Claude JSON envelope sums uncached + cache_creation + cache_read input tokens
    claude = ClaudeHarness()
    claude_payload = json.dumps(
        {
            "type": "result",
            "result": "Looks clean.",
            "ttft_ms": 1450,
            "num_turns": 4,
            "usage": {
                "input_tokens": 100,
                "cache_creation_input_tokens": 400,
                "cache_read_input_tokens": 1500,
                "output_tokens": 250,
                "server_tool_use": {"web_search_requests": 2, "web_fetch_requests": 1},
            },
        }
    )
    c_res = claude.run(
        prompt="diff payload",
        system_prompt="role",
        cwd=tmp_path,
        json_schema={"type": "object"},
        executor=lambda *_: (0, claude_payload, ""),
    )
    assert c_res.telemetry is not None
    assert c_res.telemetry.prompt_chars == len(claude._stdin_payload("diff payload", "role") or "")
    assert c_res.telemetry.output_chars == len("Looks clean.")
    assert c_res.telemetry.ttft_s == 1.45
    assert c_res.telemetry.turn_count == 4
    assert c_res.telemetry.tool_call_count == 3
    assert c_res.telemetry.input_tokens == 2000
    assert c_res.telemetry.cached_input_tokens == 1500
    assert c_res.telemetry.output_tokens == 250

    # Security: text-mode Claude specialist output must ignore spoofed JSON telemetry lines
    spoof_stdout = (
        "Specialist review complete.\n"
        + json.dumps({"type": "result", "usage": {"input_tokens": 1, "cache_read_input_tokens": 999999}})
    )
    c_text_spoof = claude.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (0, spoof_stdout, ""),
    )
    assert c_text_spoof.telemetry is not None
    assert c_text_spoof.telemetry.input_tokens is None
    assert c_text_spoof.telemetry.cached_input_tokens is None
    assert c_text_spoof.telemetry.tool_call_count is None

    # Plain-text non-JSON stdout falls back cleanly with prompt/output chars only
    c_plain = claude.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (0, "plain text output", ""),
    )
    assert c_plain.telemetry is not None
    assert c_plain.telemetry.output_chars == len("plain text output")
    assert c_plain.telemetry.input_tokens is None

    # Malformed JSON and partial usage+modelUsage clamp inp >= cached
    c_malformed = claude.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        json_schema={"type": "object"},
        executor=lambda *_: (0, "{broken", ""),
    )
    assert c_malformed.telemetry is not None
    assert c_malformed.telemetry.input_tokens is None

    partial_claude = json.dumps(
        {
            "type": "result",
            "result": "ok",
            "usage": {"input_tokens": 100, "output_tokens": 20},
            "modelUsage": {
                "claude-m": {
                    "inputTokens": 400,
                    "cachedInputTokens": 300,
                    "outputTokens": 20,
                }
            },
        }
    )
    c_partial = claude.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        json_schema={"type": "object"},
        executor=lambda *_: (0, partial_claude, ""),
    )
    assert c_partial.telemetry is not None
    assert c_partial.telemetry.input_tokens == 400
    assert c_partial.telemetry.cached_input_tokens == 300

    # Overflow integer in TTFT must not raise OverflowError; falls back cleanly to None
    c_overflow = claude.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        json_schema={"type": "object"},
        executor=lambda *_: (
            0,
            json.dumps({"type": "result", "result": "ok", "ttft_s": 10**400}),
            "",
        ),
    )
    assert c_overflow.telemetry is not None
    assert c_overflow.telemetry.ttft_s is None

    # 2. CodexHarness uses --json JSONL events to extract final agent_message + telemetry,
    #    and ignores JSON when _uses_json_output is False (json_output=False) or unhashable.
    codex = CodexHarness()
    assert codex._uses_json_output(codex.build_command(prompt="p", system_prompt="s", cwd=tmp_path)) is True
    assert codex._uses_json_output(["codex", "exec", "-"]) is False

    codex_jsonl = "\n".join(
        [
            json.dumps({"type": "item.completed", "item": {"type": "command_execution"}}),
            json.dumps({"type": "item.completed", "item": {"type": "mcp_tool_call"}}),
            json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "Codex final text."}}),
            json.dumps(
                {
                    "type": "turn.completed",
                    "usage": {"input_tokens": 800, "cached_input_tokens": 500, "output_tokens": 120},
                }
            ),
            json.dumps(
                {
                    "type": "turn.completed",
                    "usage": {"input_tokens": 400, "cached_input_tokens": 300, "output_tokens": 80},
                }
            ),
        ]
    )
    x_res = codex.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (0, codex_jsonl, ""),
    )
    assert x_res.stdout == "Codex final text."
    assert x_res.telemetry is not None
    assert x_res.telemetry.turn_count == 2
    assert x_res.telemetry.tool_call_count == 2
    assert x_res.telemetry.input_tokens == 1200
    assert x_res.telemetry.cached_input_tokens == 800
    assert x_res.telemetry.output_tokens == 200
    assert x_res.telemetry.output_chars == len("Codex final text.")

    x_no_json = codex._extract_telemetry(codex_jsonl, json_output=False)
    assert x_no_json.input_tokens is None
    assert x_no_json.tool_call_count is None

    x_non_stream = codex.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (0, json.dumps({"type": "object", "properties": {"a": {"type": "string"}}}), ""),
    )
    assert x_non_stream.telemetry is not None
    assert x_non_stream.telemetry.tool_call_count is None

    x_unhashable = codex.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (
            0,
            "\n".join(
                [
                    json.dumps({"type": ["bad_list"]}),
                    json.dumps({"type": "item.completed", "item": {"type": [1, 2]}}),
                    json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "ok"}}),
                    json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 5}}),
                ]
            ),
            "",
        ),
    )
    assert x_unhashable.stdout == "ok"
    assert x_unhashable.telemetry is not None
    assert x_unhashable.telemetry.input_tokens == 10
    assert x_unhashable.telemetry.tool_call_count == 0

    # Codex JSONL events without an agent_message fail closed (stdout == "") while preserving telemetry
    x_no_agent_msg = codex.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (
            0,
            "\n".join(
                [
                    json.dumps({"type": "thread.started", "thread_id": "t-no-msg"}),
                    json.dumps({"type": "item.completed", "item": {"type": "command_execution", "command": "git status"}}),
                    json.dumps({"type": "turn.completed", "usage": {"input_tokens": 25, "output_tokens": 0}}),
                ]
            ),
            "",
        ),
    )
    assert x_no_agent_msg.exit_code == 0
    assert x_no_agent_msg.stdout == ""
    assert x_no_agent_msg.telemetry is not None
    assert x_no_agent_msg.telemetry.input_tokens == 25
    assert x_no_agent_msg.telemetry.tool_call_count == 1
    assert x_no_agent_msg.telemetry.turn_count == 1

    # Unhashable non-string JSON fields (list/dict) in Agy events must not raise TypeError
    # across either _extract_resolved_model or _extract_telemetry, and _uses_json_output gates stream-json.
    agy = AgyHarness()
    assert agy._uses_json_output(agy.build_command(prompt="p", system_prompt="s", cwd=tmp_path)) is True
    assert agy._uses_json_output(["agy", "--output-format", "text"]) is False
    a_text_only = agy._extract_telemetry(
        json.dumps({"event": "result", "result": {"ttft_ms": 920}}),
        json_output=False,
    )
    assert a_text_only.ttft_s is None
    a_unhashable_res = agy.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (
            0,
            "\n".join(
                [
                    json.dumps({"event": ["bad_event"], "model": "bad-m"}),
                    json.dumps({"event": "step_update", "step_update": {"step_type": {"nested": 1}}}),
                    json.dumps({"event": "result", "result": {"response": "ok", "ttft_s": 10**400}}),
                ]
            ),
            "",
        ),
    )
    assert a_unhashable_res.resolved_model is None
    assert a_unhashable_res.telemetry is not None
    assert a_unhashable_res.telemetry.tool_call_count == 0
    assert a_unhashable_res.telemetry.ttft_s is None

    # 3. Agy stream-json extracts step tool counts, ttft_ms, and camelCase modelUsage
    agy = AgyHarness()
    agy_stream = "\n".join(
        [
            json.dumps({"event": "init"}),
            json.dumps({"event": "step_update", "step_update": {"step_type": "read_file"}}),
            json.dumps({"event": "step_update", "step_update": {"step_type": "grep"}}),
            json.dumps({"event": "step_update", "step_update": {"step_type": "thinking"}}),
            json.dumps(
                {
                    "event": "result",
                    "result": {
                        "response": "Done",
                        "ttft_ms": 920,
                        "num_turns": 3,
                        "modelUsage": {
                            "gemini-3": {
                                "inputTokens": 900,
                                "cachedInputTokens": 450,
                                "outputTokens": 110,
                            }
                        },
                    },
                }
            ),
        ]
    )
    a_res = agy.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (0, agy_stream, ""),
    )
    assert a_res.telemetry is not None
    assert a_res.telemetry.ttft_s == 0.92
    assert a_res.telemetry.turn_count == 3
    assert a_res.telemetry.tool_call_count == 2
    assert a_res.telemetry.input_tokens == 900
    assert a_res.telemetry.cached_input_tokens == 450
    assert a_res.telemetry.output_tokens == 110

    # 4. PiHarness populates prompt_chars / output_chars cleanly
    pi_res = PiHarness().run(
        prompt="pi diff",
        system_prompt="pi role",
        cwd=tmp_path,
        executor=lambda *_: (0, "pi response", ""),
    )
    assert pi_res.telemetry is not None
    assert pi_res.telemetry.output_chars == len("pi response")
    assert pi_res.telemetry.prompt_chars > 0

    # 5. Non-telemetry JSON objects with `"type": "object"` yield tool_call_count is None in Agy stream-json
    schema_like = json.dumps({"type": "object", "properties": {"a": {"type": "string"}}})
    a_non_stream = agy.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (0, schema_like, ""),
    )
    assert a_non_stream.telemetry is not None
    assert a_non_stream.telemetry.tool_call_count is None

    # 6. Agy outer result envelope retains top-level stats alongside nested result mapping
    agy_outer_stats = json.dumps(
        {
            "event": "result",
            "result": {"response": "ok"},
            "stats": {"ttft_ms": 500, "num_turns": 2},
            "usage": {"input_tokens": 300, "cached_input_tokens": 120, "output_tokens": 40},
        }
    )
    a_outer = agy.run(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        executor=lambda *_: (0, agy_outer_stats, ""),
    )
    assert a_outer.telemetry is not None
    assert a_outer.telemetry.ttft_s == 0.5
    assert a_outer.telemetry.turn_count == 2
    assert a_outer.telemetry.input_tokens == 300
    assert a_outer.telemetry.cached_input_tokens == 120


def test_pi_harness_no_tools_flag_and_get_harness(tmp_path: Path) -> None:
    from anvil_review.harnesses import get_harness

    default_pi = get_harness("pi")
    cmd_default = default_pi.build_command(
        prompt="p", system_prompt="s", cwd=tmp_path, model="anvil/llm.primary", effort="low"
    )
    assert "--tools" in cmd_default
    assert "read,grep,ls" in cmd_default
    assert "--no-tools" not in cmd_default

    notools_pi = get_harness("pi", no_tools=True)
    cmd_notools = notools_pi.build_command(
        prompt="p", system_prompt="s", cwd=tmp_path, model="anvil/llm.primary", effort="low"
    )
    assert "--no-tools" in cmd_notools
    assert "--tools" not in cmd_notools
    assert "read,grep,ls" not in cmd_notools



@pytest.mark.parametrize(
    ("reason", "text", "expected"),
    [
        ("length", "", "budget exhausted before a final answer"),
        ("length", '{"recommendation":"Approve"}', "budget exhausted during the final answer"),
        ("max_tokens", "", "budget exhausted"),
        ("error", "", "assistant error"),
        ("aborted", "partial", "stopReason=aborted"),
        ("toolUse", "checking files", "stopReason=toolUse"),
        ("stop", "", "empty output"),
        ("stop", "final", None),
    ],
)
def test_pi_uses_terminal_assistant_only(
    tmp_path: Path, reason: str, text: str, expected: str | None,
) -> None:
    prior = {"role": "assistant", "content": "stale", "stopReason": "toolUse", "usage": {"output": 9}}
    final = {
        "role": "assistant", "stopReason": reason, "errorMessage": "private detail",
        "content": [{"type": "thinking", "thinking": "private\u2028thought"}, {"type": "text", "text": text}],
        "usage": {"output": 65536, "reasoning": 65536 if not text else 65530},
    }
    stream = "\n".join(json.dumps({"type": "message_end", "message": msg}, ensure_ascii=False)
                       for msg in (prior, final, {"role": "toolResult", "content": "ignore"}))
    result = PiHarness().run(prompt="p", system_prompt="s", cwd=tmp_path, executor=lambda *_: (0, stream, ""))
    assert result.telemetry is not None
    assert result.telemetry.output_tokens == 65545
    assert result.telemetry.last_output_tokens == 65536
    assert result.telemetry.last_reasoning_tokens == final["usage"]["reasoning"]
    assert result.telemetry.output_chars == (0 if expected else len(text))
    assert result.stdout == ("" if expected else text)
    assert "private" not in str(result.to_dict())
    if expected:
        assert result.exit_code != 0
        assert expected in result.stderr
    else:
        assert result.exit_code == 0
    if reason in {"length", "max_tokens"}:
        assert "output=65536" in result.stderr and "reasoning=" in result.stderr
    else:
        assert "exhausted" not in result.stderr


def test_pi_missing_usage_retry_abort_and_timeout(tmp_path: Path) -> None:
    def invoke(stream: str, code: int = 0, error: str = "") -> HarnessResult:
        return PiHarness().run(prompt="p", system_prompt="s", cwd=tmp_path,
                               executor=lambda *_: (code, stream, error))

    first = json.dumps({"type": "message_end", "message": {
        "role": "assistant", "stopReason": "error", "usage": {"output": 20, "reasoning": 19},
    }})
    last = json.dumps({"type": "message_end", "message": {
        "role": "assistant", "stopReason": "stop", "content": "answer",
    }})
    recovered = invoke(first + "\n" + last)
    assert recovered.exit_code == 0 and recovered.stdout == "answer"
    assert recovered.telemetry.last_output_tokens is None
    assert recovered.telemetry.last_reasoning_tokens is None
    assert invoke(last + '\n{"type":"agent_settled","aborted":true}').exit_code == 1
    assert invoke('{"type":"agent_start"}').exit_code == 1
    timed_out = invoke(first, 124, "timed out")
    assert timed_out.exit_code == 124 and timed_out.stderr == "timed out"


def test_pi_reserve_only_loads_the_packaged_hook_for_the_local_model(tmp_path: Path, monkeypatch) -> None:
    import anvil_review.harnesses as adapters

    with pytest.raises(ValueError):
        PiHarness(answer_reserve=-1)
    pi = PiHarness(answer_reserve=4096)
    params = dict(prompt="p", system_prompt="s", cwd=tmp_path, model="anvil/llm.primary")
    command = pi.build_command(**params)
    hook = Path(command[command.index("--extension") + 1])
    assert hook.parent == Path(adapters.__file__).resolve().parent
    assert hook.is_file() and hook.name == "pi_answer_reserve.mjs"
    assert "--no-extensions" in command and "read,grep,ls" in command
    assert "--extension" not in pi.build_command(**params, effort="off")
    assert "--extension" not in pi.build_command(**{**params, "model": "another/model"})
    assert "--extension" not in PiHarness(answer_reserve=0).build_command(**params)
    monkeypatch.setattr(adapters, "_PI_RESERVE_HOOK", tmp_path / "missing.mjs")
    with pytest.raises(HarnessError, match="missing"):
        pi.build_command(**params)


@pytest.mark.parametrize(
    ("marker", "reasoning", "error"),
    [("", 10, "did not confirm"), ("thinking_budget=99 max_tokens=100", 1, "reserve enough"),
     ("thinking_budget=80 max_tokens=100", 81, "exceeded"), ("thinking_budget=80 max_tokens=100", 80, None)],
)
def test_pi_checks_the_request_and_measured_usage(tmp_path: Path, marker, reasoning, error) -> None:
    event = json.dumps({"type": "message_end", "message": {
        "role": "assistant", "content": "done", "stopReason": "stop",
        "usage": {"completion_tokens": reasoning + 1, "completion_tokens_details": {"reasoning_tokens": reasoning}},
    }})
    result = PiHarness(answer_reserve=20).run(
        prompt="p", system_prompt="s", cwd=tmp_path, model="anvil/llm.primary",
        executor=lambda *_: (0, event, f"anvil-review: {marker}" if marker else ""),
    )
    assert result.telemetry.last_reasoning_tokens == reasoning
    if error:
        assert result.exit_code == 1 and error in result.stderr and not result.stdout
    else:
        assert result.exit_code == 0 and result.stdout == "done" and not result.stderr
        assert result.telemetry.thinking_budget == 80 and result.telemetry.answer_reserve == 20


def test_pi_request_hook_preserves_total_and_guards_every_turn(tmp_path: Path) -> None:
    import shutil

    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is needed to execute the Pi extension fixture")
    cmd = PiHarness(answer_reserve=4096).build_command(
        prompt="", system_prompt="", model="anvil/llm.primary", cwd=tmp_path,
    )
    script = """
        import { pathToFileURL } from "node:url";
        const { default: install } = await import(pathToFileURL(process.argv[1]));
        let handle;
        install({registerFlag() {}, getFlag: () => "4096", on: (_, fn) => { handle = fn; }});
        const model = {provider: "anvil", id: "llm.primary", api: "openai-completions"};
        for (const settings of JSON.parse(process.argv[2])) {
            const payload = {model: model.id, reasoning_effort: "low", ...settings};
            console.log(JSON.stringify(handle({payload}, {model})));
        }
    """

    def run_hook(payloads):
        return subprocess.run(
            [node, "--input-type=module", "-e", script, cmd[cmd.index("--extension") + 1], json.dumps(payloads)],
            capture_output=True, text=True, cwd=tmp_path, env=build_sanitized_env(),
        )

    requests = [{"max_tokens": 65536}, {"max_completion_tokens": 16384},
                {"max_tokens": 8192, "thinking_budget": 1024}]
    result = run_hook(requests)
    assert result.returncode == 0, result.stderr
    assert [json.loads(line) for line in result.stdout.splitlines()] == [
        {**request, "model": "llm.primary", "reasoning_effort": "low", "thinking_budget": budget}
        for request, budget in zip(requests, [61440, 12288, 1024])
    ]
    for invalid in [{}, {"max_tokens": 4096}, {"max_tokens": 8200.5}, {"max_tokens": False},
                    {"max_tokens": 9000, "max_completion_tokens": 9000},
                    {"max_tokens": 8192, "thinking_token_budget": 7000},
                    {"max_tokens": 8192, "thinking_budget": -1}, {"max_tokens": 8192, "model": "other"}]:
        rejected = run_hook([invalid])
        assert rejected.returncode == 78 and not rejected.stdout


def test_pi_reserve_requires_evidence_across_tool_turns(tmp_path: Path) -> None:
    messages = [
        {"role": "assistant", "content": "checking", "stopReason": "toolUse"},
        {"role": "assistant", "content": "done", "stopReason": "stop"},
    ]
    stream = "\n".join(
        json.dumps(event) for message in messages for event in
        ({"type": "turn_start"}, {"type": "message_end", "message": message})
    )
    marker = "anvil-review: thinking_budget=80 max_tokens=100"

    def invoke(markers):
        return PiHarness(answer_reserve=20).run(
            prompt="p", system_prompt="s", cwd=tmp_path, model="anvil/llm.primary",
            executor=lambda *_: (0, stream, "\n".join(markers)),
        )

    assert "every turn" in invoke([marker]).stderr
    assert "reserve enough" in invoke([marker.replace("80", "99"), marker]).stderr
    assert invoke([marker, marker]).stdout == "done"
    assert invoke([marker] * 3).stdout == "done"  # A retry adds a request inside a turn.


def test_pi_native_limit_and_incomplete_retry_cannot_reuse_prior_answer(tmp_path: Path) -> None:
    pi = PiHarness()
    native = json.dumps({"type": "message_end", "message": {
        "role": "assistant", "stopReason": "stop", "rawStopReason": "max_output_tokens",
        "content": "partial",
    }})
    result = pi.run(prompt="p", system_prompt="s", cwd=tmp_path,
                    executor=lambda *_: (1, native, "no answer"))
    assert result.exit_code == 1 and "budget exhausted" in result.stderr
    assert result.telemetry.last_reasoning_tokens is None
    assert not pi._extract_stdout(native)
    complete = native.replace("max_output_tokens", "stop")
    assert pi._extract_stdout(complete) == "partial"
    assert not pi._extract_stdout(complete + '\n{"type":"turn_start"}')
