"""Tests for direct read-only CLI harness adapters."""

from __future__ import annotations

import pytest

from anvil_review.harnesses import (
    AgyHarness,
    ClaudeHarness,
    CodexHarness,
    HarnessError,
    MockHarness,
    PiHarness,
    get_harness,
    probe_harnesses,
)


def test_claude_command_preserves_oauth_and_forces_read_only_plan_mode() -> None:
    cmd = ClaudeHarness().build_command(
        prompt="check diff",
        system_prompt="role text",
        cwd="/tmp/repo",
        model="sonnet",
        effort="high",
    )
    assert cmd[0] == "claude"
    assert "--bare" not in cmd
    assert "--permission-mode" in cmd
    assert cmd[cmd.index("--permission-mode") + 1] == "plan"
    assert "--tools" in cmd
    assert cmd[cmd.index("--tools") + 1] == "Read,Glob,Grep"
    assert "--strict-mcp-config" in cmd
    assert cmd[cmd.index("--mcp-config") + 1] == '{"mcpServers":{}}'
    assert "--no-session-persistence" in cmd
    assert "--disable-slash-commands" in cmd
    assert "--append-system-prompt" in cmd
    assert cmd[cmd.index("--append-system-prompt") + 1] == "role text"
    assert cmd[cmd.index("--model") + 1] == "sonnet"
    assert cmd[cmd.index("--effort") + 1] == "high"


def test_codex_command_uses_read_only_sandbox_and_ephemeral() -> None:
    cmd = CodexHarness().build_command(
        prompt="check diff",
        system_prompt="role text",
        cwd="/tmp/repo",
        model="gpt-5.4",
        effort="medium",
        output_file="/tmp/out.md",
    )
    assert cmd[:4] == ["codex", "exec", "--sandbox", "read-only"]
    assert "--ephemeral" in cmd
    assert cmd[cmd.index("-o") + 1] == "/tmp/out.md"
    assert cmd[cmd.index("-C") + 1] == "/tmp/repo"
    assert cmd[cmd.index("-m") + 1] == "gpt-5.4"
    assert 'model_reasoning_effort="medium"' in cmd
    assert cmd[-1] == "-"


def test_agy_command_attaches_prompt_to_dash_p_and_uses_plan_sandbox() -> None:
    cmd = AgyHarness().build_command(
        prompt="inspect patch",
        system_prompt="sys role",
        cwd="/tmp/repo",
        model="gemini-3-pro",
        effort="high",
    )
    assert cmd[0] == "agy"
    assert any(part.startswith("-p=sys role\n\ninspect patch") for part in cmd)
    assert cmd[cmd.index("--mode") + 1] == "plan"
    assert "--sandbox" in cmd
    assert "--disable-slash-commands" in cmd


def test_pi_command_restricts_to_read_tool_and_ephemeral() -> None:
    cmd = PiHarness().build_command(
        prompt="audit",
        system_prompt="role",
        cwd="/tmp/repo",
        model="provider/id",
        effort="high",
    )
    assert cmd[0] == "pi"
    assert "--no-session" in cmd
    assert cmd[cmd.index("--tools") + 1] == "read"
    assert cmd[cmd.index("--append-system-prompt") + 1] == "role"
    assert cmd[cmd.index("--thinking") + 1] == "high"


def test_registry_lookup_and_probe() -> None:
    assert isinstance(get_harness("mock"), MockHarness)
    probe = probe_harnesses()
    assert {"claude", "codex", "agy", "pi", "mock"} <= set(probe)
    assert probe["mock"]["available"] is True
    with pytest.raises(HarnessError):
        get_harness("nonexistent")
