"""Tests for pluggable isolation layer and disposable NVIDIA OpenShell backend."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

from anvil_review.sandbox import (
    LocalExecutor,
    OpenShellExecutor,
    SandboxConfig,
    SandboxError,
    SandboxReceipt,
    create_executor,
)


def _init_git_repo(repo: Path) -> tuple[str, str]:
    """Create a temporary git repo with two commits and untracked host secrets."""
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo), "init"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test User"], check=True)

    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "v1"], check=True, stdout=subprocess.DEVNULL)
    sha1 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "v2"], check=True, stdout=subprocess.DEVNULL)
    sha2 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    # Untracked host secret and dirty file that must never enter git archive staging.
    (repo / ".env").write_text("API_KEY=host-secret\n", encoding="utf-8")
    (repo / "dirty.txt").write_text("uncommitted\n", encoding="utf-8")
    return sha1, sha2


def test_sandbox_config_validation_and_factory() -> None:
    with pytest.raises(SandboxError):
        SandboxConfig(backend="docker")
    with pytest.raises(SandboxError):
        SandboxConfig(workspace_dir="relative/path")

    assert isinstance(create_executor(SandboxConfig(backend="local")), LocalExecutor)
    assert isinstance(create_executor(SandboxConfig(backend="openshell")), OpenShellExecutor)
    with pytest.raises(SandboxError):
        LocalExecutor(SandboxConfig(backend="openshell"))
    with pytest.raises(SandboxError):
        OpenShellExecutor(SandboxConfig(backend="local"))


def test_local_executor_process_group_stdin_and_allowlisted_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANVIL_TEST_HOST_SECRET", "do-not-leak")
    executor = LocalExecutor()
    parent_pgid = os.getpgid(os.getpid())

    script = (
        "import json, os, sys; "
        "data = sys.stdin.read(); "
        "print(json.dumps({"
        "'stdin': data, "
        "'pgid': os.getpgid(0), "
        "'pid': os.getpid(), "
        "'has_secret': 'ANVIL_TEST_HOST_SECRET' in os.environ, "
        "'explicit': os.environ.get('EXPLICIT_VAR'), "
        "'has_path': 'PATH' in os.environ"
        "}))"
    )
    receipt = executor.execute(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        stdin_text="review prompt payload",
        env={"EXPLICIT_VAR": "ok"},
    )

    assert isinstance(receipt, SandboxReceipt)
    assert receipt.backend == "local"
    assert receipt.sandbox_name is None
    assert receipt.exit_code == 0
    assert receipt.cancelled is False
    assert receipt.custody_verified is True
    assert receipt.teardown_status == "completed"

    payload = json.loads(receipt.stdout)
    assert payload["stdin"] == "review prompt payload"
    assert payload["pgid"] == payload["pid"]
    assert payload["pgid"] != parent_pgid
    assert payload["has_secret"] is False
    assert payload["explicit"] == "ok"
    assert payload["has_path"] is True


def test_local_executor_timeout_kills_process_group(tmp_path: Path) -> None:
    executor = LocalExecutor(grace_period_s=0.1)
    receipt = executor.execute(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=tmp_path,
        timeout_s=1,
    )
    assert receipt.exit_code == 124
    assert receipt.cancelled is False
    assert receipt.custody_verified is True
    assert receipt.teardown_status == "timed_out"
    assert "timed out" in receipt.stderr.lower()


def test_local_executor_cancel_escalates_sigterm_to_sigkill(tmp_path: Path) -> None:
    executor = LocalExecutor(grace_period_s=0.15)
    marker = tmp_path / "started.txt"
    script = (
        "import pathlib, signal, time; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        f"pathlib.Path({str(marker)!r}).write_text('ready'); "
        "time.sleep(30)"
    )

    def _trigger_cancel() -> None:
        deadline = time.monotonic() + 3.0
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        executor.cancel()

    t = threading.Thread(target=_trigger_cancel, daemon=True)
    t.start()
    receipt = executor.execute([sys.executable, "-c", script], cwd=tmp_path, timeout_s=15)
    t.join(timeout=2.0)

    assert receipt.cancelled is True
    assert receipt.custody_verified is True
    assert receipt.teardown_status == "cancelled"
    assert receipt.exit_code != 0


def test_local_executor_cancel_token_before_and_during_execution(tmp_path: Path) -> None:
    executor = LocalExecutor(grace_period_s=0.1)
    pre_token = threading.Event()
    pre_token.set()
    pre_receipt = executor.execute(
        [sys.executable, "-c", "print('should not run')"],
        cwd=tmp_path,
        cancel_token=pre_token,
    )
    assert pre_receipt.cancelled is True
    assert pre_receipt.stdout == ""

    live_token = threading.Event()
    timer = threading.Timer(0.15, live_token.set)
    timer.start()
    try:
        live_receipt = executor.execute(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            cwd=tmp_path,
            timeout_s=15,
            cancel_token=live_token,
        )
    finally:
        timer.cancel()
    assert live_receipt.cancelled is True
    assert live_receipt.custody_verified is True


def test_openshell_fails_closed_when_binary_or_gateway_or_policy_missing(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)

    # 1. Missing binary never falls back to local execution.
    exec_no_bin = OpenShellExecutor(
        SandboxConfig(backend="openshell", openshell_binary="nonexistent-openshell"),
        which=lambda _: None,
    )
    with pytest.raises(SandboxError, match="not found on PATH"):
        exec_no_bin.execute(["echo", "hi"], cwd=repo)

    # 2. Gateway status check failure fails closed.
    calls: list[list[str]] = []

    def fail_gateway(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        calls.append(cmd)
        return (1, "", "gateway unreachable")

    exec_bad_gw = OpenShellExecutor(
        SandboxConfig(backend="openshell", gateway="gw-test"),
        which=lambda b: f"/usr/bin/{b}",
        runner=fail_gateway,
    )
    with pytest.raises(SandboxError, match="gateway check failed"):
        exec_bad_gw.execute(["echo", "hi"], cwd=repo)
    assert calls[0][:4] == ["openshell", "status", "-o", "json"]
    assert "--gateway" in calls[0]

    # 3. Missing policy file fails closed.
    exec_bad_policy = OpenShellExecutor(
        SandboxConfig(backend="openshell", policy_path=str(tmp_path / "missing-policy.yaml")),
        which=lambda b: f"/usr/bin/{b}",
        runner=lambda cmd, **kw: (0, "{}", ""),
    )
    with pytest.raises(SandboxError, match="policy file does not exist"):
        exec_bad_policy.execute(["echo", "hi"], cwd=repo)


@pytest.mark.parametrize(
    "bad_name",
    ["default", "main", "prod", "production", "durable", "shared", "my-prod-box", "team_shared"],
)
def test_openshell_refuses_protected_sandbox_names(bad_name: str, tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    with pytest.raises(SandboxError):
        OpenShellExecutor(
            SandboxConfig(backend="openshell"),
            sandbox_name=bad_name,
            which=lambda b: f"/usr/bin/{b}",
            runner=lambda cmd, **kw: (0, "{}", ""),
        )


def test_openshell_stages_clean_git_archive_and_preserves_confinement_flags(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    sha1, _sha2 = _init_git_repo(repo)
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\n", encoding="utf-8")

    recorded: list[dict[str, Any]] = []
    staged_snapshot: dict[str, Any] = {}

    def fake_runner(
        cmd: list[str],
        *,
        cwd: Path | None = None,
        stdin_text: str | None = None,
        timeout_s: float | None = None,
    ) -> tuple[int, str, str]:
        recorded.append({"cmd": list(cmd), "cwd": cwd, "stdin": stdin_text, "timeout_s": timeout_s})
        sub = cmd[1:3]
        if cmd[1] == "status":
            return (0, '{"status":"ready"}', "")
        if sub == ["sandbox", "create"]:
            return (0, "", "")
        if sub == ["sandbox", "upload"]:
            staged_dir = Path(cmd[-2])
            staged_snapshot["files"] = sorted(
                str(p.relative_to(staged_dir)) for p in staged_dir.rglob("*")
            )
            staged_snapshot["app_py"] = (staged_dir / "app.py").read_text(encoding="utf-8")
            return (0, "", "")
        if sub == ["sandbox", "exec"]:
            return (0, "review output", "")
        if sub == ["sandbox", "stop"]:
            return (0, "", "")
        if sub == ["sandbox", "delete"]:
            return (0, "", "")
        if sub == ["sandbox", "get"]:
            return (1, "", "sandbox not found")
        raise AssertionError(f"Unexpected command: {cmd}")

    cfg = SandboxConfig(
        backend="openshell",
        gateway="gw-local",
        template="review-base",
        policy_path=str(policy),
        providers=("anthropic-ro", "openai-ro"),
        cpu="2",
        memory="4Gi",
        workspace_dir="/workspace",
    )
    executor = OpenShellExecutor(
        cfg,
        which=lambda b: f"/usr/bin/{b}",
        runner=fake_runner,
    )

    inner_cmd = [
        "claude",
        "-p",
        "--permission-mode",
        "plan",
        "--tools",
        "Read,Glob,Grep",
        "--strict-mcp-config",
    ]
    receipt = executor.execute(
        inner_cmd,
        cwd=repo,
        stdin_text="Audit this PR cold.",
        env={"REVIEW_STAGE": "code_correctness"},
        timeout_s=180,
        head_sha=sha1,
    )

    assert receipt.backend == "openshell"
    assert receipt.sandbox_name is not None
    assert receipt.sandbox_name.startswith("anvil-rev-")
    assert receipt.exit_code == 0
    assert receipt.stdout == "review output"
    assert receipt.cancelled is False
    assert receipt.custody_verified is True
    assert receipt.teardown_status == "deleted"
    assert receipt.staged_archive_sha256 is not None
    assert len(receipt.staged_archive_sha256) == 64

    # Verify clean git-archive snapshot at sha1 (no .git, no .env, no dirty.txt, v1 content).
    assert staged_snapshot["files"] == ["app.py"]
    assert staged_snapshot["app_py"] == "VALUE = 1\n"

    # Verify exact openshell CLI sequence & flags.
    cmds = [entry["cmd"] for entry in recorded]
    assert cmds[0][:4] == ["openshell", "status", "-o", "json"]
    create_cmd = cmds[1]
    assert create_cmd[:6] == ["openshell", "sandbox", "create", "--name", receipt.sandbox_name, "--no-tty"]
    assert "--template" in create_cmd and create_cmd[create_cmd.index("--template") + 1] == "review-base"
    assert "--policy" in create_cmd and create_cmd[create_cmd.index("--policy") + 1] == str(policy)
    assert create_cmd.count("--provider") == 2
    assert "--cpu" in create_cmd and create_cmd[create_cmd.index("--cpu") + 1] == "2"
    assert "--memory" in create_cmd and create_cmd[create_cmd.index("--memory") + 1] == "4Gi"
    assert "--gateway" in create_cmd and create_cmd[create_cmd.index("--gateway") + 1] == "gw-local"

    upload_cmd = cmds[2]
    assert upload_cmd[:4] == ["openshell", "sandbox", "upload", "--no-git-ignore"]
    assert upload_cmd[-3] == receipt.sandbox_name
    assert upload_cmd[-1] == "/workspace"

    exec_entry = recorded[3]
    exec_cmd = exec_entry["cmd"]
    assert exec_cmd[:5] == ["openshell", "sandbox", "exec", "-n", receipt.sandbox_name]
    assert "--no-tty" in exec_cmd
    assert "--no-login-shell" in exec_cmd
    assert exec_cmd[exec_cmd.index("--workdir") + 1] == "/workspace"
    assert exec_cmd[exec_cmd.index("--timeout") + 1] == "180"
    assert exec_cmd[exec_cmd.index("--env") + 1] == "REVIEW_STAGE=code_correctness"
    sep = exec_cmd.index("--")
    assert exec_cmd[sep + 1 :] == inner_cmd
    assert exec_entry["stdin"] == "Audit this PR cold."

    assert cmds[4][:3] == ["openshell", "sandbox", "stop"]
    assert cmds[5][:3] == ["openshell", "sandbox", "delete"]
    assert cmds[6][:5] == ["openshell", "sandbox", "get", "-o", "json"]


def test_openshell_timeout_cancel_and_upload_failure_always_verify_custody(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)

    # 1. Timeout during exec still runs stop + delete + get.
    seen_timeout_ops: list[tuple[str, ...]] = []

    def timeout_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        if cmd[1] == "status":
            return (0, "{}", "")
        op = (cmd[1], cmd[2])
        seen_timeout_ops.append(op)
        if op == ("sandbox", "exec"):
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=5, output="partial", stderr="")
        if op == ("sandbox", "get"):
            return (0, '{"status": "stopped"}', "")
        return (0, "", "")

    exec_to = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=timeout_runner,
    )
    res_to = exec_to.execute(["codex", "exec", "--sandbox", "read-only"], cwd=repo, timeout_s=5)
    assert res_to.exit_code == 124
    assert res_to.custody_verified is True
    assert res_to.teardown_status == "stopped"
    assert seen_timeout_ops == [
        ("sandbox", "create"),
        ("sandbox", "upload"),
        ("sandbox", "exec"),
        ("sandbox", "stop"),
        ("sandbox", "delete"),
        ("sandbox", "get"),
    ]

    # 2. Cancel during exec triggers stop + delete + get and records cancelled=True.
    cancel_token = threading.Event()
    seen_cancel_ops: list[tuple[str, ...]] = []

    def cancel_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        if cmd[1] == "status":
            return (0, "{}", "")
        op = (cmd[1], cmd[2])
        seen_cancel_ops.append(op)
        if op == ("sandbox", "exec"):
            cancel_token.set()
            return (0, "", "")
        if op == ("sandbox", "get"):
            return (1, "", "not found")
        return (0, "", "")

    exec_cancel = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=cancel_runner,
    )
    res_cancel = exec_cancel.execute(["pi", "-p", "--tools", "read"], cwd=repo, cancel_token=cancel_token)
    assert res_cancel.cancelled is True
    assert res_cancel.exit_code == 130
    assert res_cancel.custody_verified is True
    assert res_cancel.teardown_status == "deleted"
    assert seen_cancel_ops[-3:] == [
        ("sandbox", "stop"),
        ("sandbox", "delete"),
        ("sandbox", "get"),
    ]

    # 3. Upload failure after create still executes stop + delete + get before raising.
    seen_upload_fail_ops: list[tuple[str, ...]] = []

    def upload_fail_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        if cmd[1] == "status":
            return (0, "{}", "")
        op = (cmd[1], cmd[2])
        seen_upload_fail_ops.append(op)
        if op == ("sandbox", "upload"):
            return (1, "", "upload error")
        return (0, "", "")

    exec_uf = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=upload_fail_runner,
    )
    with pytest.raises(SandboxError, match="Failed to upload"):
        exec_uf.execute(["echo", "hi"], cwd=repo)
    assert seen_upload_fail_ops == [
        ("sandbox", "create"),
        ("sandbox", "upload"),
        ("sandbox", "stop"),
        ("sandbox", "delete"),
        ("sandbox", "get"),
    ]


def test_openshell_reports_teardown_failed_when_sandbox_still_running(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)

    def stuck_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        if cmd[1] == "status":
            return (0, "{}", "")
        op = (cmd[1], cmd[2])
        if op in {("sandbox", "stop"), ("sandbox", "delete")}:
            return (1, "", "permission denied")
        if op == ("sandbox", "get"):
            return (0, '{"status": "running"}', "")
        return (0, "", "")

    executor = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=stuck_runner,
    )
    receipt = executor.execute(["echo", "ok"], cwd=repo)
    assert receipt.exit_code == 0
    assert receipt.custody_verified is False
    assert receipt.teardown_status == "teardown_failed"


def test_openshell_non_git_cwd_fails_closed(tmp_path: Path) -> None:
    not_a_repo = tmp_path / "plain"
    not_a_repo.mkdir()
    executor = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=lambda cmd, **kw: (0, "{}", ""),
    )
    with pytest.raises(SandboxError, match="git archive"):
        executor.execute(["echo", "hi"], cwd=not_a_repo)
