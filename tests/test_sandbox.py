"""Tests for pluggable isolation layer and disposable NVIDIA OpenShell backend."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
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


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def test_sandbox_config_validation_and_factory() -> None:
    with pytest.raises(SandboxError):
        SandboxConfig(backend="docker")
    with pytest.raises(SandboxError):
        SandboxConfig(workspace_dir="relative/path")
    with pytest.raises(SandboxError, match="cannot combine 'template'"):
        SandboxConfig(backend="openshell", template="review-base", cpu="2")
    with pytest.raises(SandboxError, match="cannot combine 'template'"):
        SandboxConfig(backend="openshell", template="review-base", memory="4Gi")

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


def test_local_executor_permission_and_invalid_launch_errors(tmp_path: Path) -> None:
    executor = LocalExecutor()
    non_exec = tmp_path / "script.sh"
    non_exec.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    non_exec.chmod(0o644)

    perm_receipt = executor.execute([str(non_exec)], cwd=tmp_path)
    assert perm_receipt.exit_code == 126

    with pytest.raises(SandboxError, match="Failed to launch"):
        executor.execute(["bad\x00cmd"], cwd=tmp_path)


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


def test_local_executor_kills_child_outliving_leader_holding_pipes(tmp_path: Path) -> None:
    executor = LocalExecutor(grace_period_s=0.1)
    child_pid_file = tmp_path / "child.pid"
    child_code = (
        "import os, pathlib, time; "
        f"pathlib.Path({str(child_pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8'); "
        "time.sleep(30)"
    )
    leader_code = (
        "import subprocess, sys; "
        f"subprocess.Popen([sys.executable, '-c', {child_code!r}], stdout=sys.stdout, stderr=sys.stderr); "
        "sys.exit(0)"
    )

    receipt = executor.execute([sys.executable, "-c", leader_code], cwd=tmp_path, timeout_s=1)
    assert receipt.exit_code == 124
    assert receipt.custody_verified is True
    assert receipt.teardown_status == "timed_out"

    child_pid = int(child_pid_file.read_text(encoding="utf-8"))
    time.sleep(0.05)
    assert _pid_alive(child_pid) is False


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

    exec_no_bin = OpenShellExecutor(
        SandboxConfig(backend="openshell", openshell_binary="nonexistent-openshell"),
        which=lambda _: None,
    )
    with pytest.raises(SandboxError, match="not found on PATH"):
        exec_no_bin.execute(["echo", "hi"], cwd=repo)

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

    exec_disconnected = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=lambda cmd, **kw: (0, '{"status": "disconnected"}', ""),
    )
    with pytest.raises(SandboxError, match="not connected"):
        exec_disconnected.execute(["echo", "hi"], cwd=repo)

    exec_bad_policy = OpenShellExecutor(
        SandboxConfig(backend="openshell", policy_path=str(tmp_path / "missing-policy.yaml")),
        which=lambda b: f"/usr/bin/{b}",
        runner=lambda cmd, **kw: (0, '{"status": "connected"}', ""),
    )
    with pytest.raises(SandboxError, match="policy file does not exist"):
        exec_bad_policy.execute(["echo", "hi"], cwd=repo)


@pytest.mark.parametrize(
    "bad_name",
    [
        "default",
        "main",
        "prod",
        "production",
        "durable",
        "shared",
        "my-prod-box",
        "team_shared",
        "Anvil-Rev-1",
        " anvil-rev-1 ",
    ],
)
def test_openshell_refuses_protected_or_unnormalized_sandbox_names(
    bad_name: str, tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    with pytest.raises(SandboxError):
        OpenShellExecutor(
            SandboxConfig(backend="openshell"),
            sandbox_name=bad_name,
            which=lambda b: f"/usr/bin/{b}",
            runner=lambda cmd, **kw: (0, '{"status": "connected"}', ""),
        )


@pytest.mark.parametrize(
    "bad_env",
    [
        {"OPENAI_API_KEY": "sk-123"},
        {"GITHUB_TOKEN": "ghp_123"},
        {"MY_SECRET": "abc"},
        {"DB_PASSWORD": "pw"},
        {"CLOUD_CREDENTIAL": "cred"},
        {"authorization": "Bearer x"},
        {"--flag-inject": "1"},
        {"BAD\x00KEY": "1"},
        {"SAFE": "line1\nline2"},
    ],
)
def test_openshell_rejects_secret_and_malformed_env_vars(
    bad_env: dict[str, str], tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    executor = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=lambda cmd, **kw: (0, '{"status": "connected"}', ""),
    )
    with pytest.raises(SandboxError):
        executor.execute(["echo", "hi"], cwd=repo, env=bad_env)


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
            return (0, '{"status":"connected"}', "")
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

    assert staged_snapshot["files"] == ["app.py"]
    assert staged_snapshot["app_py"] == "VALUE = 1\n"

    cmds = [entry["cmd"] for entry in recorded]
    assert cmds[0][:4] == ["openshell", "status", "-o", "json"]
    create_cmd = cmds[1]
    assert create_cmd[:7] == [
        "openshell",
        "sandbox",
        "create",
        "--name",
        receipt.sandbox_name,
        "--detach",
        "--no-tty",
    ]
    assert "--no-auto-providers" in create_cmd
    assert "--policy" in create_cmd and create_cmd[create_cmd.index("--policy") + 1] == str(policy)
    assert create_cmd.count("--provider") == 2
    assert "--cpu" in create_cmd and create_cmd[create_cmd.index("--cpu") + 1] == "2"
    assert "--memory" in create_cmd and create_cmd[create_cmd.index("--memory") + 1] == "4Gi"
    assert "--gateway" in create_cmd and create_cmd[create_cmd.index("--gateway") + 1] == "gw-local"

    template_cmd = OpenShellExecutor(
        SandboxConfig(backend="openshell", template="review-base")
    ).build_create_command("anvil-rev-1234567890ab")
    assert "--detach" in template_cmd
    assert template_cmd[template_cmd.index("--template") + 1] == "review-base"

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


def test_openshell_staging_handles_empty_commit_and_rejects_worktree_and_dash_refs(
    tmp_path: Path,
) -> None:
    empty_repo = tmp_path / "empty-repo"
    empty_repo.mkdir()
    subprocess.run(["git", "-C", str(empty_repo), "init"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(empty_repo), "config", "user.email", "t@e.test"], check=True)
    subprocess.run(["git", "-C", str(empty_repo), "config", "user.name", "Test"], check=True)
    subprocess.run(
        ["git", "-C", str(empty_repo), "commit", "--allow-empty", "-m", "empty"],
        check=True,
        stdout=subprocess.DEVNULL,
    )

    staged_files: list[str] = ["sentinel"]

    def fake_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        if cmd[1] == "status":
            return (0, '{"status":"connected"}', "")
        if cmd[1:3] == ["sandbox", "upload"]:
            staged_dir = Path(cmd[-2])
            staged_files.clear()
            staged_files.extend(str(p.relative_to(staged_dir)) for p in staged_dir.rglob("*"))
            return (0, "", "")
        if cmd[1:3] == ["sandbox", "get"]:
            return (1, "", "not found")
        return (0, "", "")

    executor = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=fake_runner,
    )

    with pytest.raises(SandboxError, match="WORKTREE"):
        executor.execute(["echo", "hi"], cwd=empty_repo, head_sha="WORKTREE")

    with pytest.raises(SandboxError, match="Invalid git ref"):
        executor.execute(["echo", "hi"], cwd=empty_repo, head_sha="--output=/tmp/evil")

    receipt = executor.execute(["echo", "hi"], cwd=empty_repo, head_sha="HEAD")
    assert receipt.exit_code == 0
    assert receipt.custody_verified is True
    assert staged_files == []


def test_openshell_timeout_cancel_and_failures_always_verify_custody(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)

    seen_timeout_ops: list[tuple[str, ...]] = []

    def timeout_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        if cmd[1] == "status":
            return (0, '{"status":"connected"}', "")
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

    # Partial create failure also attempts best-effort stop + delete + get.
    seen_create_fail_ops: list[tuple[str, ...]] = []

    def create_fail_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        if cmd[1] == "status":
            return (0, '{"status":"connected"}', "")
        op = (cmd[1], cmd[2])
        seen_create_fail_ops.append(op)
        if op == ("sandbox", "create"):
            return (1, "", "partial failure")
        if op == ("sandbox", "get"):
            return (1, "", "not found")
        return (0, "", "")

    exec_cf = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=create_fail_runner,
    )
    with pytest.raises(SandboxError, match="Failed to create"):
        exec_cf.execute(["echo", "hi"], cwd=repo)
    assert seen_create_fail_ops == [
        ("sandbox", "create"),
        ("sandbox", "stop"),
        ("sandbox", "delete"),
        ("sandbox", "get"),
    ]

    # Upload failure after create still executes stop + delete + get before raising.
    seen_upload_fail_ops: list[tuple[str, ...]] = []

    def upload_fail_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        if cmd[1] == "status":
            return (0, '{"status":"connected"}', "")
        op = (cmd[1], cmd[2])
        seen_upload_fail_ops.append(op)
        if op == ("sandbox", "upload"):
            return (1, "", "upload error")
        if op == ("sandbox", "get"):
            return (1, "", "not found")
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


def test_openshell_fail_closed_custody_verification(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)

    # 1. Transport error on `get` must NOT report custody_verified=True.
    def transport_err_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        if cmd[1] == "status":
            return (0, '{"status":"connected"}', "")
        if cmd[1:3] == ["sandbox", "get"]:
            return (1, "", "transport error: dial tcp timeout")
        return (0, "", "")

    rec_transport = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=transport_err_runner,
    ).execute(["echo", "ok"], cwd=repo)
    assert rec_transport.custody_verified is False
    assert rec_transport.teardown_status == "teardown_failed"

    # 2. Loose substring "cannot be stopped" must NOT be parsed as stopped.
    def loose_text_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        if cmd[1] == "status":
            return (0, '{"status":"connected"}', "")
        if cmd[1:3] == ["sandbox", "get"]:
            return (0, "error: sandbox cannot be stopped cleanly", "")
        return (0, "", "")

    rec_loose = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=loose_text_runner,
    ).execute(["echo", "ok"], cwd=repo)
    assert rec_loose.custody_verified is False
    assert rec_loose.teardown_status == "teardown_failed"


def test_openshell_real_subprocess_shim_interrupted_by_cancel_still_runs_teardown(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    log_file = tmp_path / "shim.log"
    exec_marker = tmp_path / "exec.started"
    upload_marker = tmp_path / "upload.started"

    shim = tmp_path / "openshell"
    shim.write_text(
        f"""#!{sys.executable}
import pathlib, sys, time

log_path = pathlib.Path({str(log_file)!r})
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(" ".join(args) + "\\n")

if args[:1] == ["status"]:
    print('{{"status": "connected"}}')
    sys.exit(0)
if args[:2] == ["sandbox", "create"]:
    sys.exit(0)
if args[:2] == ["sandbox", "upload"]:
    if (pathlib.Path({str(tmp_path)!r}) / "hang_upload").exists():
        pathlib.Path({str(upload_marker)!r}).write_text("1", encoding="utf-8")
        time.sleep(30)
    sys.exit(0)
if args[:2] == ["sandbox", "exec"]:
    pathlib.Path({str(exec_marker)!r}).write_text("1", encoding="utf-8")
    time.sleep(30)
if args[:2] in (["sandbox", "stop"], ["sandbox", "delete"]):
    sys.exit(0)
if args[:2] == ["sandbox", "get"]:
    print("sandbox not found", file=sys.stderr)
    sys.exit(1)
sys.exit(1)
""",
        encoding="utf-8",
    )
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)

    # 1. Interrupt mid-exec via executor.cancel(); teardown must still run on _teardown_tracker.
    executor_exec = OpenShellExecutor(
        SandboxConfig(backend="openshell", openshell_binary=str(shim)),
        which=lambda _: str(shim),
        grace_period_s=0.1,
    )

    def _cancel_exec() -> None:
        deadline = time.monotonic() + 3.0
        while not exec_marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        executor_exec.cancel()

    t1 = threading.Thread(target=_cancel_exec, daemon=True)
    t1.start()
    rec_exec = executor_exec.execute(["claude", "-p"], cwd=repo, timeout_s=20)
    t1.join(timeout=2.0)

    assert rec_exec.cancelled is True
    assert rec_exec.custody_verified is True
    assert rec_exec.teardown_status == "deleted"
    logged_exec = log_file.read_text(encoding="utf-8").splitlines()
    assert any("sandbox stop" in line for line in logged_exec)
    assert any("sandbox delete" in line for line in logged_exec)
    assert any("sandbox get" in line for line in logged_exec)

    # 2. Interrupt mid-upload via cancel_token; teardown must still run and verify custody.
    log_file.unlink()
    (tmp_path / "hang_upload").write_text("1", encoding="utf-8")
    upload_token = threading.Event()
    executor_upload = OpenShellExecutor(
        SandboxConfig(backend="openshell", openshell_binary=str(shim)),
        which=lambda _: str(shim),
        grace_period_s=0.1,
    )

    def _cancel_upload() -> None:
        deadline = time.monotonic() + 3.0
        while not upload_marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        upload_token.set()

    t2 = threading.Thread(target=_cancel_upload, daemon=True)
    t2.start()
    rec_upload = executor_upload.execute(["claude", "-p"], cwd=repo, cancel_token=upload_token)
    t2.join(timeout=2.0)

    assert rec_upload.cancelled is True
    assert rec_upload.custody_verified is True
    assert rec_upload.teardown_status == "deleted"
    logged_upload = log_file.read_text(encoding="utf-8").splitlines()
    assert any("sandbox stop" in line for line in logged_upload)
    assert any("sandbox delete" in line for line in logged_upload)
    assert any("sandbox get" in line for line in logged_upload)


def test_openshell_non_git_cwd_fails_closed(tmp_path: Path) -> None:
    not_a_repo = tmp_path / "plain"
    not_a_repo.mkdir()
    executor = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=lambda cmd, **kw: (0, '{"status": "connected"}', ""),
    )
    with pytest.raises(SandboxError, match="git archive"):
        executor.execute(["echo", "hi"], cwd=not_a_repo)
