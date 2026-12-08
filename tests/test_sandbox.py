"""Tests for pluggable isolation layer and disposable NVIDIA OpenShell backend."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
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
    for bad_protected in ("default", b"default"):
        with pytest.raises(SandboxError, match="not str/bytes"):
            SandboxConfig(backend="openshell", protected_sandboxes=bad_protected)  # type: ignore[arg-type]
    with pytest.raises(SandboxError, match="non-empty strings"):
        SandboxConfig(backend="openshell", protected_sandboxes=("",))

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
    ).build_create_command("anvil-rev-12345678")
    assert "--detach" in template_cmd
    assert template_cmd[template_cmd.index("--template") + 1] == "review-base"

    upload_cmd = cmds[2]
    assert upload_cmd[:4] == ["openshell", "sandbox", "upload", "--no-git-ignore"]
    assert upload_cmd[-3] == receipt.sandbox_name
    assert Path(upload_cmd[-2]).name == "workspace"
    assert upload_cmd[-1] == "/"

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
    assert rec_exec.sandbox_setup_s is not None and rec_exec.sandbox_setup_s >= 0.0
    assert rec_exec.sandbox_teardown_s is not None and rec_exec.sandbox_teardown_s >= 0.0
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


def test_openshell_from_image_validation_commands_and_json_custody(
    tmp_path: Path,
) -> None:
    cfg = SandboxConfig(
        backend="openshell",
        from_image=" python:3.13-slim ",
        cpu="1",
        memory="512Mi",
    )
    assert cfg.from_image == "python:3.13-slim"
    assert SandboxConfig(backend="openshell").workspace_dir == "/sandbox/workspace"

    with pytest.raises(SandboxError, match="cannot combine 'template' and 'from_image'"):
        SandboxConfig(backend="openshell", template="review-base", from_image="python:3.13-slim")
    for bad in ("", "   ", "-evil", "bad image", "bad\nimage"):
        with pytest.raises(SandboxError):
            SandboxConfig(backend="openshell", from_image=bad)
    for bad_ws in ("/", "/sandbox/../etc", "/sandbox\\bad", "/sandbox/.git", "/sandbox\n/bad"):
        with pytest.raises(SandboxError):
            SandboxConfig(backend="openshell", workspace_dir=bad_ws)

    # Reject flag/whitespace/control-char injection in sibling SandboxConfig fields
    for bad_cfg_kwargs in (
        {"gateway": "-evil"},
        {"gateway": "gw bad"},
        {"cpu": "1 2"},
        {"memory": "--bad"},
        {"providers": ("-p",)},
        {"providers": ("bad provider",)},
        {"providers": (None,)},
        {"providers": ("",)},
        {"providers": "anthropic"},
        {"policy_path": "-evil"},
        {"policy_path": "/tmp/bad\npolicy.yaml"},
    ):
        with pytest.raises(SandboxError):
            SandboxConfig(backend="openshell", **bad_cfg_kwargs)

    # Trailing newline or >19 char names rejected
    with pytest.raises(SandboxError, match="Invalid disposable sandbox name"):
        OpenShellExecutor(cfg, sandbox_name="anvil-rev-12345678\n")

    with pytest.raises(SandboxError, match="teardown_max_polls"):
        OpenShellExecutor(cfg, teardown_max_polls=0)
    with pytest.raises(SandboxError, match="teardown_poll_interval_s"):
        OpenShellExecutor(cfg, teardown_poll_interval_s=-0.1)

    executor_cfg = OpenShellExecutor(cfg)
    assert executor_cfg.build_upload_command("anvil-rev-12345678", Path("/tmp/workspace"))[-1] == "/sandbox"
    default_exec_cmd = executor_cfg.build_exec_command("anvil-rev-12345678", ["echo", "ok"], timeout_s=30)
    assert default_exec_cmd[default_exec_cmd.index("--workdir") + 1] == "/sandbox/workspace"

    allocated = executor_cfg._allocate_sandbox_name()
    assert len(allocated) <= 19
    assert re.fullmatch(r"anvil-rev-[0-9a-f]{8}", allocated)

    with pytest.raises(SandboxError, match="Invalid disposable sandbox name"):
        OpenShellExecutor(cfg, sandbox_name="anvil-rev-1234567890ab")

    from_cmd = executor_cfg.build_create_command("anvil-rev-12345678")
    assert "--from" in from_cmd
    assert from_cmd[from_cmd.index("--from") + 1] == "python:3.13-slim"
    assert "--template" not in from_cmd
    assert from_cmd[from_cmd.index("--cpu") + 1] == "1"
    assert from_cmd[from_cmd.index("--memory") + 1] == "512Mi"

    for protected in ("default", "main", "prod", "custom-durable-box", "my-custom"):
        with pytest.raises(SandboxError, match="protected"):
            OpenShellExecutor(
                SandboxConfig(
                    backend="openshell",
                    protected_sandboxes=("default", "main", "prod", "custom-durable-box", "my-custom"),
                ),
                sandbox_name=protected,
            )

    repo = tmp_path / "repo"
    _init_git_repo(repo)

    # Staging into workspace_dir="/sandbox/workspace.tar" must not collide with workspace.tar
    tar_name_rec = OpenShellExecutor(
        SandboxConfig(backend="openshell", workspace_dir="/sandbox/workspace.tar"),
        which=lambda b: f"/usr/bin/{b}",
        runner=lambda cmd, **_kw: (
            (0, '{"status":"connected"}', "")
            if cmd[1] == "status"
            else ((1, "", "sandbox not found") if cmd[1:3] == ["sandbox", "get"] else (0, "", ""))
        ),
    ).execute(["echo", "ok"], cwd=repo)
    assert tar_name_rec.exit_code == 0
    assert tar_name_rec.custody_verified is True

    cases: list[tuple[tuple[int, str, str], bool, str]] = [
        (
            (
                1,
                "",
                'Error:   × code: \'Some requested entity was not found\', message: "sandbox not found"\n',
            ),
            True,
            "deleted",
        ),
        ((0, '{"name": "anvil-rev-x", "phase": "Ready"}', ""), False, "teardown_failed"),
        ((0, '{"name": "anvil-rev-x", "phase": "Stopped"}', ""), True, "stopped"),
        ((0, '{"status": {"phase": "Stopped"}}', ""), True, "stopped"),
        ((0, '{"sandbox": {"status": {"phase": "Stopped"}}}', ""), True, "stopped"),
        ((0, "{broken", ""), False, "teardown_failed"),
        ((0, "{}", ""), False, "teardown_failed"),
        ((0, "[]", ""), False, "teardown_failed"),
        ((1, "", "gateway unreachable"), False, "teardown_failed"),
    ]
    for get_reply, expected_custody, expected_status in cases:
        def _runner(cmd: list[str], *, _reply: tuple[int, str, str] = get_reply, **_kw: Any) -> tuple[int, str, str]:
            if cmd[1] == "status":
                return (0, '{"status":"connected"}', "")
            if cmd[1:3] == ["sandbox", "get"]:
                return _reply
            return (0, "", "")

        rec = OpenShellExecutor(
            SandboxConfig(backend="openshell", from_image="python:3.13-slim"),
            which=lambda b: f"/usr/bin/{b}",
            runner=_runner,
            teardown_max_polls=1,
            teardown_poll_interval_s=0.0,
        ).execute(["echo", "ok"], cwd=repo)
        assert rec.custody_verified is expected_custody
        assert rec.teardown_status == expected_status

    # Transient teardown polling: terminating -> deleting -> not found succeeds on poll 3
    transient_replies = [
        (0, '{"phase": "Terminating"}', ""),
        (0, '{"phase": "Deleting"}', ""),
        (1, "", 'Error: message: "sandbox not found"'),
    ]
    transient_gets = 0

    def _transient_ok_runner(cmd: list[str], **_kw: Any) -> tuple[int, str, str]:
        nonlocal transient_gets
        if cmd[1] == "status":
            return (0, '{"status":"connected"}', "")
        if cmd[1:3] == ["sandbox", "get"]:
            reply = transient_replies[transient_gets]
            transient_gets += 1
            return reply
        return (0, "", "")

    rec_transient_ok = OpenShellExecutor(
        SandboxConfig(backend="openshell", from_image="python:3.13-slim"),
        which=lambda b: f"/usr/bin/{b}",
        runner=_transient_ok_runner,
        teardown_max_polls=3,
        teardown_poll_interval_s=0.0,
    ).execute(["echo", "ok"], cwd=repo)
    assert transient_gets == 3
    assert rec_transient_ok.custody_verified is True
    assert rec_transient_ok.teardown_status == "deleted"

    # Exhausting transient polls (stopping x3) fails closed with teardown_failed
    exhaust_gets = 0

    def _transient_exhaust_runner(cmd: list[str], **_kw: Any) -> tuple[int, str, str]:
        nonlocal exhaust_gets
        if cmd[1] == "status":
            return (0, '{"status":"connected"}', "")
        if cmd[1:3] == ["sandbox", "get"]:
            exhaust_gets += 1
            return (0, '{"phase": "Stopping"}', "")
        return (0, "", "")

    rec_transient_fail = OpenShellExecutor(
        SandboxConfig(backend="openshell", from_image="python:3.13-slim"),
        which=lambda b: f"/usr/bin/{b}",
        runner=_transient_exhaust_runner,
        teardown_max_polls=3,
        teardown_poll_interval_s=0.0,
    ).execute(["echo", "ok"], cwd=repo)
    assert exhaust_gets == 3
    assert rec_transient_fail.custody_verified is False
    assert rec_transient_fail.teardown_status == "teardown_failed"


def test_openshell_codex_provider_policy_and_env_secret_guard(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    policy_path = repo_root / "examples" / "openshell" / "review-policy.yaml"
    executor = OpenShellExecutor(
        SandboxConfig(
            backend="openshell",
            policy_path=str(policy_path),
            providers=("codex-review",),
        ),
        which=lambda b: f"/usr/bin/{b}",
        runner=lambda cmd, **_kw: (_ for _ in ()).throw(
            AssertionError(f"unexpected subprocess call: {cmd!r}")
        ),
    )
    create_cmd = executor.build_create_command("anvil-rev-codex01")
    assert create_cmd[create_cmd.index("--policy") + 1] == str(policy_path)
    assert create_cmd[create_cmd.index("--provider") + 1] == "codex-review"
    assert "--no-auto-providers" in create_cmd

    for forbidden_key in ("CODEX_REFRESH_TOKEN", "CODEX_ACCESS_TOKEN"):
        with pytest.raises(SandboxError, match=forbidden_key):
            executor.execute(["echo", "ok"], cwd=tmp_path, env={forbidden_key: "dummy"})


def test_openshell_shared_round_session_reuses_snapshot_across_parallel_workers(
    tmp_path: Path,
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    repo = tmp_path / "repo"
    sha1, sha2 = _init_git_repo(repo)
    ops_lock = threading.Lock()
    ops: list[tuple[str, ...]] = []
    exec_names: list[str] = []
    barrier = threading.Barrier(3, timeout=5.0)

    def shared_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        stdin_text = kwargs.get("stdin_text") or ""
        if cmd[1] == "status":
            with ops_lock:
                ops.append(("status",))
            return (0, '{"status":"connected"}', "")
        op = (cmd[1], cmd[2])
        with ops_lock:
            ops.append(op)
        if op == ("sandbox", "exec"):
            sbx_name = cmd[cmd.index("-n") + 1]
            with ops_lock:
                exec_names.append(sbx_name)
            if stdin_text.startswith("spec-"):
                barrier.wait()
            return (0, f"ok:{stdin_text}", "")
        if op == ("sandbox", "get"):
            return (1, "", "sandbox not found")
        return (0, "", "")

    executor = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=shared_runner,
    )

    prep = executor.prepare(cwd=repo, head_sha=sha1)
    assert prep is not None
    assert prep.sandbox_name is not None
    assert prep.staged_archive_sha256 is not None
    assert prep.teardown_status == "shared_active"

    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = [
            pool.submit(
                executor.execute,
                ["claude", "-p"],
                cwd=repo,
                stdin_text=f"spec-{idx}",
                head_sha=sha1,
            )
            for idx in range(3)
        ]
        spec_receipts = [f.result() for f in futs]

    judge_receipt = executor.execute(
        ["claude", "-p"],
        cwd=repo,
        stdin_text="judge",
        head_sha=sha1,
    )
    teardown_receipt = executor.cleanup()
    assert teardown_receipt is not None
    assert teardown_receipt.custody_verified is True
    assert teardown_receipt.teardown_status == "deleted"
    assert teardown_receipt.sandbox_name == prep.sandbox_name
    assert teardown_receipt.sandbox_teardown_s is not None
    # Idempotent second cleanup does not issue duplicate stop/delete/get calls.
    second_cleanup = executor.cleanup()
    assert second_cleanup is not None
    assert second_cleanup.sandbox_name == prep.sandbox_name

    all_receipts = [*spec_receipts, judge_receipt]
    assert all(r.sandbox_name == prep.sandbox_name for r in all_receipts)
    assert all(r.staged_archive_sha256 == prep.staged_archive_sha256 for r in all_receipts)
    assert len(set(exec_names)) == 1
    non_zero_setup = [r for r in all_receipts if r.sandbox_setup_s != 0.0]
    assert len(non_zero_setup) == 1

    assert ops.count(("status",)) == 1
    assert ops.count(("sandbox", "create")) == 1
    assert ops.count(("sandbox", "upload")) == 1
    assert ops.count(("sandbox", "exec")) == 4
    assert ops.count(("sandbox", "stop")) == 1
    assert ops.count(("sandbox", "delete")) == 1
    assert ops.count(("sandbox", "get")) == 1

    # Lazy prepare() (no cwd) also creates+uploads once under parallel execute() and allows round 2 reuse.
    ops.clear()
    exec_names.clear()
    barrier_lazy = threading.Barrier(2, timeout=5.0)

    def lazy_runner(cmd: list[str], **kwargs: Any) -> tuple[int, str, str]:
        stdin_text = kwargs.get("stdin_text") or ""
        if cmd[1] == "status":
            with ops_lock:
                ops.append(("status",))
            return (0, '{"status":"connected"}', "")
        op = (cmd[1], cmd[2])
        with ops_lock:
            ops.append(op)
        if op == ("sandbox", "exec"):
            if stdin_text.startswith("lazy-"):
                barrier_lazy.wait()
            return (0, "ok", "")
        if op == ("sandbox", "get"):
            return (0, '{"status":"stopped"}', "")
        return (0, "", "")

    lazy_exec = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=lazy_runner,
    )
    assert lazy_exec.prepare() is None
    with ThreadPoolExecutor(max_workers=2) as pool:
        r_lazy = [
            f.result()
            for f in [
                pool.submit(lazy_exec.execute, ["pi"], cwd=repo, stdin_text=f"lazy-{i}", head_sha=sha2)
                for i in range(2)
            ]
        ]
    clean_lazy = lazy_exec.cleanup()
    assert clean_lazy is not None and clean_lazy.custody_verified is True
    assert clean_lazy.teardown_status == "stopped"
    assert r_lazy[0].sandbox_name == r_lazy[1].sandbox_name
    assert ops.count(("sandbox", "create")) == 1
    assert ops.count(("sandbox", "upload")) == 1
    assert ops.count(("sandbox", "exec")) == 2
    assert ops.count(("sandbox", "stop")) == 1
    assert ops.count(("sandbox", "delete")) == 1


def test_openshell_shared_session_guards_and_cancellation(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    sha1, sha2 = _init_git_repo(repo)
    other_repo = tmp_path / "other"
    _init_git_repo(other_repo)

    # 1. Ref/repo mismatch, double prepare(), and partial upload failure custody
    fail_ops: list[tuple[str, ...]] = []

    def fail_upload_runner(cmd: list[str], **_kw: Any) -> tuple[int, str, str]:
        if cmd[1] == "status":
            return (0, '{"status":"connected"}', "")
        op = (cmd[1], cmd[2])
        fail_ops.append(op)
        if op == ("sandbox", "upload"):
            return (1, "", "upload error")
        if op == ("sandbox", "get"):
            return (1, "", "not found")
        return (0, "", "")

    exec_fail = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=fail_upload_runner,
    )
    with pytest.raises(SandboxError, match="Failed to upload"):
        exec_fail.prepare(cwd=repo, head_sha=sha1)
    assert fail_ops == [
        ("sandbox", "create"),
        ("sandbox", "upload"),
        ("sandbox", "stop"),
        ("sandbox", "delete"),
        ("sandbox", "get"),
    ]
    clean_after_fail = exec_fail.cleanup()
    assert clean_after_fail is not None
    assert clean_after_fail.custody_verified is True
    assert fail_ops.count(("sandbox", "stop")) == 1

    ok_exec = OpenShellExecutor(
        SandboxConfig(backend="openshell"),
        which=lambda b: f"/usr/bin/{b}",
        runner=lambda cmd, **_kw: (
            (0, '{"status":"connected"}', "")
            if cmd[1] == "status"
            else ((1, "", "not found") if cmd[1:3] == ["sandbox", "get"] else (0, "", ""))
        ),
    )
    ok_exec.prepare(cwd=repo, head_sha=sha1)
    try:
        with pytest.raises(SandboxError, match="already active"):
            ok_exec.prepare(cwd=repo, head_sha=sha1)
        with pytest.raises(SandboxError, match="differing refs"):
            ok_exec.execute(["echo", "hi"], cwd=repo, head_sha=sha2)
        with pytest.raises(SandboxError, match="differing repos"):
            ok_exec.execute(["echo", "hi"], cwd=other_repo, head_sha=sha1)
    finally:
        ok_exec.cleanup()

    # 2. Mid-exec cancellation via cancel() under real subprocess shim runs ONE teardown.
    log_file = tmp_path / "shared-shim.log"
    exec_started = tmp_path / "shared-exec.started"
    shim = tmp_path / "openshell-shared"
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
if args[:2] in (["sandbox", "create"], ["sandbox", "upload"], ["sandbox", "stop"], ["sandbox", "delete"]):
    sys.exit(0)
if args[:2] == ["sandbox", "exec"]:
    pathlib.Path({str(exec_started)!r}).write_text("1", encoding="utf-8")
    time.sleep(30)
if args[:2] == ["sandbox", "get"]:
    print("sandbox not found", file=sys.stderr)
    sys.exit(1)
sys.exit(1)
""",
        encoding="utf-8",
    )
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)

    cancel_exec = OpenShellExecutor(
        SandboxConfig(backend="openshell", openshell_binary=str(shim)),
        which=lambda _: str(shim),
        grace_period_s=0.1,
    )
    cancel_exec.prepare(cwd=repo, head_sha=sha1)

    def _trigger_cancel() -> None:
        deadline = time.monotonic() + 3.0
        while not exec_started.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        cancel_exec.cancel()

    t = threading.Thread(target=_trigger_cancel, daemon=True)
    t.start()
    rec = cancel_exec.execute(["claude", "-p"], cwd=repo, head_sha=sha1, timeout_s=20)
    t.join(timeout=2.0)
    clean_rec = cancel_exec.cleanup()

    assert rec.cancelled is True
    assert clean_rec is not None
    assert clean_rec.custody_verified is True
    assert clean_rec.teardown_status == "deleted"
    logged = log_file.read_text(encoding="utf-8").splitlines()
    assert sum("sandbox create" in line for line in logged) == 1
    assert sum("sandbox upload" in line for line in logged) == 1
    assert sum("sandbox stop" in line for line in logged) == 1
    assert sum("sandbox delete" in line for line in logged) == 1
    assert sum("sandbox get" in line for line in logged) == 1


@pytest.mark.skipif(
    os.environ.get("ANVIL_REVIEW_LIVE_OPENSHELL") != "1",
    reason="Set ANVIL_REVIEW_LIVE_OPENSHELL=1 to run live OpenShell 0.1.6 smoke test",
)
def test_openshell_live_lifecycle_smoke(tmp_path: Path) -> None:
    repo = tmp_path / "live-repo"
    _init_git_repo(repo)

    tpl = os.environ.get("ANVIL_REVIEW_OPENSHELL_TEMPLATE", "").strip()
    from_img = os.environ.get("ANVIL_REVIEW_OPENSHELL_FROM", "").strip() or "python:3.13-slim"
    gateway = os.environ.get("ANVIL_REVIEW_OPENSHELL_GATEWAY", "").strip() or None
    cfg = SandboxConfig(
        backend="openshell",
        gateway=gateway,
        template=tpl or None,
        from_image=None if tpl else from_img,
    )
    executor = OpenShellExecutor(cfg)

    payload_text = ("0123456789abcdef" * 64 + "\n") * 1025  # > 1 MiB
    expected_sha256 = hashlib.sha256(payload_text.encode("utf-8")).hexdigest()
    assert len(payload_text.encode("utf-8")) >= 1_048_576

    probe_py = (
        "import hashlib, json, os, pathlib, sys; "
        "data = sys.stdin.read().encode('utf-8'); "
        "cwd = pathlib.Path.cwd(); "
        "print(json.dumps({"
        "'cwd': str(cwd), "
        "'stdin_bytes': len(data), "
        "'stdin_sha256': hashlib.sha256(data).hexdigest(), "
        "'has_git': (cwd / '.git').exists(), "
        "'has_env': (cwd / '.env').exists(), "
        "'has_dirty': (cwd / 'dirty.txt').exists(), "
        "'app_py': (cwd / 'app.py').read_text(encoding='utf-8') if (cwd / 'app.py').exists() else None"
        "}))"
    )
    receipt = executor.execute(
        ["python3", "-c", probe_py],
        cwd=repo,
        stdin_text=payload_text,
        timeout_s=120,
    )

    assert receipt.exit_code == 0, receipt.stderr
    assert receipt.sandbox_name is not None and receipt.sandbox_name.startswith("anvil-rev-")
    assert receipt.custody_verified is True
    assert receipt.teardown_status == "deleted"
    assert receipt.staged_archive_sha256 is not None and len(receipt.staged_archive_sha256) == 64

    probe_out = json.loads(receipt.stdout)
    assert probe_out["cwd"] == "/sandbox/workspace"
    assert probe_out["stdin_bytes"] >= 1_048_576
    assert probe_out["stdin_sha256"] == expected_sha256
    assert probe_out["has_git"] is False
    assert probe_out["has_env"] is False
    assert probe_out["has_dirty"] is False
    assert probe_out["app_py"] == "VALUE = 2\n"


def test_local_executor_auto_stages_detached_worktree_when_head_differs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    sha1, sha2 = _init_git_repo(repo)
    executor = LocalExecutor()

    # WORKTREE or already-checked-out HEAD stages nothing.
    assert executor.prepare(cwd=repo, head_sha="WORKTREE") is None
    assert executor.staged_worktree_path is None
    assert executor.prepare(cwd=repo, head_sha=sha2) is None
    assert executor.staged_worktree_path is None
    assert executor.cleanup() is None

    # Non-git directories degrade cleanly with no worktree.
    plain_dir = tmp_path / "non_git"
    plain_dir.mkdir()
    assert executor.prepare(cwd=plain_dir, head_sha=sha1) is None
    assert executor.staged_worktree_path is None

    # Reviewing sha1 while sha2 is checked out stages a temporary detached worktree.
    assert executor.prepare(cwd=repo, head_sha=sha1) is None
    wt_path = executor.staged_worktree_path
    assert wt_path is not None and wt_path.is_dir()
    assert wt_path.resolve() != repo.resolve()

    probe_py = (
        "import json, pathlib; "
        "cwd = pathlib.Path.cwd(); "
        "print(json.dumps({'cwd': str(cwd), 'app_py': (cwd / 'app.py').read_text(encoding='utf-8')}))"
    )
    receipt = executor.execute([sys.executable, "-c", probe_py], cwd=repo)
    assert receipt.exit_code == 0, receipt.stderr
    out = json.loads(receipt.stdout)
    assert Path(out["cwd"]).resolve() == wt_path.resolve()
    assert out["app_py"] == "VALUE = 1\n"

    clean_receipt = executor.cleanup()
    assert clean_receipt is not None
    assert clean_receipt.custody_verified is True
    assert clean_receipt.teardown_status == "completed"
    assert executor.staged_worktree_path is None
    assert not wt_path.exists()
    assert not wt_path.parent.exists()
    wt_list = subprocess.run(
        ["git", "-C", str(repo), "worktree", "list", "--porcelain"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert str(wt_path) not in wt_list

    # Unresolvable target commit inside a real git repo must fail closed instead of
    # silently reviewing checked-out HEAD.
    bad_prep = executor.prepare(cwd=repo, head_sha="deadbeefdeadbeefdeadbeef")
    assert bad_prep is not None
    assert bad_prep.exit_code != 0
    assert bad_prep.teardown_status == "failed"
    assert executor.staged_worktree_path is None

