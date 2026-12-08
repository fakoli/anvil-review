"""Pluggable execution isolation and disposable NVIDIA OpenShell sandbox backend."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import signal
import subprocess
import tarfile
import tempfile
import threading
import time
from typing import Any, Callable, Iterable, Mapping, Sequence
import uuid


DEFAULT_PROTECTED_SANDBOXES: tuple[str, ...] = (
    "default",
    "main",
    "prod",
    "production",
    "durable",
    "shared",
)

DEFAULT_LOCAL_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "SHELL",
        "TMPDIR",
        "TMP",
        "TEMP",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "PI_CODING_AGENT_DIR",
    }
)

_PROTECTED_KEYWORDS: frozenset[str] = frozenset(
    {
        "default",
        "main",
        "prod",
        "production",
        "durable",
        "shared",
        "primary",
        "live",
    }
)

MAX_SANDBOX_NAME_LENGTH = 19
_SAFE_SANDBOX_NAME_RE = re.compile(
    rf"^[a-z0-9][a-z0-9._-]{{1,{MAX_SANDBOX_NAME_LENGTH - 1}}}\Z"
)
_STOPPED_STATES: frozenset[str] = frozenset(
    {"stopped", "terminated", "deleted", "not_found", "exited", "completed"}
)
_NOT_FOUND_HINTS: tuple[str, ...] = (
    "not found",
    "not_found",
    "no sandbox",
    "does not exist",
)
_SECRET_KEY_SUBSTRINGS: tuple[str, ...] = (
    "API_KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "CREDENTIAL",
)
_EMPTY_GIT_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
_KV_STATUS_RE = re.compile(r"(?im)^(?:status|state|phase)\s*[:=]\s*([a-z_]+)\b")


class SandboxError(RuntimeError):
    """Raised when sandbox configuration, preflight, staging, or teardown fails."""

    def __init__(
        self,
        message: str,
        *,
        sandbox_setup_s: float | None = None,
        sandbox_teardown_s: float | None = None,
    ) -> None:
        super().__init__(message)
        self.sandbox_setup_s = sandbox_setup_s
        self.sandbox_teardown_s = sandbox_teardown_s


def _clean_sandbox_token(value: str | None, *, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise SandboxError(f"SandboxConfig.{field_name} must be a non-empty string.")
    cleaned = value.strip()
    if cleaned.startswith("-") or re.search(r"[\s\x00-\x1f\x7f]", cleaned):
        raise SandboxError(f"Invalid SandboxConfig.{field_name} {value!r}.")
    return cleaned


@dataclass(slots=True)
class SandboxConfig:
    """Configuration for local or disposable OpenShell execution isolation."""

    backend: str = "local"
    openshell_binary: str = "openshell"
    gateway: str | None = None
    template: str | None = None
    from_image: str | None = None
    policy_path: str | None = None
    providers: tuple[str, ...] = ()
    protected_sandboxes: tuple[str, ...] = DEFAULT_PROTECTED_SANDBOXES
    cpu: str | None = None
    memory: str | None = None
    workspace_dir: str = "/sandbox/workspace"

    def __post_init__(self) -> None:
        if self.backend not in {"local", "openshell"}:
            raise SandboxError(
                f"Unsupported sandbox backend {self.backend!r}; expected 'local' or 'openshell'."
            )
        if (
            not isinstance(self.workspace_dir, str)
            or not self.workspace_dir.startswith("/")
            or "\\" in self.workspace_dir
            or re.search(r"[\x00-\x1f\x7f]", self.workspace_dir)
        ):
            raise SandboxError(
                f"Sandbox workspace_dir must be an absolute POSIX path without control chars, got {self.workspace_dir!r}."
            )
        if ".." in PurePosixPath(self.workspace_dir).parts:
            raise SandboxError(
                f"Sandbox workspace_dir must not contain '..' segments, got {self.workspace_dir!r}."
            )
        norm_workspace = posixpath.normpath(self.workspace_dir)
        if norm_workspace.startswith("//"):
            norm_workspace = "/" + norm_workspace.lstrip("/")
        if norm_workspace == "/":
            raise SandboxError(
                "Sandbox workspace_dir cannot be '/'; specify a subdirectory such as '/sandbox/workspace'."
            )
        if PurePosixPath(norm_workspace).name == ".git":
            raise SandboxError("Sandbox workspace_dir cannot end in '.git'.")
        self.workspace_dir = norm_workspace
        self.gateway = _clean_sandbox_token(self.gateway, field_name="gateway")
        self.template = _clean_sandbox_token(self.template, field_name="template")
        self.from_image = _clean_sandbox_token(self.from_image, field_name="from_image")
        if self.policy_path is not None:
            if not isinstance(self.policy_path, str) or not self.policy_path.strip():
                raise SandboxError("SandboxConfig.policy_path must be a non-empty string.")
            cleaned_policy = self.policy_path.strip()
            if cleaned_policy.startswith("-") or re.search(r"[\x00-\x1f\x7f]", cleaned_policy):
                raise SandboxError(f"Invalid SandboxConfig.policy_path {self.policy_path!r}.")
            self.policy_path = cleaned_policy
        self.cpu = _clean_sandbox_token(self.cpu, field_name="cpu")
        self.memory = _clean_sandbox_token(self.memory, field_name="memory")
        if self.template and self.from_image:
            raise SandboxError("SandboxConfig cannot combine 'template' and 'from_image'.")
        if self.template and (self.cpu is not None or self.memory is not None):
            raise SandboxError(
                "SandboxConfig cannot combine 'template' with inline 'cpu' or 'memory' flags."
            )
        if isinstance(self.providers, (str, bytes)):
            raise SandboxError(
                "SandboxConfig.providers must be a sequence of provider names, not str/bytes."
            )
        cleaned_providers: list[str] = []
        for raw_provider in self.providers:
            cleaned_provider = _clean_sandbox_token(raw_provider, field_name="providers")
            if cleaned_provider is None:
                raise SandboxError("SandboxConfig.providers must contain non-empty strings.")
            cleaned_providers.append(cleaned_provider)
        self.providers = tuple(cleaned_providers)
        if isinstance(self.protected_sandboxes, (str, bytes)):
            raise SandboxError(
                "SandboxConfig.protected_sandboxes must be a sequence of sandbox names, not str/bytes."
            )
        cleaned_protected: list[str] = []
        for raw_name in self.protected_sandboxes:
            if not isinstance(raw_name, str) or not raw_name.strip():
                raise SandboxError(
                    "SandboxConfig.protected_sandboxes must contain non-empty strings."
                )
            cleaned_protected.append(raw_name.strip())
        self.protected_sandboxes = tuple(cleaned_protected)


@dataclass(slots=True)
class SandboxReceipt:
    """Execution outcome and custody verification record from a sandbox backend."""

    backend: str
    sandbox_name: str | None
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    cancelled: bool = False
    custody_verified: bool = False
    teardown_status: str = "not_applicable"
    staged_archive_sha256: str | None = None
    sandbox_setup_s: float | None = None
    sandbox_teardown_s: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the receipt to a JSON-friendly dictionary."""
        return asdict(self)


@dataclass(slots=True)
class _ProcessOutcome:
    exit_code: int
    stdout: str
    stderr: str
    cancelled: bool = False
    timed_out: bool = False
    terminated_cleanly: bool = True


RunnerCallable = Callable[..., Any]


def _is_cancelled(cancel_token: Any) -> bool:
    if cancel_token is None:
        return False
    is_set = getattr(cancel_token, "is_set", None)
    if callable(is_set):
        return bool(is_set())
    if callable(cancel_token):
        return bool(cancel_token())
    return bool(getattr(cancel_token, "cancelled", False))


def _decode_stream(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _format_failure_detail(exit_code: int, stdout: str, stderr: str) -> str:
    return stderr.strip() or stdout.strip() or f"exit {exit_code}"


def _format_timeout_stderr(stderr: str, timeout_s: float) -> str:
    note = f"[timed out after {timeout_s}s]"
    stripped = stderr.rstrip()
    return f"{stripped}\n{note}".strip() if stripped else note


def _close_pipes(proc: subprocess.Popen[str]) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


class _ManagedProcess:
    """Per-execution process-group handle guarded against post-reap PGID reuse."""

    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self.proc = proc
        self.pgid = proc.pid
        self.lock = threading.Lock()
        self.reaped = False

    def mark_reaped(self) -> None:
        with self.lock:
            self.reaped = True

    def _signal_pg(self, sig: int) -> bool:
        with self.lock:
            if self.reaped:
                return False
            try:
                os.killpg(self.pgid, sig)
                return True
            except OSError:
                return False

    def group_alive(self) -> bool:
        """Probe whether any process remains in this process group before reap."""
        return self._signal_pg(0)

    def terminate_group(self, *, grace_period_s: float = 1.0) -> None:
        """Send SIGTERM then SIGKILL to ``self.pgid`` (even if the leader exited)."""
        if not self._signal_pg(signal.SIGTERM):
            return

        deadline = time.monotonic() + max(0.0, grace_period_s)
        while time.monotonic() < deadline:
            if not self.group_alive():
                return
            time.sleep(0.02)

        if self.group_alive():
            self._signal_pg(signal.SIGKILL)


class _ProcessGroupTracker:
    """Thread-safe tracker enabling deterministic cancellation of active processes."""

    def __init__(self, *, grace_period_s: float = 1.0) -> None:
        self._lock = threading.Lock()
        self._active_procs: set[_ManagedProcess] = set()
        self._active_cancels: set[threading.Event] = set()
        self._grace_period_s = grace_period_s

    def cancel_all(self) -> None:
        """Signal all active executions and terminate their process groups."""
        with self._lock:
            cancels = list(self._active_cancels)
            procs = list(self._active_procs)
        for ev in cancels:
            ev.set()
        for managed in procs:
            managed.terminate_group(grace_period_s=self._grace_period_s)

    def run(
        self,
        cmd: Sequence[str],
        *,
        cwd: Path | None,
        env: Mapping[str, str] | None,
        stdin_text: str | None,
        timeout_s: float,
        cancel_token: Any = None,
        external_cancel_event: threading.Event | None = None,
    ) -> _ProcessOutcome:
        """Run ``cmd`` in a new session with timeout and cancellation support."""
        cancel_event = external_cancel_event or threading.Event()
        with self._lock:
            self._active_cancels.add(cancel_event)

        if cancel_event.is_set() or _is_cancelled(cancel_token):
            cancel_event.set()
            with self._lock:
                self._active_cancels.discard(cancel_event)
            return _ProcessOutcome(
                exit_code=130,
                stdout="",
                stderr="Execution cancelled before start.",
                cancelled=True,
                terminated_cleanly=True,
            )

        proc: subprocess.Popen[str] | None = None
        managed: _ManagedProcess | None = None
        done_event = threading.Event()
        watcher: threading.Thread | None = None
        reaped = False

        try:
            try:
                proc = subprocess.Popen(
                    list(cmd),
                    cwd=str(cwd) if cwd is not None else None,
                    env=dict(env) if env is not None else None,
                    stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    start_new_session=True,
                )
            except FileNotFoundError as exc:
                return _ProcessOutcome(
                    exit_code=127,
                    stdout="",
                    stderr=str(exc),
                    terminated_cleanly=True,
                )
            except PermissionError as exc:
                return _ProcessOutcome(
                    exit_code=126,
                    stdout="",
                    stderr=str(exc),
                    terminated_cleanly=True,
                )
            except (OSError, ValueError) as exc:
                raise SandboxError(f"Failed to launch command {cmd[0]!r}: {exc}") from exc

            managed = _ManagedProcess(proc)
            with self._lock:
                self._active_procs.add(managed)
                already_cancelled = cancel_event.is_set() or _is_cancelled(cancel_token)

            if already_cancelled:
                cancel_event.set()
                managed.terminate_group(grace_period_s=self._grace_period_s)

            if cancel_token is not None and not cancel_event.is_set():
                def _watch_cancel_token() -> None:
                    while not done_event.wait(0.03):
                        if cancel_event.is_set() or _is_cancelled(cancel_token):
                            cancel_event.set()
                            managed.terminate_group(grace_period_s=self._grace_period_s)
                            return

                watcher = threading.Thread(target=_watch_cancel_token, daemon=True)
                watcher.start()

            timed_out = False
            try:
                stdout, stderr = proc.communicate(
                    input=stdin_text,
                    timeout=timeout_s if timeout_s > 0 else None,
                )
                reaped = True
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                managed.terminate_group(grace_period_s=self._grace_period_s)
                drain_timeout = max(1.0, self._grace_period_s + 1.0)
                try:
                    rem_out, rem_err = proc.communicate(timeout=drain_timeout)
                    reaped = True
                except subprocess.TimeoutExpired as drain_exc:
                    rem_out, rem_err = drain_exc.stdout, drain_exc.stderr
                    _close_pipes(proc)
                    reaped = proc.poll() is not None
                stdout = _decode_stream(exc.stdout) + _decode_stream(rem_out)
                stderr = _format_timeout_stderr(
                    _decode_stream(exc.stderr) + _decode_stream(rem_err),
                    timeout_s,
                )

            if managed.group_alive():
                managed.terminate_group(grace_period_s=self._grace_period_s)

            was_cancelled = cancel_event.is_set() or _is_cancelled(cancel_token)
            terminated_cleanly = reaped and not managed.group_alive()
            if timed_out and not was_cancelled:
                exit_code = 124
            elif was_cancelled and (proc.returncode is None or proc.returncode == 0):
                exit_code = 130
            else:
                exit_code = int(proc.returncode if proc.returncode is not None else 1)

            return _ProcessOutcome(
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                cancelled=was_cancelled,
                timed_out=timed_out,
                terminated_cleanly=terminated_cleanly,
            )
        finally:
            done_event.set()
            if watcher is not None:
                watcher.join(timeout=1.0)
            if managed is not None and proc is not None:
                if not reaped or managed.group_alive():
                    managed.terminate_group(grace_period_s=self._grace_period_s)
                    if not reaped:
                        _close_pipes(proc)
                        try:
                            proc.wait(timeout=1.0)
                            reaped = True
                        except subprocess.TimeoutExpired:
                            reaped = proc.poll() is not None
                if reaped:
                    managed.mark_reaped()
                with self._lock:
                    self._active_procs.discard(managed)
            with self._lock:
                self._active_cancels.discard(cancel_event)


class SandboxExecutor(ABC):
    """Abstract execution backend for running review harness commands."""

    @abstractmethod
    def execute(
        self,
        cmd: Sequence[str],
        *,
        cwd: str | Path,
        stdin_text: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_s: int = 300,
        head_sha: str | None = None,
        cancel_token: Any = None,
    ) -> SandboxReceipt:
        """Execute ``cmd`` in the configured isolation boundary."""

    @abstractmethod
    def cancel(self) -> None:
        """Cancel any active execution and clean up owned resources."""


class LocalExecutor(SandboxExecutor):
    """Local isolated process-group executor with allowlisted environment and optional worktree staging."""

    def __init__(
        self,
        config: SandboxConfig | None = None,
        *,
        allowed_env_keys: Iterable[str] | None = None,
        grace_period_s: float = 1.0,
    ) -> None:
        self.config = config or SandboxConfig(backend="local")
        if self.config.backend != "local":
            raise SandboxError(
                f"LocalExecutor requires backend='local', got {self.config.backend!r}."
            )
        self._allowlist = frozenset(
            DEFAULT_LOCAL_ENV_ALLOWLIST if allowed_env_keys is None else allowed_env_keys
        )
        self._tracker = _ProcessGroupTracker(grace_period_s=grace_period_s)
        self._worktree_lock = threading.Lock()
        self._source_repo: Path | None = None
        self._staged_worktree: Path | None = None
        self._staged_temp_parent: Path | None = None
        self._staged_head_sha: str | None = None
        self._setup_s: float | None = None

    @property
    def staged_worktree_path(self) -> Path | None:
        """Return the active detached worktree directory when staged for a non-HEAD commit."""
        with self._worktree_lock:
            return self._staged_worktree

    def prepare(
        self,
        *,
        cwd: str | Path | None = None,
        head_sha: str | None = None,
        cancel_token: Any = None,
    ) -> SandboxReceipt | None:
        """Stage a temporary detached git worktree when ``head_sha`` differs from checked-out ``HEAD``."""
        if cwd is None or head_sha is None:
            return None
        clean_sha = str(head_sha).strip()
        if not clean_sha or clean_sha == "WORKTREE" or _is_cancelled(cancel_token):
            return None
        if clean_sha.startswith("-") or re.search(r"[\s\x00-\x1f\x7f]", clean_sha):
            raise SandboxError(f"Invalid head_sha for local worktree staging: {head_sha!r}.")

        repo_path = Path(cwd).resolve()
        if not repo_path.is_dir():
            return None
        with self._worktree_lock:
            if self._staged_worktree is not None:
                if self._source_repo == repo_path and self._staged_head_sha == clean_sha:
                    return None
                raise SandboxError(
                    "LocalExecutor already holds an active staged worktree; clean up before preparing another."
                )

        try:
            git_dir_proc = subprocess.run(
                ["git", "-C", str(repo_path), "rev-parse", "--git-dir"],
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if git_dir_proc.returncode != 0:
            return None

        try:
            head_proc = subprocess.run(
                ["git", "-C", str(repo_path), "rev-parse", "--verify", "HEAD"],
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return SandboxReceipt(
                backend="local",
                sandbox_name=None,
                exit_code=1,
                stdout="",
                stderr=f"Failed to resolve checked-out HEAD in git repo: {exc}",
                duration_s=0.0,
                custody_verified=True,
                teardown_status="failed",
                sandbox_setup_s=0.0,
            )
        if head_proc.returncode != 0:
            err = (head_proc.stderr or head_proc.stdout or "").strip()
            return SandboxReceipt(
                backend="local",
                sandbox_name=None,
                exit_code=head_proc.returncode or 1,
                stdout="",
                stderr=err or "Failed to resolve checked-out HEAD for local worktree staging.",
                duration_s=0.0,
                custody_verified=True,
                teardown_status="failed",
                sandbox_setup_s=0.0,
            )
        checked_out_sha = (head_proc.stdout or "").strip()

        try:
            target_proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo_path),
                    "rev-parse",
                    "--verify",
                    "--end-of-options",
                    f"{clean_sha}^{{commit}}",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return SandboxReceipt(
                backend="local",
                sandbox_name=None,
                exit_code=1,
                stdout="",
                stderr=f"Failed to resolve target ref {clean_sha!r}: {exc}",
                duration_s=0.0,
                custody_verified=True,
                teardown_status="failed",
                sandbox_setup_s=0.0,
            )
        if target_proc.returncode != 0:
            err = (target_proc.stderr or target_proc.stdout or "").strip()
            return SandboxReceipt(
                backend="local",
                sandbox_name=None,
                exit_code=target_proc.returncode or 1,
                stdout="",
                stderr=err or f"Failed to resolve target commit {clean_sha!r} for local worktree staging.",
                duration_s=0.0,
                custody_verified=True,
                teardown_status="failed",
                sandbox_setup_s=0.0,
            )
        resolved_target_sha = (target_proc.stdout or "").strip() or clean_sha
        if checked_out_sha == resolved_target_sha:
            return None

        if _is_cancelled(cancel_token):
            return SandboxReceipt(
                backend="local",
                sandbox_name=None,
                exit_code=130,
                stdout="",
                stderr="Review run cancelled during local worktree setup.",
                duration_s=0.0,
                cancelled=True,
                custody_verified=True,
                teardown_status="cancelled",
                sandbox_setup_s=0.0,
            )

        started = time.monotonic()
        temp_parent = Path(tempfile.mkdtemp(prefix="anvil-review-local-"))
        wt_dir = temp_parent / "workspace"
        try:
            wt_proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo_path),
                    "worktree",
                    "add",
                    "--detach",
                    "--quiet",
                    str(wt_dir),
                    resolved_target_sha,
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            setup_s = round(time.monotonic() - started, 3)
            shutil.rmtree(temp_parent, ignore_errors=True)
            return SandboxReceipt(
                backend="local",
                sandbox_name=None,
                exit_code=1,
                stdout="",
                stderr=str(exc) or "Failed to stage detached local git worktree.",
                duration_s=setup_s,
                custody_verified=True,
                teardown_status="failed",
                sandbox_setup_s=setup_s,
            )

        setup_s = round(time.monotonic() - started, 3)
        if wt_proc.returncode != 0 or not wt_dir.is_dir():
            shutil.rmtree(temp_parent, ignore_errors=True)
            err = (wt_proc.stderr or wt_proc.stdout or "").strip()
            return SandboxReceipt(
                backend="local",
                sandbox_name=None,
                exit_code=wt_proc.returncode or 1,
                stdout="",
                stderr=err or "Failed to stage detached local git worktree.",
                duration_s=setup_s,
                custody_verified=True,
                teardown_status="failed",
                sandbox_setup_s=setup_s,
            )

        with self._worktree_lock:
            self._source_repo = repo_path
            self._staged_worktree = wt_dir
            self._staged_temp_parent = temp_parent
            self._staged_head_sha = resolved_target_sha
            self._setup_s = setup_s
        return None

    def cleanup(self) -> SandboxReceipt | None:
        """Remove any temporary detached worktree created by :meth:`prepare`."""
        with self._worktree_lock:
            wt_dir = self._staged_worktree
            temp_parent = self._staged_temp_parent
            source_repo = self._source_repo
            setup_s = self._setup_s
            self._staged_worktree = None
            self._staged_temp_parent = None
            self._source_repo = None
            self._staged_head_sha = None
            self._setup_s = None

        if wt_dir is None and temp_parent is None:
            return None

        started = time.monotonic()
        errors: list[str] = []
        if source_repo is not None and wt_dir is not None:
            try:
                rm_proc = subprocess.run(
                    [
                        "git",
                        "-C",
                        str(source_repo),
                        "worktree",
                        "remove",
                        "--force",
                        str(wt_dir),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if rm_proc.returncode != 0 and rm_proc.stderr.strip():
                    errors.append(rm_proc.stderr.strip())
            except (OSError, subprocess.SubprocessError) as exc:
                errors.append(str(exc))

        if temp_parent is not None and temp_parent.exists():
            shutil.rmtree(temp_parent, ignore_errors=True)
        if source_repo is not None:
            try:
                subprocess.run(
                    ["git", "-C", str(source_repo), "worktree", "prune"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            except (OSError, subprocess.SubprocessError):
                pass

        teardown_s = round(time.monotonic() - started, 3)
        wt_gone = wt_dir is None or not wt_dir.exists()
        parent_gone = temp_parent is None or not temp_parent.exists()
        custody_verified = wt_gone and parent_gone
        return SandboxReceipt(
            backend="local",
            sandbox_name=None,
            exit_code=0 if custody_verified else 1,
            stdout="",
            stderr="; ".join(errors),
            duration_s=teardown_s,
            custody_verified=custody_verified,
            teardown_status="completed" if custody_verified else "failed",
            sandbox_setup_s=setup_s,
            sandbox_teardown_s=teardown_s,
        )

    def build_env(self, extra_env: Mapping[str, str] | None = None) -> dict[str, str]:
        """Build an allowlisted subprocess environment merged with explicit overrides."""
        sanitized = {k: v for k, v in os.environ.items() if k in self._allowlist}
        if extra_env:
            for k, v in extra_env.items():
                sanitized[str(k)] = str(v)
        return sanitized

    def execute(
        self,
        cmd: Sequence[str],
        *,
        cwd: str | Path,
        stdin_text: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_s: int = 300,
        head_sha: str | None = None,
        cancel_token: Any = None,
    ) -> SandboxReceipt:
        """Run ``cmd`` locally in an isolated process group with allowlisted env."""
        del head_sha  # Target ref alignment is handled by optional prepare() worktree staging.
        if not cmd:
            raise SandboxError("Command cannot be empty.")

        started = time.monotonic()
        cwd_path = Path(cwd).resolve()
        with self._worktree_lock:
            if (
                self._staged_worktree is not None
                and self._source_repo is not None
                and cwd_path == self._source_repo
            ):
                cwd_path = self._staged_worktree
        outcome = self._tracker.run(
            cmd,
            cwd=cwd_path,
            env=self.build_env(env),
            stdin_text=stdin_text,
            timeout_s=timeout_s,
            cancel_token=cancel_token,
        )
        if outcome.cancelled:
            teardown_status = "cancelled"
        elif outcome.timed_out:
            teardown_status = "timed_out"
        else:
            teardown_status = "completed"

        return SandboxReceipt(
            backend="local",
            sandbox_name=None,
            exit_code=outcome.exit_code,
            stdout=outcome.stdout,
            stderr=outcome.stderr,
            duration_s=round(time.monotonic() - started, 3),
            cancelled=outcome.cancelled,
            custody_verified=outcome.terminated_cleanly,
            teardown_status=teardown_status,
            staged_archive_sha256=None,
        )

    def cancel(self) -> None:
        """Terminate all active local execution process groups."""
        self._tracker.cancel_all()


def _validate_disposable_sandbox_name(name: str, protected: tuple[str, ...]) -> None:
    if not _SAFE_SANDBOX_NAME_RE.fullmatch(name):
        raise SandboxError(
            f"Invalid disposable sandbox name {name!r}; must match {_SAFE_SANDBOX_NAME_RE.pattern}."
        )
    protected_exact = {item.strip().lower() for item in protected if item.strip()}
    if name in protected_exact:
        raise SandboxError(f"Refusing to target protected sandbox name {name!r}.")
    tokens = {tok for tok in re.split(r"[-_.]+", name) if tok}
    overlap = tokens & (protected_exact | _PROTECTED_KEYWORDS)
    if overlap:
        raise SandboxError(
            f"Refusing sandbox name {name!r} matching protected token(s): {sorted(overlap)}."
        )


def _validate_sandbox_env(env: Mapping[str, str] | None) -> list[tuple[str, str]]:
    if not env:
        return []
    pairs: list[tuple[str, str]] = []
    for raw_k, raw_v in env.items():
        key = str(raw_k)
        val = str(raw_v)
        if not key or key.startswith("-") or any(ch in key for ch in ("=", "\n", "\r", "\x00")):
            raise SandboxError(f"Invalid sandbox environment variable key {key!r}.")
        if any(ch in val for ch in ("\n", "\r", "\x00")):
            raise SandboxError(
                f"Sandbox environment variable {key!r} cannot contain newlines or NUL bytes."
            )
        upper_key = key.upper()
        if upper_key == "AUTHORIZATION" or any(sub in upper_key for sub in _SECRET_KEY_SUBSTRINGS):
            raise SandboxError(
                f"Refusing secret-like environment variable {key!r}; configure credentials via SandboxConfig.providers."
            )
        pairs.append((key, val))
    return pairs


def _normalize_runner_result(raw: Any) -> _ProcessOutcome:
    if isinstance(raw, _ProcessOutcome):
        return raw
    if isinstance(raw, tuple) and len(raw) == 3:
        code, out, err = raw
        return _ProcessOutcome(
            exit_code=int(code),
            stdout=_decode_stream(out),
            stderr=_decode_stream(err),
        )
    if hasattr(raw, "returncode"):
        return _ProcessOutcome(
            exit_code=int(raw.returncode),
            stdout=_decode_stream(getattr(raw, "stdout", "")),
            stderr=_decode_stream(getattr(raw, "stderr", "")),
        )
    raise SandboxError(
        f"Unsupported runner return value {type(raw).__name__}; expected (exit_code, stdout, stderr) or CompletedProcess."
    )


def _parse_sandbox_state(stdout: str) -> str | None:
    text = stdout.strip()
    if not text:
        return None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        match = _KV_STATUS_RE.search(text)
        return match.group(1).lower() if match else None

    if isinstance(payload, dict):
        sandbox_obj = payload.get("sandbox")
        sandbox_status = (
            sandbox_obj.get("status") if isinstance(sandbox_obj, dict) else None
        )
        for container in (payload, sandbox_obj, payload.get("status"), sandbox_status):
            if isinstance(container, dict):
                for key in ("status", "state", "phase"):
                    val = container.get(key)
                    if isinstance(val, str) and val.strip():
                        return val.strip().lower()
    return None


@dataclass(slots=True)
class _SharedRoundSession:
    """Mutable per-round shared OpenShell sandbox state."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    init_lock: threading.Lock = field(default_factory=threading.Lock)
    teardown_lock: threading.Lock = field(default_factory=threading.Lock)
    closed: bool = False
    cancelled: bool = False
    preflight_done: bool = False
    initialized: bool = False
    init_failed: bool = False
    init_error: str | None = None
    should_teardown: bool = False
    teardown_done: bool = False
    cwd_path: Path | None = None
    resolved_ref: str | None = None
    sandbox_name: str | None = None
    archive_sha256: str | None = None
    setup_s: float | None = None
    setup_s_claimed: bool = False
    teardown_s: float | None = None
    custody_verified: bool = False
    teardown_status: str = "not_applicable"
    cancel_event: threading.Event = field(default_factory=threading.Event)


class OpenShellExecutor(SandboxExecutor):
    """Disposable NVIDIA OpenShell sandbox backend with clean git-archive staging."""

    def __init__(
        self,
        config: SandboxConfig | None = None,
        *,
        sandbox_name: str | None = None,
        runner: RunnerCallable | None = None,
        which: Callable[[str], str | None] | None = None,
        control_timeout_s: int = 60,
        grace_period_s: float = 1.0,
        teardown_max_polls: int = 11,
        teardown_poll_interval_s: float = 0.25,
    ) -> None:
        self.config = config or SandboxConfig(backend="openshell")
        if self.config.backend != "openshell":
            raise SandboxError(
                f"OpenShellExecutor requires backend='openshell', got {self.config.backend!r}."
            )
        if teardown_max_polls < 1:
            raise SandboxError("teardown_max_polls must be >= 1.")
        if teardown_poll_interval_s < 0.0:
            raise SandboxError("teardown_poll_interval_s must be >= 0.0.")
        self._explicit_sandbox_name = sandbox_name
        if sandbox_name is not None:
            _validate_disposable_sandbox_name(sandbox_name, self.config.protected_sandboxes)
        self._runner = runner
        self._which = which or shutil.which
        self._control_timeout_s = control_timeout_s
        self._teardown_max_polls = teardown_max_polls
        self._teardown_poll_interval_s = teardown_poll_interval_s
        self._tracker = _ProcessGroupTracker(grace_period_s=grace_period_s)
        self._teardown_tracker = _ProcessGroupTracker(grace_period_s=grace_period_s)
        self._lock = threading.Lock()
        self._active_cancel_events: set[threading.Event] = set()
        self._session: _SharedRoundSession | None = None
        self._last_session: _SharedRoundSession | None = None

    def _gateway_flags(self) -> list[str]:
        return ["--gateway", self.config.gateway] if self.config.gateway else []

    def _allocate_sandbox_name(self) -> str:
        name = (
            self._explicit_sandbox_name
            if self._explicit_sandbox_name is not None
            else f"anvil-rev-{uuid.uuid4().hex[:8]}"
        )
        _validate_disposable_sandbox_name(name, self.config.protected_sandboxes)
        return name

    def _preflight(self) -> str:
        resolved = self._which(self.config.openshell_binary)
        if not resolved:
            raise SandboxError(
                f"OpenShell binary {self.config.openshell_binary!r} not found on PATH; "
                "failing closed without local fallback."
            )
        if self.config.policy_path is not None and not Path(self.config.policy_path).is_file():
            raise SandboxError(
                f"Configured OpenShell policy file does not exist: {self.config.policy_path!r}."
            )
        status_cmd = [
            self.config.openshell_binary,
            "status",
            "-o",
            "json",
            *self._gateway_flags(),
        ]
        status_res = self._invoke(
            status_cmd,
            cwd=None,
            stdin_text=None,
            timeout_s=self._control_timeout_s,
            tracker=self._teardown_tracker,
        )
        if status_res.exit_code != 0:
            detail = _format_failure_detail(
                status_res.exit_code, status_res.stdout, status_res.stderr
            )
            raise SandboxError(
                f"OpenShell gateway check failed; failing closed without local fallback: {detail}"
            )
        raw_status = status_res.stdout.strip()
        if raw_status:
            try:
                payload = json.loads(raw_status)
            except json.JSONDecodeError:
                payload = None
            if isinstance(payload, dict) and "status" in payload:
                gateway_status = str(payload["status"]).strip().lower()
                if gateway_status != "connected":
                    raise SandboxError(
                        f"OpenShell gateway is not connected (status={gateway_status!r}); "
                        "failing closed without local fallback."
                    )
        return resolved

    def _run_git(self, repo_cwd: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                ["git", "-C", str(repo_cwd), *args],
                capture_output=True,
                text=True,
            )
        except FileNotFoundError as exc:
            raise SandboxError(f"git binary not found for workspace staging: {exc}") from exc

    def _stage_workspace(
        self,
        repo_cwd: Path,
        head_sha: str | None,
        staging_root: Path,
    ) -> tuple[Path, str]:
        if head_sha == "WORKTREE":
            raise SandboxError(
                "OpenShellExecutor cannot stage uncommitted 'WORKTREE'; provide a committed SHA or 'HEAD'."
            )
        ref = "HEAD" if head_sha is None else head_sha.strip()
        if not ref or ref.startswith("-"):
            raise SandboxError(f"Invalid git ref {head_sha!r} for workspace staging.")

        rev_proc = self._run_git(
            repo_cwd,
            ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{tree}}"],
        )
        if rev_proc.returncode != 0:
            detail = _format_failure_detail(rev_proc.returncode, rev_proc.stdout, rev_proc.stderr)
            raise SandboxError(f"Failed to resolve clean git archive tree for {ref!r}: {detail}")
        tree_sha = rev_proc.stdout.strip()

        tar_path = staging_root / "workspace.tar"
        staged_dir = staging_root / "staged" / PurePosixPath(self.config.workspace_dir).name
        staged_dir.mkdir(parents=True, exist_ok=True)

        arch_proc = self._run_git(
            repo_cwd,
            ["archive", "--format=tar", "--output", str(tar_path), tree_sha],
        )
        if arch_proc.returncode != 0 or not tar_path.is_file():
            detail = _format_failure_detail(arch_proc.returncode, arch_proc.stdout, arch_proc.stderr)
            raise SandboxError(f"Failed to stage clean git archive for {ref!r}: {detail}")

        digest = hashlib.sha256()
        with tar_path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        archive_sha256 = digest.hexdigest()

        if tree_sha != _EMPTY_GIT_TREE_SHA:
            try:
                with tarfile.open(tar_path, "r:") as tf:
                    tf.extractall(staged_dir, filter="data")
            except (tarfile.TarError, OSError) as exc:
                raise SandboxError(f"Failed to extract staged git archive: {exc}") from exc

        if (staged_dir / ".git").exists():
            raise SandboxError("Staged workspace unexpectedly contains '.git'; refusing upload.")
        return staged_dir, archive_sha256

    def _sandbox_op_command(
        self,
        op: str,
        sandbox_name: str,
        *,
        extra_flags: Sequence[str] = (),
    ) -> list[str]:
        return [
            self.config.openshell_binary,
            "sandbox",
            op,
            *extra_flags,
            *self._gateway_flags(),
            sandbox_name,
        ]

    def build_create_command(self, sandbox_name: str) -> list[str]:
        """Build the ``openshell sandbox create`` argv for a disposable sandbox."""
        cmd = [
            self.config.openshell_binary,
            "sandbox",
            "create",
            "--name",
            sandbox_name,
            "--detach",
            "--no-tty",
            "--no-auto-providers",
        ]
        if self.config.template:
            cmd.extend(["--template", self.config.template])
        if self.config.from_image:
            cmd.extend(["--from", self.config.from_image])
        if self.config.policy_path:
            cmd.extend(["--policy", self.config.policy_path])
        for provider in self.config.providers:
            cmd.extend(["--provider", provider])
        if self.config.cpu:
            cmd.extend(["--cpu", self.config.cpu])
        if self.config.memory:
            cmd.extend(["--memory", self.config.memory])
        cmd.extend(self._gateway_flags())
        return cmd

    def build_upload_command(self, sandbox_name: str, staged_dir: Path) -> list[str]:
        """Build the ``openshell sandbox upload`` argv for the staged directory."""
        upload_dest = str(PurePosixPath(self.config.workspace_dir).parent)
        return [
            self.config.openshell_binary,
            "sandbox",
            "upload",
            "--no-git-ignore",
            *self._gateway_flags(),
            sandbox_name,
            str(staged_dir),
            upload_dest,
        ]

    def build_exec_command(
        self,
        sandbox_name: str,
        cmd: Sequence[str],
        *,
        timeout_s: int,
        env: Mapping[str, str] | None = None,
    ) -> list[str]:
        """Build the ``openshell sandbox exec`` argv preserving inner command flags."""
        argv = [
            self.config.openshell_binary,
            "sandbox",
            "exec",
            "-n",
            sandbox_name,
            "--no-tty",
            "--no-login-shell",
            "--workdir",
            self.config.workspace_dir,
            "--timeout",
            str(max(0, int(timeout_s))),
        ]
        for key, val in _validate_sandbox_env(env):
            argv.extend(["--env", f"{key}={val}"])
        argv.extend(self._gateway_flags())
        argv.append("--")
        argv.extend(cmd)
        return argv

    def build_stop_command(self, sandbox_name: str) -> list[str]:
        """Build the ``openshell sandbox stop`` argv."""
        return self._sandbox_op_command("stop", sandbox_name)

    def build_delete_command(self, sandbox_name: str) -> list[str]:
        """Build the ``openshell sandbox delete`` argv."""
        return self._sandbox_op_command("delete", sandbox_name)

    def build_get_command(self, sandbox_name: str) -> list[str]:
        """Build the ``openshell sandbox get`` argv for custody verification."""
        return self._sandbox_op_command("get", sandbox_name, extra_flags=("-o", "json"))

    def _invoke(
        self,
        cmd: Sequence[str],
        *,
        cwd: Path | None,
        stdin_text: str | None,
        timeout_s: float,
        cancel_token: Any = None,
        cancel_event: threading.Event | None = None,
        tracker: _ProcessGroupTracker | None = None,
    ) -> _ProcessOutcome:
        if self._runner is not None:
            if (cancel_event is not None and cancel_event.is_set()) or _is_cancelled(cancel_token):
                return _ProcessOutcome(
                    exit_code=130,
                    stdout="",
                    stderr="Execution cancelled before start.",
                    cancelled=True,
                )
            try:
                raw = self._runner(
                    list(cmd),
                    cwd=cwd,
                    stdin_text=stdin_text,
                    timeout_s=timeout_s,
                )
                outcome = _normalize_runner_result(raw)
                if (cancel_event is not None and cancel_event.is_set()) or _is_cancelled(cancel_token):
                    outcome.cancelled = True
                    if outcome.exit_code == 0:
                        outcome.exit_code = 130
                return outcome
            except subprocess.TimeoutExpired as exc:
                return _ProcessOutcome(
                    exit_code=124,
                    stdout=_decode_stream(exc.stdout),
                    stderr=_format_timeout_stderr(_decode_stream(exc.stderr), timeout_s),
                    timed_out=True,
                )

        active_tracker = tracker or self._tracker
        return active_tracker.run(
            cmd,
            cwd=cwd,
            env=None,
            stdin_text=stdin_text,
            timeout_s=timeout_s,
            cancel_token=cancel_token,
            external_cancel_event=cancel_event,
        )

    def _teardown_and_verify_custody(self, sandbox_name: str) -> tuple[bool, str]:
        self._invoke(
            self.build_stop_command(sandbox_name),
            cwd=None,
            stdin_text=None,
            timeout_s=self._control_timeout_s,
            tracker=self._teardown_tracker,
        )
        self._invoke(
            self.build_delete_command(sandbox_name),
            cwd=None,
            stdin_text=None,
            timeout_s=self._control_timeout_s,
            tracker=self._teardown_tracker,
        )
        transient_states = {"terminating", "deleting", "stopping"}
        for attempt in range(self._teardown_max_polls):
            get_res = self._invoke(
                self.build_get_command(sandbox_name),
                cwd=None,
                stdin_text=None,
                timeout_s=self._control_timeout_s,
                tracker=self._teardown_tracker,
            )
            if get_res.exit_code != 0:
                if get_res.cancelled or get_res.timed_out:
                    return False, "teardown_failed"
                combined = f"{get_res.stderr}\n{get_res.stdout}".lower()
                if any(hint in combined for hint in _NOT_FOUND_HINTS):
                    return True, "deleted"
                return False, "teardown_failed"

            state = _parse_sandbox_state(get_res.stdout)
            if state in _STOPPED_STATES:
                return True, ("deleted" if state in {"deleted", "not_found"} else "stopped")
            if state in transient_states and attempt + 1 < self._teardown_max_polls:
                if self._teardown_poll_interval_s > 0:
                    time.sleep(self._teardown_poll_interval_s)
                continue
            return False, "teardown_failed"

    @staticmethod
    def _normalize_git_ref(head_sha: str | None) -> str:
        if head_sha == "WORKTREE":
            raise SandboxError(
                "OpenShellExecutor cannot stage uncommitted 'WORKTREE'; provide a committed SHA or 'HEAD'."
            )
        ref = "HEAD" if head_sha is None else head_sha.strip()
        if not ref or ref.startswith("-"):
            raise SandboxError(f"Invalid git ref {head_sha!r} for workspace staging.")
        return ref

    def _create_and_upload_sandbox(
        self,
        sandbox_name: str,
        *,
        cwd_path: Path,
        head_sha: str | None,
        cancel_token: Any,
        cancel_event: threading.Event,
        on_create_started: Callable[[str], None] | None = None,
    ) -> tuple[str, float, _ProcessOutcome | None]:
        """Stage a clean git archive, create sandbox, and upload workspace once."""
        setup_started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="anvil-review-stage-") as stage_root:
            staged_dir, archive_sha256 = self._stage_workspace(
                cwd_path, head_sha, Path(stage_root)
            )
            if cancel_event.is_set() or _is_cancelled(cancel_token):
                setup_s = round(time.monotonic() - setup_started, 3)
                return (
                    archive_sha256,
                    setup_s,
                    _ProcessOutcome(
                        exit_code=130,
                        stdout="",
                        stderr="Execution cancelled before sandbox creation.",
                        cancelled=True,
                    ),
                )

            if on_create_started is not None:
                on_create_started(archive_sha256)

            create_res = self._invoke(
                self.build_create_command(sandbox_name),
                cwd=None,
                stdin_text=None,
                timeout_s=self._control_timeout_s,
                cancel_token=cancel_token,
                cancel_event=cancel_event,
            )
            if create_res.cancelled or create_res.timed_out:
                setup_s = round(time.monotonic() - setup_started, 3)
                return archive_sha256, setup_s, create_res
            if create_res.exit_code != 0:
                setup_s = round(time.monotonic() - setup_started, 3)
                detail = _format_failure_detail(
                    create_res.exit_code, create_res.stdout, create_res.stderr
                )
                raise SandboxError(
                    f"Failed to create disposable OpenShell sandbox {sandbox_name!r}: {detail}",
                    sandbox_setup_s=setup_s,
                )

            upload_res = self._invoke(
                self.build_upload_command(sandbox_name, staged_dir),
                cwd=None,
                stdin_text=None,
                timeout_s=self._control_timeout_s,
                cancel_token=cancel_token,
                cancel_event=cancel_event,
            )
            setup_s = round(time.monotonic() - setup_started, 3)
            if upload_res.cancelled or upload_res.timed_out:
                return archive_sha256, setup_s, upload_res
            if upload_res.exit_code != 0:
                detail = _format_failure_detail(
                    upload_res.exit_code, upload_res.stdout, upload_res.stderr
                )
                raise SandboxError(
                    f"Failed to upload staged workspace to sandbox {sandbox_name!r}: {detail}",
                    sandbox_setup_s=setup_s,
                )
            return archive_sha256, setup_s, None

    def _run_exec_in_sandbox(
        self,
        sandbox_name: str,
        cmd: Sequence[str],
        *,
        cwd_path: Path,
        stdin_text: str | None,
        env: Mapping[str, str] | None,
        timeout_s: int,
        cancel_token: Any,
        cancel_event: threading.Event,
    ) -> _ProcessOutcome:
        exec_cmd = self.build_exec_command(
            sandbox_name,
            cmd,
            timeout_s=timeout_s,
            env=env,
        )
        client_timeout = (timeout_s + 10) if timeout_s > 0 else 0
        return self._invoke(
            exec_cmd,
            cwd=cwd_path,
            stdin_text=stdin_text,
            timeout_s=client_timeout,
            cancel_token=cancel_token,
            cancel_event=cancel_event,
        )

    def _teardown_session(self, session: _SharedRoundSession) -> SandboxReceipt:
        with session.teardown_lock:
            if not session.teardown_done:
                session.closed = True
                with self._lock:
                    self._active_cancel_events.discard(session.cancel_event)
                if session.should_teardown and session.sandbox_name:
                    teardown_started = time.monotonic()
                    custody_verified, teardown_status = self._teardown_and_verify_custody(
                        session.sandbox_name
                    )
                    session.teardown_s = round(time.monotonic() - teardown_started, 3)
                    session.custody_verified = custody_verified
                    session.teardown_status = teardown_status
                else:
                    session.teardown_s = 0.0
                    session.custody_verified = True
                    session.teardown_status = (
                        "cancelled_before_create" if session.cancelled else "not_applicable"
                    )
                session.teardown_done = True

        return SandboxReceipt(
            backend="openshell",
            sandbox_name=session.sandbox_name,
            exit_code=130 if session.cancelled else 0,
            stdout="",
            stderr="",
            duration_s=round((session.setup_s or 0.0) + (session.teardown_s or 0.0), 3),
            cancelled=session.cancelled,
            custody_verified=session.custody_verified,
            teardown_status=session.teardown_status,
            staged_archive_sha256=session.archive_sha256,
            sandbox_setup_s=session.setup_s,
            sandbox_teardown_s=session.teardown_s,
        )

    def _ensure_session_sandbox(
        self,
        session: _SharedRoundSession,
        *,
        cwd_path: Path,
        head_sha: str | None,
        cancel_token: Any,
    ) -> SandboxReceipt | None:
        ref = self._normalize_git_ref(head_sha)
        with session.init_lock:
            if session.closed:
                raise SandboxError("OpenShell round session has already been closed.")
            if session.cancelled or session.cancel_event.is_set() or _is_cancelled(cancel_token):
                session.cancelled = True
                session.cancel_event.set()
                return SandboxReceipt(
                    backend="openshell",
                    sandbox_name=session.sandbox_name,
                    exit_code=130,
                    stdout="",
                    stderr="Execution cancelled before sandbox creation.",
                    duration_s=0.0,
                    cancelled=True,
                    custody_verified=(
                        session.custody_verified if session.should_teardown else True
                    ),
                    teardown_status=(
                        "pending_teardown"
                        if session.should_teardown and not session.teardown_done
                        else (
                            session.teardown_status
                            if session.should_teardown
                            else "cancelled_before_create"
                        )
                    ),
                    staged_archive_sha256=session.archive_sha256,
                    sandbox_setup_s=session.setup_s,
                )
            if session.initialized:
                if session.resolved_ref != ref:
                    raise SandboxError(
                        f"Cannot reuse shared OpenShell sandbox across differing refs "
                        f"({session.resolved_ref!r} vs {ref!r})."
                    )
                if session.cwd_path != cwd_path:
                    raise SandboxError(
                        f"Cannot reuse shared OpenShell sandbox across differing repos "
                        f"({session.cwd_path} vs {cwd_path})."
                    )
                return None
            if session.init_failed:
                raise SandboxError(
                    session.init_error or "Shared OpenShell sandbox setup previously failed.",
                    sandbox_setup_s=session.setup_s,
                    sandbox_teardown_s=session.teardown_s,
                )

            if not session.preflight_done:
                self._preflight()
                session.preflight_done = True

            sandbox_name = self._allocate_sandbox_name()
            with self._lock:
                self._active_cancel_events.add(session.cancel_event)

            def _on_create_started(archive_sha256: str) -> None:
                session.sandbox_name = sandbox_name
                session.archive_sha256 = archive_sha256
                session.cwd_path = cwd_path
                session.resolved_ref = ref
                session.should_teardown = True

            try:
                archive_sha256, setup_s, early_outcome = self._create_and_upload_sandbox(
                    sandbox_name,
                    cwd_path=cwd_path,
                    head_sha=head_sha,
                    cancel_token=cancel_token,
                    cancel_event=session.cancel_event,
                    on_create_started=_on_create_started,
                )
                session.archive_sha256 = archive_sha256
                session.setup_s = setup_s
            except SandboxError as exc:
                session.init_failed = True
                session.init_error = str(exc)
                if session.setup_s is None:
                    session.setup_s = exc.sandbox_setup_s
                if session.should_teardown:
                    teardown_receipt = self._teardown_session(session)
                    if exc.sandbox_teardown_s is None:
                        exc.sandbox_teardown_s = teardown_receipt.sandbox_teardown_s
                raise

            if early_outcome is not None:
                if early_outcome.cancelled:
                    session.cancelled = True
                    session.cancel_event.set()
                session.init_failed = True
                session.init_error = early_outcome.stderr or "OpenShell sandbox setup failed."
                return SandboxReceipt(
                    backend="openshell",
                    sandbox_name=session.sandbox_name,
                    exit_code=early_outcome.exit_code,
                    stdout=early_outcome.stdout,
                    stderr=early_outcome.stderr,
                    duration_s=setup_s,
                    cancelled=early_outcome.cancelled,
                    custody_verified=(not session.should_teardown),
                    teardown_status=(
                        "pending_teardown"
                        if session.should_teardown
                        else "cancelled_before_create"
                    ),
                    staged_archive_sha256=archive_sha256,
                    sandbox_setup_s=setup_s,
                )

            session.initialized = True
            return None

    def prepare(
        self,
        *,
        cwd: str | Path | None = None,
        head_sha: str | None = None,
        cancel_token: Any = None,
    ) -> SandboxReceipt | None:
        """Preflight OpenShell and open a shared per-round sandbox session."""
        with self._lock:
            if self._session is not None and not self._session.closed:
                raise SandboxError(
                    "OpenShell round session is already active; call cleanup() before prepare()."
                )
            session = _SharedRoundSession()
            self._session = session
            self._last_session = None

        if _is_cancelled(cancel_token):
            session.cancelled = True
            session.cancel_event.set()
            return SandboxReceipt(
                backend="openshell",
                sandbox_name=None,
                exit_code=130,
                stdout="",
                stderr="Execution cancelled before start.",
                duration_s=0.0,
                cancelled=True,
                custody_verified=True,
                teardown_status="cancelled_before_create",
                staged_archive_sha256=None,
            )

        try:
            self._preflight()
            session.preflight_done = True
            if cwd is None:
                return None
            cwd_path = Path(cwd).resolve()
            fail_receipt = self._ensure_session_sandbox(
                session,
                cwd_path=cwd_path,
                head_sha=head_sha,
                cancel_token=cancel_token,
            )
            if fail_receipt is not None:
                return fail_receipt
            return SandboxReceipt(
                backend="openshell",
                sandbox_name=session.sandbox_name,
                exit_code=0,
                stdout="",
                stderr="",
                duration_s=session.setup_s or 0.0,
                cancelled=False,
                custody_verified=False,
                teardown_status="shared_active",
                staged_archive_sha256=session.archive_sha256,
                sandbox_setup_s=session.setup_s,
            )
        except BaseException:
            if not session.should_teardown:
                with self._lock:
                    if self._session is session:
                        self._session = None
                session.closed = True
                session.teardown_done = True
            raise

    def cleanup(self) -> SandboxReceipt | None:
        """Tear down the active shared per-round sandbox once and verify custody."""
        with self._lock:
            session = self._session or self._last_session
        if session is None:
            return None
        receipt = self._teardown_session(session)
        with self._lock:
            self._last_session = session
            if self._session is session:
                self._session = None
        return receipt

    def teardown(self) -> SandboxReceipt | None:
        """Alias for :meth:`cleanup`."""
        return self.cleanup()

    def _execute_in_session(
        self,
        session: _SharedRoundSession,
        cmd: Sequence[str],
        *,
        cwd_path: Path,
        stdin_text: str | None,
        env: Mapping[str, str] | None,
        timeout_s: int,
        head_sha: str | None,
        cancel_token: Any,
    ) -> SandboxReceipt:
        started = time.monotonic()
        fail_receipt = self._ensure_session_sandbox(
            session,
            cwd_path=cwd_path,
            head_sha=head_sha,
            cancel_token=cancel_token,
        )
        if fail_receipt is not None:
            return fail_receipt

        with session.lock:
            if not session.setup_s_claimed:
                session.setup_s_claimed = True
                stage_setup_s = session.setup_s
            else:
                stage_setup_s = 0.0

        assert session.sandbox_name is not None
        if session.cancelled or session.cancel_event.is_set() or _is_cancelled(cancel_token):
            session.cancelled = True
            session.cancel_event.set()
            return SandboxReceipt(
                backend="openshell",
                sandbox_name=session.sandbox_name,
                exit_code=130,
                stdout="",
                stderr="Execution cancelled before stage exec.",
                duration_s=round(time.monotonic() - started, 3),
                cancelled=True,
                custody_verified=(
                    session.custody_verified if session.teardown_done else False
                ),
                teardown_status=(
                    session.teardown_status if session.teardown_done else "pending_teardown"
                ),
                staged_archive_sha256=session.archive_sha256,
                sandbox_setup_s=stage_setup_s,
            )

        stage_cancel_event = threading.Event()
        with self._lock:
            if session.closed:
                raise SandboxError("OpenShell round session has already been closed.")
            self._active_cancel_events.add(stage_cancel_event)

        def _combined_cancel() -> bool:
            return (
                session.cancelled
                or session.cancel_event.is_set()
                or stage_cancel_event.is_set()
                or _is_cancelled(cancel_token)
            )

        try:
            exec_outcome = self._run_exec_in_sandbox(
                session.sandbox_name,
                cmd,
                cwd_path=cwd_path,
                stdin_text=stdin_text,
                env=env,
                timeout_s=timeout_s,
                cancel_token=_combined_cancel,
                cancel_event=stage_cancel_event,
            )
        finally:
            with self._lock:
                self._active_cancel_events.discard(stage_cancel_event)

        if exec_outcome.cancelled:
            session.cancelled = True
        return SandboxReceipt(
            backend="openshell",
            sandbox_name=session.sandbox_name,
            exit_code=exec_outcome.exit_code,
            stdout=exec_outcome.stdout,
            stderr=exec_outcome.stderr,
            duration_s=round(time.monotonic() - started, 3),
            cancelled=exec_outcome.cancelled,
            custody_verified=False,
            teardown_status="shared_active",
            staged_archive_sha256=session.archive_sha256,
            sandbox_setup_s=stage_setup_s,
            sandbox_teardown_s=None,
        )

    def execute(
        self,
        cmd: Sequence[str],
        *,
        cwd: str | Path,
        stdin_text: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_s: int = 300,
        head_sha: str | None = None,
        cancel_token: Any = None,
    ) -> SandboxReceipt:
        """Stage a clean git archive, execute ``cmd`` in a disposable sandbox, and verify teardown."""
        if not cmd:
            raise SandboxError("Command cannot be empty.")

        cwd_path = Path(cwd).resolve()
        _validate_sandbox_env(env)
        with self._lock:
            session = self._session
        if session is not None:
            return self._execute_in_session(
                session,
                cmd,
                cwd_path=cwd_path,
                stdin_text=stdin_text,
                env=env,
                timeout_s=timeout_s,
                head_sha=head_sha,
                cancel_token=cancel_token,
            )

        started = time.monotonic()
        sandbox_name = self._allocate_sandbox_name()

        if _is_cancelled(cancel_token):
            return SandboxReceipt(
                backend="openshell",
                sandbox_name=None,
                exit_code=130,
                stdout="",
                stderr="Execution cancelled before start.",
                duration_s=round(time.monotonic() - started, 3),
                cancelled=True,
                custody_verified=True,
                teardown_status="cancelled_before_create",
                staged_archive_sha256=None,
            )

        self._preflight()

        run_cancel_event = threading.Event()
        with self._lock:
            self._active_cancel_events.add(run_cancel_event)

        should_teardown = False
        archive_sha256: str | None = None
        exec_outcome: _ProcessOutcome | None = None
        custody_verified = False
        teardown_status = "not_applicable"
        sandbox_setup_s: float | None = None
        sandbox_teardown_s: float | None = None
        setup_started = time.monotonic()
        caught_error: SandboxError | None = None

        def _on_create_started(staged_sha: str) -> None:
            nonlocal should_teardown, archive_sha256
            archive_sha256 = staged_sha
            should_teardown = True

        try:
            archive_sha256, sandbox_setup_s, early_outcome = self._create_and_upload_sandbox(
                sandbox_name,
                cwd_path=cwd_path,
                head_sha=head_sha,
                cancel_token=cancel_token,
                cancel_event=run_cancel_event,
                on_create_started=_on_create_started,
            )
            if early_outcome is not None:
                if not should_teardown:
                    return SandboxReceipt(
                        backend="openshell",
                        sandbox_name=None,
                        exit_code=130,
                        stdout="",
                        stderr=early_outcome.stderr,
                        duration_s=round(time.monotonic() - started, 3),
                        cancelled=True,
                        custody_verified=True,
                        teardown_status="cancelled_before_create",
                        staged_archive_sha256=archive_sha256,
                        sandbox_setup_s=sandbox_setup_s,
                    )
                exec_outcome = early_outcome
            else:
                exec_outcome = self._run_exec_in_sandbox(
                    sandbox_name,
                    cmd,
                    cwd_path=cwd_path,
                    stdin_text=stdin_text,
                    env=env,
                    timeout_s=timeout_s,
                    cancel_token=cancel_token,
                    cancel_event=run_cancel_event,
                )
        except SandboxError as exc:
            caught_error = exc
            if sandbox_setup_s is None and exc.sandbox_setup_s is not None:
                sandbox_setup_s = exc.sandbox_setup_s
            raise
        finally:
            if sandbox_setup_s is None:
                sandbox_setup_s = round(time.monotonic() - setup_started, 3)
            with self._lock:
                self._active_cancel_events.discard(run_cancel_event)
            if should_teardown:
                teardown_started = time.monotonic()
                custody_verified, teardown_status = self._teardown_and_verify_custody(
                    sandbox_name
                )
                sandbox_teardown_s = round(time.monotonic() - teardown_started, 3)
            if caught_error is not None:
                if caught_error.sandbox_setup_s is None:
                    caught_error.sandbox_setup_s = sandbox_setup_s
                if caught_error.sandbox_teardown_s is None:
                    caught_error.sandbox_teardown_s = sandbox_teardown_s

        assert exec_outcome is not None
        return SandboxReceipt(
            backend="openshell",
            sandbox_name=sandbox_name,
            exit_code=exec_outcome.exit_code,
            stdout=exec_outcome.stdout,
            stderr=exec_outcome.stderr,
            duration_s=round(time.monotonic() - started, 3),
            cancelled=exec_outcome.cancelled,
            custody_verified=custody_verified,
            teardown_status=teardown_status,
            staged_archive_sha256=archive_sha256,
            sandbox_setup_s=sandbox_setup_s,
            sandbox_teardown_s=sandbox_teardown_s,
        )

    def cancel(self) -> None:
        """Cancel active OpenShell executions without killing teardown commands."""
        with self._lock:
            events = list(self._active_cancel_events)
            session = self._session
        if session is not None:
            session.cancelled = True
            session.cancel_event.set()
        for ev in events:
            ev.set()
        self._tracker.cancel_all()


def create_executor(config: SandboxConfig | None = None) -> SandboxExecutor:
    """Instantiate the configured ``SandboxExecutor`` backend."""
    cfg = config or SandboxConfig()
    if cfg.backend == "local":
        return LocalExecutor(cfg)
    if cfg.backend == "openshell":
        return OpenShellExecutor(cfg)
    raise SandboxError(f"Unsupported sandbox backend {cfg.backend!r}.")
