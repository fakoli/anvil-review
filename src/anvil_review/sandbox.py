"""Pluggable execution isolation and disposable NVIDIA OpenShell sandbox backend."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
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

_SAFE_SANDBOX_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")
_STOPPED_STATES: frozenset[str] = frozenset(
    {"stopped", "stopping", "terminated", "deleted", "not_found", "exited"}
)


class SandboxError(RuntimeError):
    """Raised when sandbox configuration, preflight, staging, or teardown fails."""


@dataclass(slots=True)
class SandboxConfig:
    """Configuration for local or disposable OpenShell execution isolation."""

    backend: str = "local"
    openshell_binary: str = "openshell"
    gateway: str | None = None
    template: str | None = None
    policy_path: str | None = None
    providers: tuple[str, ...] = ()
    protected_sandboxes: tuple[str, ...] = DEFAULT_PROTECTED_SANDBOXES
    cpu: str | None = None
    memory: str | None = None
    workspace_dir: str = "/workspace"
    keep_on_error: bool = False

    def __post_init__(self) -> None:
        if self.backend not in {"local", "openshell"}:
            raise SandboxError(
                f"Unsupported sandbox backend {self.backend!r}; expected 'local' or 'openshell'."
            )
        if not self.workspace_dir or not self.workspace_dir.startswith("/"):
            raise SandboxError(
                f"Sandbox workspace_dir must be an absolute POSIX path, got {self.workspace_dir!r}."
            )
        self.providers = tuple(self.providers)
        self.protected_sandboxes = tuple(self.protected_sandboxes)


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


def _terminate_process_group(
    proc: subprocess.Popen[str],
    *,
    grace_period_s: float = 1.0,
) -> bool:
    """Send SIGTERM then SIGKILL to ``proc``'s isolated process group."""
    if proc.poll() is not None:
        return True
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        pgid = proc.pid

    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass

    deadline = time.monotonic() + max(0.0, grace_period_s)
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return True
        time.sleep(0.02)

    if proc.poll() is None:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            return True
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    return proc.poll() is not None


class _ProcessGroupTracker:
    """Thread-safe tracker enabling deterministic cancellation of active processes."""

    def __init__(self, *, grace_period_s: float = 1.0) -> None:
        self._lock = threading.Lock()
        self._active_procs: set[subprocess.Popen[str]] = set()
        self._active_cancels: set[threading.Event] = set()
        self._grace_period_s = grace_period_s

    def cancel_all(self) -> None:
        """Signal all active executions and terminate their process groups."""
        with self._lock:
            cancels = list(self._active_cancels)
            procs = list(self._active_procs)
        for ev in cancels:
            ev.set()
        for proc in procs:
            _terminate_process_group(proc, grace_period_s=self._grace_period_s)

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
        done_event = threading.Event()
        watcher: threading.Thread | None = None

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

            with self._lock:
                self._active_procs.add(proc)
                already_cancelled = cancel_event.is_set() or _is_cancelled(cancel_token)

            if already_cancelled:
                cancel_event.set()
                _terminate_process_group(proc, grace_period_s=self._grace_period_s)

            if cancel_token is not None and not cancel_event.is_set():
                def _watch_cancel_token() -> None:
                    while not done_event.wait(0.03):
                        if cancel_event.is_set() or _is_cancelled(cancel_token):
                            cancel_event.set()
                            _terminate_process_group(proc, grace_period_s=self._grace_period_s)
                            return

                watcher = threading.Thread(target=_watch_cancel_token, daemon=True)
                watcher.start()

            timed_out = False
            try:
                stdout, stderr = proc.communicate(
                    input=stdin_text,
                    timeout=timeout_s if timeout_s > 0 else None,
                )
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                _terminate_process_group(proc, grace_period_s=self._grace_period_s)
                rem_out, rem_err = proc.communicate()
                stdout = _decode_stream(exc.stdout) + _decode_stream(rem_out)
                stderr = _decode_stream(exc.stderr) + _decode_stream(rem_err)
                timeout_note = f"[timed out after {timeout_s}s]"
                stderr = f"{stderr.rstrip()}\n{timeout_note}".strip() if stderr.strip() else timeout_note

            terminated_cleanly = proc.poll() is not None
            was_cancelled = cancel_event.is_set() or _is_cancelled(cancel_token)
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
            with self._lock:
                if proc is not None:
                    self._active_procs.discard(proc)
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
    """Local isolated process-group executor with allowlisted environment."""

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

    def build_env(self, extra_env: Mapping[str, str] | None = None) -> dict[str, str]:
        """Build an allowlisted subprocess environment merged with explicit overrides."""
        sanitized = {
            k: v for k, v in os.environ.items() if k in self._allowlist
        }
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
        del head_sha  # Local execution operates in the provided working directory.
        if not cmd:
            raise SandboxError("Command cannot be empty.")

        started = time.monotonic()
        cwd_path = Path(cwd).resolve()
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
    norm = name.strip().lower()
    if not norm or not _SAFE_SANDBOX_NAME_RE.match(norm):
        raise SandboxError(
            f"Invalid disposable sandbox name {name!r}; must match {_SAFE_SANDBOX_NAME_RE.pattern}."
        )
    protected_exact = {item.strip().lower() for item in protected if item.strip()}
    if norm in protected_exact:
        raise SandboxError(
            f"Refusing to target protected sandbox name {name!r}."
        )
    tokens = {tok for tok in re.split(r"[-_.]+", norm) if tok}
    protected_tokens = protected_exact | _PROTECTED_KEYWORDS
    overlap = tokens & protected_tokens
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
        if not key or "=" in key or "\n" in key or "\r" in key:
            raise SandboxError(f"Invalid sandbox environment variable key {key!r}.")
        if "\n" in val or "\r" in val:
            raise SandboxError(
                f"Sandbox environment variable {key!r} cannot contain newlines."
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
        lower = text.lower()
        for state in _STOPPED_STATES:
            if state in lower:
                return state
        return None

    if isinstance(payload, dict):
        for key in ("status", "state", "phase"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip().lower()
        nested = payload.get("sandbox")
        if isinstance(nested, dict):
            for key in ("status", "state", "phase"):
                val = nested.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip().lower()
    return None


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
    ) -> None:
        self.config = config or SandboxConfig(backend="openshell")
        if self.config.backend != "openshell":
            raise SandboxError(
                f"OpenShellExecutor requires backend='openshell', got {self.config.backend!r}."
            )
        self._explicit_sandbox_name = sandbox_name
        if sandbox_name is not None:
            _validate_disposable_sandbox_name(sandbox_name, self.config.protected_sandboxes)
        self._runner = runner
        self._which = which or shutil.which
        self._control_timeout_s = control_timeout_s
        self._tracker = _ProcessGroupTracker(grace_period_s=grace_period_s)
        self._lock = threading.Lock()
        self._active_cancel_events: set[threading.Event] = set()

    def _gateway_flags(self) -> list[str]:
        if self.config.gateway:
            return ["--gateway", self.config.gateway]
        return []

    def _allocate_sandbox_name(self) -> str:
        name = (
            self._explicit_sandbox_name
            if self._explicit_sandbox_name is not None
            else f"anvil-rev-{uuid.uuid4().hex[:12]}"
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
        if self.config.policy_path is not None:
            policy = Path(self.config.policy_path)
            if not policy.is_file():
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
        )
        if status_res.exit_code != 0:
            detail = status_res.stderr.strip() or status_res.stdout.strip() or f"exit {status_res.exit_code}"
            raise SandboxError(
                f"OpenShell gateway check failed; failing closed without local fallback: {detail}"
            )
        return resolved

    def _stage_workspace(
        self,
        repo_cwd: Path,
        head_sha: str | None,
        staging_root: Path,
    ) -> tuple[Path, str]:
        ref = "HEAD" if not head_sha or head_sha == "WORKTREE" else head_sha
        tar_path = staging_root / "workspace.tar"
        staged_dir = staging_root / "repo"
        staged_dir.mkdir(parents=True, exist_ok=True)

        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_cwd),
                "archive",
                "--format=tar",
                "--output",
                str(tar_path),
                ref,
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0 or not tar_path.is_file():
            detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
            raise SandboxError(f"Failed to stage clean git archive for {ref!r}: {detail}")

        digest = hashlib.sha256()
        with tar_path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        archive_sha256 = digest.hexdigest()

        try:
            with tarfile.open(tar_path, "r:") as tf:
                tf.extractall(staged_dir, filter="data")
        except (tarfile.TarError, OSError) as exc:
            raise SandboxError(f"Failed to extract staged git archive: {exc}") from exc

        if (staged_dir / ".git").exists():
            raise SandboxError(
                "Staged workspace unexpectedly contains '.git'; refusing upload."
            )
        return staged_dir, archive_sha256

    def build_create_command(self, sandbox_name: str) -> list[str]:
        """Build the ``openshell sandbox create`` argv for a disposable sandbox."""
        cmd = [
            self.config.openshell_binary,
            "sandbox",
            "create",
            "--name",
            sandbox_name,
            "--no-tty",
            "--no-auto-providers",
        ]
        if self.config.template:
            cmd.extend(["--template", self.config.template])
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
        return [
            self.config.openshell_binary,
            "sandbox",
            "upload",
            "--no-git-ignore",
            *self._gateway_flags(),
            sandbox_name,
            str(staged_dir),
            self.config.workspace_dir,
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
        return [
            self.config.openshell_binary,
            "sandbox",
            "stop",
            *self._gateway_flags(),
            sandbox_name,
        ]

    def build_delete_command(self, sandbox_name: str) -> list[str]:
        """Build the ``openshell sandbox delete`` argv."""
        return [
            self.config.openshell_binary,
            "sandbox",
            "delete",
            *self._gateway_flags(),
            sandbox_name,
        ]

    def build_get_command(self, sandbox_name: str) -> list[str]:
        """Build the ``openshell sandbox get`` argv for custody verification."""
        return [
            self.config.openshell_binary,
            "sandbox",
            "get",
            "-o",
            "json",
            *self._gateway_flags(),
            sandbox_name,
        ]

    def _invoke(
        self,
        cmd: Sequence[str],
        *,
        cwd: Path | None,
        stdin_text: str | None,
        timeout_s: float,
        cancel_token: Any = None,
        cancel_event: threading.Event | None = None,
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
                out = _decode_stream(exc.stdout)
                err = _decode_stream(exc.stderr)
                note = f"[timed out after {timeout_s}s]"
                return _ProcessOutcome(
                    exit_code=124,
                    stdout=out,
                    stderr=f"{err.rstrip()}\n{note}".strip() if err.strip() else note,
                    timed_out=True,
                )

        return self._tracker.run(
            cmd,
            cwd=cwd,
            env=None,
            stdin_text=stdin_text,
            timeout_s=timeout_s,
            cancel_token=cancel_token,
            external_cancel_event=cancel_event,
        )

    def _teardown_and_verify_custody(self, sandbox_name: str) -> tuple[bool, str]:
        stop_res = self._invoke(
            self.build_stop_command(sandbox_name),
            cwd=None,
            stdin_text=None,
            timeout_s=self._control_timeout_s,
        )
        delete_res = self._invoke(
            self.build_delete_command(sandbox_name),
            cwd=None,
            stdin_text=None,
            timeout_s=self._control_timeout_s,
        )
        get_res = self._invoke(
            self.build_get_command(sandbox_name),
            cwd=None,
            stdin_text=None,
            timeout_s=self._control_timeout_s,
        )

        if get_res.exit_code != 0:
            err_lower = get_res.stderr.lower()
            if delete_res.exit_code != 0 and any(
                hint in err_lower for hint in ("connection refused", "unreachable", "timed out")
            ):
                return False, "teardown_failed"
            return True, "deleted"

        state = _parse_sandbox_state(get_res.stdout)
        if state in _STOPPED_STATES:
            if state == "deleted":
                return True, "deleted"
            return True, "stopped"

        if stop_res.exit_code == 0 and delete_res.exit_code == 0 and state is None:
            return True, "stopped"
        return False, "teardown_failed"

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

        started = time.monotonic()
        cwd_path = Path(cwd).resolve()
        sandbox_name = self._allocate_sandbox_name()
        _validate_sandbox_env(env)
        self._preflight()

        run_cancel_event = threading.Event()
        with self._lock:
            self._active_cancel_events.add(run_cancel_event)

        should_teardown = False
        archive_sha256: str | None = None
        exec_outcome: _ProcessOutcome | None = None
        custody_verified = False
        teardown_status = "not_applicable"

        try:
            with tempfile.TemporaryDirectory(prefix="anvil-review-stage-") as stage_root:
                staged_dir, archive_sha256 = self._stage_workspace(
                    cwd_path, head_sha, Path(stage_root)
                )
                if run_cancel_event.is_set() or _is_cancelled(cancel_token):
                    return SandboxReceipt(
                        backend="openshell",
                        sandbox_name=None,
                        exit_code=130,
                        stdout="",
                        stderr="Execution cancelled before sandbox creation.",
                        duration_s=round(time.monotonic() - started, 3),
                        cancelled=True,
                        custody_verified=True,
                        teardown_status="cancelled_before_create",
                        staged_archive_sha256=archive_sha256,
                    )

                create_res = self._invoke(
                    self.build_create_command(sandbox_name),
                    cwd=None,
                    stdin_text=None,
                    timeout_s=self._control_timeout_s,
                    cancel_token=cancel_token,
                    cancel_event=run_cancel_event,
                )
                if create_res.cancelled or create_res.timed_out:
                    should_teardown = True
                    exec_outcome = create_res
                elif create_res.exit_code != 0:
                    detail = (
                        create_res.stderr.strip()
                        or create_res.stdout.strip()
                        or f"exit {create_res.exit_code}"
                    )
                    raise SandboxError(
                        f"Failed to create disposable OpenShell sandbox {sandbox_name!r}: {detail}"
                    )
                else:
                    should_teardown = True
                    upload_res = self._invoke(
                        self.build_upload_command(sandbox_name, staged_dir),
                        cwd=None,
                        stdin_text=None,
                        timeout_s=self._control_timeout_s,
                        cancel_token=cancel_token,
                        cancel_event=run_cancel_event,
                    )
                    if upload_res.cancelled or upload_res.timed_out:
                        exec_outcome = upload_res
                    elif upload_res.exit_code != 0:
                        detail = (
                            upload_res.stderr.strip()
                            or upload_res.stdout.strip()
                            or f"exit {upload_res.exit_code}"
                        )
                        raise SandboxError(
                            f"Failed to upload staged workspace to sandbox {sandbox_name!r}: {detail}"
                        )
                    else:
                        exec_cmd = self.build_exec_command(
                            sandbox_name,
                            cmd,
                            timeout_s=timeout_s,
                            env=env,
                        )
                        client_timeout = (timeout_s + 10) if timeout_s > 0 else 0
                        exec_outcome = self._invoke(
                            exec_cmd,
                            cwd=cwd_path,
                            stdin_text=stdin_text,
                            timeout_s=client_timeout,
                            cancel_token=cancel_token,
                            cancel_event=run_cancel_event,
                        )
        finally:
            with self._lock:
                self._active_cancel_events.discard(run_cancel_event)
            if should_teardown:
                custody_verified, teardown_status = self._teardown_and_verify_custody(
                    sandbox_name
                )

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
        )

    def cancel(self) -> None:
        """Cancel active OpenShell executions and terminate their client process groups."""
        with self._lock:
            events = list(self._active_cancel_events)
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
