"""Background review coordinator with debounce, supersede-in-flight, and fork isolation."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from contextlib import AbstractContextManager
from dataclasses import asdict, dataclass, field
import logging
import math
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any, Protocol, runtime_checkable
import urllib.parse

from .case_store import load_case, load_or_create_case, save_case
from .git_context import _validate_git_ref
from .harnesses import build_sanitized_env
from .pipeline import run_review_pipeline
from .queue_store import ACTIVE_JOB_STATUSES, QueueStore, ReviewJob
from .render import _sanitize_public_base_url, render_case_bundle
from .sandbox import SandboxConfig, SandboxExecutor, create_executor


_LOGGER = logging.getLogger(__name__)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


class CoordinatorError(RuntimeError):
    """Raised when coordinator configuration, checkout, or post-render hooks fail."""


@runtime_checkable
class ReviewPublisher(Protocol):
    """Decoupled lifecycle publisher contract shared with GitHub integrations."""

    def on_queued(
        self,
        job: ReviewJob,
        *,
        details_url: str | None = None,
    ) -> dict[str, Any] | None: ...

    def on_in_progress(
        self,
        job: ReviewJob,
        *,
        details_url: str | None = None,
    ) -> dict[str, Any] | None: ...

    def on_completed(
        self,
        job: ReviewJob,
        result: Mapping[str, Any],
        *,
        details_url: str | None = None,
    ) -> dict[str, Any] | None: ...

    def on_failed(
        self,
        job: ReviewJob,
        error: str,
        *,
        result: Mapping[str, Any] | None = None,
        details_url: str | None = None,
    ) -> dict[str, Any] | None: ...


class NoOpPublisher:
    """Default no-op :class:`ReviewPublisher` implementation."""

    def on_queued(
        self,
        job: ReviewJob,
        *,
        details_url: str | None = None,
    ) -> dict[str, Any] | None:
        """Ignore queued notification."""
        del job, details_url
        return None

    def on_in_progress(
        self,
        job: ReviewJob,
        *,
        details_url: str | None = None,
    ) -> dict[str, Any] | None:
        """Ignore in-progress notification."""
        del job, details_url
        return None

    def on_completed(
        self,
        job: ReviewJob,
        result: Mapping[str, Any],
        *,
        details_url: str | None = None,
    ) -> dict[str, Any] | None:
        """Ignore completed notification."""
        del job, result, details_url
        return None

    def on_failed(
        self,
        job: ReviewJob,
        error: str,
        *,
        result: Mapping[str, Any] | None = None,
        details_url: str | None = None,
    ) -> dict[str, Any] | None:
        """Ignore failed notification."""
        del job, error, result, details_url
        return None


@dataclass(slots=True)
class PreparedCheckout:
    """Ephemeral git checkout directory and deterministic cleanup callback."""

    checkout_dir: Path
    base_ref: str
    head_ref: str
    cleanup: Callable[[], None] | None = None


@dataclass(slots=True)
class CoordinatorConfig:
    """Configuration for :class:`ReviewCoordinator`."""

    cases_dir: str | Path = ".anvil-review/cases"
    sandbox_backend: str = "local"
    sandbox_config: SandboxConfig | None = None
    allow_unsandboxed_forks: bool = False
    max_workers: int = 2
    debounce_seconds: float = 0.0
    poll_interval_s: float = 0.25
    harness_name: str = "claude"
    stage_harnesses: dict[str, str] | None = None
    model: str | None = None
    effort: str | None = None
    tier: str = "auto"
    timeout_s: int = 300
    stage_max_workers: int = 4
    public_base_url: str | None = None
    post_render_command: Sequence[str] | None = None
    post_render_timeout_s: int = 60
    repos_dir: str | Path | None = None
    repo_url_template: str | None = None
    include_language_hints: bool = True
    strict_specialists: bool = False

    def __post_init__(self) -> None:
        if self.sandbox_backend not in {"local", "openshell"}:
            raise ValueError(
                f"Unsupported sandbox_backend {self.sandbox_backend!r}; expected 'local' or 'openshell'."
            )
        if self.sandbox_config is not None and self.sandbox_config.backend != self.sandbox_backend:
            raise ValueError(
                f"sandbox_config.backend ({self.sandbox_config.backend!r}) must match "
                f"sandbox_backend ({self.sandbox_backend!r})."
            )
        if isinstance(self.max_workers, bool) or self.max_workers < 1:
            raise ValueError("max_workers must be an integer >= 1")
        if isinstance(self.stage_max_workers, bool) or self.stage_max_workers < 1:
            raise ValueError("stage_max_workers must be an integer >= 1")
        if isinstance(self.timeout_s, bool) or self.timeout_s < 1:
            raise ValueError("timeout_s must be an integer >= 1")
        if isinstance(self.post_render_timeout_s, bool) or self.post_render_timeout_s < 1:
            raise ValueError("post_render_timeout_s must be an integer >= 1")

        if isinstance(self.debounce_seconds, bool) or not math.isfinite(float(self.debounce_seconds)):
            raise ValueError("debounce_seconds must be finite")
        self.debounce_seconds = float(self.debounce_seconds)
        if self.debounce_seconds < 0.0:
            raise ValueError("debounce_seconds must be >= 0")

        if isinstance(self.poll_interval_s, bool) or not math.isfinite(float(self.poll_interval_s)):
            raise ValueError("poll_interval_s must be finite")
        self.poll_interval_s = float(self.poll_interval_s)
        if self.poll_interval_s <= 0.0:
            raise ValueError("poll_interval_s must be > 0")

        if self.post_render_command is not None:
            if isinstance(self.post_render_command, (str, bytes)):
                raise ValueError("post_render_command must be a sequence of strings, not str/bytes")
            argv = tuple(str(arg) for arg in self.post_render_command)
            if not argv or any(not arg or "\x00" in arg for arg in argv):
                raise ValueError("post_render_command must be a non-empty sequence of non-empty strings")
            self.post_render_command = argv

        self.cases_dir = Path(self.cases_dir)
        if self.repos_dir is not None:
            self.repos_dir = Path(self.repos_dir)
        if self.stage_harnesses is not None:
            self.stage_harnesses = dict(self.stage_harnesses)


@dataclass(slots=True)
class CoordinatorStats:
    """Operational counters maintained by :class:`ReviewCoordinator`."""

    enqueued: int = 0
    claimed: int = 0
    completed: int = 0
    failed: int = 0
    superseded: int = 0
    rejected_forks: int = 0
    cancelled: int = 0
    publish_errors: int = 0

    def to_dict(self) -> dict[str, int]:
        """Serialize stats counters to a JSON-friendly dictionary."""
        return asdict(self)


@dataclass(slots=True)
class InFlightRun:
    """Active run tracking handle for deterministic in-flight cancellation."""

    job: ReviewJob
    cancel_event: threading.Event = field(default_factory=threading.Event)
    done_event: threading.Event = field(default_factory=threading.Event)
    started_at: float = 0.0
    case_id: str | None = None
    details_url: str | None = None
    superseded: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _cancel_callbacks: list[Callable[[], None]] = field(default_factory=list, repr=False)
    _invoked_callbacks: bool = field(default=False, repr=False)

    def register_cancel_callback(self, callback: Callable[[], None]) -> None:
        """Register a cancellation hook, invoking it immediately if already cancelled."""
        invoke_now = False
        with self._lock:
            if self._invoked_callbacks or self.cancel_event.is_set():
                self.cancel_event.set()
                self._invoked_callbacks = True
                invoke_now = True
            else:
                self._cancel_callbacks.append(callback)
        if invoke_now:
            try:
                callback()
            except Exception as exc:  # pragma: no cover - defensive hook
                _LOGGER.warning("Cancel callback raised for job %s: %s", self.job.job_id, exc)

    def cancel(self, *, mark_superseded: bool = False) -> bool:
        """Set ``cancel_event`` and invoke all registered cancel callbacks once."""
        callbacks: list[Callable[[], None]] = []
        with self._lock:
            newly_cancelled = not self.cancel_event.is_set()
            self.cancel_event.set()
            if mark_superseded:
                self.superseded = True
            if not self._invoked_callbacks:
                self._invoked_callbacks = True
                callbacks = list(self._cancel_callbacks)
                self._cancel_callbacks.clear()
        for cb in callbacks:
            try:
                cb()
            except Exception as exc:  # pragma: no cover - defensive hook
                _LOGGER.warning("Cancel callback raised for job %s: %s", self.job.job_id, exc)
        return newly_cancelled


def build_case_details_url(public_base_url: str | None, case_id: str | None) -> str | None:
    """Build a safe ``<public_base_url>/cases/<case_id>/case.html`` URL or ``None``."""
    base_url = _sanitize_public_base_url(public_base_url)
    if base_url is None or not isinstance(case_id, str):
        return None
    cleaned_id = case_id.strip()
    if (
        not cleaned_id
        or cleaned_id in {".", ".."}
        or "/" in cleaned_id
        or "\\" in cleaned_id
        or _CONTROL_CHAR_RE.search(cleaned_id)
    ):
        return None
    encoded_id = urllib.parse.quote(cleaned_id, safe="")
    return f"{base_url}/cases/{encoded_id}/case.html"


def _validate_case_id_segment(case_id: str) -> str:
    if (
        not isinstance(case_id, str)
        or not case_id
        or case_id in {".", ".."}
        or "/" in case_id
        or "\\" in case_id
        or _CONTROL_CHAR_RE.search(case_id)
    ):
        raise CoordinatorError(f"Unsafe case_id {case_id!r} rejected.")
    return case_id


def _validate_repo_source(source: str) -> str:
    if not source or source.startswith("-") or _CONTROL_CHAR_RE.search(source):
        raise CoordinatorError(f"Invalid git clone source {source!r}.")
    return source


def _run_git_cmd(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout_s: int = 120,
) -> subprocess.CompletedProcess[str]:
    cmd = ["git", "-c", "core.fsmonitor=false", "-c", "protocol.ext.allow=never", *args]
    env = build_sanitized_env({"GIT_TERMINAL_PROMPT": "0"})
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        shell=False,
        check=False,
    )


class DefaultGitCheckoutManager:
    """Prepare isolated temporary git checkouts with deterministic cleanup."""

    def __init__(
        self,
        *,
        repos_dir: Path | None = None,
        repo_url_template: str | None = None,
        repo_resolver: Callable[[ReviewJob], str | Path] | None = None,
        git_timeout_s: int = 120,
    ) -> None:
        self._repos_dir = repos_dir
        self._repo_url_template = repo_url_template
        self._repo_resolver = repo_resolver
        self._git_timeout_s = git_timeout_s

    def resolve_source(self, job: ReviewJob) -> str:
        """Resolve a trusted git clone source for ``job``."""
        if self._repo_resolver is not None:
            resolved = str(self._repo_resolver(job))
            return _validate_repo_source(resolved)
        if self._repos_dir is not None:
            for candidate in (
                self._repos_dir / f"{job.repo_full_name}.git",
                self._repos_dir / job.repo_full_name,
            ):
                if candidate.exists():
                    return _validate_repo_source(str(candidate.resolve()))
            raise CoordinatorError(
                f"Repository {job.repo_full_name!r} not found under repos_dir {self._repos_dir}"
            )
        if self._repo_url_template is not None:
            if "/" in job.repo_full_name:
                owner, repo_name = job.repo_full_name.split("/", 1)
            else:
                owner, repo_name = "", job.repo_full_name
            replacements = {
                "{repo_full_name}": job.repo_full_name,
                "{owner}": owner,
                "{repo}": repo_name,
            }
            rendered = re.sub(
                r"\{repo_full_name\}|\{owner\}|\{repo\}",
                lambda m: replacements[m.group(0)],
                self._repo_url_template,
            )
            return _validate_repo_source(rendered)
        return _validate_repo_source(f"https://github.com/{job.repo_full_name}.git")

    def prepare(self, job: ReviewJob) -> PreparedCheckout:
        """Clone/fetch ``job`` into an isolated TemporaryDirectory and check out ``head_sha``."""
        base_ref = _validate_git_ref(job.base_ref, allow_worktree=False)
        head_sha = _validate_git_ref(job.head_sha, allow_worktree=False)
        source = self.resolve_source(job)

        temp_dir = tempfile.TemporaryDirectory(prefix="anvil-review-checkout-")
        cleanup_done = False

        def _cleanup() -> None:
            nonlocal cleanup_done
            if not cleanup_done:
                cleanup_done = True
                temp_dir.cleanup()

        checkout_dir = Path(temp_dir.name) / "repo"
        try:
            clone_proc = _run_git_cmd(
                [
                    "clone",
                    "--no-checkout",
                    "--quiet",
                    "--end-of-options",
                    source,
                    str(checkout_dir),
                ],
                timeout_s=self._git_timeout_s,
            )
            if clone_proc.returncode != 0:
                detail = clone_proc.stderr.strip() or clone_proc.stdout.strip() or f"exit {clone_proc.returncode}"
                raise CoordinatorError(f"git clone failed for {job.repo_full_name}: {detail}")

            # Ensure head_sha is present locally (fetch PR ref or explicit SHA if needed).
            head_check = _run_git_cmd(
                ["-C", str(checkout_dir), "rev-parse", "--verify", "--end-of-options", f"{head_sha}^{{commit}}"],
                timeout_s=self._git_timeout_s,
            )
            if head_check.returncode != 0:
                fetch_targets = [head_sha]
                if job.pr_number > 0:
                    fetch_targets.append(f"refs/pull/{job.pr_number}/head")
                for target in fetch_targets:
                    f_proc = _run_git_cmd(
                        ["-C", str(checkout_dir), "fetch", "--quiet", "origin", "--end-of-options", target],
                        timeout_s=self._git_timeout_s,
                    )
                    if f_proc.returncode == 0:
                        head_check = _run_git_cmd(
                            ["-C", str(checkout_dir), "rev-parse", "--verify", "--end-of-options", f"{head_sha}^{{commit}}"],
                            timeout_s=self._git_timeout_s,
                        )
                        if head_check.returncode == 0:
                            break
                if head_check.returncode != 0:
                    raise CoordinatorError(
                        f"Unable to resolve head_sha {head_sha!r} in checkout for {job.repo_full_name}#{job.pr_number}"
                    )

            # Ensure base_ref resolves directly inside the ephemeral checkout.
            effective_base = base_ref
            base_check = _run_git_cmd(
                ["-C", str(checkout_dir), "rev-parse", "--verify", "--end-of-options", f"{base_ref}^{{commit}}"],
                timeout_s=self._git_timeout_s,
            )
            if base_check.returncode != 0:
                remote_base = f"origin/{base_ref}"
                remote_check = _run_git_cmd(
                    ["-C", str(checkout_dir), "rev-parse", "--verify", "--end-of-options", f"{remote_base}^{{commit}}"],
                    timeout_s=self._git_timeout_s,
                )
                if remote_check.returncode == 0:
                    effective_base = remote_base
                else:
                    fb_proc = _run_git_cmd(
                        ["-C", str(checkout_dir), "fetch", "--quiet", "origin", "--end-of-options", base_ref],
                        timeout_s=self._git_timeout_s,
                    )
                    if fb_proc.returncode == 0:
                        effective_base = "FETCH_HEAD"
                    else:
                        raise CoordinatorError(
                            f"Unable to resolve base_ref {base_ref!r} in checkout for {job.repo_full_name}"
                        )

            co_proc = _run_git_cmd(
                ["-C", str(checkout_dir), "checkout", "--detach", "--quiet", "--end-of-options", head_sha],
                timeout_s=self._git_timeout_s,
            )
            if co_proc.returncode != 0:
                detail = co_proc.stderr.strip() or co_proc.stdout.strip() or f"exit {co_proc.returncode}"
                raise CoordinatorError(f"git checkout {head_sha!r} failed: {detail}")

            return PreparedCheckout(
                checkout_dir=checkout_dir,
                base_ref=effective_base,
                head_ref=head_sha,
                cleanup=_cleanup,
            )
        except BaseException:
            _cleanup()
            raise


class ReviewCoordinator:
    """Durable queue worker coordinator with debounce, fork isolation, and cancel-in-flight."""

    def __init__(
        self,
        store: QueueStore,
        config: CoordinatorConfig | None = None,
        *,
        publisher: ReviewPublisher | None = None,
        checkout_manager: Any | None = None,
        review_runner: Callable[..., Mapping[str, Any]] | None = None,
        executor_factory: Callable[[ReviewJob, SandboxConfig], SandboxExecutor] | None = None,
        repo_resolver: Callable[[ReviewJob], str | Path] | None = None,
        time_fn: Callable[[], float] | None = None,
    ) -> None:
        self.store = store
        self.config = config or CoordinatorConfig()
        self.publisher: ReviewPublisher = publisher or NoOpPublisher()
        self._checkout_manager = checkout_manager or DefaultGitCheckoutManager(
            repos_dir=self.config.repos_dir,
            repo_url_template=self.config.repo_url_template,
            repo_resolver=repo_resolver,
        )
        self._review_runner = review_runner or run_review_pipeline
        self._executor_factory = executor_factory
        self._time_fn = time_fn or time.time

        self._lock = threading.RLock()
        self._in_flight: dict[str, InFlightRun] = {}
        self._counted_superseded: set[str] = set()
        self._stats = CoordinatorStats()

        self._lifecycle_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._wakeup_event = threading.Event()
        self._loop_thread: threading.Thread | None = None
        self._executor_pool: ThreadPoolExecutor | None = None

    def _now(self) -> float:
        return float(self._time_fn())

    def build_details_url(self, case_id: str | None) -> str | None:
        """Compute the Case File URL for ``case_id`` when ``public_base_url`` is set."""
        return build_case_details_url(self.config.public_base_url, case_id)

    def stats(self) -> CoordinatorStats:
        """Return a snapshot copy of coordinator counters."""
        with self._lock:
            return CoordinatorStats(**asdict(self._stats))

    def active_jobs(self) -> list[ReviewJob]:
        """Return a snapshot list of currently executing :class:`ReviewJob` records."""
        with self._lock:
            return [run.job for run in self._in_flight.values()]

    def register_cancel_callback(self, job_id: str, callback: Callable[[], None]) -> bool:
        """Attach a cancellation callback to an active in-flight run if present."""
        with self._lock:
            run = self._in_flight.get(job_id)
        if run is None:
            return False
        run.register_cancel_callback(callback)
        return True

    def _record_superseded_count(self, job_ids: Sequence[str]) -> None:
        if not job_ids:
            return
        with self._lock:
            for jid in job_ids:
                if jid not in self._counted_superseded:
                    self._counted_superseded.add(jid)
                    self._stats.superseded += 1

    def _safe_publish(self, method_name: str, *args: Any, **kwargs: Any) -> dict[str, Any] | None:
        fn = getattr(self.publisher, method_name)
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            _LOGGER.warning("Publisher.%s failed: %s", method_name, exc)
            with self._lock:
                self._stats.publish_errors += 1
            return None

    def _cancel_job_ids(self, job_ids: Sequence[str]) -> list[str]:
        if not job_ids:
            return []
        with self._lock:
            targets = [self._in_flight[jid] for jid in job_ids if jid in self._in_flight]
        cancelled: list[str] = []
        for run in targets:
            run.cancel(mark_superseded=True)
            cancelled.append(run.job.job_id)
        return cancelled

    def supersede_in_flight(
        self,
        repo_full_name: str,
        pr_number: int,
        *,
        active_job_id: str | None = None,
    ) -> list[str]:
        """Cancel any active in-flight run(s) for ``(repo_full_name, pr_number)``."""
        with self._lock:
            matches = [
                run
                for run in self._in_flight.values()
                if run.job.repo_full_name == repo_full_name
                and run.job.pr_number == pr_number
                and (active_job_id is None or run.job.job_id != active_job_id)
            ]
        cancelled_ids: list[str] = []
        for run in matches:
            run.cancel(mark_superseded=True)
            cancelled_ids.append(run.job.job_id)
        self._record_superseded_count(cancelled_ids)
        return cancelled_ids

    def check_superseded_in_flight(self) -> list[str]:
        """Poll ``QueueStore`` for in-flight runs superseded externally and cancel them."""
        with self._lock:
            runs = list(self._in_flight.values())
        cancelled_ids: list[str] = []
        for run in runs:
            if run.superseded:
                continue
            if self.store.is_superseded(run.job.job_id):
                run.cancel(mark_superseded=True)
                cancelled_ids.append(run.job.job_id)
        self._record_superseded_count(cancelled_ids)
        return cancelled_ids

    def enqueue_pr_event(
        self,
        repo_full_name: str,
        pr_number: int,
        head_sha: str,
        base_ref: str = "main",
        action_reason: str = "pull_request.synchronize",
        *,
        requester: str | None = None,
        is_fork: bool = False,
        tier_override: str | None = None,
        payload: dict[str, Any] | str | None = None,
        debounce_seconds: float | None = None,
        allow_rerun: bool = False,
        now_ts: float | None = None,
    ) -> tuple[ReviewJob, list[str]]:
        """Enqueue a PR review event, supersede active runs, and publish queued status."""
        effective_debounce = (
            self.config.debounce_seconds if debounce_seconds is None else float(debounce_seconds)
        )
        effective_now = self._now() if now_ts is None else float(now_ts)

        already_active_same_sha = False
        if not allow_rerun:
            existing_jobs = self.store.list_jobs(
                repo_full_name=repo_full_name,
                pr_number=pr_number,
            )
            already_active_same_sha = any(
                j.head_sha == head_sha and j.status in ACTIVE_JOB_STATUSES
                for j in existing_jobs
            )

        job, superseded_ids = self.store.enqueue_job(
            repo_full_name=repo_full_name,
            pr_number=pr_number,
            head_sha=head_sha,
            base_ref=base_ref,
            action_reason=action_reason,
            requester=requester,
            is_fork=is_fork,
            tier_override=tier_override,
            payload=payload,
            debounce_seconds=effective_debounce,
            allow_rerun=allow_rerun,
            now_ts=effective_now,
        )

        if superseded_ids:
            self._record_superseded_count(superseded_ids)
            self._cancel_job_ids(superseded_ids)
            self.supersede_in_flight(repo_full_name, pr_number, active_job_id=job.job_id)

        if not already_active_same_sha:
            with self._lock:
                self._stats.enqueued += 1
            case_id, _ = self.store.get_or_create_pr_case(job.repo_full_name, job.pr_number)
            details_url = self.build_details_url(case_id)
            self._safe_publish("on_queued", job, details_url=details_url)

        self._wakeup_event.set()
        return job, superseded_ids

    def _resolve_case_dir(self, case_id: str) -> Path:
        safe_id = _validate_case_id_segment(case_id)
        cases_root = self.config.cases_dir.resolve()
        case_dir = (cases_root / safe_id).resolve()
        if not case_dir.is_relative_to(cases_root) or case_dir == cases_root:
            raise CoordinatorError(f"Case path escapes cases_dir: {case_id!r}")
        return case_dir

    def _extract_pr_metadata(self, job: ReviewJob) -> tuple[str, str | None]:
        payload = job.payload
        pr_obj = payload.get("pull_request")
        title = f"{job.repo_full_name}#{job.pr_number}"
        pr_body: str | None = None
        if isinstance(pr_obj, Mapping):
            raw_title = pr_obj.get("title")
            if isinstance(raw_title, str) and raw_title.strip():
                title = raw_title.strip()
            raw_body = pr_obj.get("body")
            if isinstance(raw_body, str):
                pr_body = raw_body
        return title, pr_body

    def _ensure_case_record(
        self,
        case_dir: Path,
        job: ReviewJob,
        case_id: str,
        title: str,
    ) -> None:
        case_json = case_dir / "case.json"
        if case_json.exists():
            return
        case_dir.mkdir(parents=True, exist_ok=True)
        case = load_or_create_case(
            case_dir,
            repo=job.repo_full_name,
            base_ref=job.base_ref,
            title=title,
            case_id=case_id,
            pr_number=job.pr_number,
        )
        save_case(case_dir, case)

    def _prepare_checkout(self, job: ReviewJob) -> tuple[PreparedCheckout, Callable[[], None] | None]:
        mgr = self._checkout_manager
        cm: AbstractContextManager[Any] | None = None
        if hasattr(mgr, "checkout") and callable(mgr.checkout):
            raw = mgr.checkout(job)
            if hasattr(raw, "__enter__") and hasattr(raw, "__exit__"):
                cm = raw
                entered = cm.__enter__()
                prepared = self._coerce_prepared_checkout(entered, job)
                return prepared, lambda: cm.__exit__(None, None, None)
            return self._coerce_prepared_checkout(raw, job), None

        if hasattr(mgr, "prepare") and callable(mgr.prepare):
            raw = mgr.prepare(job)
            return self._coerce_prepared_checkout(raw, job), None

        if callable(mgr):
            raw = mgr(job)
            if hasattr(raw, "__enter__") and hasattr(raw, "__exit__"):
                cm = raw
                entered = cm.__enter__()
                prepared = self._coerce_prepared_checkout(entered, job)
                return prepared, lambda: cm.__exit__(None, None, None)
            return self._coerce_prepared_checkout(raw, job), None

        raise CoordinatorError("checkout_manager must provide checkout(), prepare(), or be callable.")

    def _coerce_prepared_checkout(self, raw: Any, job: ReviewJob) -> PreparedCheckout:
        if isinstance(raw, PreparedCheckout):
            return raw
        if isinstance(raw, (str, Path)):
            return PreparedCheckout(
                checkout_dir=Path(raw),
                base_ref=job.base_ref,
                head_ref=job.head_sha,
            )
        raise CoordinatorError(f"Unsupported checkout_manager return type: {type(raw).__name__}")

    def _run_post_render_command(
        self,
        command: Sequence[str],
        *,
        case_dir: Path,
        case_id: str,
        job: ReviewJob,
    ) -> None:
        safe_id = _validate_case_id_segment(case_id)
        resolved_case_dir = case_dir.resolve()
        replacements = {
            "{case_dir}": str(resolved_case_dir),
            "{case_id}": safe_id,
        }
        argv = [
            re.sub(
                r"\{case_dir\}|\{case_id\}",
                lambda m: replacements[m.group(0)],
                part,
            )
            for part in command
        ]
        env = build_sanitized_env(
            {
                "ANVIL_REVIEW_CASE_DIR": str(resolved_case_dir),
                "ANVIL_REVIEW_CASE_ID": safe_id,
                "ANVIL_REVIEW_REPO": job.repo_full_name,
                "ANVIL_REVIEW_PR_NUMBER": str(job.pr_number),
                "ANVIL_REVIEW_HEAD_SHA": job.head_sha,
            }
        )
        try:
            proc = subprocess.run(
                argv,
                cwd=str(resolved_case_dir) if resolved_case_dir.is_dir() else None,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.config.post_render_timeout_s,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise CoordinatorError(
                f"post_render_command timed out after {self.config.post_render_timeout_s}s"
            ) from exc
        except OSError as exc:
            raise CoordinatorError(f"post_render_command failed to start: {exc}") from exc

        if proc.returncode != 0:
            detail = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
            raise CoordinatorError(f"post_render_command failed ({proc.returncode}): {detail}")

    def _wait_prior_pr_run(self, job: ReviewJob) -> None:
        while not self._stop_event.is_set() and not self.store.is_superseded(job.job_id):
            with self._lock:
                prior = [
                    run
                    for run in self._in_flight.values()
                    if run.job.repo_full_name == job.repo_full_name
                    and run.job.pr_number == job.pr_number
                    and run.job.job_id != job.job_id
                ]
            if not prior:
                return
            for prev_run in prior:
                prev_run.cancel(mark_superseded=True)
                prev_run.done_event.wait(timeout=0.05)

    def _superseded_outcome(
        self,
        job: ReviewJob,
        case_id: str | None,
        details_url: str | None,
        *,
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._record_superseded_count([job.job_id])
        return {
            "job_id": job.job_id,
            "repo_full_name": job.repo_full_name,
            "pr_number": job.pr_number,
            "head_sha": job.head_sha,
            "status": "superseded",
            "case_id": case_id,
            "details_url": details_url,
            "error": None,
            "result": result,
        }

    def _register_in_flight(self, job: ReviewJob) -> InFlightRun:
        run = InFlightRun(job=job, started_at=self._now())
        with self._lock:
            self._in_flight[job.job_id] = run
        return run

    def _execute_job(
        self,
        job: ReviewJob,
        *,
        pre_registered_run: InFlightRun | None = None,
    ) -> dict[str, Any]:
        run = pre_registered_run or self._register_in_flight(job)
        case_id: str | None = None
        details_url: str | None = None

        try:
            self._wait_prior_pr_run(job)

            if run.superseded or self.store.is_superseded(job.job_id):
                run.cancel(mark_superseded=True)
                return self._superseded_outcome(job, case_id, details_url)

            case_id, _ = self.store.get_or_create_pr_case(job.repo_full_name, job.pr_number)
            details_url = self.build_details_url(case_id)
            run.case_id = case_id
            run.details_url = details_url

            # External fork isolation enforcement: fail closed before checkout or LLM calls.
            if (
                job.is_fork
                and self.config.sandbox_backend != "openshell"
                and not self.config.allow_unsandboxed_forks
            ):
                reason = (
                    "external_fork_requires_openshell: External fork PRs require "
                    "sandbox_backend='openshell' unless allow_unsandboxed_forks=True."
                )
                recorded = self.store.complete_job(job.job_id, status="failed", error=reason)
                if not recorded and self.store.is_superseded(job.job_id):
                    run.cancel(mark_superseded=True)
                    return self._superseded_outcome(job, case_id, details_url)
                with self._lock:
                    self._stats.rejected_forks += 1
                    self._stats.failed += 1
                if recorded:
                    self._safe_publish("on_failed", job, reason, result=None, details_url=details_url)
                return {
                    "job_id": job.job_id,
                    "repo_full_name": job.repo_full_name,
                    "pr_number": job.pr_number,
                    "head_sha": job.head_sha,
                    "status": "failed" if recorded else "superseded",
                    "case_id": case_id,
                    "details_url": details_url,
                    "error": reason,
                    "result": None,
                }

            self._safe_publish("on_in_progress", job, details_url=details_url)

            case_dir = self._resolve_case_dir(case_id)
            pr_title, pr_body = self._extract_pr_metadata(job)

            prepared: PreparedCheckout | None = None
            cm_exit: Callable[[], None] | None = None
            result: dict[str, Any] | None = None

            try:
                prepared, cm_exit = self._prepare_checkout(job)

                if run.superseded or self.store.is_superseded(job.job_id):
                    run.cancel(mark_superseded=True)
                    return self._superseded_outcome(job, case_id, details_url)

                if run.cancel_event.is_set():
                    error_msg = "Review run cancelled before pipeline execution."
                    recorded = self.store.complete_job(job.job_id, status="failed", error=error_msg)
                    if not recorded and self.store.is_superseded(job.job_id):
                        run.cancel(mark_superseded=True)
                        return self._superseded_outcome(job, case_id, details_url)
                    with self._lock:
                        self._stats.cancelled += 1
                        self._stats.failed += 1
                    if recorded:
                        self._safe_publish("on_failed", job, error_msg, result=None, details_url=details_url)
                    return {
                        "job_id": job.job_id,
                        "repo_full_name": job.repo_full_name,
                        "pr_number": job.pr_number,
                        "head_sha": job.head_sha,
                        "status": "failed",
                        "case_id": case_id,
                        "details_url": details_url,
                        "error": error_msg,
                        "result": None,
                    }

                self._ensure_case_record(case_dir, job, case_id, pr_title)

                sandbox_cfg = self.config.sandbox_config or SandboxConfig(
                    backend=self.config.sandbox_backend
                )
                if self._executor_factory is not None:
                    sandbox_executor = self._executor_factory(job, sandbox_cfg)
                else:
                    sandbox_executor = create_executor(sandbox_cfg)
                run.register_cancel_callback(sandbox_executor.cancel)

                if run.superseded or self.store.is_superseded(job.job_id):
                    run.cancel(mark_superseded=True)
                    return self._superseded_outcome(job, case_id, details_url)

                effective_tier = job.tier_override or self.config.tier
                raw_result = self._review_runner(
                    repo=prepared.checkout_dir,
                    base_ref=prepared.base_ref,
                    head_ref=prepared.head_ref,
                    out_dir=case_dir,
                    harness_name=self.config.harness_name,
                    stage_harnesses=self.config.stage_harnesses,
                    model=self.config.model,
                    effort=self.config.effort,
                    title=pr_title,
                    timeout_s=self.config.timeout_s,
                    max_workers=self.config.stage_max_workers,
                    tier=effective_tier,
                    sandbox_backend=self.config.sandbox_backend,
                    sandbox_config=sandbox_cfg,
                    executor=sandbox_executor,
                    cancel_event=run.cancel_event,
                    include_language_hints=self.config.include_language_hints,
                    pr_body=pr_body,
                    strict_specialists=self.config.strict_specialists,
                )
                result = dict(raw_result)

                if run.superseded or self.store.is_superseded(job.job_id):
                    run.cancel(mark_superseded=True)
                    return self._superseded_outcome(job, case_id, details_url, result=result)

                if self.config.public_base_url and (case_dir / "case.json").is_file():
                    case_obj = load_case(case_dir)
                    rendered = render_case_bundle(
                        case_dir,
                        case_obj,
                        public_base_url=self.config.public_base_url,
                    )
                    result["outputs"] = rendered

                if self.config.post_render_command is not None:
                    if run.superseded or self.store.is_superseded(job.job_id):
                        run.cancel(mark_superseded=True)
                        return self._superseded_outcome(job, case_id, details_url, result=result)
                    if not run.cancel_event.is_set():
                        self._run_post_render_command(
                            self.config.post_render_command,
                            case_dir=case_dir,
                            case_id=case_id,
                            job=job,
                        )
            except Exception as exc:
                if run.superseded or self.store.is_superseded(job.job_id):
                    run.cancel(mark_superseded=True)
                    return self._superseded_outcome(job, case_id, details_url, result=result)
                error_msg = f"{type(exc).__name__}: {exc}"
                recorded = self.store.complete_job(job.job_id, status="failed", error=error_msg)
                if not recorded and self.store.is_superseded(job.job_id):
                    run.cancel(mark_superseded=True)
                    return self._superseded_outcome(job, case_id, details_url, result=result)
                with self._lock:
                    if run.cancel_event.is_set():
                        self._stats.cancelled += 1
                    self._stats.failed += 1
                if recorded:
                    self._safe_publish("on_failed", job, error_msg, result=result, details_url=details_url)
                return {
                    "job_id": job.job_id,
                    "repo_full_name": job.repo_full_name,
                    "pr_number": job.pr_number,
                    "head_sha": job.head_sha,
                    "status": "failed",
                    "case_id": case_id,
                    "details_url": details_url,
                    "error": error_msg,
                    "result": result,
                }
            finally:
                if prepared is not None and prepared.cleanup is not None:
                    try:
                        prepared.cleanup()
                    except Exception as cleanup_exc:  # pragma: no cover - defensive cleanup
                        _LOGGER.warning(
                            "Failed to clean up ephemeral checkout %s: %s",
                            prepared.checkout_dir,
                            cleanup_exc,
                        )
                if cm_exit is not None:
                    try:
                        cm_exit()
                    except Exception as cm_exc:  # pragma: no cover - defensive cleanup
                        _LOGGER.warning("Checkout context cleanup failed: %s", cm_exc)

            assert result is not None
            if run.superseded or self.store.is_superseded(job.job_id):
                run.cancel(mark_superseded=True)
                return self._superseded_outcome(job, case_id, details_url, result=result)

            ok = bool(result.get("ok", True))
            round_status = str(result.get("status", "completed"))
            if run.cancel_event.is_set() or not ok or round_status == "failed":
                default_reason = (
                    "Review run cancelled."
                    if run.cancel_event.is_set()
                    else "Review pipeline failed."
                )
                error_msg = str(result.get("status_reason") or default_reason)
                recorded = self.store.complete_job(job.job_id, status="failed", error=error_msg)
                if not recorded and self.store.is_superseded(job.job_id):
                    run.cancel(mark_superseded=True)
                    return self._superseded_outcome(job, case_id, details_url, result=result)
                with self._lock:
                    if run.cancel_event.is_set():
                        self._stats.cancelled += 1
                    self._stats.failed += 1
                if recorded:
                    self._safe_publish("on_failed", job, error_msg, result=result, details_url=details_url)
                return {
                    "job_id": job.job_id,
                    "repo_full_name": job.repo_full_name,
                    "pr_number": job.pr_number,
                    "head_sha": job.head_sha,
                    "status": "failed",
                    "case_id": case_id,
                    "details_url": details_url,
                    "error": error_msg,
                    "result": result,
                }

            recorded = self.store.complete_job(job.job_id, status="completed")
            if not recorded:
                if self.store.is_superseded(job.job_id):
                    run.cancel(mark_superseded=True)
                    return self._superseded_outcome(job, case_id, details_url, result=result)
                error_msg = "Failed to transition running job to completed."
                with self._lock:
                    self._stats.failed += 1
                return {
                    "job_id": job.job_id,
                    "repo_full_name": job.repo_full_name,
                    "pr_number": job.pr_number,
                    "head_sha": job.head_sha,
                    "status": "failed",
                    "case_id": case_id,
                    "details_url": details_url,
                    "error": error_msg,
                    "result": result,
                }

            with self._lock:
                self._stats.completed += 1
            self._safe_publish("on_completed", job, result, details_url=details_url)
            return {
                "job_id": job.job_id,
                "repo_full_name": job.repo_full_name,
                "pr_number": job.pr_number,
                "head_sha": job.head_sha,
                "status": "completed",
                "case_id": case_id,
                "details_url": details_url,
                "error": None,
                "result": result,
            }
        finally:
            with self._lock:
                if self._in_flight.get(job.job_id) is run:
                    self._in_flight.pop(job.job_id, None)
            run.done_event.set()

    def process_next_job(self, *, now_ts: float | None = None) -> dict[str, Any] | None:
        """Claim and synchronously execute the next ready job, or return ``None``."""
        self.check_superseded_in_flight()
        effective_now = self._now() if now_ts is None else float(now_ts)
        job = self.store.claim_next_ready_job(now_ts=effective_now)
        if job is None:
            return None
        with self._lock:
            self._stats.claimed += 1
        return self._execute_job(job)

    def run_once(self, *, now_ts: float | None = None) -> dict[str, Any] | None:
        """Alias for :meth:`process_next_job` for single-step polling."""
        return self.process_next_job(now_ts=now_ts)

    def _dispatcher_loop(self) -> None:
        pool = self._executor_pool
        assert pool is not None
        pending: set[Future[dict[str, Any]]] = set()

        try:
            while not self._stop_event.is_set():
                self._wakeup_event.clear()
                self.check_superseded_in_flight()
                done_futs = {f for f in pending if f.done()}
                pending -= done_futs

                while not self._stop_event.is_set() and len(pending) < self.config.max_workers:
                    job = self.store.claim_next_ready_job(now_ts=self._now())
                    if job is None:
                        break
                    with self._lock:
                        self._stats.claimed += 1
                    run = self._register_in_flight(job)
                    try:
                        fut = pool.submit(self._execute_job, job, pre_registered_run=run)
                    except BaseException:
                        with self._lock:
                            if self._in_flight.get(job.job_id) is run:
                                self._in_flight.pop(job.job_id, None)
                        run.done_event.set()
                        raise
                    pending.add(fut)

                if not self._stop_event.is_set():
                    self._wakeup_event.wait(timeout=self.config.poll_interval_s)
        finally:
            if pending:
                wait(pending, timeout=None if self._stop_event.is_set() else 0.0)

    def start(self) -> None:
        """Start the background polling loop and bounded worker pool."""
        with self._lifecycle_lock:
            if self._loop_thread is not None and self._loop_thread.is_alive():
                return
            self._stop_event.clear()
            self._wakeup_event.clear()
            self._executor_pool = ThreadPoolExecutor(
                max_workers=self.config.max_workers,
                thread_name_prefix="anvil-review-worker",
            )
            self._loop_thread = threading.Thread(
                target=self._dispatcher_loop,
                name="anvil-review-coordinator",
                daemon=True,
            )
            self._loop_thread.start()

    def stop(
        self,
        *,
        timeout: float = 10.0,
        cancel_in_flight: bool = False,
    ) -> None:
        """Stop the background loop and wait up to ``timeout`` seconds for active workers."""
        with self._lifecycle_lock:
            loop_thread = self._loop_thread
            pool = self._executor_pool
            self._stop_event.set()
            self._wakeup_event.set()

        if cancel_in_flight:
            with self._lock:
                runs = list(self._in_flight.values())
            for run in runs:
                run.cancel(mark_superseded=False)

        deadline = time.monotonic() + max(0.0, float(timeout))
        timed_out = False
        if loop_thread is not None:
            remaining = max(0.0, deadline - time.monotonic())
            loop_thread.join(timeout=remaining)
            if loop_thread.is_alive():
                with self._lock:
                    runs = list(self._in_flight.values())
                for run in runs:
                    run.cancel(mark_superseded=False)
                loop_thread.join(timeout=max(0.0, deadline - time.monotonic()))
                timed_out = loop_thread.is_alive()

        if pool is not None:
            pool.shutdown(wait=not timed_out, cancel_futures=True)

        with self._lifecycle_lock:
            self._loop_thread = None
            self._executor_pool = None
