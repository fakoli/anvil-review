"""Background review coordinator with debounce, supersede-in-flight, and fork isolation."""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field
import json
import logging
import math
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
from typing import Any, Protocol, runtime_checkable
import urllib.parse

from .case_upload import upload_case, validate_case_remote
from .case_store import load_case, load_or_create_case, load_round_record, save_case
from .git_context import _validate_git_ref, collect_diff_context
from .github_app import (
    extract_finding_fingerprint,
    extract_review_comment_metadata,
    is_trusted_bot_comment_author,
)
from .github_publisher import _sanitize_marker_id
from .harnesses import (
    HarnessError,
    ReviewHarness,
    build_sanitized_env,
    get_harness,
    reject_host_harness,
    validate_effort_name,
    validate_model_name,
    validate_stage_value_map,
)
from .pipeline import (
    _append_schema_instructions,
    _make_stage_command_executor,
    _resolve_tier_and_diff_summary,
    _run_stage,
    _should_pass_sandbox_executor,
    normalize_concurrency_preset,
    resolve_concurrency_settings,
    resolve_stage_model,
    run_review_pipeline,
)
from .policy import load_repo_policy
from .prompts import THREAD_REPLY_SCHEMA, TIER_SPECIALISTS, build_thread_reply_prompt
from .queue_store import (
    ACTIVE_JOB_STATUSES,
    MAX_INTERRUPTED_CLEANUP_ATTEMPTS,
    QueueStore,
    ReviewJob,
    is_reply_finding_reason,
)
from .redact import redact_text
from .render import _sanitize_public_base_url, render_case_bundle
from .repo_index import RepoIndex
from .sandbox import OpenShellExecutor, SandboxConfig, SandboxExecutor, create_executor
from .user_config import (
    UserReviewDefaults,
    reject_disabled_harnesses,
    resolve_merged_defaults_for_tier,
)
from .verify import (
    Finding,
    ThreadReplyVerdict,
    _normalize_finding_path,
    _read_git_blob_lines,
    compute_finding_fingerprint,
    verify_thread_reply_verdict,
)


_LOGGER = logging.getLogger(__name__)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")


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

    def on_interrupted(
        self,
        job: ReviewJob,
    ) -> dict[str, Any] | None:
        """Close orphaned external Check Runs for an interrupted job.

        Return contract consumed by :meth:`ReviewCoordinator.recover_interrupted`:
        - Returning ``None`` indicates no external Check Run cleanup is needed
          (for example, :class:`NoOpPublisher`) and clears the pending marker.
        - Returning a ``Mapping`` with ``cleanup_complete is True`` indicates
          cleanup completed (or terminated permanently) and clears the marker.
        - Any other return value (including a ``Mapping`` omitting
          ``cleanup_complete`` or setting it to ``False``), raising an exception,
          or omitting this method keeps the pending marker for bounded retry.
        """
        ...

    def get_pull_request_review_comment(
        self,
        job: ReviewJob,
        *,
        comment_id: int,
    ) -> dict[str, Any] | None: ...

    def publish_review_comment_reply(
        self,
        job: ReviewJob,
        *,
        comment_id: int,
        body: str,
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

    def on_interrupted(
        self,
        job: ReviewJob,
    ) -> dict[str, Any] | None:
        """Ignore interrupted notification."""
        del job
        return None

    def get_pull_request_review_comment(
        self,
        job: ReviewJob,
        *,
        comment_id: int,
    ) -> dict[str, Any] | None:
        """Ignore review comment lookup."""
        del job, comment_id
        return None

    def publish_review_comment_reply(
        self,
        job: ReviewJob,
        *,
        comment_id: int,
        body: str,
    ) -> dict[str, Any] | None:
        """Ignore review comment reply notification."""
        del job, comment_id, body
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
    allow_unsandboxed_reviews: bool = False
    max_workers: int = 2
    debounce_seconds: float = 0.0
    poll_interval_s: float = 0.25
    harness_name: str = "claude"
    stage_harnesses: dict[str, str] | None = None
    model: str | None = None
    effort: str | None = None
    fallback_harness: str | None = None
    fallback_model: str | None = None
    fallback_effort: str | None = None
    adjudicator_fallback_harness: str | None = None
    adjudicator_fallback_model: str | None = None
    adjudicator_fallback_effort: str | None = None
    max_cost_usd: float | None = None
    harness_models: dict[str, str] | None = None
    stage_models: dict[str, str] | None = None
    stage_efforts: dict[str, str] | None = None
    allow_default_model: bool = False
    tier: str = "auto"
    timeout_s: int = 300
    stage_max_workers: int = 4
    concurrency_preset: str = "auto"
    public_base_url: str | None = None
    post_render_command: Sequence[str] | None = None
    post_render_timeout_s: int = 60
    repos_dir: str | Path | None = None
    repo_url_template: str | None = None
    include_language_hints: bool = True
    strict_specialists: bool = False
    run_evidence_provenance: bool = False
    include_repo_activity: bool = True
    bot_mention: str = "@anvil-review"
    escalation_stage_model: str | None = None
    generate_verification_plan: bool = False
    no_tools: bool = False
    case_remote: str | None = None
    disabled_harnesses: tuple[str, ...] = ()
    use_repo_defaults: bool = True

    def __post_init__(self) -> None:
        if self.case_remote is not None:
            validate_case_remote(self.case_remote, self.public_base_url)
        reject_host_harness(
            self.harness_name,
            self.fallback_harness,
            self.adjudicator_fallback_harness,
            stage_harnesses=self.stage_harnesses,
            harness_models=self.harness_models,
        )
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
        self.concurrency_preset = normalize_concurrency_preset(self.concurrency_preset)
        self.disabled_harnesses = tuple(
            str(item).strip().lower()
            for item in self.disabled_harnesses
            if isinstance(item, str) and item.strip()
        )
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
        self.model = validate_model_name(self.model)
        self.effort = validate_effort_name(self.effort)
        if self.fallback_harness is not None:
            fb_harness = self.fallback_harness.strip()
            if not fb_harness:
                raise ValueError("fallback_harness must be a non-empty string.")
            if fb_harness.lower() == "host":
                raise ValueError("fallback_harness cannot be 'host'.")
            self.fallback_harness = fb_harness
        self.fallback_model = validate_model_name(
            self.fallback_model,
            field_name="fallback_model",
        )
        self.fallback_effort = validate_effort_name(
            self.fallback_effort,
            field_name="fallback_effort",
        )
        if self.fallback_harness is None and (
            self.fallback_model is not None or self.fallback_effort is not None
        ):
            raise ValueError(
                "fallback_model and fallback_effort require fallback_harness to be set."
            )
        if self.adjudicator_fallback_harness is not None:
            adj_fb_harness = self.adjudicator_fallback_harness.strip()
            if not adj_fb_harness:
                raise ValueError("adjudicator_fallback_harness must be a non-empty string.")
            if adj_fb_harness.lower() == "host":
                raise ValueError("adjudicator_fallback_harness cannot be 'host'.")
            self.adjudicator_fallback_harness = adj_fb_harness
        self.adjudicator_fallback_model = validate_model_name(
            self.adjudicator_fallback_model,
            field_name="adjudicator_fallback_model",
        )
        self.adjudicator_fallback_effort = validate_effort_name(
            self.adjudicator_fallback_effort,
            field_name="adjudicator_fallback_effort",
        )
        if self.adjudicator_fallback_harness is None and (
            self.adjudicator_fallback_model is not None
            or self.adjudicator_fallback_effort is not None
        ):
            raise ValueError(
                "adjudicator_fallback_model and adjudicator_fallback_effort require "
                "adjudicator_fallback_harness to be set."
            )
        if self.max_cost_usd is not None:
            if (
                isinstance(self.max_cost_usd, bool)
                or not isinstance(self.max_cost_usd, (int, float))
                or not math.isfinite(float(self.max_cost_usd))
                or float(self.max_cost_usd) < 0.0
            ):
                raise ValueError("max_cost_usd must be a finite number >= 0.")
            self.max_cost_usd = round(float(self.max_cost_usd), 6)
        self.escalation_stage_model = validate_model_name(
            self.escalation_stage_model,
            field_name="escalation_stage_model",
        )
        if self.harness_models is not None:
            self.harness_models = validate_stage_value_map(
                self.harness_models,
                field_name="harness_models",
                validator=validate_model_name,
            )
        if self.stage_models is not None:
            self.stage_models = validate_stage_value_map(
                self.stage_models,
                field_name="stage_models",
                validator=validate_model_name,
            )
        if self.stage_efforts is not None:
            self.stage_efforts = validate_stage_value_map(
                self.stage_efforts,
                field_name="stage_efforts",
                validator=validate_effort_name,
            )


def validate_coordinator_models(config: CoordinatorConfig) -> None:
    """Fail closed if a coordinator config leaves any non-mock harness without an explicit model."""
    if config.fallback_harness is not None:
        try:
            get_harness(config.fallback_harness)
        except HarnessError as exc:
            raise ValueError(str(exc)) from exc
    if config.adjudicator_fallback_harness is not None:
        try:
            get_harness(config.adjudicator_fallback_harness)
        except HarnessError as exc:
            raise ValueError(str(exc)) from exc
    if config.allow_default_model:
        return
    missing: list[str] = []
    if config.harness_name != "mock":
        default_model = resolve_stage_model(
            "__default__",
            config.harness_name,
            default_harness=config.harness_name,
            model=config.model,
            harness_models=config.harness_models,
            stage_models=None,
        )
        if default_model is None:
            missing.append(f"default (harness={config.harness_name})")
    for stage_name, h_name in sorted((config.stage_harnesses or {}).items()):
        if h_name == "mock":
            continue
        stage_model = resolve_stage_model(
            stage_name,
            h_name,
            default_harness=config.harness_name,
            model=config.model,
            harness_models=config.harness_models,
            stage_models=config.stage_models,
        )
        if stage_model is None:
            missing.append(f"{stage_name} (harness={h_name})")
    if config.fallback_harness is not None and config.fallback_harness != "mock":
        fb_model = config.fallback_model or (config.harness_models or {}).get(
            config.fallback_harness
        )
        if fb_model is None:
            missing.append(f"fallback (harness={config.fallback_harness})")
    if (
        config.adjudicator_fallback_harness is not None
        and config.adjudicator_fallback_harness != "mock"
    ):
        adj_fb_model = config.adjudicator_fallback_model or (config.harness_models or {}).get(
            config.adjudicator_fallback_harness
        )
        if adj_fb_model is None:
            missing.append(
                f"adjudicator_fallback (harness={config.adjudicator_fallback_harness})"
            )
    if missing:
        detail = ", ".join(missing)
        raise ValueError(
            f"Explicit model selection is required for coordinator [{detail}]; "
            "pass --model MODEL, --harness-model HARNESS=MODEL, --stage-model STAGE=MODEL, "
            "or --allow-default-model to opt into CLI defaults."
        )


def _all_harnesses_mock(
    harness_name: str,
    fallback_harness: str | None = None,
    stage_harnesses: Mapping[str, str] | None = None,
    adjudicator_fallback_harness: str | None = None,
) -> bool:
    if harness_name != "mock":
        return False
    if fallback_harness is not None and fallback_harness != "mock":
        return False
    if adjudicator_fallback_harness is not None and adjudicator_fallback_harness != "mock":
        return False
    return all(h_name == "mock" for h_name in (stage_harnesses or {}).values())


def all_stage_harnesses_mock(config: CoordinatorConfig) -> bool:
    """Return True only when the default harness, fallback harnesses, and every stage override are 'mock'."""
    return _all_harnesses_mock(
        config.harness_name,
        config.fallback_harness,
        config.stage_harnesses,
        config.adjudicator_fallback_harness,
    )


def validate_coordinator_sandbox(config: CoordinatorConfig) -> None:
    """Fail closed when PR serving in ``serve`` lacks OpenShell without override or all-mock."""
    if (
        config.sandbox_backend != "openshell"
        and not config.allow_unsandboxed_reviews
        and not all_stage_harnesses_mock(config)
    ):
        raise ValueError(
            "external_review_requires_openshell: PR reviews in 'serve' require "
            "--sandbox-backend openshell unless --allow-unsandboxed-reviews is set "
            "(all-mock configurations are exempt)."
        )


@dataclass(slots=True)
class CoordinatorStats:
    """Operational counters maintained by :class:`ReviewCoordinator`."""

    enqueued: int = 0
    claimed: int = 0
    completed: int = 0
    failed: int = 0
    superseded: int = 0
    rejected_unsandboxed: int = 0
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
    finalized: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _cancel_callbacks: list[Callable[[], None]] = field(default_factory=list, repr=False)
    _invoked_callbacks: bool = field(default=False, repr=False)

    def is_finalized(self) -> bool:
        """Return ``True`` once the run has committed its terminal DB state."""
        with self._lock:
            return self.finalized

    def mark_finalized(self) -> None:
        """Record that the run has committed its terminal DB state."""
        with self._lock:
            self.finalized = True

    def register_cancel_callback(self, callback: Callable[[], None]) -> None:
        """Register a cancellation hook, invoking it immediately if already cancelled."""
        invoke_now = False
        with self._lock:
            if self.finalized:
                return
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
                _LOGGER.warning(
                    "Cancel callback raised for job %s: %s",
                    self.job.job_id,
                    redact_text(str(exc)),
                )

    def cancel(self, *, mark_superseded: bool = False) -> bool:
        """Set ``cancel_event`` and invoke all registered cancel callbacks once."""
        callbacks: list[Callable[[], None]] = []
        with self._lock:
            if self.finalized:
                return False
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
                _LOGGER.warning(
                    "Cancel callback raised for job %s: %s",
                    self.job.job_id,
                    redact_text(str(exc)),
                )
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
        or cleaned_id.startswith("-")
        or "/" in cleaned_id
        or "\\" in cleaned_id
        or any(ch.isspace() for ch in cleaned_id)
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
        or case_id.startswith("-")
        or "/" in case_id
        or "\\" in case_id
        or any(ch.isspace() for ch in case_id)
        or _CONTROL_CHAR_RE.search(case_id)
    ):
        raise CoordinatorError(f"Unsafe case_id {redact_text(str(case_id))!r} rejected.")
    return case_id


def _validate_repo_full_name(repo_full_name: str) -> str:
    if (
        not isinstance(repo_full_name, str)
        or not repo_full_name
        or _CONTROL_CHAR_RE.search(repo_full_name)
        or any(ch.isspace() for ch in repo_full_name)
    ):
        raise CoordinatorError("repo_full_name must be a valid 'owner/repo' string.")
    parts = repo_full_name.split("/")
    if len(parts) != 2:
        raise CoordinatorError(
            f"Expected 'owner/repo' repository name, got {redact_text(repo_full_name)!r}."
        )
    for seg in parts:
        if not seg or seg in {".", ".."} or not _REPO_SEGMENT_RE.fullmatch(seg):
            raise CoordinatorError(
                f"Invalid repository path segment in {redact_text(repo_full_name)!r}."
            )
    return f"{parts[0]}/{parts[1]}"


def _validate_coordinator_git_ref(ref: str, *, allow_worktree: bool = False) -> str:
    validated = _validate_git_ref(ref, allow_worktree=allow_worktree)
    if (
        ".." in validated
        or ":" in validated
        or "@{" in validated
        or "\\" in validated
        or "//" in validated
        or validated.startswith("/")
        or validated.endswith("/")
    ):
        raise CoordinatorError(f"Unsafe git ref rejected: {redact_text(validated)!r}")
    return validated


def _validate_repo_source(source: str) -> str:
    if not source or source.startswith("-") or _CONTROL_CHAR_RE.search(source):
        raise CoordinatorError(f"Invalid git clone source {redact_text(str(source))!r}.")
    return source


def _split_source_credentials(source: str) -> tuple[str, dict[str, str]]:
    """Strip HTTP(S) URL userinfo into ephemeral git config env vars."""
    parts = urllib.parse.urlsplit(source)
    if parts.scheme.lower() not in {"http", "https"}:
        return source, {}
    if parts.username is None and parts.password is None:
        return source, {}
    if not parts.hostname:
        raise CoordinatorError(f"Invalid git clone source {redact_text(source)!r}.")

    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    host_port = f"{host}:{parts.port}" if parts.port is not None else host
    clean_url = urllib.parse.urlunsplit(
        (parts.scheme, host_port, parts.path, parts.query, parts.fragment)
    )
    origin_base = f"{parts.scheme.lower()}://{host_port}"
    username = urllib.parse.unquote(parts.username or "")
    password = urllib.parse.unquote(parts.password or "")
    token_b64 = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    extra_env = {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"http.{origin_base}/.extraheader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Basic {token_b64}",
    }
    return clean_url, extra_env


def _scrub_url_userinfo(source: str) -> str:
    parts = urllib.parse.urlsplit(source)
    if parts.scheme and parts.hostname and (parts.username is not None or parts.password is not None):
        host = parts.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        host_port = f"{host}:{parts.port}" if parts.port is not None else host
        return urllib.parse.urlunsplit(
            (parts.scheme, host_port, parts.path, parts.query, parts.fragment)
        )
    return redact_text(source)


def _payload_indicates_fork(
    payload: Mapping[str, Any] | str | None,
    repo_full_name: str,
) -> bool:
    """Return True if webhook payload metadata indicates a cross-repo or deleted fork PR."""
    if payload is None:
        return False
    parsed: Any = payload
    if isinstance(payload, str):
        if not payload.strip():
            return False
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError:
            return True
    if not isinstance(parsed, Mapping):
        return False
    pr = parsed.get("pull_request")
    if not isinstance(pr, Mapping):
        return False

    base_repo_full: str | None = None
    base = pr.get("base")
    if isinstance(base, Mapping):
        base_repo = base.get("repo")
        if isinstance(base_repo, Mapping):
            raw_base_full = base_repo.get("full_name")
            if isinstance(raw_base_full, str) and raw_base_full.strip():
                base_repo_full = raw_base_full.strip()

    head = pr.get("head")
    if isinstance(head, Mapping):
        head_repo = head.get("repo")
        if head_repo is None or not isinstance(head_repo, Mapping):
            return True
        if head_repo.get("fork") is True:
            return True
        head_full = head_repo.get("full_name")
        if isinstance(head_full, str) and head_full.strip():
            norm_head = head_full.strip().lower()
            if norm_head != repo_full_name.strip().lower():
                return True
            if base_repo_full is not None and norm_head != base_repo_full.lower():
                return True
    return False


def _run_git_cmd(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout_s: int = 120,
    extra_env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.symlinks=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "protocol.ext.allow=never",
        *args,
    ]
    env_overrides = {"GIT_TERMINAL_PROMPT": "0"}
    if extra_env:
        env_overrides.update(extra_env)
    env = build_sanitized_env(env_overrides)
    try:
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
    except subprocess.TimeoutExpired as exc:
        err_out = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )
        out_txt = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        detail = redact_text(err_out.strip() or out_txt.strip() or f"timed out after {timeout_s}s")
        raise CoordinatorError(f"git command timed out after {timeout_s}s: {detail}") from None
    except OSError as exc:
        raise CoordinatorError(f"git command failed to start: {redact_text(str(exc))}") from None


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
        validated_repo = _validate_repo_full_name(job.repo_full_name)
        if self._repo_resolver is not None:
            resolved = str(self._repo_resolver(job))
            return _validate_repo_source(resolved)
        if self._repos_dir is not None:
            repos_root = self._repos_dir.resolve()
            for candidate in (
                self._repos_dir / f"{validated_repo}.git",
                self._repos_dir / validated_repo,
            ):
                if candidate.exists() or candidate.is_symlink():
                    resolved_cand = candidate.resolve()
                    if not resolved_cand.is_relative_to(repos_root) or resolved_cand == repos_root:
                        raise CoordinatorError(
                            f"Repository path for {validated_repo!r} escapes repos_dir."
                        )
                    return _validate_repo_source(str(resolved_cand))
            raise CoordinatorError(
                f"Repository {validated_repo!r} not found under repos_dir {self._repos_dir}"
            )
        if self._repo_url_template is not None:
            owner, repo_name = validated_repo.split("/", 1)
            replacements = {
                "{repo_full_name}": validated_repo,
                "{owner}": owner,
                "{repo}": repo_name,
            }
            rendered = re.sub(
                r"\{repo_full_name\}|\{owner\}|\{repo\}",
                lambda m: replacements[m.group(0)],
                self._repo_url_template,
            )
            return _validate_repo_source(rendered)
        return _validate_repo_source(f"https://github.com/{validated_repo}.git")

    def prepare(self, job: ReviewJob) -> PreparedCheckout:
        """Clone/fetch ``job`` into an isolated TemporaryDirectory and check out ``head_sha``."""
        validated_repo = _validate_repo_full_name(job.repo_full_name)
        base_ref = _validate_coordinator_git_ref(job.base_ref, allow_worktree=False)
        head_sha = _validate_coordinator_git_ref(job.head_sha, allow_worktree=False)
        raw_source = self.resolve_source(job)
        clean_source, git_cred_env = _split_source_credentials(raw_source)
        scrubbed_remote_url = _scrub_url_userinfo(clean_source)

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
                    clean_source,
                    str(checkout_dir),
                ],
                timeout_s=self._git_timeout_s,
                extra_env=git_cred_env,
            )
            if clone_proc.returncode != 0:
                detail = redact_text(
                    clone_proc.stderr.strip()
                    or clone_proc.stdout.strip()
                    or f"exit {clone_proc.returncode}"
                )
                raise CoordinatorError(f"git clone failed for {validated_repo}: {detail}")

            # Ensure .git/config never retains embedded credentials before checkout/LLM runs.
            scrub_proc = _run_git_cmd(
                [
                    "-C",
                    str(checkout_dir),
                    "remote",
                    "set-url",
                    "origin",
                    "--end-of-options",
                    scrubbed_remote_url,
                ],
                timeout_s=self._git_timeout_s,
            )
            if scrub_proc.returncode != 0:
                detail = redact_text(
                    scrub_proc.stderr.strip()
                    or scrub_proc.stdout.strip()
                    or f"exit {scrub_proc.returncode}"
                )
                raise CoordinatorError(f"git remote scrub failed for {validated_repo}: {detail}")

            # Ensure head_sha is present locally (fetch PR ref or explicit SHA if needed).
            head_check = _run_git_cmd(
                [
                    "-C",
                    str(checkout_dir),
                    "rev-parse",
                    "--verify",
                    "--end-of-options",
                    f"{head_sha}^{{commit}}",
                ],
                timeout_s=self._git_timeout_s,
            )
            if head_check.returncode != 0:
                fetch_targets = [head_sha]
                if job.pr_number > 0:
                    fetch_targets.append(f"refs/pull/{job.pr_number}/head")
                for target in fetch_targets:
                    _validate_coordinator_git_ref(target, allow_worktree=False)
                    f_proc = _run_git_cmd(
                        [
                            "-C",
                            str(checkout_dir),
                            "fetch",
                            "--quiet",
                            "origin",
                            "--end-of-options",
                            target,
                        ],
                        timeout_s=self._git_timeout_s,
                        extra_env=git_cred_env,
                    )
                    if f_proc.returncode == 0:
                        head_check = _run_git_cmd(
                            [
                                "-C",
                                str(checkout_dir),
                                "rev-parse",
                                "--verify",
                                "--end-of-options",
                                f"{head_sha}^{{commit}}",
                            ],
                            timeout_s=self._git_timeout_s,
                        )
                        if head_check.returncode == 0:
                            break
                if head_check.returncode != 0:
                    raise CoordinatorError(
                        f"Unable to resolve head_sha {head_sha!r} in checkout for {validated_repo}#{job.pr_number}"
                    )

            # Ensure base_ref resolves directly inside the ephemeral checkout BEFORE detaching HEAD.
            effective_base = base_ref
            base_check = _run_git_cmd(
                [
                    "-C",
                    str(checkout_dir),
                    "rev-parse",
                    "--verify",
                    "--end-of-options",
                    f"{base_ref}^{{commit}}",
                ],
                timeout_s=self._git_timeout_s,
            )
            if base_check.returncode != 0:
                remote_base = f"origin/{base_ref}"
                remote_check = _run_git_cmd(
                    [
                        "-C",
                        str(checkout_dir),
                        "rev-parse",
                        "--verify",
                        "--end-of-options",
                        f"{remote_base}^{{commit}}",
                    ],
                    timeout_s=self._git_timeout_s,
                )
                if remote_check.returncode == 0:
                    effective_base = remote_base
                else:
                    fb_proc = _run_git_cmd(
                        [
                            "-C",
                            str(checkout_dir),
                            "fetch",
                            "--quiet",
                            "origin",
                            "--end-of-options",
                            base_ref,
                        ],
                        timeout_s=self._git_timeout_s,
                        extra_env=git_cred_env,
                    )
                    if fb_proc.returncode == 0:
                        effective_base = "FETCH_HEAD"
                    else:
                        raise CoordinatorError(
                            f"Unable to resolve base_ref {base_ref!r} in checkout for {validated_repo}"
                        )

            if effective_base in {"HEAD", "FETCH_HEAD"}:
                resolved_base_proc = _run_git_cmd(
                    [
                        "-C",
                        str(checkout_dir),
                        "rev-parse",
                        "--verify",
                        "--end-of-options",
                        f"{effective_base}^{{commit}}",
                    ],
                    timeout_s=self._git_timeout_s,
                )
                if resolved_base_proc.returncode != 0 or not resolved_base_proc.stdout.strip():
                    raise CoordinatorError(
                        f"Unable to resolve base_ref {base_ref!r} to a commit in checkout for {validated_repo}"
                    )
                effective_base = resolved_base_proc.stdout.strip()

            co_proc = _run_git_cmd(
                [
                    "-C",
                    str(checkout_dir),
                    "checkout",
                    "--detach",
                    "--quiet",
                    "--end-of-options",
                    head_sha,
                ],
                timeout_s=self._git_timeout_s,
            )
            if co_proc.returncode != 0:
                detail = redact_text(
                    co_proc.stderr.strip()
                    or co_proc.stdout.strip()
                    or f"exit {co_proc.returncode}"
                )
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


def is_reply_finding_job(job: ReviewJob) -> bool:
    """Return ``True`` when ``job`` represents a review-comment thread reply task."""
    return is_reply_finding_reason(getattr(job, "action_reason", None))


def _read_head_context_excerpt(
    repo_path: Path,
    head_sha: str,
    finding: Finding,
    *,
    window: int = 25,
    max_chars: int = 12_000,
) -> str:
    """Read a bounded line-numbered excerpt around ``finding`` from ``head_sha``."""
    norm_path = _normalize_finding_path(finding.path)
    if norm_path is None:
        return ""
    try:
        head_rev = _validate_git_ref(head_sha, allow_worktree=True)
        lines = _read_git_blob_lines(repo_path, head_rev, norm_path)
    except (RuntimeError, ValueError, OSError):
        return ""
    if not lines:
        return ""
    start = max(1, finding.line_start - window)
    end = min(len(lines), finding.line_end + window)
    numbered = [f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1)]
    text = "\n".join(numbered)
    if len(text) > max_chars:
        text = text[: max_chars - 16].rstrip() + "\n...[truncated]"
    return text


def _lookup_finding_in_case(case_dir: Path, fingerprint: str) -> Finding | None:
    """Find the verified/recorded Finding matching ``fingerprint`` in ``case_dir``."""
    if not (case_dir / "case.json").is_file():
        return None
    target_fp = fingerprint.strip()
    if not target_fp:
        return None
    case_rec = load_case(case_dir)
    for rnd in reversed(case_rec.rounds):
        vreport = rnd.verification_report
        if vreport is None:
            try:
                loaded_rnd = load_round_record(case_dir, rnd.round_number)
                vreport = loaded_rnd.verification_report
            except (FileNotFoundError, OSError, ValueError):
                vreport = None
        if not isinstance(vreport, Mapping):
            continue
        for key in (
            "verified_findings",
            "inline_findings",
            "suppressed_findings",
            "resolved_findings",
        ):
            raw_items = vreport.get(key)
            if not isinstance(raw_items, Sequence) or isinstance(raw_items, (str, bytes)):
                continue
            for item in raw_items:
                if not isinstance(item, Mapping):
                    continue
                try:
                    cand = Finding.from_dict(item)
                except (KeyError, TypeError, ValueError):
                    continue
                cand_fp = cand.fingerprint or compute_finding_fingerprint(cand)
                if cand_fp == target_fp or _sanitize_marker_id(cand_fp) == target_fp:
                    if not cand.fingerprint:
                        cand.fingerprint = cand_fp
                    return cand
    return None


def _format_thread_reply_body(finding: Finding, verdict: ThreadReplyVerdict) -> str:
    """Format a redacted, structured reply for GitHub pull request review threads."""
    verdict_labels = {
        "maintained": "Maintained",
        "withdrawn": "Withdrawn",
        "clarified": "Clarified",
    }
    label = verdict_labels.get(verdict.verdict, verdict.verdict)
    fid = redact_text(finding.finding_id).strip()
    prefix = f"**[{label}]** `{fid}`:" if fid else f"**[{label}]**"
    parts = [f"{prefix} {verdict.reply_markdown.strip()}"]
    if verdict.verdict == "withdrawn" and verdict.cited_path and verdict.cited_line:
        parts.append(f"**Verified at:** `{verdict.cited_path}:{verdict.cited_line}`")
        if verdict.unreachability_proof:
            parts.append(f"**Unreachability proof:** {verdict.unreachability_proof.strip()}")
    return redact_text("\n\n".join(parts))


def run_thread_reply_check(
    *,
    repo: str | Path,
    head_sha: str,
    finding: Finding,
    reply_body: str,
    repo_name: str = "",
    harness_name: str = "claude",
    model: str | None = None,
    effort: str | None = None,
    timeout_s: int = 300,
    sandbox_backend: str = "local",
    sandbox_config: SandboxConfig | None = None,
    executor: SandboxExecutor | None = None,
    cancel_event: Any = None,
    harness_instance: ReviewHarness | None = None,
    no_tools: bool = False,
) -> dict[str, Any]:
    """Run cold single-query verification for a PR review-comment reply at ``head_sha``."""
    reject_host_harness(harness_name)
    repo_path = Path(repo).resolve()
    harness = harness_instance or get_harness(harness_name, no_tools=no_tools)
    reject_host_harness(getattr(harness, "name", None))

    effective_cfg = sandbox_config or SandboxConfig(backend=sandbox_backend)
    if effective_cfg.backend != sandbox_backend:
        raise CoordinatorError(
            f"sandbox_config.backend ({effective_cfg.backend!r}) must match "
            f"sandbox_backend ({sandbox_backend!r})."
        )
    active_executor = executor if executor is not None else create_executor(effective_cfg)
    explicit_exec = executor is not None
    use_sandbox_exec = _should_pass_sandbox_executor(
        harness,
        explicit_executor_given=explicit_exec,
        sandbox_backend=sandbox_backend,
    )
    sandbox_workspace_dir = getattr(
        getattr(active_executor, "config", None),
        "workspace_dir",
        effective_cfg.workspace_dir,
    )

    context_excerpt = _read_head_context_excerpt(repo_path, head_sha, finding)
    sys_prompt, user_prompt = build_thread_reply_prompt(
        finding=finding,
        reply_body=reply_body,
        head_sha=head_sha,
        repo_name=repo_name,
        context_excerpt=context_excerpt,
    )
    eff_schema: dict[str, Any] | None = THREAD_REPLY_SCHEMA
    # CodexHarness writes --output-schema to a host /tmp file unreachable inside OpenShell.
    if harness.name == "codex" and sandbox_backend == "openshell":
        eff_schema = None
        user_prompt = _append_schema_instructions(user_prompt, THREAD_REPLY_SCHEMA)

    stage_receipts: dict[str, dict[str, Any]] = {}
    receipts_lock = threading.Lock()
    executor_prepared = False

    try:
        if isinstance(active_executor, OpenShellExecutor):
            executor_prepared = True
            prep_receipt = (
                active_executor.prepare(
                    cwd=repo_path,
                    head_sha=head_sha,
                    cancel_token=cancel_event,
                )
                if use_sandbox_exec
                else active_executor.prepare()
            )
            if prep_receipt is not None and (
                prep_receipt.cancelled or prep_receipt.exit_code != 0
            ):
                reason = (
                    "Thread reply verification cancelled during OpenShell sandbox setup."
                    if prep_receipt.cancelled
                    else (
                        prep_receipt.stderr
                        or f"OpenShell sandbox setup failed with exit code {prep_receipt.exit_code}."
                    )
                )
                raise CoordinatorError(reason)
        else:
            prep_fn = getattr(active_executor, "prepare", None)
            if callable(prep_fn):
                executor_prepared = True
                prep_fn()

        cmd_executor = (
            _make_stage_command_executor(
                "thread_reply",
                active_executor,
                head_sha=head_sha,
                cancel_event=cancel_event,
                receipts_out=stage_receipts,
                receipts_lock=receipts_lock,
            )
            if use_sandbox_exec
            else None
        )
        _, artifact, raw_stdout, _, err_msg = _run_stage(
            "thread_reply",
            harness,
            sys_prompt,
            user_prompt,
            repo_path,
            timeout_s,
            model,
            effort,
            json_schema=eff_schema,
            cmd_executor=cmd_executor,
            cancel_event=cancel_event,
            sandbox_backend=sandbox_backend,
            sandbox_workspace_dir=sandbox_workspace_dir,
        )
        if err_msg is not None or artifact.exit_code != 0:
            raise CoordinatorError(
                err_msg or f"thread_reply stage failed with exit code {artifact.exit_code}"
            )
        verdict = verify_thread_reply_verdict(
            raw_stdout,
            repo=repo_path,
            head_sha=head_sha,
            finding=finding,
        )
        formatted_reply = _format_thread_reply_body(finding, verdict)
        return {
            "ok": True,
            "verdict": verdict.verdict,
            "downgraded": verdict.downgraded,
            "thread_reply_verdict": verdict.to_dict(),
            "reply_markdown": formatted_reply,
            "cited_path": verdict.cited_path,
            "cited_line": verdict.cited_line,
            "unreachability_proof": verdict.unreachability_proof,
            "notes": list(verdict.notes),
            "stage_receipt": stage_receipts.get("thread_reply"),
        }
    finally:
        if executor_prepared:
            cleanup_fn = getattr(active_executor, "cleanup", None)
            if callable(cleanup_fn):
                cleanup_fn()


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
        thread_reply_runner: Callable[..., Mapping[str, Any]] | None = None,
        harness_instances: Mapping[str, ReviewHarness] | None = None,
        executor_factory: Callable[[ReviewJob, SandboxConfig], SandboxExecutor] | None = None,
        repo_resolver: Callable[[ReviewJob], str | Path] | None = None,
        time_fn: Callable[[], float] | None = None,
    ) -> None:
        self.store = store
        self.repo_index = RepoIndex(self.store)
        self.config = config or CoordinatorConfig()
        if review_runner is None:
            validate_coordinator_models(self.config)
            validate_coordinator_sandbox(self.config)
        self.publisher: ReviewPublisher = publisher or NoOpPublisher()
        self._checkout_manager = checkout_manager or DefaultGitCheckoutManager(
            repos_dir=self.config.repos_dir,
            repo_url_template=self.config.repo_url_template,
            repo_resolver=repo_resolver,
        )
        self._review_runner = review_runner or run_review_pipeline
        self._thread_reply_runner = thread_reply_runner
        self._harness_instances = dict(harness_instances) if harness_instances else {}
        self._executor_factory = executor_factory
        self._time_fn = time_fn or time.time

        self._lock = threading.RLock()
        self._in_flight: dict[str, InFlightRun] = {}
        self._pr_locks: dict[tuple[str, int], threading.RLock] = {}
        self._pr_publish_locks: dict[tuple[str, int], threading.RLock] = {}
        self._counted_superseded: set[str] = set()
        self._stats = CoordinatorStats()

        self._lifecycle_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._wakeup_event = threading.Event()
        self._loop_thread: threading.Thread | None = None
        self._executor_pool: ThreadPoolExecutor | None = None

    def _now(self) -> float:
        return float(self._time_fn())

    def _get_pr_lock(self, repo_full_name: str, pr_number: int) -> threading.RLock:
        key = (repo_full_name.strip().lower(), int(pr_number))
        with self._lock:
            lock = self._pr_locks.get(key)
            if lock is None:
                lock = threading.RLock()
                self._pr_locks[key] = lock
            return lock

    def _get_pr_publish_lock(self, repo_full_name: str, pr_number: int) -> threading.RLock:
        key = (repo_full_name.strip().lower(), int(pr_number))
        with self._lock:
            lock = self._pr_publish_locks.get(key)
            if lock is None:
                lock = threading.RLock()
                self._pr_publish_locks[key] = lock
            return lock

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

    def _safe_publish_with_status(
        self, method_name: str, *args: Any, **kwargs: Any
    ) -> tuple[bool, dict[str, Any] | None]:
        fn = getattr(self.publisher, method_name, None)
        if not callable(fn):
            _LOGGER.warning("Publisher.%s missing or not callable", method_name)
            with self._lock:
                self._stats.publish_errors += 1
            return False, None
        try:
            return True, fn(*args, **kwargs)
        except Exception as exc:
            _LOGGER.warning("Publisher.%s failed: %s", method_name, redact_text(str(exc)))
            with self._lock:
                self._stats.publish_errors += 1
            return False, None

    def _safe_publish(self, method_name: str, *args: Any, **kwargs: Any) -> dict[str, Any] | None:
        _, result = self._safe_publish_with_status(method_name, *args, **kwargs)
        return result

    def _cancel_job_ids(self, job_ids: Sequence[str]) -> list[str]:
        if not job_ids:
            return []
        with self._lock:
            targets = [self._in_flight[jid] for jid in job_ids if jid in self._in_flight]
        cancelled: list[str] = []
        for run in targets:
            if run.cancel(mark_superseded=True):
                cancelled.append(run.job.job_id)
            elif run.superseded:
                cancelled.append(run.job.job_id)
        return cancelled

    def supersede_in_flight(
        self,
        repo_full_name: str,
        pr_number: int,
        *,
        active_job_id: str | None = None,
    ) -> list[str]:
        """Cancel any active non-finalized in-flight run(s) for ``(repo_full_name, pr_number)``."""
        with self._lock:
            matches = [
                run
                for run in self._in_flight.values()
                if run.job.repo_full_name == repo_full_name
                and run.job.pr_number == pr_number
                and (active_job_id is None or run.job.job_id != active_job_id)
                and not is_reply_finding_job(run.job)
                and not run.is_finalized()
            ]
        cancelled_ids: list[str] = []
        for run in matches:
            if run.cancel(mark_superseded=True) or run.superseded:
                cancelled_ids.append(run.job.job_id)
        self._record_superseded_count(cancelled_ids)
        return cancelled_ids

    def check_superseded_in_flight(self) -> list[str]:
        """Poll ``QueueStore`` for in-flight runs superseded externally and cancel them."""
        with self._lock:
            runs = list(self._in_flight.values())
        cancelled_ids: list[str] = []
        for run in runs:
            if run.superseded or run.is_finalized():
                continue
            if self.store.is_superseded(run.job.job_id):
                if run.cancel(mark_superseded=True) or run.superseded:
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
        validated_repo = _validate_repo_full_name(repo_full_name)
        effective_debounce = (
            self.config.debounce_seconds if debounce_seconds is None else float(debounce_seconds)
        )
        effective_now = self._now() if now_ts is None else float(now_ts)
        effective_is_fork = bool(is_fork) or _payload_indicates_fork(payload, validated_repo)

        pr_lock = self._get_pr_lock(validated_repo, pr_number)
        publish_lock = self._get_pr_publish_lock(validated_repo, pr_number)

        with pr_lock, publish_lock:
            existing_active_ids: set[str] = set()
            if not allow_rerun:
                existing_jobs = self.store.list_jobs(
                    repo_full_name=validated_repo,
                    pr_number=pr_number,
                )
                existing_active_ids = {
                    j.job_id
                    for j in existing_jobs
                    if j.head_sha == head_sha and j.status in ACTIVE_JOB_STATUSES
                }

            job, superseded_ids = self.store.enqueue_job(
                repo_full_name=validated_repo,
                pr_number=pr_number,
                head_sha=head_sha,
                base_ref=base_ref,
                action_reason=action_reason,
                requester=requester,
                is_fork=effective_is_fork,
                tier_override=tier_override,
                payload=payload,
                debounce_seconds=effective_debounce,
                allow_rerun=allow_rerun,
                now_ts=effective_now,
            )

            if superseded_ids:
                self._record_superseded_count(superseded_ids)
                self._cancel_job_ids(superseded_ids)
                self.supersede_in_flight(validated_repo, pr_number, active_job_id=job.job_id)

            is_new_job = job.job_id not in existing_active_ids
            if is_new_job:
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
            raise CoordinatorError(f"Case path escapes cases_dir: {redact_text(case_id)!r}")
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

    def _extract_pr_state(self, job: ReviewJob) -> str:
        payload = job.payload
        pr_obj = payload.get("pull_request")
        if isinstance(pr_obj, Mapping):
            if pr_obj.get("merged") is True:
                return "merged"
            raw_state = str(pr_obj.get("state") or "").strip().lower()
            if raw_state in {"open", "closed", "merged"}:
                return raw_state
        issue_obj = payload.get("issue")
        if isinstance(issue_obj, Mapping):
            raw_issue_state = str(issue_obj.get("state") or "").strip().lower()
            if raw_issue_state in {"open", "closed"}:
                return raw_issue_state
        return "open"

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

    def _enter_checkout_context(
        self, cm: Any, job: ReviewJob
    ) -> tuple[PreparedCheckout, Callable[[], None]]:
        entered = cm.__enter__()
        try:
            prepared = self._coerce_prepared_checkout(entered, job)
        except BaseException as exc:
            cm.__exit__(type(exc), exc, exc.__traceback__)
            raise
        return prepared, lambda: cm.__exit__(None, None, None)

    def _prepare_checkout(self, job: ReviewJob) -> tuple[PreparedCheckout, Callable[[], None] | None]:
        mgr = self._checkout_manager
        if hasattr(mgr, "checkout") and callable(mgr.checkout):
            raw = mgr.checkout(job)
            if hasattr(raw, "__enter__") and hasattr(raw, "__exit__"):
                return self._enter_checkout_context(raw, job)
            return self._coerce_prepared_checkout(raw, job), None

        if hasattr(mgr, "prepare") and callable(mgr.prepare):
            raw = mgr.prepare(job)
            return self._coerce_prepared_checkout(raw, job), None

        if callable(mgr):
            raw = mgr(job)
            if hasattr(raw, "__enter__") and hasattr(raw, "__exit__"):
                return self._enter_checkout_context(raw, job)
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
        except subprocess.TimeoutExpired:
            raise CoordinatorError(
                f"post_render_command timed out after {self.config.post_render_timeout_s}s"
            ) from None
        except OSError as exc:
            raise CoordinatorError(
                f"post_render_command failed to start: {redact_text(str(exc))}"
            ) from None

        if proc.returncode != 0:
            detail = redact_text(
                proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
            )
            raise CoordinatorError(f"post_render_command failed ({proc.returncode}): {detail}")

    def _wait_prior_pr_run(self, job: ReviewJob) -> None:
        if is_reply_finding_job(job):
            return
        while not self._stop_event.is_set() and not self.store.is_superseded(job.job_id):
            with self._lock:
                prior = [
                    run
                    for run in self._in_flight.values()
                    if run.job.repo_full_name == job.repo_full_name
                    and run.job.pr_number == job.pr_number
                    and run.job.job_id != job.job_id
                    and not is_reply_finding_job(run.job)
                    and not run.is_finalized()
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

    def _finalize_failure(
        self,
        run: InFlightRun,
        job: ReviewJob,
        raw_error: str,
        *,
        case_id: str | None,
        details_url: str | None,
        result: dict[str, Any] | None = None,
        publish_lock: threading.RLock,
        count_unsandboxed_reject: bool = False,
        notify_publisher: bool = True,
    ) -> dict[str, Any]:
        clean_error = redact_text(raw_error)
        with publish_lock:
            if run.superseded or self.store.is_superseded(job.job_id):
                run.cancel(mark_superseded=True)
                return self._superseded_outcome(job, case_id, details_url, result=result)

            recorded = self.store.complete_job(job.job_id, status="failed", error=clean_error)
            if not recorded and self.store.is_superseded(job.job_id):
                run.cancel(mark_superseded=True)
                return self._superseded_outcome(job, case_id, details_url, result=result)

            run.mark_finalized()
            with self._lock:
                if count_unsandboxed_reject:
                    self._stats.rejected_unsandboxed += 1
                if run.cancel_event.is_set():
                    self._stats.cancelled += 1
                self._stats.failed += 1
            if notify_publisher:
                self._safe_publish(
                    "on_failed",
                    job,
                    clean_error,
                    result=result,
                    details_url=details_url,
                )
        return {
            "job_id": job.job_id,
            "repo_full_name": job.repo_full_name,
            "pr_number": job.pr_number,
            "head_sha": job.head_sha,
            "status": "failed",
            "case_id": case_id,
            "details_url": details_url,
            "error": clean_error,
            "result": result,
        }

    def _register_in_flight(self, job: ReviewJob) -> InFlightRun:
        run = InFlightRun(job=job, started_at=self._now())
        with self._lock:
            self._in_flight[job.job_id] = run
        return run

    def _resolve_parent_finding_fingerprint(
        self,
        job: ReviewJob,
        *,
        in_reply_to_id: int | None,
    ) -> str | None:
        if in_reply_to_id is None:
            return None
        getter = getattr(self.publisher, "get_pull_request_review_comment", None)
        if not callable(getter):
            return None
        raw_parent = getter(job, comment_id=in_reply_to_id)
        if not isinstance(raw_parent, Mapping):
            return None
        if not is_trusted_bot_comment_author(raw_parent, bot_mention=self.config.bot_mention):
            return None
        return extract_finding_fingerprint(raw_parent.get("body"))

    def _server_baseline_defaults(self) -> UserReviewDefaults:
        stage_harnesses = self.config.stage_harnesses or {}
        stage_models = self.config.stage_models or {}
        stage_efforts = self.config.stage_efforts or {}
        return UserReviewDefaults(
            harness=self.config.harness_name,
            model=self.config.model,
            effort=self.config.effort,
            concurrency_preset=self.config.concurrency_preset,
            adjudicator_harness=stage_harnesses.get("verifier_judge"),
            adjudicator_model=stage_models.get("verifier_judge"),
            adjudicator_effort=stage_efforts.get("verifier_judge"),
            fallback_harness=self.config.fallback_harness,
            fallback_model=self.config.fallback_model,
            fallback_effort=self.config.fallback_effort,
            adjudicator_fallback_harness=self.config.adjudicator_fallback_harness,
            adjudicator_fallback_model=self.config.adjudicator_fallback_model,
            adjudicator_fallback_effort=self.config.adjudicator_fallback_effort,
            max_cost_usd=self.config.max_cost_usd,
            escalation_stage_model=self.config.escalation_stage_model,
            evidence_provenance=self.config.run_evidence_provenance,
            verification_plan=self.config.generate_verification_plan,
            strict_specialists=self.config.strict_specialists,
            include_language_hints=self.config.include_language_hints,
            no_tools=self.config.no_tools,
            timeout=self.config.timeout_s,
            tier=self.config.tier,
        )

    def _resolve_job_execution_config(
        self,
        prepared: PreparedCheckout,
        job: ReviewJob,
        *,
        for_reply: bool = False,
    ) -> dict[str, Any]:
        """Resolve per-job execution settings by overlaying ``base_sha:.anvil-review.toml`` ``[defaults]``."""
        eff_harness = self.config.harness_name
        eff_model = self.config.model
        eff_effort = self.config.effort
        eff_fallback_harness = self.config.fallback_harness
        eff_fallback_model = self.config.fallback_model
        eff_fallback_effort = self.config.fallback_effort
        eff_adj_fallback_harness = self.config.adjudicator_fallback_harness
        eff_adj_fallback_model = self.config.adjudicator_fallback_model
        eff_adj_fallback_effort = self.config.adjudicator_fallback_effort
        eff_max_cost_usd = self.config.max_cost_usd
        eff_stage_harnesses: dict[str, str] | None = (
            dict(self.config.stage_harnesses) if self.config.stage_harnesses else None
        )
        eff_stage_models: dict[str, str] | None = (
            dict(self.config.stage_models) if self.config.stage_models else None
        )
        eff_stage_efforts: dict[str, str] | None = (
            dict(self.config.stage_efforts) if self.config.stage_efforts else None
        )
        eff_escalation_model = self.config.escalation_stage_model
        eff_timeout_s = self.config.timeout_s
        eff_tier = job.tier_override or self.config.tier
        eff_concurrency_preset = self.config.concurrency_preset
        eff_stage_max_workers = self.config.stage_max_workers
        eff_evidence_provenance = self.config.run_evidence_provenance
        eff_verification_plan = self.config.generate_verification_plan
        eff_strict_specialists = self.config.strict_specialists
        eff_include_language_hints = self.config.include_language_hints
        eff_no_tools = self.config.no_tools

        if self.config.use_repo_defaults:
            repo_policy = None
            try:
                repo_policy = load_repo_policy(prepared.checkout_dir, prepared.base_ref)
            except (subprocess.CalledProcessError, OSError, ValueError):
                repo_policy = None

            if repo_policy is not None and not repo_policy.defaults.is_empty():
                repo_defaults = repo_policy.defaults
                base_tier = job.tier_override or repo_defaults.tier or self.config.tier
                resolved_tier = base_tier
                if not for_reply and base_tier == "auto" and repo_defaults.tier_overrides:
                    try:
                        diff_ctx = collect_diff_context(
                            prepared.checkout_dir, prepared.base_ref, prepared.head_ref
                        )
                        resolved_tier, _, _, _ = _resolve_tier_and_diff_summary(
                            "auto", diff_ctx, repo_policy
                        )
                    except Exception:
                        resolved_tier = base_tier

                merged = resolve_merged_defaults_for_tier(
                    self._server_baseline_defaults(),
                    repo_defaults,
                    resolved_tier,
                )

                eff_harness = str(merged.get("harness") or self.config.harness_name)
                eff_model = merged.get("model")
                eff_effort = merged.get("effort")
                eff_fallback_harness = merged.get("fallback_harness")
                eff_fallback_model = merged.get("fallback_model")
                eff_fallback_effort = merged.get("fallback_effort")
                eff_adj_fallback_harness = merged.get("adjudicator_fallback_harness")
                eff_adj_fallback_model = merged.get("adjudicator_fallback_model")
                eff_adj_fallback_effort = merged.get("adjudicator_fallback_effort")
                eff_max_cost_usd = merged.get("max_cost_usd", self.config.max_cost_usd)
                eff_escalation_model = merged.get("escalation_stage_model")
                eff_timeout_s = int(merged.get("timeout", self.config.timeout_s))
                eff_tier = job.tier_override or str(merged.get("tier") or self.config.tier)
                eff_concurrency_preset = str(
                    merged.get("concurrency_preset") or self.config.concurrency_preset
                )
                eff_evidence_provenance = bool(
                    merged.get("evidence_provenance", self.config.run_evidence_provenance)
                )
                eff_verification_plan = bool(
                    merged.get("verification_plan", self.config.generate_verification_plan)
                )
                eff_strict_specialists = bool(
                    merged.get("strict_specialists", self.config.strict_specialists)
                )
                eff_include_language_hints = bool(
                    merged.get("include_language_hints", self.config.include_language_hints)
                )
                eff_no_tools = bool(merged.get("no_tools", self.config.no_tools))

                base_sh = self.config.stage_harnesses or {}
                sh = dict(base_sh)
                if "adjudicator_harness" in merged:
                    sh["verifier_judge"] = merged["adjudicator_harness"]
                else:
                    sh.pop("verifier_judge", None)
                eff_stage_harnesses = sh or None

                if eff_harness != self.config.harness_name:
                    sm = {
                        k: v
                        for k, v in (self.config.stage_models or {}).items()
                        if k in base_sh
                    }
                    se = {
                        k: v
                        for k, v in (self.config.stage_efforts or {}).items()
                        if k in base_sh
                    }
                else:
                    sm = dict(self.config.stage_models or {})
                    se = dict(self.config.stage_efforts or {})

                if "adjudicator_model" in merged:
                    sm["verifier_judge"] = merged["adjudicator_model"]
                else:
                    sm.pop("verifier_judge", None)

                if "adjudicator_effort" in merged:
                    se["verifier_judge"] = merged["adjudicator_effort"]
                else:
                    se.pop("verifier_judge", None)

                base_reply_h = (
                    base_sh.get("thread_reply")
                    or base_sh.get("verifier_judge")
                    or self.config.harness_name
                )
                new_reply_h = (
                    sh.get("thread_reply")
                    or sh.get("verifier_judge")
                    or eff_harness
                )
                if "thread_reply" not in base_sh and new_reply_h != base_reply_h:
                    sm.pop("thread_reply", None)
                    se.pop("thread_reply", None)

                eff_stage_models = sm or None
                eff_stage_efforts = se or None

        eff_verification_plan = bool(
            eff_verification_plan
            or job.action_reason == "issue_comment.test_plan"
            or getattr(job, "verification_plan_requested", False)
        )

        # Enforce operator security guardrails on effective job harnesses.
        reject_host_harness(
            eff_harness,
            eff_fallback_harness,
            eff_adj_fallback_harness,
            stage_harnesses=eff_stage_harnesses,
            harness_models=self.config.harness_models,
        )
        reject_disabled_harnesses(
            self.config.disabled_harnesses,
            eff_harness,
            eff_fallback_harness,
            eff_adj_fallback_harness,
            stage_harnesses=eff_stage_harnesses,
        )

        requires_openshell_reject = (
            self.config.sandbox_backend != "openshell"
            and not self.config.allow_unsandboxed_reviews
            and not _all_harnesses_mock(
                eff_harness,
                eff_fallback_harness,
                eff_stage_harnesses,
                eff_adj_fallback_harness,
            )
        )

        if not requires_openshell_reject and eff_fallback_harness is not None:
            try:
                get_harness(eff_fallback_harness)
            except HarnessError as exc:
                raise CoordinatorError(str(exc)) from exc
            if eff_fallback_harness != "mock" and not self.config.allow_default_model:
                eff_fb_model_resolved = eff_fallback_model or (
                    self.config.harness_models or {}
                ).get(eff_fallback_harness)
                if eff_fb_model_resolved is None:
                    raise CoordinatorError(
                        f"Explicit model selection is required for fallback_harness={eff_fallback_harness!r}; "
                        "set fallback_model in .anvil-review.toml or configure --harness-model/--allow-default-model."
                    )

        if not requires_openshell_reject and eff_adj_fallback_harness is not None:
            try:
                get_harness(eff_adj_fallback_harness)
            except HarnessError as exc:
                raise CoordinatorError(str(exc)) from exc
            if eff_adj_fallback_harness != "mock" and not self.config.allow_default_model:
                eff_adj_fb_model_resolved = eff_adj_fallback_model or (
                    self.config.harness_models or {}
                ).get(eff_adj_fallback_harness)
                if eff_adj_fb_model_resolved is None:
                    raise CoordinatorError(
                        f"Explicit model selection is required for adjudicator_fallback_harness={eff_adj_fallback_harness!r}; "
                        "set adjudicator_fallback_model in .anvil-review.toml or configure --harness-model/--allow-default-model."
                    )

        concurrency_stages = (
            TIER_SPECIALISTS["standard"]
            if eff_tier == "auto"
            else TIER_SPECIALISTS.get(eff_tier, ())
        )
        eff_stage_max_workers, resolved_preset, _ = resolve_concurrency_settings(
            max_workers=self.config.stage_max_workers,
            concurrency_preset=eff_concurrency_preset,
            stages=concurrency_stages,
            default_harness=eff_harness,
            stage_harnesses=eff_stage_harnesses,
            model=eff_model,
            harness_models=self.config.harness_models,
            stage_models=eff_stage_models,
            explicit_max_workers=(eff_concurrency_preset == "auto"),
        )

        return {
            "harness_name": eff_harness,
            "model": eff_model,
            "effort": eff_effort,
            "fallback_harness": eff_fallback_harness,
            "fallback_model": eff_fallback_model,
            "fallback_effort": eff_fallback_effort,
            "adjudicator_fallback_harness": eff_adj_fallback_harness,
            "adjudicator_fallback_model": eff_adj_fallback_model,
            "adjudicator_fallback_effort": eff_adj_fallback_effort,
            "max_cost_usd": eff_max_cost_usd,
            "stage_harnesses": eff_stage_harnesses,
            "stage_models": eff_stage_models,
            "stage_efforts": eff_stage_efforts,
            "escalation_stage_model": eff_escalation_model,
            "timeout_s": eff_timeout_s,
            "tier": eff_tier,
            "concurrency_preset": resolved_preset,
            "stage_max_workers": eff_stage_max_workers,
            "run_evidence_provenance": eff_evidence_provenance,
            "generate_verification_plan": eff_verification_plan,
            "strict_specialists": eff_strict_specialists,
            "include_language_hints": eff_include_language_hints,
            "no_tools": eff_no_tools,
            "requires_openshell_reject": requires_openshell_reject,
        }

    def _resolve_thread_reply_stage_settings(
        self,
        *,
        job_cfg: Mapping[str, Any] | None = None,
    ) -> tuple[str, str | None, str | None]:
        default_harness = (
            str(job_cfg["harness_name"]) if job_cfg is not None else self.config.harness_name
        )
        default_model = job_cfg["model"] if job_cfg is not None else self.config.model
        default_effort = job_cfg["effort"] if job_cfg is not None else self.config.effort
        stage_harnesses = (
            (job_cfg.get("stage_harnesses") or {})
            if job_cfg is not None
            else (self.config.stage_harnesses or {})
        )
        h_name = (
            stage_harnesses.get("thread_reply")
            or stage_harnesses.get("verifier_judge")
            or default_harness
        )
        stage_models = dict(
            (job_cfg.get("stage_models") or {})
            if job_cfg is not None
            else (self.config.stage_models or {})
        )
        if "thread_reply" not in stage_models and "verifier_judge" in stage_models:
            stage_models["thread_reply"] = stage_models["verifier_judge"]
        eff_model = resolve_stage_model(
            "thread_reply",
            h_name,
            default_harness=default_harness,
            model=default_model,
            harness_models=self.config.harness_models,
            stage_models=stage_models,
        )
        stage_efforts = (
            (job_cfg.get("stage_efforts") or {})
            if job_cfg is not None
            else (self.config.stage_efforts or {})
        )
        eff_effort = (
            stage_efforts.get("thread_reply")
            or stage_efforts.get("verifier_judge")
            or default_effort
        )
        return h_name, eff_model, eff_effort

    def _execute_reply_finding_job(
        self,
        run: InFlightRun,
        job: ReviewJob,
        *,
        publish_lock: threading.RLock,
    ) -> dict[str, Any]:
        case_id, _ = self.store.get_or_create_pr_case(job.repo_full_name, job.pr_number)
        details_url = self.build_details_url(case_id)
        run.case_id = case_id
        run.details_url = details_url

        if (
            self.config.sandbox_backend != "openshell"
            and not self.config.allow_unsandboxed_reviews
            and not all_stage_harnesses_mock(self.config)
        ):
            reason = (
                "external_review_requires_openshell: PR reviews in 'serve' require "
                "sandbox_backend='openshell' unless allow_unsandboxed_reviews=True."
            )
            return self._finalize_failure(
                run,
                job,
                reason,
                case_id=case_id,
                details_url=details_url,
                publish_lock=publish_lock,
                count_unsandboxed_reject=True,
                notify_publisher=False,
            )

        _validate_repo_full_name(job.repo_full_name)
        case_dir = self._resolve_case_dir(case_id)

        prepared: PreparedCheckout | None = None
        cm_exit: Callable[[], None] | None = None
        result: dict[str, Any] | None = None

        try:
            rc_meta = extract_review_comment_metadata(
                job.payload, bot_mention=self.config.bot_mention
            )
            fingerprint = rc_meta.finding_fingerprint
            if fingerprint is None:
                fingerprint = self._resolve_parent_finding_fingerprint(
                    job, in_reply_to_id=rc_meta.in_reply_to_id
                )
            if not fingerprint:
                raise CoordinatorError(
                    f"Unable to resolve anvil-review finding fingerprint for comment {rc_meta.comment_id}"
                )

            finding = _lookup_finding_in_case(case_dir, fingerprint)
            if finding is None:
                raise CoordinatorError(
                    f"Finding {fingerprint!r} not found in Case File {case_id}"
                )

            prepared, cm_exit = self._prepare_checkout(job)
            if run.cancel_event.is_set():
                return self._finalize_failure(
                    run,
                    job,
                    "Thread reply verification cancelled before execution.",
                    case_id=case_id,
                    details_url=details_url,
                    publish_lock=publish_lock,
                    notify_publisher=False,
                )

            job_cfg = self._resolve_job_execution_config(prepared, job, for_reply=True)
            if job_cfg["requires_openshell_reject"]:
                reason = (
                    "external_review_requires_openshell: PR reviews in 'serve' require "
                    "sandbox_backend='openshell' unless allow_unsandboxed_reviews=True."
                )
                return self._finalize_failure(
                    run,
                    job,
                    reason,
                    case_id=case_id,
                    details_url=details_url,
                    publish_lock=publish_lock,
                    count_unsandboxed_reject=True,
                    notify_publisher=False,
                )

            sandbox_cfg = self.config.sandbox_config or SandboxConfig(
                backend=self.config.sandbox_backend
            )
            if sandbox_cfg.backend != self.config.sandbox_backend:
                raise CoordinatorError(
                    f"sandbox_config.backend ({sandbox_cfg.backend!r}) must match "
                    f"sandbox_backend ({self.config.sandbox_backend!r})."
                )
            if self._executor_factory is not None:
                sandbox_executor = self._executor_factory(job, sandbox_cfg)
            else:
                sandbox_executor = create_executor(sandbox_cfg)
            run.register_cancel_callback(sandbox_executor.cancel)

            h_name, eff_model, eff_effort = self._resolve_thread_reply_stage_settings(
                job_cfg=job_cfg
            )
            if h_name != "mock" and not self.config.allow_default_model and eff_model is None:
                raise CoordinatorError(
                    f"Explicit model selection is required for thread_reply (harness={h_name!r}); "
                    "set adjudicator_model/model in .anvil-review.toml or configure "
                    "--harness-model/--allow-default-model."
                )
            harness_instance = self._harness_instances.get(
                "thread_reply"
            ) or self._harness_instances.get(h_name)
            runner = self._thread_reply_runner or run_thread_reply_check
            raw_result = runner(
                repo=prepared.checkout_dir,
                head_sha=prepared.head_ref,
                finding=finding,
                reply_body=rc_meta.body,
                repo_name=job.repo_full_name,
                harness_name=h_name,
                model=eff_model,
                effort=eff_effort,
                timeout_s=job_cfg["timeout_s"],
                sandbox_backend=self.config.sandbox_backend,
                sandbox_config=sandbox_cfg,
                executor=sandbox_executor,
                cancel_event=run.cancel_event,
                harness_instance=harness_instance,
                no_tools=job_cfg["no_tools"],
            )
            result = dict(raw_result)
        except Exception as exc:
            error_msg = redact_text(f"{type(exc).__name__}: {exc}")
            return self._finalize_failure(
                run,
                job,
                error_msg,
                case_id=case_id,
                details_url=details_url,
                result=result,
                publish_lock=publish_lock,
                notify_publisher=False,
            )
        finally:
            if prepared is not None and prepared.cleanup is not None:
                try:
                    prepared.cleanup()
                except Exception as cleanup_exc:  # pragma: no cover - defensive cleanup
                    _LOGGER.warning(
                        "Failed to clean up ephemeral checkout %s: %s",
                        prepared.checkout_dir,
                        redact_text(str(cleanup_exc)),
                    )
            if cm_exit is not None:
                try:
                    cm_exit()
                except Exception as cm_exc:  # pragma: no cover - defensive cleanup
                    _LOGGER.warning(
                        "Checkout context cleanup failed: %s",
                        redact_text(str(cm_exc)),
                    )

        assert result is not None
        if run.cancel_event.is_set() or not bool(result.get("ok", True)):
            error_msg = redact_text(
                str(result.get("error") or "Thread reply verification failed.")
            )
            return self._finalize_failure(
                run,
                job,
                error_msg,
                case_id=case_id,
                details_url=details_url,
                result=result,
                publish_lock=publish_lock,
                notify_publisher=False,
            )

        with publish_lock:
            recorded = self.store.complete_job(job.job_id, status="completed")
            if not recorded:
                return self._finalize_failure(
                    run,
                    job,
                    "Failed to transition running reply_finding job to completed.",
                    case_id=case_id,
                    details_url=details_url,
                    result=result,
                    publish_lock=publish_lock,
                    notify_publisher=False,
                )
            run.mark_finalized()
            with self._lock:
                self._stats.completed += 1

            reply_body = str(result.get("reply_markdown") or "").strip()
            reply_target_id = rc_meta.in_reply_to_id or rc_meta.comment_id
            publish_result: dict[str, Any] | None = None
            if reply_body and callable(
                getattr(self.publisher, "publish_review_comment_reply", None)
            ):
                ok_pub, publish_result = self._safe_publish_with_status(
                    "publish_review_comment_reply",
                    job,
                    comment_id=reply_target_id,
                    body=reply_body,
                )
                if (
                    ok_pub
                    and isinstance(publish_result, Mapping)
                    and publish_result.get("status") == "error"
                ):
                    with self._lock:
                        self._stats.publish_errors += 1

        return {
            "job_id": job.job_id,
            "repo_full_name": job.repo_full_name,
            "pr_number": job.pr_number,
            "head_sha": job.head_sha,
            "status": "completed",
            "action": "reply_finding",
            "case_id": case_id,
            "details_url": details_url,
            "comment_id": rc_meta.comment_id,
            "fingerprint": fingerprint,
            "verdict": result.get("verdict"),
            "downgraded": bool(result.get("downgraded", False)),
            "reply_result": publish_result,
            "error": None,
            "result": result,
        }

    def _execute_job(
        self,
        job: ReviewJob,
        *,
        pre_registered_run: InFlightRun | None = None,
    ) -> dict[str, Any]:
        run = pre_registered_run or self._register_in_flight(job)
        case_id: str | None = None
        details_url: str | None = None
        publish_lock = self._get_pr_publish_lock(job.repo_full_name, job.pr_number)

        try:
            if is_reply_finding_job(job):
                return self._execute_reply_finding_job(run, job, publish_lock=publish_lock)

            self._wait_prior_pr_run(job)

            if run.superseded or self.store.is_superseded(job.job_id):
                run.cancel(mark_superseded=True)
                return self._superseded_outcome(job, case_id, details_url)

            case_id, _ = self.store.get_or_create_pr_case(job.repo_full_name, job.pr_number)
            details_url = self.build_details_url(case_id)
            run.case_id = case_id
            run.details_url = details_url

            if (
                self.config.sandbox_backend != "openshell"
                and not self.config.allow_unsandboxed_reviews
                and not all_stage_harnesses_mock(self.config)
            ):
                reason = (
                    "external_review_requires_openshell: PR reviews in 'serve' require "
                    "sandbox_backend='openshell' unless allow_unsandboxed_reviews=True."
                )
                return self._finalize_failure(
                    run,
                    job,
                    reason,
                    case_id=case_id,
                    details_url=details_url,
                    publish_lock=publish_lock,
                    count_unsandboxed_reject=True,
                )

            with publish_lock:
                if run.superseded or self.store.is_superseded(job.job_id):
                    run.cancel(mark_superseded=True)
                    return self._superseded_outcome(job, case_id, details_url)
                self._safe_publish("on_in_progress", job, details_url=details_url)

            _validate_repo_full_name(job.repo_full_name)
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
                    return self._finalize_failure(
                        run,
                        job,
                        "Review run cancelled before pipeline execution.",
                        case_id=case_id,
                        details_url=details_url,
                        publish_lock=publish_lock,
                    )

                self._ensure_case_record(case_dir, job, case_id, pr_title)

                job_cfg = self._resolve_job_execution_config(prepared, job, for_reply=False)
                if job_cfg["requires_openshell_reject"]:
                    reason = (
                        "external_review_requires_openshell: PR reviews in 'serve' require "
                        "sandbox_backend='openshell' unless allow_unsandboxed_reviews=True."
                    )
                    return self._finalize_failure(
                        run,
                        job,
                        reason,
                        case_id=case_id,
                        details_url=details_url,
                        publish_lock=publish_lock,
                        count_unsandboxed_reject=True,
                    )

                sandbox_cfg = self.config.sandbox_config or SandboxConfig(
                    backend=self.config.sandbox_backend
                )
                if sandbox_cfg.backend != self.config.sandbox_backend:
                    raise CoordinatorError(
                        f"sandbox_config.backend ({sandbox_cfg.backend!r}) must match "
                        f"sandbox_backend ({self.config.sandbox_backend!r})."
                    )
                if self._executor_factory is not None:
                    sandbox_executor = self._executor_factory(job, sandbox_cfg)
                else:
                    sandbox_executor = create_executor(sandbox_cfg)
                run.register_cancel_callback(sandbox_executor.cancel)

                if run.superseded or self.store.is_superseded(job.job_id):
                    run.cancel(mark_superseded=True)
                    return self._superseded_outcome(job, case_id, details_url)

                pr_state = self._extract_pr_state(job)
                raw_result = self._review_runner(
                    repo=prepared.checkout_dir,
                    base_ref=prepared.base_ref,
                    head_ref=prepared.head_ref,
                    out_dir=case_dir,
                    harness_name=job_cfg["harness_name"],
                    stage_harnesses=job_cfg["stage_harnesses"],
                    model=job_cfg["model"],
                    effort=job_cfg["effort"],
                    fallback_harness=job_cfg["fallback_harness"],
                    fallback_model=job_cfg["fallback_model"],
                    fallback_effort=job_cfg["fallback_effort"],
                    adjudicator_fallback_harness=job_cfg["adjudicator_fallback_harness"],
                    adjudicator_fallback_model=job_cfg["adjudicator_fallback_model"],
                    adjudicator_fallback_effort=job_cfg["adjudicator_fallback_effort"],
                    max_cost_usd=job_cfg["max_cost_usd"],
                    harness_models=self.config.harness_models,
                    stage_models=job_cfg["stage_models"],
                    stage_efforts=job_cfg["stage_efforts"],
                    allow_default_model=self.config.allow_default_model,
                    escalation_stage_model=job_cfg["escalation_stage_model"],
                    generate_verification_plan=job_cfg["generate_verification_plan"],
                    title=pr_title,
                    timeout_s=job_cfg["timeout_s"],
                    max_workers=job_cfg["stage_max_workers"],
                    concurrency_preset=job_cfg["concurrency_preset"],
                    tier=job_cfg["tier"],
                    sandbox_backend=self.config.sandbox_backend,
                    sandbox_config=sandbox_cfg,
                    executor=sandbox_executor,
                    cancel_event=run.cancel_event,
                    include_language_hints=job_cfg["include_language_hints"],
                    pr_body=pr_body,
                    run_evidence_provenance=job_cfg["run_evidence_provenance"],
                    strict_specialists=job_cfg["strict_specialists"],
                    no_tools=job_cfg["no_tools"],
                    include_repo_activity=self.config.include_repo_activity,
                    repo_index=self.repo_index,
                    repo_full_name=job.repo_full_name,
                    pr_number=job.pr_number,
                    pr_state=pr_state,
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

                if self.config.case_remote is not None and not run.cancel_event.is_set():
                    assert self.config.public_base_url is not None
                    upload_case(case_dir, self.config.case_remote, self.config.public_base_url)
            except Exception as exc:
                error_msg = redact_text(f"{type(exc).__name__}: {exc}")
                return self._finalize_failure(
                    run,
                    job,
                    error_msg,
                    case_id=case_id,
                    details_url=details_url,
                    result=result,
                    publish_lock=publish_lock,
                )
            finally:
                if prepared is not None and prepared.cleanup is not None:
                    try:
                        prepared.cleanup()
                    except Exception as cleanup_exc:  # pragma: no cover - defensive cleanup
                        _LOGGER.warning(
                            "Failed to clean up ephemeral checkout %s: %s",
                            prepared.checkout_dir,
                            redact_text(str(cleanup_exc)),
                        )
                if cm_exit is not None:
                    try:
                        cm_exit()
                    except Exception as cm_exc:  # pragma: no cover - defensive cleanup
                        _LOGGER.warning(
                            "Checkout context cleanup failed: %s",
                            redact_text(str(cm_exc)),
                        )

            assert result is not None
            ok = bool(result.get("ok", True))
            round_status = str(result.get("status", "completed"))
            if run.cancel_event.is_set() or not ok or round_status == "failed":
                default_reason = (
                    "Review run cancelled."
                    if run.cancel_event.is_set()
                    else "Review pipeline failed."
                )
                error_msg = redact_text(str(result.get("status_reason") or default_reason))
                return self._finalize_failure(
                    run,
                    job,
                    error_msg,
                    case_id=case_id,
                    details_url=details_url,
                    result=result,
                    publish_lock=publish_lock,
                )

            with publish_lock:
                if run.superseded or self.store.is_superseded(job.job_id):
                    run.cancel(mark_superseded=True)
                    return self._superseded_outcome(job, case_id, details_url, result=result)

                recorded = self.store.complete_job(job.job_id, status="completed")
                if not recorded:
                    if self.store.is_superseded(job.job_id):
                        run.cancel(mark_superseded=True)
                        return self._superseded_outcome(job, case_id, details_url, result=result)
                    error_msg = "Failed to transition running job to completed."
                    run.mark_finalized()
                    with self._lock:
                        self._stats.failed += 1
                    self._safe_publish(
                        "on_failed",
                        job,
                        error_msg,
                        result=result,
                        details_url=details_url,
                    )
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

                run.mark_finalized()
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
                        run.mark_finalized()
                        run.done_event.set()
                        try:
                            self.store.complete_job(
                                job.job_id,
                                status="failed",
                                error="Failed to submit job to worker pool.",
                            )
                        except Exception:
                            pass
                        raise
                    fut.add_done_callback(lambda _: self._wakeup_event.set())
                    pending.add(fut)

                if not self._stop_event.is_set():
                    self._wakeup_event.wait(timeout=self.config.poll_interval_s)
        finally:
            if pending:
                wait(pending, timeout=None if self._stop_event.is_set() else 0.0)

    def recover_interrupted(
        self,
        *,
        max_cleanup_attempts: int = MAX_INTERRUPTED_CLEANUP_ATTEMPTS,
        should_stop: Callable[[], bool] | None = None,
    ) -> list[ReviewJob]:
        """Fail leftover ``running`` jobs and run bounded Check Run cleanup retries."""
        with self._lifecycle_lock:
            if self._loop_thread is not None and self._loop_thread.is_alive():
                raise CoordinatorError(
                    "recover_interrupted() cannot run while ReviewCoordinator is active"
                )
            try:
                newly_failed = self.store.fail_interrupted_jobs()
            except Exception as exc:
                _LOGGER.warning(
                    "Startup crash recovery failed to mark interrupted jobs: %s",
                    redact_text(str(exc)),
                )
                return []

            if newly_failed:
                with self._lock:
                    self._stats.failed += len(newly_failed)

            try:
                targets = self.store.list_pending_interrupted_cleanups()
            except Exception as exc:
                _LOGGER.warning(
                    "Startup crash recovery failed to list pending cleanups: %s",
                    redact_text(str(exc)),
                )
                targets = newly_failed

            for job in targets:
                if should_stop is not None and should_stop():
                    break
                called_ok, outcome = self._safe_publish_with_status("on_interrupted", job)
                if not called_ok:
                    cleanup_done = False
                elif outcome is None:
                    cleanup_done = True
                elif isinstance(outcome, Mapping):
                    cleanup_done = outcome.get("cleanup_complete") is True
                else:
                    cleanup_done = False

                if cleanup_done:
                    try:
                        self.store.clear_interrupted_cleanup_pending(job.job_id)
                    except Exception as exc:
                        _LOGGER.warning(
                            "Failed to clear interrupted cleanup marker: %s",
                            redact_text(str(exc)),
                        )
                else:
                    try:
                        attempts, exhausted = self.store.record_interrupted_cleanup_attempt(
                            job.job_id, max_attempts=max_cleanup_attempts
                        )
                        if exhausted:
                            _LOGGER.warning(
                                "Interrupted Check Run cleanup exhausted %d attempt(s) for job %s; clearing pending marker.",
                                attempts,
                                redact_text(job.job_id),
                            )
                    except Exception as exc:
                        _LOGGER.warning(
                            "Failed to record interrupted cleanup attempt: %s",
                            redact_text(str(exc)),
                        )
            return targets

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

        total_timeout = max(0.0, float(timeout))
        deadline = time.monotonic() + total_timeout
        timed_out = False
        if loop_thread is not None:
            remaining = max(0.0, deadline - time.monotonic())
            wait_before_cancel = remaining if cancel_in_flight else remaining * 0.75
            loop_thread.join(timeout=wait_before_cancel)
            if loop_thread.is_alive():
                with self._lock:
                    runs = list(self._in_flight.values())
                for run in runs:
                    run.cancel(mark_superseded=False)
                post_cancel_wait = max(0.0, deadline - time.monotonic())
                if post_cancel_wait == 0.0 and total_timeout > 0.0:
                    post_cancel_wait = min(0.5, total_timeout)
                loop_thread.join(timeout=post_cancel_wait)
                timed_out = loop_thread.is_alive()

        if pool is not None:
            pool.shutdown(wait=not timed_out, cancel_futures=True)

        with self._lifecycle_lock:
            self._loop_thread = None
            self._executor_pool = None
