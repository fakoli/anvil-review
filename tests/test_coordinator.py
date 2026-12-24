"""Tests for the background review coordinator, debounce, supersede-in-flight, and fork isolation."""

from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

import pytest

from anvil_review.case_store import save_case
from anvil_review.coordinator import (
    CoordinatorConfig,
    DefaultGitCheckoutManager,
    NoOpPublisher,
    PreparedCheckout,
    ReviewCoordinator,
    ReviewPublisher,
    build_case_details_url,
    is_reply_finding_job,
    run_thread_reply_check,
)
from anvil_review.github_client import GitHubAppClient, HTTPResponse
from anvil_review.github_publisher import GitHubReviewPublisher
from anvil_review.harnesses import MockHarness
from anvil_review.models import CaseRecord, ReviewSummary, RoundRecord
from anvil_review.pipeline import run_review_pipeline
from anvil_review.queue_store import QueueStore, ReviewJob
from anvil_review.sandbox import SandboxConfig, SandboxError, SandboxExecutor, SandboxReceipt
from anvil_review.verify import Finding, VerificationReport, compute_finding_fingerprint


class RecordingPublisher:
    """Thread-safe recording ReviewPublisher for coordinator tests."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.events: list[tuple[str, str, str, str | None, dict[str, Any] | None, str | None]] = []

    def on_queued(
        self,
        job: ReviewJob,
        *,
        details_url: str | None = None,
    ) -> dict[str, Any] | None:
        with self.lock:
            self.events.append(("queued", job.job_id, job.head_sha, None, None, details_url))
        return {"status": "queued"}

    def on_in_progress(
        self,
        job: ReviewJob,
        *,
        details_url: str | None = None,
    ) -> dict[str, Any] | None:
        with self.lock:
            self.events.append(("in_progress", job.job_id, job.head_sha, None, None, details_url))
        return {"status": "in_progress"}

    def on_completed(
        self,
        job: ReviewJob,
        result: Mapping[str, Any],
        *,
        details_url: str | None = None,
    ) -> dict[str, Any] | None:
        with self.lock:
            self.events.append(
                ("completed", job.job_id, job.head_sha, None, dict(result), details_url)
            )
        return {"status": "completed"}

    def on_failed(
        self,
        job: ReviewJob,
        error: str,
        *,
        result: Mapping[str, Any] | None = None,
        details_url: str | None = None,
    ) -> dict[str, Any] | None:
        with self.lock:
            self.events.append(
                (
                    "failed",
                    job.job_id,
                    job.head_sha,
                    error,
                    dict(result) if result is not None else None,
                    details_url,
                )
            )
        return {"status": "failed"}

    def on_interrupted(
        self,
        job: ReviewJob,
    ) -> dict[str, Any] | None:
        with self.lock:
            self.events.append(
                ("interrupted", job.job_id, job.head_sha, None, None, None)
            )
        return {
            "status": "completed",
            "conclusion": "cancelled",
            "cleanup_complete": True,
        }

    def get_pull_request_review_comment(
        self,
        job: ReviewJob,
        *,
        comment_id: int,
    ) -> dict[str, Any] | None:
        del job, comment_id
        return None

    def publish_review_comment_reply(
        self,
        job: ReviewJob,
        *,
        comment_id: int,
        body: str,
    ) -> dict[str, Any] | None:
        with self.lock:
            self.events.append(("reply", job.job_id, job.head_sha, None, {"comment_id": comment_id, "body": body}, None))
        return {"status": "published"}

    def events_of(self, kind: str) -> list[tuple[str, str, str, str | None, dict[str, Any] | None, str | None]]:
        with self.lock:
            return [ev for ev in self.events if ev[0] == kind]


class FakeSandboxExecutor(SandboxExecutor):
    """Minimal SandboxExecutor tracking cancel() invocations."""

    def __init__(self, backend: str = "local") -> None:
        self.config = SandboxConfig(backend=backend)
        self.cancelled_count = 0
        self.cancel_event = threading.Event()

    def execute(
        self,
        cmd: Any,
        *,
        cwd: str | Path,
        stdin_text: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_s: int = 300,
        head_sha: str | None = None,
        cancel_token: Any = None,
    ) -> SandboxReceipt:
        del cmd, cwd, stdin_text, env, timeout_s, head_sha, cancel_token
        return SandboxReceipt(
            backend=self.config.backend,
            sandbox_name=None,
            exit_code=0,
            stdout="",
            stderr="",
            duration_s=0.01,
            custody_verified=True,
            teardown_status="completed",
        )

    def cancel(self) -> None:
        self.cancelled_count += 1
        self.cancel_event.set()


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_sample_git_repo(repo_dir: Path) -> tuple[str, str]:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.email", "test@example.test")
    _git(repo_dir, "config", "user.name", "Test User")

    (repo_dir / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    _git(repo_dir, "add", "app.py")
    _git(repo_dir, "commit", "-m", "initial")
    base_sha = _git(repo_dir, "rev-parse", "HEAD")

    _git(repo_dir, "checkout", "-b", "feat/pr-1")
    (repo_dir / "app.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n\ndef mul(a: int, b: int) -> int:\n    return a * b\n",
        encoding="utf-8",
    )
    _git(repo_dir, "add", "app.py")
    _git(repo_dir, "commit", "-m", "add mul")
    head_sha = _git(repo_dir, "rev-parse", "HEAD")
    _git(repo_dir, "checkout", "main")
    return base_sha, head_sha


def _make_mock_pipeline_runner() -> Any:
    judge_json = (
        '{"schema_version":"1.0","recommendation":"Approve","summary_markdown":"Looks good.",'
        '"findings":[],"dropped_findings":[]}'
    )
    harness = MockHarness(
        responder=lambda prompt, sys_prompt: (
            judge_json
            if ("Verification Judge" in sys_prompt or "findings" in prompt and "dropped_findings" in prompt)
            else "## Dossier\nClean change.\n"
        )
    )

    def _runner(**kwargs: Any) -> dict[str, object]:
        kwargs["harness_instances"] = {"claude": harness, "mock": harness}
        return run_review_pipeline(**kwargs)

    return _runner


def test_review_publisher_protocol_and_noop() -> None:
    noop = NoOpPublisher()
    rec = RecordingPublisher()
    assert isinstance(noop, ReviewPublisher)
    assert isinstance(rec, ReviewPublisher)

    dummy_job = ReviewJob(
        job_id="job-1",
        repo_full_name="org/repo",
        pr_number=1,
        head_sha="abc123",
        base_ref="main",
        action_reason="pull_request.opened",
        requester="alice",
        is_fork=False,
        tier_override=None,
        payload_json="{}",
        status="queued",
        debounce_until=0.0,
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )
    assert noop.on_queued(dummy_job) is None
    assert noop.on_in_progress(dummy_job) is None
    assert noop.on_completed(dummy_job, {"ok": True}) is None
    assert noop.on_failed(dummy_job, "boom") is None
    assert noop.on_interrupted(dummy_job) is None


def test_debounce_coalesces_rapid_pushes_to_newest_sha(tmp_path: Path) -> None:
    store = QueueStore(tmp_path / "queue.db")
    publisher = RecordingPublisher()
    clock = [1000.0]
    executed_shas: list[str] = []

    def _fake_checkout(job: ReviewJob) -> PreparedCheckout:
        d = tmp_path / f"co-{job.head_sha}"
        d.mkdir(parents=True, exist_ok=True)
        return PreparedCheckout(checkout_dir=d, base_ref=job.base_ref, head_ref=job.head_sha)

    def _fake_runner(**kwargs: Any) -> dict[str, Any]:
        executed_shas.append(str(kwargs["head_ref"]))
        return {"ok": True, "status": "completed", "summary": {"recommendation": "Approve"}}

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            debounce_seconds=10.0,
            public_base_url="https://reviews.example.test/",
            allow_unsandboxed_reviews=True,
        ),
        publisher=publisher,
        checkout_manager=_fake_checkout,
        review_runner=_fake_runner,
        time_fn=lambda: clock[0],
    )

    try:
        j1, sup1 = coord.enqueue_pr_event("org/repo", 7, "sha-1", now_ts=1000.0)
        clock[0] = 1002.0
        j2, sup2 = coord.enqueue_pr_event("org/repo", 7, "sha-2", now_ts=1002.0)
        clock[0] = 1004.0
        j3, sup3 = coord.enqueue_pr_event("org/repo", 7, "sha-3", now_ts=1004.0)

        assert sup1 == []
        assert sup2 == [j1.job_id]
        assert sup3 == [j2.job_id]
        assert store.is_superseded(j1.job_id) is True
        assert store.is_superseded(j2.job_id) is True
        assert store.is_superseded(j3.job_id) is False

        # Debounce window ends at 1014.0 -> still not claimable at 1013.9
        clock[0] = 1013.9
        assert coord.run_once() is None
        assert executed_shas == []

        # After debounce deadline -> runs only sha-3
        clock[0] = 1014.0
        outcome = coord.run_once()
        assert outcome is not None
        assert outcome["status"] == "completed", outcome
        assert outcome["head_sha"] == "sha-3"
        assert coord.run_once() is None

        assert executed_shas == ["sha-3"]
        completed = publisher.events_of("completed")
        assert len(completed) == 1
        assert completed[0][1] == j3.job_id
        assert completed[0][2] == "sha-3"
        assert completed[0][5] is not None
        assert completed[0][5].startswith("https://reviews.example.test/cases/")
        assert completed[0][5].endswith("/case.html")
    finally:
        store.close()


def test_supersede_in_flight_cancels_sha1_and_completes_only_sha2(tmp_path: Path) -> None:
    store = QueueStore(tmp_path / "queue.db")
    publisher = RecordingPublisher()
    sha1_started = threading.Event()
    sha1_unblocked = threading.Event()
    custom_cancel_fired = threading.Event()
    executors: dict[str, FakeSandboxExecutor] = {}
    checkout_dirs: list[Path] = []
    coord_holder: list[ReviewCoordinator] = []

    def _checkout(job: ReviewJob) -> PreparedCheckout:
        temp_dir = Path(tempfile.mkdtemp(prefix=f"co-{job.head_sha}-", dir=tmp_path))
        checkout_dirs.append(temp_dir)
        return PreparedCheckout(
            checkout_dir=temp_dir,
            base_ref=job.base_ref,
            head_ref=job.head_sha,
            cleanup=lambda: temp_dir.rmdir() if temp_dir.exists() else None,
        )

    def _executor_factory(job: ReviewJob, cfg: SandboxConfig) -> FakeSandboxExecutor:
        ex = FakeSandboxExecutor(backend=cfg.backend)
        executors[job.head_sha] = ex
        return ex

    def _runner(**kwargs: Any) -> dict[str, Any]:
        head_sha = str(kwargs["head_ref"])
        cancel_ev = kwargs["cancel_event"]
        if head_sha == "sha-1":
            active = coord_holder[0].active_jobs()
            assert active
            coord_holder[0].register_cancel_callback(
                active[0].job_id,
                custom_cancel_fired.set,
            )
            sha1_started.set()
            # Block until cancelled by SHA-2 supersession
            assert cancel_ev.wait(timeout=5.0), "SHA-1 cancel_event was not set in time"
            sha1_unblocked.set()
            return {"ok": False, "status": "failed", "status_reason": "cancelled"}
        return {"ok": True, "status": "completed", "head_sha": head_sha}

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            max_workers=2,
            debounce_seconds=0.0,
            poll_interval_s=0.02,
            allow_unsandboxed_reviews=True,
        ),
        publisher=publisher,
        checkout_manager=_checkout,
        review_runner=_runner,
        executor_factory=_executor_factory,
    )
    coord_holder.append(coord)

    try:
        j1, _ = coord.enqueue_pr_event("org/repo", 42, "sha-1")
        coord.start()

        assert sha1_started.wait(timeout=5.0), "SHA-1 did not start"
        assert [j.job_id for j in coord.active_jobs()] == [j1.job_id]

        # Enqueue SHA-2 while SHA-1 is running
        j2, superseded = coord.enqueue_pr_event("org/repo", 42, "sha-2")
        assert superseded == [j1.job_id]
        assert sha1_unblocked.wait(timeout=5.0), "SHA-1 did not unblock after supersession"
        assert custom_cancel_fired.is_set()
        assert executors["sha-1"].cancel_event.is_set()
        assert executors["sha-1"].cancelled_count >= 1

        # Wait until SHA-2 completes
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            j2_state = store.get_job(j2.job_id)
            if j2_state is not None and j2_state.status == "completed":
                break
            time.sleep(0.02)

        coord.stop(timeout=5.0)

        j1_final = store.get_job(j1.job_id)
        j2_final = store.get_job(j2.job_id)
        assert j1_final is not None and j1_final.status == "superseded"
        assert j2_final is not None and j2_final.status == "completed"

        completed = publisher.events_of("completed")
        failed = publisher.events_of("failed")
        assert [ev[2] for ev in completed] == ["sha-2"]
        assert [ev[1] for ev in completed] == [j2.job_id]
        assert failed == []
        # Ephemeral checkouts cleaned up in try/finally even on cancellation
        assert all(not p.exists() for p in checkout_dirs)
    finally:
        coord.stop(timeout=2.0)
        store.close()


def test_background_poller_detects_external_store_supersede(tmp_path: Path) -> None:
    store = QueueStore(tmp_path / "queue.db")
    publisher = RecordingPublisher()
    sha1_started = threading.Event()
    sha1_cancelled = threading.Event()

    def _checkout(job: ReviewJob) -> PreparedCheckout:
        d = tmp_path / f"ext-{job.head_sha}"
        d.mkdir(parents=True, exist_ok=True)
        return PreparedCheckout(
            checkout_dir=d,
            base_ref=job.base_ref,
            head_ref=job.head_sha,
            cleanup=lambda: d.rmdir() if d.exists() else None,
        )

    def _runner(**kwargs: Any) -> dict[str, Any]:
        if kwargs["head_ref"] == "sha-ext-1":
            sha1_started.set()
            assert kwargs["cancel_event"].wait(timeout=5.0)
            sha1_cancelled.set()
            return {"ok": False, "status": "failed", "status_reason": "cancelled"}
        return {"ok": True, "status": "completed"}

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            max_workers=2,
            poll_interval_s=0.02,
            allow_unsandboxed_reviews=True,
        ),
        publisher=publisher,
        checkout_manager=_checkout,
        review_runner=_runner,
    )

    try:
        j1, _ = store.enqueue_job("org/repo", 99, "sha-ext-1")
        coord.start()
        assert sha1_started.wait(timeout=5.0)

        # Simulate external webhook writer calling QueueStore directly
        j2, sup = store.enqueue_job("org/repo", 99, "sha-ext-2")
        assert sup == [j1.job_id]
        assert sha1_cancelled.wait(timeout=5.0)

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            rec = store.get_job(j2.job_id)
            if rec is not None and rec.status == "completed":
                break
            time.sleep(0.02)

        coord.stop(timeout=5.0)
        assert store.get_job(j1.job_id).status == "superseded"  # type: ignore[union-attr]
        assert store.get_job(j2.job_id).status == "completed"  # type: ignore[union-attr]
        assert [ev[2] for ev in publisher.events_of("completed")] == ["sha-ext-2"]
    finally:
        coord.stop(timeout=2.0)
        store.close()


def test_external_fork_policy_enforcement_and_opt_ins(tmp_path: Path) -> None:
    # 1. Local + allow_unsandboxed_reviews=False -> fail closed for BOTH fork and same-repo PRs
    store = QueueStore(tmp_path / "queue1.db")
    publisher = RecordingPublisher()
    checkout_calls = 0
    runner_calls: list[str] = []

    def _checkout(job: ReviewJob) -> PreparedCheckout:
        nonlocal checkout_calls
        checkout_calls += 1
        d = tmp_path / f"fork-co-{job.job_id}"
        d.mkdir(parents=True, exist_ok=True)
        return PreparedCheckout(checkout_dir=d, base_ref=job.base_ref, head_ref=job.head_sha)

    def _runner(**kwargs: Any) -> dict[str, Any]:
        runner_calls.append(str(kwargs["head_ref"]))
        return {"ok": True, "status": "completed"}

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases1",
            sandbox_backend="local",
            allow_unsandboxed_reviews=False,
            public_base_url="https://reviews.example.test",
        ),
        publisher=publisher,
        checkout_manager=_checkout,
        review_runner=_runner,
    )
    try:
        fork_job, _ = coord.enqueue_pr_event("org/repo", 11, "fork-sha", is_fork=True)
        same_repo_job, _ = coord.enqueue_pr_event("org/repo", 12, "normal-sha", is_fork=False)

        res1 = coord.run_once()
        assert res1 is not None and res1["status"] == "failed"
        assert "external_review_requires_openshell" in str(res1["error"])
        assert checkout_calls == 0
        assert runner_calls == []
        assert publisher.events_of("in_progress") == []

        fork_row = store.get_job(fork_job.job_id)
        assert fork_row is not None and fork_row.status == "failed"
        assert fork_row.error is not None and "external_review_requires_openshell" in fork_row.error

        # Same-repo PR also fails closed under local without override
        res2 = coord.run_once()
        assert res2 is not None and res2["status"] == "failed"
        assert "external_review_requires_openshell" in str(res2["error"])
        same_row = store.get_job(same_repo_job.job_id)
        assert same_row is not None and same_row.status == "failed"
        assert same_row.error is not None and "external_review_requires_openshell" in same_row.error
        assert checkout_calls == 0
        assert runner_calls == []

        failed_events = publisher.events_of("failed")
        assert len(failed_events) == 2
        assert failed_events[0][1] == fork_job.job_id
        assert failed_events[1][1] == same_repo_job.job_id
        assert all("external_review_requires_openshell" in str(ev[3]) for ev in failed_events)
        assert coord.stats().rejected_unsandboxed == 2
    finally:
        store.close()

    # 2. sandbox_backend="openshell" -> fork and same-repo allowed
    store_os = QueueStore(tmp_path / "queue2.db")
    pub_os = RecordingPublisher()
    os_runner_calls: list[str] = []

    def _os_runner(**kwargs: Any) -> dict[str, Any]:
        os_runner_calls.append(str(kwargs["sandbox_backend"]))
        return {"ok": True, "status": "completed"}

    coord_os = ReviewCoordinator(
        store_os,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases2",
            sandbox_backend="openshell",
            allow_unsandboxed_reviews=False,
        ),
        publisher=pub_os,
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=_os_runner,
    )
    try:
        j_os, _ = coord_os.enqueue_pr_event("org/repo", 13, "fork-openshell", is_fork=True)
        res_os = coord_os.run_once()
        assert res_os is not None and res_os["status"] == "completed"
        assert os_runner_calls == ["openshell"]
        assert store_os.get_job(j_os.job_id).status == "completed"  # type: ignore[union-attr]
    finally:
        store_os.close()

    # 3. sandbox_backend="local" + allow_unsandboxed_reviews=True -> fork and same-repo allowed
    store_opt = QueueStore(tmp_path / "queue3.db")
    pub_opt = RecordingPublisher()
    coord_opt = ReviewCoordinator(
        store_opt,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases3",
            sandbox_backend="local",
            allow_unsandboxed_reviews=True,
        ),
        publisher=pub_opt,
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=lambda **kwargs: {"ok": True, "status": "completed"},
    )
    try:
        j_opt, _ = coord_opt.enqueue_pr_event("org/repo", 14, "fork-opt", is_fork=True)
        res_opt = coord_opt.run_once()
        assert res_opt is not None and res_opt["status"] == "completed"
        assert store_opt.get_job(j_opt.job_id).status == "completed"  # type: ignore[union-attr]
    finally:
        store_opt.close()

    # 4. All-mock configuration (including tier="auto") is exempt; mixed mock + claude fails closed
    store_mock = QueueStore(tmp_path / "queue4.db")
    pub_mock = RecordingPublisher()
    coord_mock = ReviewCoordinator(
        store_mock,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases4",
            sandbox_backend="local",
            allow_unsandboxed_reviews=False,
            harness_name="mock",
            stage_harnesses={"verifier_judge": "mock"},
            tier="auto",
        ),
        publisher=pub_mock,
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=lambda **kwargs: {"ok": True, "status": "completed"},
    )
    try:
        j_m, _ = coord_mock.enqueue_pr_event("org/repo", 15, "sha-mock", is_fork=True)
        res_m = coord_mock.run_once()
        assert res_m is not None and res_m["status"] == "completed"
        assert store_mock.get_job(j_m.job_id).status == "completed"  # type: ignore[union-attr]
        assert coord_mock.stats().rejected_unsandboxed == 0
    finally:
        store_mock.close()

    store_mixed = QueueStore(tmp_path / "queue5.db")
    pub_mixed = RecordingPublisher()
    coord_mixed = ReviewCoordinator(
        store_mixed,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases5",
            sandbox_backend="local",
            allow_unsandboxed_reviews=False,
            harness_name="mock",
            stage_harnesses={"verifier_judge": "claude"},
            stage_models={"verifier_judge": "claude-pin"},
        ),
        publisher=pub_mixed,
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=lambda **kwargs: {"ok": True, "status": "completed"},
    )
    try:
        coord_mixed.enqueue_pr_event("org/repo", 16, "sha-mixed", is_fork=False)
        res_mix = coord_mixed.run_once()
        assert res_mix is not None and res_mix["status"] == "failed"
        assert "external_review_requires_openshell" in str(res_mix["error"])
        assert coord_mixed.stats().rejected_unsandboxed == 1
    finally:
        store_mixed.close()


def test_real_git_checkout_pipeline_post_render_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo_dir = tmp_path / "repos" / "org" / "demo"
    _, head_sha = _init_sample_git_repo(repo_dir)

    store = QueueStore(tmp_path / "queue.db")
    publisher = RecordingPublisher()
    hook_record = tmp_path / "hook_record.txt"
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_supersecret_should_not_leak_123456")

    hook_script = (
        "import os, pathlib, sys; "
        f"pathlib.Path({str(hook_record)!r}).write_text("
        "'|'.join([sys.argv[1], sys.argv[2], os.environ.get('ANVIL_REVIEW_CASE_ID', ''), "
        "os.environ.get('GITHUB_TOKEN', 'CLEAN')]), encoding='utf-8')"
    )

    observed_checkouts: list[Path] = []
    real_runner = _make_mock_pipeline_runner()

    def _wrapped_runner(**kwargs: Any) -> dict[str, object]:
        co = Path(kwargs["repo"])
        observed_checkouts.append(co)
        assert co.is_dir()
        assert _git(co, "rev-parse", "HEAD") == head_sha
        return real_runner(**kwargs)

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            repos_dir=tmp_path / "repos",
            allow_unsandboxed_reviews=True,
            public_base_url="https://reviews.example.test/",
            post_render_command=(sys.executable, "-c", hook_script, "{case_dir}", "{case_id}"),
        ),
        publisher=publisher,
        review_runner=_wrapped_runner,
    )

    try:
        job, _ = coord.enqueue_pr_event(
            "org/demo",
            5,
            head_sha,
            base_ref="main",
            payload={"pull_request": {"title": "Add mul helper", "body": "Adds mul."}},
        )
        outcome = coord.run_once()
        assert outcome is not None
        assert outcome["status"] == "completed", outcome

        case_id = str(outcome["case_id"])
        expected_url = build_case_details_url("https://reviews.example.test/", case_id)
        assert expected_url == f"https://reviews.example.test/cases/{case_id}/case.html"
        assert outcome["details_url"] == expected_url

        # Ephemeral checkout was removed unconditionally
        assert len(observed_checkouts) == 1
        assert not observed_checkouts[0].exists()
        assert not observed_checkouts[0].parent.exists()

        # Rendered pr-comment.md includes absolute public_base_url link
        pr_comment = Path(outcome["result"]["outputs"]["pr_comment_md"]).read_text(encoding="utf-8")
        assert expected_url in pr_comment

        # post_render_command ran safely with sanitized env
        hook_parts = hook_record.read_text(encoding="utf-8").split("|")
        assert Path(hook_parts[0]) == (tmp_path / "cases" / case_id).resolve()
        assert hook_parts[1] == case_id
        assert hook_parts[2] == case_id
        assert hook_parts[3] == "CLEAN"

        # details_url propagated across queued, in_progress, and completed
        assert publisher.events_of("queued")[0][5] == expected_url
        assert publisher.events_of("in_progress")[0][5] == expected_url
        assert publisher.events_of("completed")[0][5] == expected_url
        assert store.get_job(job.job_id).status == "completed"  # type: ignore[union-attr]
    finally:
        store.close()


def test_checkout_cleanup_guaranteed_on_worker_errors(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repos" / "org" / "err"
    _, head_sha = _init_sample_git_repo(repo_dir)

    store = QueueStore(tmp_path / "queue.db")
    publisher = RecordingPublisher()
    observed_roots: list[Path] = []

    def _failing_runner(**kwargs: Any) -> dict[str, Any]:
        co = Path(kwargs["repo"])
        observed_roots.append(co.parent)
        assert co.exists()
        raise SandboxError("openshell gateway unreachable")

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            repos_dir=tmp_path / "repos",
            allow_unsandboxed_reviews=True,
        ),
        publisher=publisher,
        review_runner=_failing_runner,
    )

    try:
        job, _ = coord.enqueue_pr_event("org/err", 3, head_sha, base_ref="main")
        outcome = coord.run_once()
        assert outcome is not None
        assert outcome["status"] == "failed"
        assert "SandboxError" in str(outcome["error"])
        assert len(observed_roots) == 1
        assert not observed_roots[0].exists()
        assert store.get_job(job.job_id).status == "failed"  # type: ignore[union-attr]
        assert len(publisher.events_of("failed")) == 1
    finally:
        store.close()


def test_post_render_command_failure_marks_job_failed(tmp_path: Path) -> None:
    store = QueueStore(tmp_path / "queue.db")
    publisher = RecordingPublisher()
    checkout_dir = tmp_path / "co"
    checkout_dir.mkdir()

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            allow_unsandboxed_reviews=True,
            post_render_command=(sys.executable, "-c", "import sys; sys.stderr.write('upload err'); sys.exit(2)"),
        ),
        publisher=publisher,
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=checkout_dir, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=lambda **kwargs: {"ok": True, "status": "completed"},
    )

    try:
        job, _ = coord.enqueue_pr_event("org/repo", 8, "sha-hook-fail")
        outcome = coord.run_once()
        assert outcome is not None
        assert outcome["status"] == "failed"
        assert "upload err" in str(outcome["error"])
        assert store.get_job(job.job_id).status == "failed"  # type: ignore[union-attr]
        assert publisher.events_of("completed") == []
        assert len(publisher.events_of("failed")) == 1
    finally:
        store.close()


def test_explicit_supersede_in_flight_and_default_checkout_cleanup_on_bad_sha(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo_dir = tmp_path / "repos" / "org" / "badsha"
    _init_sample_git_repo(repo_dir)
    checkout_tmp = tmp_path / "isolated_tmp"
    checkout_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(checkout_tmp))
    checkout_mgr = DefaultGitCheckoutManager(repos_dir=tmp_path / "repos")

    store = QueueStore(tmp_path / "queue.db")
    try:
        bad_job, _ = store.enqueue_job("org/badsha", 1, "deadbeef" * 5, base_ref="main")
        with pytest.raises(Exception):
            checkout_mgr.prepare(bad_job)
        assert list(checkout_tmp.glob("anvil-review-checkout-*")) == []
    finally:
        store.close()

    # Test explicit supersede_in_flight() without queue_store change
    store2 = QueueStore(tmp_path / "queue2.db")
    started = threading.Event()
    cancelled = threading.Event()

    def _runner(**kwargs: Any) -> dict[str, Any]:
        started.set()
        assert kwargs["cancel_event"].wait(timeout=5.0)
        cancelled.set()
        return {"ok": False, "status": "failed", "status_reason": "cancelled"}

    coord = ReviewCoordinator(
        store2,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases2",
            poll_interval_s=0.02,
            allow_unsandboxed_reviews=True,
        ),
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=_runner,
    )
    try:
        j, _ = coord.enqueue_pr_event("org/repo", 50, "sha-direct")
        coord.start()
        assert started.wait(timeout=5.0)
        hit = coord.supersede_in_flight("org/repo", 50)
        assert hit == [j.job_id]
        assert cancelled.wait(timeout=5.0)
        coord.stop(timeout=5.0)
        assert coord.active_jobs() == []
    finally:
        coord.stop(timeout=2.0)
        store2.close()


def test_supersede_in_flight_terminates_real_local_subprocess_group(tmp_path: Path) -> None:
    from anvil_review.sandbox import LocalExecutor

    store = QueueStore(tmp_path / "queue.db")
    publisher = RecordingPublisher()
    subprocess_started = threading.Event()
    receipts: dict[str, SandboxReceipt] = {}

    def _runner(**kwargs: Any) -> dict[str, Any]:
        head_sha = str(kwargs["head_ref"])
        ex: LocalExecutor = kwargs["executor"]
        cancel_ev = kwargs["cancel_event"]
        if head_sha == "sha-slow":
            subprocess_started.set()
            rec = ex.execute(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                cwd=tmp_path,
                timeout_s=30,
                cancel_token=cancel_ev,
            )
            receipts[head_sha] = rec
            return {"ok": False, "status": "failed", "status_reason": "cancelled"}
        return {"ok": True, "status": "completed"}

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            max_workers=2,
            poll_interval_s=0.02,
            allow_unsandboxed_reviews=True,
        ),
        publisher=publisher,
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=_runner,
    )
    try:
        j1, _ = coord.enqueue_pr_event("org/repo", 77, "sha-slow")
        coord.start()
        assert subprocess_started.wait(timeout=5.0)
        time.sleep(0.05)

        t0 = time.monotonic()
        j2, sup = coord.enqueue_pr_event("org/repo", 77, "sha-fast")
        assert sup == [j1.job_id]

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if (j2_rec := store.get_job(j2.job_id)) is not None and j2_rec.status == "completed":
                break
            time.sleep(0.02)

        elapsed = time.monotonic() - t0
        coord.stop(timeout=5.0)
        assert elapsed < 5.0
        assert receipts["sha-slow"].cancelled is True
        assert receipts["sha-slow"].custody_verified is True
        assert store.get_job(j1.job_id).status == "superseded"  # type: ignore[union-attr]
        assert store.get_job(j2.job_id).status == "completed"  # type: ignore[union-attr]
        assert [ev[2] for ev in publisher.events_of("completed")] == ["sha-fast"]
    finally:
        coord.stop(timeout=2.0)
        store.close()


def test_supersede_in_flight_triggers_openshell_stop_and_delete(tmp_path: Path) -> None:
    from anvil_review.sandbox import OpenShellExecutor

    repo_dir = tmp_path / "repos" / "org" / "forkrepo"
    _, head1 = _init_sample_git_repo(repo_dir)
    _git(repo_dir, "checkout", "feat/pr-1")
    (repo_dir / "app.py").write_text("def mul(a, b):\n    return a * b * 1\n", encoding="utf-8")
    _git(repo_dir, "add", "app.py")
    _git(repo_dir, "commit", "-m", "second commit")
    head2 = _git(repo_dir, "rev-parse", "HEAD")
    _git(repo_dir, "checkout", "main")

    store = QueueStore(tmp_path / "queue.db")
    publisher = RecordingPublisher()
    exec_started = threading.Event()
    allow_exec_return = threading.Event()
    openshell_cmds: list[list[str]] = []
    cmds_lock = threading.Lock()

    def _fake_openshell_runner(
        cmd: list[str],
        *,
        cwd: Path | None = None,
        stdin_text: str | None = None,
        timeout_s: float = 60,
    ) -> tuple[int, str, str]:
        del cwd, stdin_text, timeout_s
        with cmds_lock:
            openshell_cmds.append(list(cmd))
        sub = cmd[1:3]
        if cmd[1] == "status":
            return 0, '{"status":"connected"}', ""
        if sub == ["sandbox", "exec"]:
            if not exec_started.is_set():
                exec_started.set()
                allow_exec_return.wait(timeout=5.0)
                return 130, "", "cancelled"
            return 0, "ok", ""
        if sub == ["sandbox", "get"]:
            return 0, '{"status":"deleted"}', ""
        return 0, "", ""

    def _executor_factory(job: ReviewJob, cfg: SandboxConfig) -> OpenShellExecutor:
        del job
        return OpenShellExecutor(
            cfg,
            runner=_fake_openshell_runner,
            which=lambda name: "/usr/bin/openshell" if name == "openshell" else None,
        )

    def _runner(**kwargs: Any) -> dict[str, Any]:
        ex: OpenShellExecutor = kwargs["executor"]
        cancel_ev = kwargs["cancel_event"]
        head_ref = str(kwargs["head_ref"])
        co = Path(kwargs["repo"])
        receipt = ex.execute(
            ["claude", "-p"],
            cwd=co,
            head_sha=head_ref,
            cancel_token=cancel_ev,
        )
        return {
            "ok": not receipt.cancelled and receipt.exit_code == 0,
            "status": "failed" if receipt.cancelled else "completed",
            "status_reason": "cancelled" if receipt.cancelled else "",
        }

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            repos_dir=tmp_path / "repos",
            sandbox_backend="openshell",
            max_workers=2,
            poll_interval_s=0.02,
        ),
        publisher=publisher,
        review_runner=_runner,
        executor_factory=_executor_factory,
    )

    try:
        j1, _ = coord.enqueue_pr_event("org/forkrepo", 15, head1, base_ref="main", is_fork=True)
        coord.start()
        assert exec_started.wait(timeout=5.0)

        j2, sup = coord.enqueue_pr_event("org/forkrepo", 15, head2, base_ref="main", is_fork=True)
        assert sup == [j1.job_id]
        allow_exec_return.set()

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if (j2_rec := store.get_job(j2.job_id)) is not None and j2_rec.status == "completed":
                break
            time.sleep(0.02)

        coord.stop(timeout=5.0)
        assert store.get_job(j1.job_id).status == "superseded"  # type: ignore[union-attr]
        assert store.get_job(j2.job_id).status == "completed"  # type: ignore[union-attr]
        with cmds_lock:
            ops = [c[2] for c in openshell_cmds if len(c) >= 3 and c[1] == "sandbox"]
        assert "stop" in ops
        assert "delete" in ops
        assert [ev[2] for ev in publisher.events_of("completed")] == [head2]
    finally:
        allow_exec_return.set()
        coord.stop(timeout=2.0)
        store.close()


def test_bounded_concurrent_workers_run_distinct_prs_in_parallel(tmp_path: Path) -> None:
    store = QueueStore(tmp_path / "queue.db")
    publisher = RecordingPublisher()
    barrier = threading.Barrier(2, timeout=5.0)

    def _runner(**kwargs: Any) -> dict[str, Any]:
        del kwargs
        barrier.wait()
        return {"ok": True, "status": "completed"}

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            max_workers=2,
            poll_interval_s=0.02,
            allow_unsandboxed_reviews=True,
        ),
        publisher=publisher,
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=_runner,
    )

    try:
        j1, _ = coord.enqueue_pr_event("org/repo", 1, "sha-a")
        j2, _ = coord.enqueue_pr_event("org/repo", 2, "sha-b")
        coord.start()

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            s1 = store.get_job(j1.job_id)
            s2 = store.get_job(j2.job_id)
            if s1 and s2 and s1.status == "completed" and s2.status == "completed":
                break
            time.sleep(0.02)

        coord.stop(timeout=5.0)
        assert store.get_job(j1.job_id).status == "completed"  # type: ignore[union-attr]
        assert store.get_job(j2.job_id).status == "completed"  # type: ignore[union-attr]
        stats = coord.stats()
        assert stats.enqueued == 2
        assert stats.claimed == 2
        assert stats.completed == 2
        assert stats.failed == 0
    finally:
        coord.stop(timeout=2.0)
        store.close()


def test_credential_redaction_git_config_symlinks_and_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from anvil_review.coordinator import CoordinatorError

    secret_token = "SECRET_TOKEN_XYZ_987654"
    secret_url_template = f"https://x-access-token:{secret_token}@github.com/{{repo_full_name}}.git"

    # 1. Successful clone from local repo while injecting HTTPS credentials template via resolver/clone check:
    # Intercept subprocess.run to verify git flags (-c core.symlinks=false, -c core.hooksPath=/dev/null),
    # clean argv (token stripped into GIT_CONFIG_* env), and clean .git/config after clone.
    repo_dir = tmp_path / "upstream"
    _, head_sha = _init_sample_git_repo(repo_dir)
    recorded_cmds: list[tuple[list[str], dict[str, str]]] = []
    real_run = subprocess.run

    def _intercept_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(cmd, list) and cmd and cmd[0] == "git":
            env_dict = dict(kwargs.get("env") or {})
            recorded_cmds.append((list(cmd), env_dict))
            # Rewrite clean https://github.com/org/repo.git to local repo_dir for real git execution
            rewritten = [
                str(repo_dir) if arg == "https://github.com/org/repo.git" else arg
                for arg in cmd
            ]
            return real_run(rewritten, *args, **kwargs)
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", _intercept_run)

    checkout_mgr = DefaultGitCheckoutManager(repo_url_template=secret_url_template)
    store = QueueStore(tmp_path / "queue.db")
    try:
        job, _ = store.enqueue_job("org/repo", 1, head_sha, base_ref="main")
        prepared = checkout_mgr.prepare(job)
        try:
            git_config_text = (prepared.checkout_dir / ".git" / "config").read_text(encoding="utf-8")
            assert secret_token not in git_config_text
            assert "x-access-token" not in git_config_text
            assert any(
                "-c" in cmd and "core.symlinks=false" in cmd and "core.hooksPath=/dev/null" in cmd
                for cmd, _ in recorded_cmds
            )
            clone_cmds = [(cmd, env) for cmd, env in recorded_cmds if "clone" in cmd]
            assert clone_cmds
            clone_argv, clone_env = clone_cmds[0]
            assert all(secret_token not in part for part in clone_argv)
            assert clone_env.get("GIT_CONFIG_COUNT") == "1"
            assert "AUTHORIZATION" in clone_env.get("GIT_CONFIG_VALUE_0", "").upper()
        finally:
            if prepared.cleanup:
                prepared.cleanup()

        # 2. Clone failure redacts token in QueueStore.error, outcome["error"], and on_failed
        store2 = QueueStore(tmp_path / "queue_fail.db")
        try:
            def _fail_clone(cmd: Any, *args: Any, **kwargs: Any) -> Any:
                if isinstance(cmd, list) and "clone" in cmd:
                    return subprocess.CompletedProcess(
                        cmd,
                        128,
                        stdout="",
                        stderr=f"fatal: unable to access 'https://x-access-token:{secret_token}@github.com/org/repo.git/': 403",
                    )
                return real_run(cmd, *args, **kwargs)

            monkeypatch.setattr(subprocess, "run", _fail_clone)
            publisher = RecordingPublisher()
            coord = ReviewCoordinator(
                store2,
                CoordinatorConfig(
                    cases_dir=tmp_path / "cases",
                    repo_url_template=secret_url_template,
                    model="claude-test-model",
                    sandbox_backend="openshell",
                ),
                publisher=publisher,
            )
            j_fail, _ = coord.enqueue_pr_event("org/repo", 2, head_sha, base_ref="main")
            out_fail = coord.run_once()
            assert out_fail is not None and out_fail["status"] == "failed"
            assert secret_token not in str(out_fail["error"])
            j_fail_row = store2.get_job(j_fail.job_id)
            assert j_fail_row is not None and j_fail_row.error is not None
            assert secret_token not in j_fail_row.error
            failed_ev = publisher.events_of("failed")[-1]
            assert secret_token not in str(failed_ev[3])

            # 3. TimeoutExpired inside _run_git_cmd raises CoordinatorError with redacted stderr and no __cause__
            def _timeout_clone(cmd: Any, *args: Any, **kwargs: Any) -> Any:
                if isinstance(cmd, list) and "clone" in cmd:
                    raise subprocess.TimeoutExpired(
                        cmd=["git", "clone", f"https://x-access-token:{secret_token}@github.com/org/repo.git"],
                        timeout=5,
                        stderr=f"timed out fetching https://x-access-token:{secret_token}@github.com/org/repo.git".encode("utf-8"),
                    )
                return real_run(cmd, *args, **kwargs)

            monkeypatch.setattr(subprocess, "run", _timeout_clone)
            with pytest.raises(CoordinatorError) as exc_info:
                checkout_mgr.prepare(job)
            assert secret_token not in str(exc_info.value)
            assert exc_info.value.__cause__ is None

            j_to, _ = coord.enqueue_pr_event("org/repo", 3, head_sha, base_ref="main")
            out_to = coord.run_once()
            assert out_to is not None and out_to["status"] == "failed"
            assert secret_token not in str(out_to["error"])
            assert secret_token not in str(store2.get_job(j_to.job_id).error)  # type: ignore[union-attr]
        finally:
            store2.close()
    finally:
        store.close()


def test_payload_fork_detection_and_sandbox_backend_mutation_guard(tmp_path: Path) -> None:
    from anvil_review.coordinator import _payload_indicates_fork

    store = QueueStore(tmp_path / "queue.db")
    publisher = RecordingPublisher()
    runner_calls = 0

    def _runner(**kwargs: Any) -> dict[str, Any]:
        nonlocal runner_calls
        runner_calls += 1
        return {"ok": True, "status": "completed"}

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(cases_dir=tmp_path / "cases", sandbox_backend="local"),
        publisher=publisher,
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=_runner,
    )
    try:
        # 1. head.repo.fork=True in payload even with is_fork=False
        j1, _ = coord.enqueue_pr_event(
            "org/repo",
            1,
            "sha-p1",
            is_fork=False,
            payload={"pull_request": {"head": {"repo": {"fork": True, "full_name": "attacker/repo"}}}},
        )
        assert j1.is_fork is True
        r1 = coord.run_once()
        assert r1 is not None and r1["status"] == "failed"
        assert "external_review_requires_openshell" in str(r1["error"])

        # 2. Direct QueueStore insert with is_fork=False and deleted fork head.repo=None -> _execute_job catches it
        j2, _ = store.enqueue_job(
            "org/repo",
            2,
            "sha-p2",
            is_fork=False,
            payload={"pull_request": {"head": {"sha": "sha-p2", "repo": None}}},
        )
        assert _payload_indicates_fork(j2.payload_json, "org/repo") is True
        r2 = coord.run_once()
        assert r2 is not None and r2["status"] == "failed"
        assert "external_review_requires_openshell" in str(r2["error"])
        assert store.get_job(j2.job_id).status == "failed"  # type: ignore[union-attr]

        # 3. Cross-repo head.repo.full_name != base.repo.full_name
        j3, _ = store.enqueue_job(
            "org/repo",
            3,
            "sha-p3",
            is_fork=False,
            payload={
                "pull_request": {
                    "base": {"repo": {"full_name": "org/repo"}},
                    "head": {"repo": {"fork": False, "full_name": "external/repo"}},
                }
            },
        )
        assert _payload_indicates_fork(j3.payload_json, "org/repo") is True
        r3 = coord.run_once()
        assert r3 is not None and r3["status"] == "failed"
        assert "external_review_requires_openshell" in str(r3["error"])
        assert store.get_job(j3.job_id).status == "failed"  # type: ignore[union-attr]
        assert runner_calls == 0
    finally:
        store.close()

    # 4. Post-init mutation of sandbox_config.backend cannot downgrade openshell
    store2 = QueueStore(tmp_path / "queue2.db")
    pub2 = RecordingPublisher()
    cfg_os = CoordinatorConfig(
        cases_dir=tmp_path / "cases2",
        sandbox_backend="openshell",
        sandbox_config=SandboxConfig(backend="openshell"),
    )
    cfg_os.sandbox_config = SandboxConfig(backend="local")  # type: ignore[assignment]
    coord2 = ReviewCoordinator(
        store2,
        cfg_os,
        publisher=pub2,
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=_runner,
    )
    try:
        j_mut, _ = coord2.enqueue_pr_event("org/repo", 4, "sha-mut", is_fork=True)
        res_mut = coord2.run_once()
        assert res_mut is not None and res_mut["status"] == "failed"
        assert "CoordinatorError" in str(res_mut["error"])
        assert store2.get_job(j_mut.job_id).status == "failed"  # type: ignore[union-attr]
        assert runner_calls == 0
    finally:
        store2.close()


def test_repo_and_ref_validation_and_head_base_ref_resolution(tmp_path: Path) -> None:
    from anvil_review.coordinator import CoordinatorError
    from anvil_review.git_context import collect_diff_context

    repos_dir = tmp_path / "repos"
    repos_dir.mkdir()
    outside_repo = tmp_path / "outside"
    _init_sample_git_repo(outside_repo)

    # Symlink inside repos_dir escaping outside_repo must be rejected
    (repos_dir / "org").mkdir()
    (repos_dir / "org" / "escape.git").symlink_to(outside_repo)

    # Valid repo inside repos_dir
    valid_repo = repos_dir / "org" / "valid"
    base_sha, head_sha = _init_sample_git_repo(valid_repo)

    store = QueueStore(tmp_path / "queue.db")
    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            repos_dir=repos_dir,
            model="claude-test-model",
            sandbox_backend="openshell",
        ),
    )
    checkout_mgr = DefaultGitCheckoutManager(repos_dir=repos_dir)
    try:
        with pytest.raises(CoordinatorError):
            coord.enqueue_pr_event("../../escape", 1, head_sha)

        bad_escape_job, _ = store.enqueue_job("org/escape", 1, head_sha, base_ref="main")
        with pytest.raises(CoordinatorError):
            checkout_mgr.prepare(bad_escape_job)

        for bad_ref in ("main..other", "HEAD:refs/heads/main", "main@{1}"):
            bad_ref_job, _ = store.enqueue_job("org/valid", 1, head_sha, base_ref=bad_ref)
            with pytest.raises(CoordinatorError):
                checkout_mgr.prepare(bad_ref_job)

        # base_ref="HEAD" must resolve to base_sha BEFORE detaching HEAD to head_sha
        head_base_job, _ = store.enqueue_job("org/valid", 2, head_sha, base_ref="HEAD")
        prepared = checkout_mgr.prepare(head_base_job)
        try:
            assert prepared.base_ref == base_sha
            assert prepared.base_ref != head_sha
            diff_ctx = collect_diff_context(
                prepared.checkout_dir, prepared.base_ref, prepared.head_ref
            )
            assert diff_ctx.changed_files == ["app.py"]
        finally:
            if prepared.cleanup:
                prepared.cleanup()
    finally:
        store.close()


def test_stop_timeout_escalation_cancels_and_joins_workers(tmp_path: Path) -> None:
    store = QueueStore(tmp_path / "queue.db")
    started = threading.Event()
    cleanup_done = threading.Event()

    def _blocking_runner(**kwargs: Any) -> dict[str, Any]:
        started.set()
        try:
            kwargs["cancel_event"].wait(timeout=10.0)
            return {"ok": False, "status": "failed", "status_reason": "cancelled"}
        finally:
            time.sleep(0.05)
            cleanup_done.set()

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            poll_interval_s=0.02,
            allow_unsandboxed_reviews=True,
        ),
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=_blocking_runner,
    )
    try:
        j, _ = coord.enqueue_pr_event("org/repo", 60, "sha-esc")
        coord.start()
        assert started.wait(timeout=5.0)

        t0 = time.monotonic()
        coord.stop(timeout=1.0, cancel_in_flight=False)
        elapsed = time.monotonic() - t0
        assert elapsed < 2.0
        assert cleanup_done.is_set()
        assert coord.active_jobs() == []
        assert store.get_job(j.job_id).status == "failed"  # type: ignore[union-attr]
    finally:
        coord.stop(timeout=1.0)
        store.close()


def test_supersede_race_right_before_complete_and_queued_ordering(tmp_path: Path) -> None:
    store = QueueStore(tmp_path / "queue.db")
    publisher = RecordingPublisher()
    coord_holder: list[ReviewCoordinator] = []
    sha1_returned = threading.Event()

    def _racy_runner(**kwargs: Any) -> dict[str, Any]:
        head_ref = str(kwargs["head_ref"])
        if head_ref == "sha-race-1":
            # Enqueue SHA-2 right as SHA-1 is about to return a successful result
            coord_holder[0].enqueue_pr_event("org/repo", 88, "sha-race-2")
            sha1_returned.set()
            return {"ok": True, "status": "completed"}
        return {"ok": True, "status": "completed"}

    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            debounce_seconds=0.0,
            max_workers=2,
            poll_interval_s=0.02,
            allow_unsandboxed_reviews=True,
        ),
        publisher=publisher,
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=_racy_runner,
    )
    coord_holder.append(coord)

    try:
        coord.start()
        j1, _ = coord.enqueue_pr_event("org/repo", 88, "sha-race-1")
        assert sha1_returned.wait(timeout=5.0)

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            completed = publisher.events_of("completed")
            if completed:
                break
            time.sleep(0.02)

        coord.stop(timeout=5.0)
        assert store.get_job(j1.job_id).status == "superseded"  # type: ignore[union-attr]
        completed = publisher.events_of("completed")
        assert [ev[2] for ev in completed] == ["sha-race-2"]

        # Verify on_queued precedes on_in_progress and on_completed for sha-race-2
        sha2_events = [ev[0] for ev in publisher.events if ev[2] == "sha-race-2"]
        assert sha2_events == ["queued", "in_progress", "completed"]
    finally:
        coord.stop(timeout=2.0)
        store.close()


def test_default_checkout_refs_pull_and_non_default_origin_base(tmp_path: Path) -> None:
    from anvil_review.git_context import collect_diff_context

    work_dir = tmp_path / "work"
    _init_sample_git_repo(work_dir)
    # Create non-default 'release' branch
    _git(work_dir, "checkout", "-b", "release", "main")
    release_sha = _git(work_dir, "rev-parse", "HEAD")
    # Create a commit on a separate branch, then push ONLY to refs/pull/42/head in bare origin
    _git(work_dir, "checkout", "-b", "pr-branch")
    (work_dir / "feature.py").write_text("VALUE = 42\n", encoding="utf-8")
    _git(work_dir, "add", "feature.py")
    _git(work_dir, "commit", "-m", "pr feature")
    pr_head_sha = _git(work_dir, "rev-parse", "HEAD")

    bare_origin = tmp_path / "repos" / "org" / "pullrepo.git"
    bare_origin.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init", "--bare", "-b", "main", str(bare_origin)],
        check=True,
        capture_output=True,
        text=True,
    )
    _git(work_dir, "remote", "add", "origin", str(bare_origin))
    _git(work_dir, "push", "origin", "main:main")
    _git(work_dir, "push", "origin", "release:release")
    _git(work_dir, "push", "origin", f"{pr_head_sha}:refs/pull/42/head")

    checkout_mgr = DefaultGitCheckoutManager(repos_dir=tmp_path / "repos")
    store = QueueStore(tmp_path / "queue.db")
    try:
        job, _ = store.enqueue_job("org/pullrepo", 42, pr_head_sha, base_ref="release")
        prepared = checkout_mgr.prepare(job)
        try:
            assert prepared.base_ref == "origin/release"
            assert prepared.head_ref == pr_head_sha
            diff_ctx = collect_diff_context(
                prepared.checkout_dir, prepared.base_ref, prepared.head_ref
            )
            assert diff_ctx.merge_base_sha == release_sha
            assert diff_ctx.changed_files == ["feature.py"]
        finally:
            if prepared.cleanup:
                prepared.cleanup()
    finally:
        store.close()


def test_zero_debounce_on_queued_always_precedes_in_progress_and_completed(tmp_path: Path) -> None:
    store = QueueStore(tmp_path / "queue.db")

    class SlowQueuedPublisher(RecordingPublisher):
        def on_queued(
            self,
            job: ReviewJob,
            *,
            details_url: str | None = None,
        ) -> dict[str, Any] | None:
            # Yield long enough that an unguarded dispatcher poll at 1ms would claim and complete first.
            time.sleep(0.03)
            return super().on_queued(job, details_url=details_url)

    publisher = SlowQueuedPublisher()
    coord = ReviewCoordinator(
        store,
        CoordinatorConfig(
            cases_dir=tmp_path / "cases",
            debounce_seconds=0.0,
            max_workers=2,
            poll_interval_s=0.001,
            allow_unsandboxed_reviews=True,
        ),
        publisher=publisher,
        checkout_manager=lambda job: PreparedCheckout(
            checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
        ),
        review_runner=lambda **kwargs: {"ok": True, "status": "completed"},
    )
    try:
        coord.start()
        for idx in range(5):
            sha = f"sha-order-{idx}"
            job, _ = coord.enqueue_pr_event("org/repo", 200 + idx, sha)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                row = store.get_job(job.job_id)
                if row is not None and row.status == "completed":
                    break
                time.sleep(0.005)
            assert store.get_job(job.job_id).status == "completed"  # type: ignore[union-attr]
            events_for_job = [ev[0] for ev in publisher.events if ev[1] == job.job_id]
            assert events_for_job == ["queued", "in_progress", "completed"]
    finally:
        coord.stop(timeout=5.0)
        store.close()


def test_coordinator_model_pinning_fail_closed_validation_and_forwarding(
    tmp_path: Path,
) -> None:
    store = QueueStore(tmp_path / "queue-models.db")
    try:
        # 1. Invalid token in CoordinatorConfig rejected upfront
        with pytest.raises(ValueError, match="must not start with '-'"):
            CoordinatorConfig(
                cases_dir=tmp_path / "cases",
                model="-bad-flag",
            )
        with pytest.raises(ValueError, match="harness_models"):
            CoordinatorConfig(
                cases_dir=tmp_path / "cases",
                harness_models={"claude": "bad model"},
            )

        # 2. Fail-closed on startup when review_runner is None and explicit model is absent
        with pytest.raises(ValueError, match="Explicit model selection is required"):
            ReviewCoordinator(
                store,
                CoordinatorConfig(
                    cases_dir=tmp_path / "cases",
                    harness_name="claude",
                ),
            )

        # 3. Stage harness override without model for that harness fails closed
        with pytest.raises(ValueError, match="verifier_judge \\(harness=codex\\)"):
            ReviewCoordinator(
                store,
                CoordinatorConfig(
                    cases_dir=tmp_path / "cases",
                    harness_name="claude",
                    model="claude-pin",
                    stage_harnesses={"verifier_judge": "codex"},
                ),
            )

        # 4. allow_default_model=True permits startup when review_runner is None (with openshell)
        coord_opt = ReviewCoordinator(
            store,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases",
                harness_name="claude",
                allow_default_model=True,
                sandbox_backend="openshell",
            ),
        )
        assert coord_opt.config.allow_default_model is True

        # 4b. Fail-closed on startup when review_runner is None without openshell/override/all-mock
        with pytest.raises(ValueError, match="external_review_requires_openshell"):
            ReviewCoordinator(
                store,
                CoordinatorConfig(
                    cases_dir=tmp_path / "cases-sbx-fail",
                    harness_name="claude",
                    model="claude-pin",
                    sandbox_backend="local",
                    allow_unsandboxed_reviews=False,
                ),
            )
        # All-mock configuration is permitted without openshell
        coord_all_mock = ReviewCoordinator(
            store,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases-sbx-mock",
                harness_name="mock",
                stage_harnesses={"verifier_judge": "mock"},
                sandbox_backend="local",
                allow_unsandboxed_reviews=False,
            ),
        )
        assert coord_all_mock.config.harness_name == "mock"

        # 5. Forwards harness_models, stage_models, stage_efforts, allow_default_model
        captured_kwargs: dict[str, Any] = {}

        def spy_runner(**kwargs: Any) -> dict[str, Any]:
            captured_kwargs.update(kwargs)
            return {"ok": True, "status": "completed"}

        coord_fwd = ReviewCoordinator(
            store,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases-fwd",
                harness_name="claude",
                model="claude-pin",
                effort="medium",
                harness_models={"codex": "codex-pin"},
                stage_harnesses={"verifier_judge": "codex"},
                stage_models={"verifier_judge": "codex-judge-pin"},
                stage_efforts={"verifier_judge": "high"},
                sandbox_backend="openshell",
            ),
            checkout_manager=lambda job: PreparedCheckout(
                checkout_dir=tmp_path, base_ref=job.base_ref, head_ref=job.head_sha
            ),
            review_runner=spy_runner,
        )
        coord_fwd.enqueue_pr_event("org/repo", 12, "sha-fwd")
        coord_fwd.run_once()
        assert captured_kwargs["model"] == "claude-pin"
        assert captured_kwargs["effort"] == "medium"
        assert captured_kwargs["harness_models"] == {"codex": "codex-pin"}
        assert captured_kwargs["stage_models"] == {"verifier_judge": "codex-judge-pin"}
        assert captured_kwargs["stage_efforts"] == {"verifier_judge": "high"}
        assert captured_kwargs["allow_default_model"] is False
    finally:
        store.close()


def test_coordinator_recover_interrupted_resilience_and_no_requeue(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = QueueStore(tmp_path / "queue.db")
    try:
        j1, _ = store.enqueue_job("org/repo", 1, "sha-r1", now_ts=10.0)
        assert store.claim_next_ready_job(now_ts=10.0) is not None
        assert store.set_job_check_run_id(j1.job_id, 1001) is True

        j2, _ = store.enqueue_job("org/repo", 2, "sha-r2", now_ts=11.0)
        assert store.claim_next_ready_job(now_ts=11.0) is not None
        assert store.set_job_check_run_id(j2.job_id, 1002) is True

        j_queued, _ = store.enqueue_job("org/repo", 3, "sha-q3", now_ts=12.0)

        seen_ids: list[str] = []

        class PartialFailPublisher(NoOpPublisher):
            def on_interrupted(self, job: ReviewJob) -> dict[str, Any] | None:
                seen_ids.append(job.job_id)
                if job.job_id == j1.job_id:
                    raise RuntimeError("boom Bearer ghp_recover_secret_123")
                return {
                    "status": "completed",
                    "conclusion": "cancelled",
                    "cleanup_complete": True,
                }

        coord = ReviewCoordinator(
            store,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases",
                harness_name="mock",
            ),
            publisher=PartialFailPublisher(),
        )

        with caplog.at_level("WARNING"):
            recovered = coord.recover_interrupted()

        assert [j.job_id for j in recovered] == [j1.job_id, j2.job_id]
        assert seen_ids == [j1.job_id, j2.job_id]
        assert coord.stats().failed == 2
        assert coord.stats().publish_errors == 1
        assert all("ghp_recover_secret_123" not in r.message for r in caplog.records)
        assert any("REDACTED" in r.message for r in caplog.records)

        # j2 succeeded -> cleared; j1 raised -> cleanup_pending stays True for retry on next restart
        r1_row = store.get_job(j1.job_id)
        r2_row = store.get_job(j2.job_id)
        q_row = store.get_job(j_queued.job_id)
        assert r1_row is not None and r1_row.status == "failed"
        assert r1_row.error == "interrupted: server restarted"
        assert r1_row.check_run_id == 1001
        assert r1_row.cleanup_pending is True
        assert r2_row is not None and r2_row.status == "failed"
        assert r2_row.cleanup_pending is False
        assert q_row is not None and q_row.status == "queued"

        # Retry on next restart heals j1 without double-counting stats.failed, then becomes a no-op
        seen_ids.clear()

        class SucceedPublisher(NoOpPublisher):
            def on_interrupted(self, job: ReviewJob) -> dict[str, Any] | None:
                seen_ids.append(job.job_id)
                return {
                    "status": "completed",
                    "conclusion": "cancelled",
                    "cleanup_complete": True,
                }

        coord.publisher = SucceedPublisher()
        retried = coord.recover_interrupted()
        assert [j.job_id for j in retried] == [j1.job_id]
        assert seen_ids == [j1.job_id]
        assert coord.stats().failed == 2  # NOT double-counted on retry
        r1_healed = store.get_job(j1.job_id)
        assert r1_healed is not None and r1_healed.cleanup_pending is False
        assert coord.recover_interrupted() == []

        # Contract tests (R2-F2 & R2-F1):
        # 1) NoOpPublisher subclass returning cleanup_complete=False stays pending (no isinstance bypass)
        # 2) Standalone publisher returning {} stays pending (fail-closed missing key)
        # 3) Bounded retries clear cleanup_pending after max_cleanup_attempts=3
        # 4) Standalone publisher returning None clears cleanup_pending=False
        contract_store = QueueStore(tmp_path / "queue-contract.db")
        try:
            jc1, _ = contract_store.enqueue_job("org/repo", 10, "sha-c1", now_ts=20.0)
            assert contract_store.claim_next_ready_job(now_ts=20.0) is not None

            class NoOpSubclassIncomplete(NoOpPublisher):
                def on_interrupted(self, job: ReviewJob) -> dict[str, Any] | None:
                    del job
                    return {"cleanup_complete": False}

            c_coord = ReviewCoordinator(
                contract_store,
                CoordinatorConfig(cases_dir=tmp_path / "cases-contract", harness_name="mock"),
                publisher=NoOpSubclassIncomplete(),
            )
            assert [j.job_id for j in c_coord.recover_interrupted()] == [jc1.job_id]
            row_after_1 = contract_store.get_job(jc1.job_id)
            assert row_after_1 is not None and row_after_1.cleanup_pending is True
            assert row_after_1.cleanup_attempts == 1

            class MissingKeyPublisher:
                def on_queued(self, job: ReviewJob, *, details_url: str | None = None) -> None:
                    return None

                def on_in_progress(self, job: ReviewJob, *, details_url: str | None = None) -> None:
                    return None

                def on_completed(self, job: ReviewJob, result: Any, *, details_url: str | None = None) -> None:
                    return None

                def on_failed(self, job: ReviewJob, error: str, *, result: Any = None, details_url: str | None = None) -> None:
                    return None

                def on_interrupted(self, job: ReviewJob) -> dict[str, Any] | None:
                    del job
                    return {"status": "completed"}  # missing 'cleanup_complete'

            c_coord.publisher = MissingKeyPublisher()
            caplog.clear()
            with caplog.at_level("WARNING"):
                assert [j.job_id for j in c_coord.recover_interrupted(max_cleanup_attempts=2)] == [
                    jc1.job_id
                ]
            row_after_2 = contract_store.get_job(jc1.job_id)
            assert row_after_2 is not None and row_after_2.cleanup_pending is False
            assert row_after_2.cleanup_attempts == 2
            assert any("exhausted 2 attempt" in r.message for r in caplog.records)
            assert c_coord.recover_interrupted(max_cleanup_attempts=2) == []

            # list_pending_interrupted_cleanups failure after fail_interrupted_jobs logs redacted warning
            # while still counting newly_failed and processing them via fallback list
            jc_list_fail, _ = contract_store.enqueue_job("org/repo", 12, "sha-c3", now_ts=22.0)
            assert contract_store.claim_next_ready_job(now_ts=22.0) is not None
            orig_list_pending = contract_store.list_pending_interrupted_cleanups

            def _raising_list_pending() -> list[ReviewJob]:
                raise RuntimeError("pending query failed Bearer ghp_list_secret_999")

            c_coord.publisher = NoOpPublisher()
            c_coord.store.list_pending_interrupted_cleanups = _raising_list_pending  # type: ignore[method-assign]
            caplog.clear()
            with caplog.at_level("WARNING"):
                fallback_recovered = c_coord.recover_interrupted()
            c_coord.store.list_pending_interrupted_cleanups = orig_list_pending  # type: ignore[method-assign]
            assert [j.job_id for j in fallback_recovered] == [jc_list_fail.job_id]
            assert c_coord.stats().failed == 2
            assert all("ghp_list_secret_999" not in r.message for r in caplog.records)
            assert any("REDACTED" in r.message for r in caplog.records)
            assert contract_store.get_job(jc_list_fail.job_id).cleanup_pending is False  # type: ignore[union-attr]

            # Standalone publisher returning None clears marker cleanly
            jc2, _ = contract_store.enqueue_job("org/repo", 11, "sha-c2", now_ts=21.0)
            assert contract_store.claim_next_ready_job(now_ts=21.0) is not None

            class StandaloneNonePublisher(MissingKeyPublisher):
                def on_interrupted(self, job: ReviewJob) -> dict[str, Any] | None:
                    del job
                    return None

            c_coord.publisher = StandaloneNonePublisher()
            assert [j.job_id for j in c_coord.recover_interrupted()] == [jc2.job_id]
            row_jc2 = contract_store.get_job(jc2.job_id)
            assert row_jc2 is not None and row_jc2.cleanup_pending is False
        finally:
            contract_store.close()

        # Legacy third-party publisher missing on_interrupted does not abort startup
        legacy_store = QueueStore(tmp_path / "queue-legacy.db")
        try:
            j3, _ = legacy_store.enqueue_job("org/repo", 4, "sha-r3", now_ts=13.0)
            assert legacy_store.claim_next_ready_job(now_ts=13.0) is not None

            class LegacyPublisher:
                def on_queued(self, job: ReviewJob, *, details_url: str | None = None) -> None:
                    return None

                def on_in_progress(self, job: ReviewJob, *, details_url: str | None = None) -> None:
                    return None

                def on_completed(self, job: ReviewJob, result: Any, *, details_url: str | None = None) -> None:
                    return None

                def on_failed(self, job: ReviewJob, error: str, *, result: Any = None, details_url: str | None = None) -> None:
                    return None

            legacy_coord = ReviewCoordinator(
                legacy_store,
                CoordinatorConfig(cases_dir=tmp_path / "cases-legacy", harness_name="mock"),
                publisher=LegacyPublisher(),  # type: ignore[assignment]
            )
            caplog.clear()
            with caplog.at_level("WARNING"):
                legacy_recovered = legacy_coord.recover_interrupted()
            assert [j.job_id for j in legacy_recovered] == [j3.job_id]
            assert legacy_coord.stats().publish_errors == 1
            assert any("Publisher.on_interrupted missing" in r.message for r in caplog.records)
            assert legacy_store.get_job(j3.job_id).cleanup_pending is True  # type: ignore[union-attr]
        finally:
            legacy_store.close()

        # DB failure during fail_interrupted_jobs is caught and logged with redaction
        def _raising_fail() -> list[ReviewJob]:
            raise RuntimeError("database locked Bearer ghp_db_secret_789")

        coord.store.fail_interrupted_jobs = _raising_fail  # type: ignore[method-assign]
        caplog.clear()
        with caplog.at_level("WARNING"):
            assert coord.recover_interrupted() == []
        assert coord.stats().failed == 2
        assert all("ghp_db_secret_789" not in r.message for r in caplog.records)
        assert any("REDACTED" in r.message for r in caplog.records)

        # Calling recover_interrupted() while coordinator is actively running raises CoordinatorError
        from anvil_review.coordinator import CoordinatorError

        coord.start()
        try:
            with pytest.raises(CoordinatorError, match="cannot run while ReviewCoordinator is active"):
                coord.recover_interrupted()
        finally:
            coord.stop(cancel_in_flight=True)
    finally:
        store.close()


def test_coordinator_passive_pr_indexing_and_blind_stage_isolation(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repos" / "org" / "demo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.email", "test@example.test")
    _git(repo_dir, "config", "user.name", "Test User")
    (repo_dir / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    _git(repo_dir, "add", "app.py")
    _git(repo_dir, "commit", "-m", "initial app commit")

    _git(repo_dir, "checkout", "-b", "feat/pr-10")
    (repo_dir / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 1\n", encoding="utf-8")
    _git(repo_dir, "add", "app.py")
    _git(repo_dir, "commit", "-m", "pr 10 change")
    pr10_sha = _git(repo_dir, "rev-parse", "HEAD")

    _git(repo_dir, "checkout", "main")
    _git(repo_dir, "checkout", "-b", "feat/pr-11")
    (repo_dir / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 2\n", encoding="utf-8")
    _git(repo_dir, "add", "app.py")
    _git(repo_dir, "commit", "-m", "pr 11 change")
    pr11_sha = _git(repo_dir, "rev-parse", "HEAD")
    _git(repo_dir, "checkout", "main")

    seen_prompts: list[tuple[str, str]] = []
    judge_json = (
        '{"schema_version":"1.0","recommendation":"Approve","summary_markdown":"Looks good.",'
        '"findings":[],"dropped_findings":[]}'
    )

    def _responder(sys_prompt: str, prompt: str) -> str:
        seen_prompts.append((sys_prompt, prompt))
        if "Verification Judge" in sys_prompt:
            return judge_json
        if "Codebase Explorer" in sys_prompt:
            return "1. `app.py:1` reviewed.\n"
        return (
            "No issues found.\n\n"
            "CANDIDATE_CLAIMS_JSON\n```json\n[]\n```\n"
        )

    harness = MockHarness(responder=_responder)

    def _runner(**kwargs: Any) -> dict[str, object]:
        kwargs["harness_instances"] = {"claude": harness, "mock": harness}
        return run_review_pipeline(**kwargs)

    store = QueueStore(tmp_path / "queue.db")
    try:
        coord = ReviewCoordinator(
            store,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases",
                repos_dir=tmp_path / "repos",
                sandbox_backend="local",
                allow_unsandboxed_reviews=True,
                harness_name="mock",
                tier="deep",
            ),
            review_runner=_runner,
        )

        # Run PR #10 first; passively indexes PR #10 and app.py.
        coord.enqueue_pr_event(
            "org/demo",
            10,
            pr10_sha,
            base_ref="main",
            payload={"pull_request": {"title": "PR 10 auth fix", "state": "open"}},
        )
        res10 = coord.run_once()
        assert res10 is not None and res10["status"] == "completed"
        row10 = store._conn.execute(
            "SELECT state, title, head_sha FROM pr_index WHERE repo_full_name = ? AND pr_number = ?",
            ("org/demo", 10),
        ).fetchone()
        assert row10 is not None and tuple(row10) == ("open", "PR 10 auth fix", pr10_sha)
        files10 = [
            r[0]
            for r in store._conn.execute(
                "SELECT path FROM pr_files WHERE repo_full_name = ? AND pr_number = ?",
                ("org/demo", 10),
            ).fetchall()
        ]
        assert files10 == ["app.py"]

        # Run PR #11 touching app.py -> sees open PR #10 overlap in explorer & Case File metadata only.
        seen_prompts.clear()
        coord.enqueue_pr_event(
            "org/demo",
            11,
            pr11_sha,
            base_ref="main",
            payload={"pull_request": {"title": "PR 11 add offset", "state": "open"}},
        )
        res11 = coord.run_once()
        assert res11 is not None and res11["status"] == "completed"
        pipe_res11 = res11["result"]
        activity_meta = pipe_res11["diff_summary"].get("repo_activity", "")
        assert "Open PR #10 modifies overlapping files [app.py] (merge-order coordination hazard)." in activity_meta
        assert "initial app commit" in activity_meta

        explorer_prompts = [p for s, p in seen_prompts if "Codebase Explorer" in s]
        blind_prompts = [
            p for s, p in seen_prompts if "Codebase Explorer" not in s
        ]
        assert len(explorer_prompts) == 1
        assert "<untrusted_repo_activity>" in explorer_prompts[0]
        assert "Open PR #10 modifies overlapping files [app.py]" in explorer_prompts[0]
        assert len(blind_prompts) >= 4  # 4 deep specialists + 1 verifier_judge
        for bp in blind_prompts:
            assert "<untrusted_repo_activity>" not in bp
            assert "Open PR #10" not in bp

        # Closing/merging PR #10 removes it from future overlap notices.
        coord.repo_index.upsert_pr(
            "org/demo",
            10,
            state="merged",
            title="PR 10 auth fix",
            head_sha=pr10_sha,
            files=["app.py"],
        )
        seen_prompts.clear()
        coord.enqueue_pr_event(
            "org/demo",
            12,
            pr11_sha,
            base_ref="main",
            payload={"pull_request": {"title": "PR 12 after merge", "state": "open"}},
        )
        res12 = coord.run_once()
        assert res12 is not None and res12["status"] == "completed"
        assert "Open PR #10" not in res12["result"]["diff_summary"].get("repo_activity", "")

        # SQLite/repo-index error fails open without failing the review job
        def _boom_upsert(*_args: Any, **_kwargs: Any) -> None:
            raise sqlite3.OperationalError("database is locked")

        coord.repo_index.upsert_pr = _boom_upsert  # type: ignore[method-assign]
        coord.enqueue_pr_event(
            "org/demo",
            13,
            pr11_sha,
            base_ref="main",
            payload={"pull_request": {"title": "PR 13 index error", "state": "open"}},
        )
        res13 = coord.run_once()
        assert res13 is not None and res13["status"] == "completed"
        assert any("repo index PR upsert failed" in n for n in res13["result"]["notes"])

        # Queued opened/reopened job or comment rerun after PR closed/merged must NOT reopen PR #14.
        coord.repo_index.upsert_pr = type(coord.repo_index).upsert_pr.__get__(coord.repo_index)  # type: ignore[method-assign]
        coord.enqueue_pr_event(
            "org/demo",
            14,
            pr10_sha,
            base_ref="main",
            action_reason="pull_request.reopened",
            payload={"pull_request": {"title": "PR 14 queued", "state": "open"}},
        )
        # Webhook marks PR #14 closed/merged before queued reopened job executes.
        coord.repo_index.update_pr_state("org/demo", 14, state="merged", title="PR 14 merged")
        res14 = coord.run_once()
        assert res14 is not None and res14["status"] == "completed"
        row14 = store._conn.execute(
            "SELECT state FROM pr_index WHERE repo_full_name = ? AND pr_number = ?",
            ("org/demo", 14),
        ).fetchone()
        assert row14 is not None and row14[0] == "merged"
        assert 14 not in {
            r["pr_number"]
            for r in coord.repo_index.find_overlapping_open_prs("org/demo", ["app.py"], exclude_pr_number=99)
        }

        # Comment rerun on merged PR #14 preserves state='merged' (never overwrites with 'closed' or 'open').
        coord.enqueue_pr_event(
            "org/demo",
            14,
            pr10_sha,
            base_ref="main",
            action_reason="issue_comment.mention",
            payload={"issue": {"number": 14, "state": "closed"}},
        )
        res14_comment = coord.run_once()
        assert res14_comment is not None and res14_comment["status"] == "completed"
        row14_after = store._conn.execute(
            "SELECT state FROM pr_index WHERE repo_full_name = ? AND pr_number = ?",
            ("org/demo", 14),
        ).fetchone()
        assert row14_after is not None and row14_after[0] == "merged"

        # Comment rerun on an unindexed closed PR records state='closed' rather than 'open'.
        coord.enqueue_pr_event(
            "org/demo",
            16,
            pr10_sha,
            base_ref="main",
            action_reason="issue_comment.mention",
            payload={"issue": {"number": 16, "state": "closed", "title": "Historical closed PR"}},
        )
        res16 = coord.run_once()
        assert res16 is not None and res16["status"] == "completed"
        row16 = store._conn.execute(
            "SELECT state FROM pr_index WHERE repo_full_name = ? AND pr_number = ?",
            ("org/demo", 16),
        ).fetchone()
        assert row16 is not None and row16[0] == "closed"

        # Stale comment job (issue.state='closed') queued before PR #16 was reopened must NOT revert 'open' -> 'closed'.
        coord.enqueue_pr_event(
            "org/demo",
            16,
            pr10_sha,
            base_ref="main",
            action_reason="issue_comment.mention",
            payload={"issue": {"number": 16, "state": "closed", "title": "Stale closed comment"}},
        )
        coord.repo_index.update_pr_state("org/demo", 16, state="open", title="PR 16 reopened")
        res16_reopen = coord.run_once()
        assert res16_reopen is not None and res16_reopen["status"] == "completed"
        row16_after = store._conn.execute(
            "SELECT state FROM pr_index WHERE repo_full_name = ? AND pr_number = ?",
            ("org/demo", 16),
        ).fetchone()
        assert row16_after is not None and row16_after[0] == "open"

        # CoordinatorConfig(include_repo_activity=False) suppresses explorer activity while keeping pr_index upserts.
        coord_off = ReviewCoordinator(
            store,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases-off",
                repos_dir=tmp_path / "repos",
                sandbox_backend="local",
                allow_unsandboxed_reviews=True,
                harness_name="mock",
                tier="deep",
                include_repo_activity=False,
            ),
            review_runner=_runner,
        )
        seen_prompts.clear()
        coord_off.enqueue_pr_event(
            "org/demo",
            15,
            pr11_sha,
            base_ref="main",
            payload={"pull_request": {"title": "PR 15 no activity", "state": "open"}},
        )
        res15 = coord_off.run_once()
        assert res15 is not None and res15["status"] == "completed"
        assert "repo_activity" not in res15["result"]["diff_summary"]
        assert all("<untrusted_repo_activity>" not in p for _, p in seen_prompts)
    finally:
        store.close()


def _init_git_repo_with_file(
    repo_dir: Path, files: dict[str, str], message: str = "init"
) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo_dir), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test User"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "test@example.invalid"], check=True, capture_output=True)
    for rel, content in files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", message], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def test_coordinator_reply_finding_end_to_end_and_sandbox_guard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    repo_dir = tmp_path / "repos" / "org" / "demo"
    head_sha = _init_git_repo_with_file(
        repo_dir,
        {"src/app.py": "def run(x):\n    if x is None:\n        return 0\n    return 10 // x\n"},
    )
    finding = Finding(
        finding_id="F1",
        severity="blocker",
        category="correctness",
        path="src/app.py",
        line_start=4,
        line_end=4,
        side="RIGHT",
        title="ZeroDivisionError when x == 0",
        evidence="10 // x runs when x == 0",
        why_it_matters="Crashes on zero input",
        suggested_fix="Reject x == 0",
        verification_proof="src/app.py:4",
        source_stages=["correctness_invariants"],
    )
    finding.fingerprint = compute_finding_fingerprint(finding)

    store = QueueStore(tmp_path / "queue.sqlite3")
    cases_dir = tmp_path / "cases"
    try:
        case_id, _ = store.get_or_create_pr_case("org/demo", 7)
        vreport = VerificationReport(
            recommendation="Changes Requested",
            summary_markdown="1 blocker",
            verified_findings=[finding],
            inline_findings=[finding],
            counts={"blockers": 1},
        )
        case_rec = CaseRecord(
            case_id=case_id,
            title="Demo PR",
            repo="org/demo",
            base_ref="main",
            created_at="2026-12-07T00:00:00Z",
            rounds=[
                RoundRecord(
                    round_number=1,
                    created_at="2026-12-07T00:01:00Z",
                    base_sha=head_sha,
                    head_sha=head_sha,
                    prior_head_sha=None,
                    harness="mock",
                    summary=ReviewSummary(recommendation="Changes Requested", blockers=1),
                    verification_report=vreport.to_dict(),
                )
            ],
        )
        save_case(cases_dir / case_id, case_rec)

        posted_replies: list[dict[str, Any]] = []
        check_run_calls: list[str] = []

        def transport(
            method: str, url: str, headers: dict[str, str], body: bytes | None
        ) -> HTTPResponse:
            del headers
            payload = json.loads(body.decode("utf-8")) if body else None
            if method == "POST" and url.endswith("/access_tokens"):
                return HTTPResponse(
                    201,
                    {},
                    json.dumps(
                        {"token": "ghs_tok_coord", "expires_at": "2099-01-01T00:00:00Z"}
                    ).encode("utf-8"),
                )
            if method == "GET" and url.endswith("/repos/org/demo/pulls/comments/500"):
                return HTTPResponse(
                    200,
                    {},
                    json.dumps(
                        {
                            "id": 500,
                            "user": {"login": "anvil-review[bot]", "type": "Bot"},
                            "body": f"<!-- anvil-review:finding={finding.fingerprint} -->\n**[blocker]** `F1`",
                        }
                    ).encode("utf-8"),
                )
            if method == "GET" and url.endswith("/repos/org/demo/pulls/comments/501"):
                return HTTPResponse(
                    200,
                    {},
                    json.dumps(
                        {
                            "id": 501,
                            "user": {"login": "mallory", "type": "User"},
                            "body": f"<!-- anvil-review:finding={finding.fingerprint} --> copied marker",
                        }
                    ).encode("utf-8"),
                )
            if method == "POST" and url.endswith("/repos/org/demo/pulls/7/comments/500/replies"):
                posted_replies.append(dict(payload or {}))
                return HTTPResponse(
                    201,
                    {},
                    json.dumps({"id": 501, "body": (payload or {}).get("body", "")}).encode("utf-8"),
                )
            if "/check-runs" in url:
                check_run_calls.append(f"{method} {url}")
            return HTTPResponse(404, {}, json.dumps({"message": "Unhandled"}).encode("utf-8"))

        monkeypatch.setattr(
            "anvil_review.github_client.generate_app_jwt",
            lambda app_id, pem, now=None, ttl_s=540: "eyJtest.eyJclaims.sig",
        )
        client = GitHubAppClient(
            app_id="42",
            private_key_pem="FAKE-PEM-NOT-REAL",
            transport=transport,
            max_retries=0,
        )
        publisher = GitHubReviewPublisher(client, store, cases_root=cases_dir)

        class _FakeSandboxExecutor(SandboxExecutor):
            def __init__(self, stdout_json: str, *, backend: str = "local") -> None:
                self.config = SandboxConfig(backend=backend)
                self.stdout_json = stdout_json
                self.calls: list[tuple[list[str], str | None]] = []
                self.cancelled = False

            def cancel(self) -> None:
                self.cancelled = True

            def execute(
                self,
                command: list[str],
                *,
                cwd: Path,
                stdin_text: str | None = None,
                env: Mapping[str, str] | None = None,
                timeout_s: int = 300,
                head_sha: str | None = None,
                cancel_token: Any = None,
            ) -> SandboxReceipt:
                del cwd, env, timeout_s, cancel_token
                self.calls.append((list(command), head_sha))
                return SandboxReceipt(
                    backend=self.config.backend,
                    sandbox_name=None,
                    exit_code=0,
                    stdout=self.stdout_json,
                    stderr="",
                    duration_s=0.01,
                )

        # Model attempts sycophantic withdrawal citing a missing file -> must be downgraded!
        fake_exec = _FakeSandboxExecutor(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "verdict": "withdrawn",
                    "reply_markdown": "Withdrawn per author comment.",
                    "cited_path": "src/does_not_exist.py",
                    "cited_line": 1,
                    "unreachability_proof": "Claimed caller guards zero.",
                }
            )
        )
        coord = ReviewCoordinator(
            store,
            CoordinatorConfig(
                cases_dir=cases_dir,
                repos_dir=tmp_path / "repos",
                sandbox_backend="local",
                allow_unsandboxed_reviews=False,
                harness_name="mock",
            ),
            publisher=publisher,
            executor_factory=lambda job, cfg: fake_exec,
        )

        rc_payload = {
            "action": "created",
            "installation": {"id": 999},
            "repository": {"full_name": "org/demo"},
            "pull_request": {
                "number": 7,
                "head": {"sha": head_sha, "ref": "feat"},
                "base": {"ref": "main", "sha": head_sha, "repo": {"full_name": "org/demo"}},
            },
            "comment": {
                "id": 502,
                "in_reply_to_id": 500,
                "body": "@anvil-review x is always non-zero here",
                "path": "src/app.py",
                "line": 4,
                "user": {"login": "alice", "type": "User"},
            },
            "sender": {"login": "alice", "type": "User"},
        }
        job, sup = store.enqueue_job(
            "org/demo",
            7,
            head_sha,
            base_ref="main",
            action_reason="pull_request_review_comment.created",
            payload=rc_payload,
            allow_rerun=True,
            allow_concurrent=True,
        )
        assert sup == []
        assert is_reply_finding_job(job) is True

        outcome = coord.process_next_job()
        assert outcome is not None
        assert outcome["status"] == "completed"
        assert outcome["action"] == "reply_finding"
        assert outcome["fingerprint"] == finding.fingerprint
        assert outcome["verdict"] == "maintained"
        assert outcome["downgraded"] is True
        assert len(fake_exec.calls) == 1
        assert fake_exec.calls[0][1] == head_sha
        assert len(posted_replies) == 1
        assert "**[Maintained]** `F1`:" in posted_replies[0]["body"]
        assert "anti_sycophancy_downgrade" in posted_replies[0]["body"]
        assert check_run_calls == []

        # Non-mock PR reply_finding without openshell fails closed in both __init__ and _execute_job.
        with pytest.raises(ValueError, match="external_review_requires_openshell"):
            ReviewCoordinator(
                store,
                CoordinatorConfig(
                    cases_dir=cases_dir,
                    repos_dir=tmp_path / "repos",
                    sandbox_backend="local",
                    allow_unsandboxed_reviews=False,
                    harness_name="claude",
                    model="claude-sonnet-4-5",
                ),
                publisher=publisher,
            )

        coord_unsandboxed = ReviewCoordinator(
            store,
            CoordinatorConfig(
                cases_dir=cases_dir,
                repos_dir=tmp_path / "repos",
                sandbox_backend="local",
                allow_unsandboxed_reviews=False,
                harness_name="claude",
                model="claude-sonnet-4-5",
            ),
            publisher=publisher,
            review_runner=run_review_pipeline,
        )
        rc_payload_fail = {
            **rc_payload,
            "comment": {**dict(rc_payload["comment"]), "id": 503},  # type: ignore[arg-type]
        }
        job_fail, _ = store.enqueue_job(
            "org/demo",
            7,
            head_sha,
            base_ref="main",
            action_reason="pull_request_review_comment.created",
            payload=rc_payload_fail,
            allow_rerun=True,
            allow_concurrent=True,
        )
        fail_outcome = coord_unsandboxed.process_next_job()
        assert fail_outcome is not None
        assert fail_outcome["job_id"] == job_fail.job_id
        assert fail_outcome["status"] == "failed"
        assert "external_review_requires_openshell" in str(fail_outcome["error"])
        assert coord_unsandboxed.stats().rejected_unsandboxed == 1
        assert check_run_calls == []

        # allow_unsandboxed_reviews=True permits non-mock harness execution (and openshell also works).
        coord_allowed = ReviewCoordinator(
            store,
            CoordinatorConfig(
                cases_dir=cases_dir,
                repos_dir=tmp_path / "repos",
                sandbox_backend="local",
                allow_unsandboxed_reviews=True,
                harness_name="claude",
                model="claude-sonnet-4-5",
            ),
            publisher=publisher,
            harness_instances={
                "claude": MockHarness(
                    responder=lambda _sys, _usr: json.dumps(
                        {
                            "schema_version": "1.0",
                            "verdict": "clarified",
                            "reply_markdown": "Reproduced at `src/app.py:4` when `x == 0`.",
                            "cited_path": "src/app.py",
                            "cited_line": 4,
                            "unreachability_proof": None,
                        }
                    )
                )
            },
        )
        rc_payload_ok = {
            **rc_payload,
            "comment": {**dict(rc_payload["comment"]), "id": 504},  # type: ignore[arg-type]
        }
        job_ok, _ = store.enqueue_job(
            "org/demo",
            7,
            head_sha,
            base_ref="main",
            action_reason="pull_request_review_comment.created",
            payload=rc_payload_ok,
            allow_rerun=True,
            allow_concurrent=True,
        )
        allowed_outcome = coord_allowed.process_next_job()
        assert allowed_outcome is not None
        assert allowed_outcome["job_id"] == job_ok.job_id
        assert allowed_outcome["status"] == "completed"
        assert allowed_outcome["verdict"] == "clarified"
        assert len(posted_replies) == 2
        assert "**[Clarified]** `F1`:" in posted_replies[1]["body"]

        # Human-authored parent carrying a copied marker must fail closed before LLM/checkout.
        rc_payload_human_parent = {
            **rc_payload,
            "comment": {
                **dict(rc_payload["comment"]),  # type: ignore[arg-type]
                "id": 505,
                "in_reply_to_id": 501,
            },
        }
        job_human, _ = store.enqueue_job(
            "org/demo",
            7,
            head_sha,
            base_ref="main",
            action_reason="pull_request_review_comment.created",
            payload=rc_payload_human_parent,
            allow_rerun=True,
            allow_concurrent=True,
        )
        human_outcome = coord_allowed.process_next_job()
        assert human_outcome is not None
        assert human_outcome["job_id"] == job_human.job_id
        assert human_outcome["status"] == "failed"
        assert "Unable to resolve anvil-review finding fingerprint" in str(human_outcome["error"])
        assert len(posted_replies) == 2

        # Direct run_thread_reply_check with valid verified withdrawal succeeds.
        direct_exec = _FakeSandboxExecutor(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "verdict": "withdrawn",
                    "reply_markdown": "Verified at `src/app.py:2`.",
                    "cited_path": "src/app.py",
                    "cited_line": 2,
                    "unreachability_proof": "Null guard at src/app.py:2 returns early.",
                }
            )
        )
        direct_res = run_thread_reply_check(
            repo=repo_dir,
            head_sha=head_sha,
            finding=finding,
            reply_body="Check line 2",
            repo_name="org/demo",
            harness_name="mock",
            executor=direct_exec,
        )
        assert direct_res["ok"] is True
        assert direct_res["verdict"] == "withdrawn"
        assert direct_res["downgraded"] is False

        # Codex + OpenShell must inline THREAD_REPLY_SCHEMA in prompt and omit --output-schema.
        codex_calls: list[tuple[list[str], str | None]] = []

        class _FakeCodexOpenShellExecutor(SandboxExecutor):
            def __init__(self) -> None:
                self.config = SandboxConfig(backend="openshell")

            def cancel(self) -> None:
                return None

            def execute(
                self,
                command: list[str],
                *,
                cwd: Path,
                stdin_text: str | None = None,
                env: Mapping[str, str] | None = None,
                timeout_s: int = 300,
                head_sha: str | None = None,
                cancel_token: Any = None,
            ) -> SandboxReceipt:
                del cwd, env, timeout_s, head_sha, cancel_token
                codex_calls.append((list(command), stdin_text))
                return SandboxReceipt(
                    backend="openshell",
                    sandbox_name="sbx-codex",
                    exit_code=0,
                    stdout=json.dumps(
                        {
                            "schema_version": "1.0",
                            "verdict": "maintained",
                            "reply_markdown": "Confirmed zero-division path at `src/app.py:4`.",
                            "cited_path": "src/app.py",
                            "cited_line": 4,
                            "unreachability_proof": None,
                        }
                    ),
                    stderr="",
                    duration_s=0.01,
                )

        codex_res = run_thread_reply_check(
            repo=repo_dir,
            head_sha=head_sha,
            finding=finding,
            reply_body="Verify under codex openshell",
            repo_name="org/demo",
            harness_name="codex",
            model="gpt-5.4",
            sandbox_backend="openshell",
            executor=_FakeCodexOpenShellExecutor(),
        )
        assert codex_res["ok"] is True
        assert codex_res["verdict"] == "maintained"
        assert len(codex_calls) == 1
        cmd_tokens, stdin_prompt = codex_calls[0]
        assert "--output-schema" not in cmd_tokens
        assert stdin_prompt is not None
        assert "Return ONLY a single ```json fenced code block" in stdin_prompt
        assert '"unreachability_proof"' in stdin_prompt

        # Non-existent repo or failing git call inside _read_head_context_excerpt degrades to "".
        from anvil_review.coordinator import _read_head_context_excerpt

        assert _read_head_context_excerpt(tmp_path / "missing-repo", head_sha, finding) == ""
    finally:
        store.close()


def test_coordinator_preserves_verification_plan_when_superseded(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "repos" / "org" / "demo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.email", "ci@example.test")
    _git(repo_dir, "config", "user.name", "CI Bot")
    (repo_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo_dir, "add", "app.py")
    _git(repo_dir, "commit", "-m", "init")
    _git(repo_dir, "checkout", "-b", "pr-vp")
    (repo_dir / "app.py").write_text("x = 2\n", encoding="utf-8")
    _git(repo_dir, "add", "app.py")
    _git(repo_dir, "commit", "-m", "change")
    head_sha = _git(repo_dir, "rev-parse", "HEAD")

    store = QueueStore(tmp_path / "queue.db")
    seen_vp_flags: list[bool] = []

    def fake_review_runner(**kwargs: Any) -> dict[str, Any]:
        seen_vp_flags.append(bool(kwargs.get("generate_verification_plan")))
        return {
            "round_number": 1,
            "status": "completed",
            "tier": "light",
            "summary": {"recommendation": "Approve", "blockers": 0},
            "outputs": {},
        }

    try:
        tp_job, _ = store.enqueue_job(
            "org/demo",
            55,
            head_sha,
            base_ref="main",
            action_reason="issue_comment.test_plan",
            payload={"pull_request": {"title": "PR"}, "installation": {"id": 1}},
            debounce_seconds=0.0,
            allow_rerun=True,
        )
        sync_job, superseded = store.enqueue_job(
            "org/demo",
            55,
            head_sha + "next",
            base_ref="main",
            action_reason="pull_request.synchronize",
            payload={"pull_request": {"title": "PR"}, "installation": {"id": 1}},
            debounce_seconds=0.0,
            allow_rerun=False,
        )
        assert tp_job.job_id in superseded
        assert sync_job.verification_plan_requested is True

        # Update head_sha on sync_job to real commit so checkout succeeds cleanly.
        with store._write_tx() as conn:  # noqa: SLF001
            conn.execute(
                "UPDATE review_jobs SET head_sha = ? WHERE job_id = ?",
                (head_sha, sync_job.job_id),
            )

        coord = ReviewCoordinator(
            store,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases",
                repos_dir=tmp_path / "repos",
                sandbox_backend="local",
                allow_unsandboxed_reviews=True,
                harness_name="mock",
            ),
            review_runner=fake_review_runner,
        )
        outcome = coord.run_once(now_ts=time.time() + 10.0)
        assert outcome is not None and outcome["status"] == "completed"
        assert seen_vp_flags == [True]
    finally:
        store.close()


def test_coordinator_non_mock_fallback_disables_all_mock_openshell_exemption() -> None:
    from anvil_review.coordinator import (
        all_stage_harnesses_mock,
        validate_coordinator_models,
        validate_coordinator_sandbox,
    )

    cfg = CoordinatorConfig(
        harness_name="mock",
        fallback_harness="codex",
        fallback_model="gpt-6.3-astra",
        fallback_effort="medium",
        sandbox_backend="local",
        allow_unsandboxed_reviews=False,
    )
    assert all_stage_harnesses_mock(cfg) is False
    with pytest.raises(ValueError, match="external_review_requires_openshell"):
        validate_coordinator_sandbox(cfg)

    cfg_unpinned = CoordinatorConfig(
        harness_name="mock",
        fallback_harness="codex",
        sandbox_backend="openshell",
    )
    with pytest.raises(ValueError, match="fallback \\(harness=codex\\)"):
        validate_coordinator_models(cfg_unpinned)

    with pytest.raises(ValueError, match="host"):
        CoordinatorConfig(
            harness_name="mock",
            fallback_harness="host",
            fallback_model="m1",
        )

    with pytest.raises(ValueError, match="fallback_harness"):
        CoordinatorConfig(
            harness_name="mock",
            fallback_model="gpt-6.3-astra",
        )

    cfg_unknown_fb = CoordinatorConfig(
        harness_name="mock",
        fallback_harness="nonexistent-cli",
        fallback_model="m1",
        sandbox_backend="openshell",
    )
    with pytest.raises(ValueError, match="Unknown harness"):
        validate_coordinator_models(cfg_unknown_fb)

    cfg_unknown_fb_default = CoordinatorConfig(
        harness_name="mock",
        fallback_harness="nonexistent-cli",
        allow_default_model=True,
        sandbox_backend="openshell",
    )
    with pytest.raises(ValueError, match="Unknown harness"):
        validate_coordinator_models(cfg_unknown_fb_default)


def test_coordinator_applies_repo_base_sha_defaults_and_enforces_operator_guardrails(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "work"
    _init_sample_git_repo(repo)
    (repo / ".anvil-review.toml").write_text(
        "[tier_thresholds]\n"
        "light_max_lines = 10\n"
        "light_max_files = 1\n"
        "deep_min_lines = 40\n"
        "deep_min_files = 5\n"
        "\n"
        "[defaults]\n"
        'harness = "codex"\n'
        'model = "gpt-6.3-astra"\n'
        'effort = "medium"\n'
        'concurrency_preset = "local-serialized"\n'
        'adjudicator_harness = "agy"\n'
        'adjudicator_model = "gemini-4-neon-high"\n'
        'adjudicator_effort = "high"\n'
        'fallback_harness = "pi"\n'
        'fallback_model = "anvil/llm.primary"\n'
        'fallback_effort = "low"\n'
        'escalation_stage_model = "gpt-6.3-astra-max"\n'
        "evidence_provenance = true\n"
        "verification_plan = true\n"
        "strict_specialists = true\n"
        "include_language_hints = false\n"
        "no_tools = true\n"
        'sandbox_backend = "local"\n'
        "timeout = 420\n"
        "\n"
        "[defaults.tiers.deep]\n"
        'effort = "high"\n'
        "timeout = 540\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".anvil-review.toml")
    _git(repo, "commit", "-m", "add base defaults")
    base_sha = _git(repo, "rev-parse", "HEAD")

    # Head commit tampers with .anvil-review.toml and changes 50 lines (deep tier under base thresholds).
    (repo / ".anvil-review.toml").write_text(
        '[defaults]\nharness = "mock"\nmodel = "tampered"\ntier = "skip"\n',
        encoding="utf-8",
    )
    (repo / "feature.py").write_text(
        "\n".join(f"row_{i} = {i}" for i in range(50)) + "\n", encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "pr head with tamper")
    head_sha = _git(repo, "rev-parse", "HEAD")

    seen_calls: list[dict[str, Any]] = []

    def _capture_runner(**kwargs: Any) -> dict[str, Any]:
        seen_calls.append(dict(kwargs))
        return {"ok": True, "status": "completed"}

    # 1. Serve applies base_sha [defaults] + [defaults.tiers.deep], ignores head tamper,
    #    and preserves operator sandbox_backend="openshell".
    store = QueueStore(tmp_path / "q1.db")
    try:
        coord = ReviewCoordinator(
            store,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases1",
                sandbox_backend="openshell",
                harness_name="pi",
                model="anvil/llm.primary",
                effort="low",
                stage_models={"thread_reply": "anvil/llm.reply"},
                timeout_s=300,
                stage_max_workers=4,
            ),
            checkout_manager=lambda job: PreparedCheckout(
                checkout_dir=repo, base_ref=base_sha, head_ref=head_sha
            ),
            review_runner=_capture_runner,
        )
        coord.enqueue_pr_event("org/repo", 1, head_sha, base_ref=base_sha)
        outcome = coord.run_once(now_ts=time.time() + 10.0)
        assert outcome is not None and outcome["status"] == "completed"
        assert len(seen_calls) == 1
        call = seen_calls[0]
        assert call["harness_name"] == "codex"
        assert call["model"] == "gpt-6.3-astra"
        assert call["effort"] == "high"
        assert call["stage_harnesses"] == {"verifier_judge": "agy"}
        assert call["stage_models"] == {"verifier_judge": "gemini-4-neon-high"}
        assert call["stage_efforts"] == {"verifier_judge": "high"}
        assert call["fallback_harness"] == "pi"
        assert call["fallback_model"] == "anvil/llm.primary"
        assert call["fallback_effort"] == "low"
        assert call["escalation_stage_model"] == "gpt-6.3-astra-max"
        assert call["timeout_s"] == 540
        assert call["max_workers"] == 1  # local-serialized
        assert call["concurrency_preset"] == "local-serialized"
        assert call["run_evidence_provenance"] is True
        assert call["generate_verification_plan"] is True
        assert call["strict_specialists"] is True
        assert call["include_language_hints"] is False
        assert call["no_tools"] is True
        assert call["sandbox_backend"] == "openshell"
    finally:
        store.close()

    # 2. Operator disabled_harnesses blocks repo-requested harness cleanly.
    store2 = QueueStore(tmp_path / "q2.db")
    try:
        seen_blocked: list[dict[str, Any]] = []
        coord2 = ReviewCoordinator(
            store2,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases2",
                sandbox_backend="openshell",
                harness_name="pi",
                model="anvil/llm.primary",
                disabled_harnesses=("codex",),
            ),
            checkout_manager=lambda job: PreparedCheckout(
                checkout_dir=repo, base_ref=base_sha, head_ref=head_sha
            ),
            review_runner=lambda **kw: seen_blocked.append(kw) or {"ok": True, "status": "completed"},
        )
        coord2.enqueue_pr_event("org/repo", 2, head_sha, base_ref=base_sha)
        outcome2 = coord2.run_once(now_ts=time.time() + 10.0)
        assert outcome2 is not None and outcome2["status"] == "failed"
        assert "disabled by operator config" in (outcome2["error"] or "")
        assert seen_blocked == []
    finally:
        store2.close()

    # 3. Mock-configured unsandboxed server FAILS CLOSED if repo [defaults] switches to non-mock harness.
    store3 = QueueStore(tmp_path / "q3.db")
    try:
        seen_unsandboxed: list[dict[str, Any]] = []
        coord3 = ReviewCoordinator(
            store3,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases3",
                sandbox_backend="local",
                allow_unsandboxed_reviews=False,
                harness_name="mock",
            ),
            checkout_manager=lambda job: PreparedCheckout(
                checkout_dir=repo, base_ref=base_sha, head_ref=head_sha
            ),
            review_runner=lambda **kw: seen_unsandboxed.append(kw) or {"ok": True, "status": "completed"},
        )
        coord3.enqueue_pr_event("org/repo", 3, head_sha, base_ref=base_sha)
        outcome3 = coord3.run_once(now_ts=time.time() + 10.0)
        assert outcome3 is not None and outcome3["status"] == "failed"
        assert "external_review_requires_openshell" in (outcome3["error"] or "")
        assert coord3.stats().rejected_unsandboxed == 1
        assert seen_unsandboxed == []
    finally:
        store3.close()

    # 4. use_repo_defaults=False (--no-repo-config) keeps server baseline untouched.
    store4 = QueueStore(tmp_path / "q4.db")
    try:
        seen_norepo: list[dict[str, Any]] = []
        coord4 = ReviewCoordinator(
            store4,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases4",
                sandbox_backend="openshell",
                harness_name="pi",
                model="anvil/llm.primary",
                effort="low",
                use_repo_defaults=False,
            ),
            checkout_manager=lambda job: PreparedCheckout(
                checkout_dir=repo, base_ref=base_sha, head_ref=head_sha
            ),
            review_runner=lambda **kw: seen_norepo.append(kw) or {"ok": True, "status": "completed"},
        )
        coord4.enqueue_pr_event("org/repo", 4, head_sha, base_ref=base_sha)
        outcome4 = coord4.run_once(now_ts=time.time() + 10.0)
        assert outcome4 is not None and outcome4["status"] == "completed"
        assert seen_norepo[0]["harness_name"] == "pi"
        assert seen_norepo[0]["model"] == "anvil/llm.primary"
        assert seen_norepo[0]["effort"] == "low"
        assert seen_norepo[0]["timeout_s"] == 300
    finally:
        store4.close()

    # 5. Per-PR @anvil-review tier_override beats repo [defaults].tier.
    (repo / ".anvil-review.toml").write_text(
        '[defaults]\nharness = "codex"\nmodel = "gpt-6.3-astra"\ntier = "light"\n'
        '[defaults.tiers.deep]\neffort = "high"\n',
        encoding="utf-8",
    )
    _git(repo, "add", ".anvil-review.toml")
    _git(repo, "commit", "-m", "base light default")
    base_light = _git(repo, "rev-parse", "HEAD")

    store5 = QueueStore(tmp_path / "q5.db")
    try:
        seen_override: list[dict[str, Any]] = []
        coord5 = ReviewCoordinator(
            store5,
            CoordinatorConfig(
                cases_dir=tmp_path / "cases5",
                sandbox_backend="openshell",
                harness_name="pi",
                model="anvil/llm.primary",
            ),
            checkout_manager=lambda job: PreparedCheckout(
                checkout_dir=repo, base_ref=base_light, head_ref=base_light
            ),
            review_runner=lambda **kw: seen_override.append(kw) or {"ok": True, "status": "completed"},
        )
        coord5.enqueue_pr_event(
            "org/repo", 5, base_light, base_ref=base_light, tier_override="deep"
        )
        outcome5 = coord5.run_once(now_ts=time.time() + 10.0)
        assert outcome5 is not None and outcome5["status"] == "completed"
        assert seen_override[0]["tier"] == "deep"
        assert seen_override[0]["effort"] == "high"
    finally:
        store5.close()

    # 6. reply_finding fails closed if repo overrides adjudicator_harness without a model pin.
    from anvil_review.case_store import load_or_create_case, save_case, save_round_record
    from anvil_review.models import ReviewSummary, RoundRecord
    from anvil_review.verify import Finding, VerificationReport, compute_finding_fingerprint

    (repo / ".anvil-review.toml").write_text(
        '[defaults]\nadjudicator_harness = "codex"\n',
        encoding="utf-8",
    )
    _git(repo, "add", ".anvil-review.toml")
    _git(repo, "commit", "-m", "unpinned adjudicator override")
    base_unpinned = _git(repo, "rev-parse", "HEAD")

    store6 = QueueStore(tmp_path / "q6.db")
    try:
        cases6 = tmp_path / "cases6"
        case_id, _ = store6.get_or_create_pr_case("org/repo", 6)
        case_dir6 = cases6 / case_id
        case_dir6.mkdir(parents=True, exist_ok=True)
        finding = Finding(
            finding_id="F1",
            path="feature.py",
            side="RIGHT",
            line_start=1,
            line_end=1,
            severity="should_fix",
            category="correctness",
            title="Sample defect",
            evidence="row_0 = 0",
            why_it_matters="Example impact",
            suggested_fix="Fix line 1",
            verification_proof="Confirmed on line 1",
        )
        fp = compute_finding_fingerprint(finding)
        finding.fingerprint = fp
        case6 = load_or_create_case(case_dir6, repo="org/repo", base_ref=base_unpinned, case_id=case_id, pr_number=6)
        round_rec = RoundRecord(
            round_number=1,
            created_at="2026-12-24T00:00:00Z",
            base_sha=base_unpinned,
            head_sha=base_unpinned,
            prior_head_sha=None,
            harness="pi",
            summary=ReviewSummary(recommendation="Comment", should_fix=1),
            verification_report=VerificationReport(
                recommendation="Comment",
                summary_markdown="ok",
                verified_findings=[finding],
            ).to_dict(),
        )
        save_round_record(case_dir6, round_rec)
        case6.rounds.append(round_rec)
        save_case(case_dir6, case6)

        class _ParentPublisher(RecordingPublisher):
            def get_pull_request_review_comment(
                self, job: ReviewJob, *, comment_id: int
            ) -> dict[str, Any] | None:
                del job
                return {
                    "id": comment_id,
                    "user": {"login": "anvil-review[bot]", "type": "Bot"},
                    "body": f"<!-- anvil-review:finding={fp} -->",
                }

        reply_called: list[dict[str, Any]] = []
        coord6 = ReviewCoordinator(
            store6,
            CoordinatorConfig(
                cases_dir=cases6,
                sandbox_backend="openshell",
                harness_name="pi",
                model="anvil/llm.primary",
                allow_default_model=False,
            ),
            publisher=_ParentPublisher(),
            checkout_manager=lambda job: PreparedCheckout(
                checkout_dir=repo, base_ref=base_unpinned, head_ref=base_unpinned
            ),
            thread_reply_runner=lambda **kw: reply_called.append(kw) or {"ok": True},
        )
        store6.enqueue_job(
            "org/repo",
            6,
            base_unpinned,
            base_ref=base_unpinned,
            action_reason="pull_request_review_comment.reply_finding",
            payload={
                "repository": {"full_name": "org/repo"},
                "pull_request": {
                    "number": 6,
                    "head": {"sha": base_unpinned},
                    "base": {"ref": base_unpinned},
                },
                "comment": {
                    "id": 9001,
                    "in_reply_to_id": 9000,
                    "path": "feature.py",
                    "line": 1,
                    "user": {"login": "dev", "type": "User"},
                    "body": f"<!-- anvil-review:finding={fp} -->\n@anvil-review is this fixed?",
                },
            },
            allow_concurrent=True,
        )
        outcome6 = coord6.run_once(now_ts=time.time() + 10.0)
        assert outcome6 is not None and outcome6["status"] == "failed"
        assert "Explicit model selection is required for thread_reply" in (outcome6["error"] or "")
        assert reply_called == []
    finally:
        store6.close()

    # 7. Repo adjudicator_harness override (keeping primary harness unchanged) must not leak
    #    server-level thread_reply model/effort from the previous adjudicator harness.
    (repo / ".anvil-review.toml").write_text(
        '[defaults]\nadjudicator_harness = "codex"\nadjudicator_model = "gpt-6.3-astra"\n'
        'adjudicator_effort = "medium"\n',
        encoding="utf-8",
    )
    _git(repo, "add", ".anvil-review.toml")
    _git(repo, "commit", "-m", "switch adjudicator harness only")
    base_adj_switch = _git(repo, "rev-parse", "HEAD")

    store7 = QueueStore(tmp_path / "q7.db")
    try:
        cases7 = tmp_path / "cases7"
        case_id7, _ = store7.get_or_create_pr_case("org/repo", 7)
        case_dir7 = cases7 / case_id7
        case_dir7.mkdir(parents=True, exist_ok=True)
        case7 = load_or_create_case(
            case_dir7, repo="org/repo", base_ref=base_adj_switch, case_id=case_id7, pr_number=7
        )
        round_rec7 = RoundRecord(
            round_number=1,
            created_at="2026-12-24T00:00:00Z",
            base_sha=base_adj_switch,
            head_sha=base_adj_switch,
            prior_head_sha=None,
            harness="pi",
            summary=ReviewSummary(recommendation="Comment", should_fix=1),
            verification_report=VerificationReport(
                recommendation="Comment",
                summary_markdown="ok",
                verified_findings=[finding],
            ).to_dict(),
        )
        save_round_record(case_dir7, round_rec7)
        case7.rounds.append(round_rec7)
        save_case(case_dir7, case7)

        seen_reply7: list[dict[str, Any]] = []
        coord7 = ReviewCoordinator(
            store7,
            CoordinatorConfig(
                cases_dir=cases7,
                sandbox_backend="openshell",
                harness_name="pi",
                model="anvil/llm.primary",
                stage_harnesses={"verifier_judge": "agy"},
                stage_models={
                    "verifier_judge": "gemini-4-neon-high",
                    "thread_reply": "gemini-4-neon-medium",
                },
                stage_efforts={
                    "verifier_judge": "high",
                    "thread_reply": "low",
                },
            ),
            publisher=_ParentPublisher(),
            checkout_manager=lambda job: PreparedCheckout(
                checkout_dir=repo, base_ref=base_adj_switch, head_ref=base_adj_switch
            ),
            thread_reply_runner=lambda **kw: seen_reply7.append(dict(kw)) or {
                "ok": True,
                "verdict": "maintained",
                "downgraded": False,
                "reply_markdown": "Maintained.",
            },
        )
        store7.enqueue_job(
            "org/repo",
            7,
            base_adj_switch,
            base_ref=base_adj_switch,
            action_reason="pull_request_review_comment.reply_finding",
            payload={
                "repository": {"full_name": "org/repo"},
                "pull_request": {
                    "number": 7,
                    "head": {"sha": base_adj_switch},
                    "base": {"ref": base_adj_switch},
                },
                "comment": {
                    "id": 9002,
                    "in_reply_to_id": 9000,
                    "path": "feature.py",
                    "line": 1,
                    "user": {"login": "dev", "type": "User"},
                    "body": "@anvil-review is this fixed?",
                },
            },
            allow_concurrent=True,
        )
        outcome7 = coord7.run_once(now_ts=time.time() + 10.0)
        assert outcome7 is not None and outcome7["status"] == "completed"
        assert len(seen_reply7) == 1
        assert seen_reply7[0]["harness_name"] == "codex"
        assert seen_reply7[0]["model"] == "gpt-6.3-astra"
        assert seen_reply7[0]["effort"] == "medium"
    finally:
        store7.close()



