"""Tests for SQLite durable review queue and webhook delivery idempotency store."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import gc
from pathlib import Path
import sqlite3
import warnings

import pytest

from anvil_review.queue_store import MAX_ERROR_CHARS, MAX_PAYLOAD_BYTES, QueueStore


def test_wal_mode_and_schema_initialized(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "queue.db"
    store = QueueStore(db_path)
    try:
        conn = sqlite3.connect(db_path)
        try:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table';"
                ).fetchall()
            }
        finally:
            conn.close()
        assert mode.lower() == "wal"
        assert {"webhook_deliveries", "review_jobs", "pr_state"}.issubset(tables)
    finally:
        store.close()


def test_delivery_idempotency_across_restart(tmp_path: Path) -> None:
    db_path = tmp_path / "queue.db"
    with QueueStore(db_path) as store:
        assert store.record_delivery_if_new("deliv-1", "pull_request") is True
        assert store.record_delivery_if_new("deliv-1", "pull_request") is False
        assert store.record_delivery_if_new("deliv-2", "issue_comment") is True
        assert store.stats()["deliveries"] == 2

    with QueueStore(db_path) as reopened:
        assert reopened.record_delivery_if_new("deliv-1", "pull_request") is False
        assert reopened.record_delivery_if_new("deliv-3", "pull_request") is True
        assert reopened.stats()["deliveries"] == 3

    with QueueStore(":memory:") as mem:
        with pytest.raises(ValueError):
            mem.record_delivery_if_new("", "pull_request")
        with pytest.raises(ValueError):
            mem.record_delivery_if_new("deliv-x", "")


def test_enqueue_dedup_and_explicit_rerun(tmp_path: Path) -> None:
    db_path = tmp_path / "queue.db"
    with QueueStore(db_path) as store:
        job1, sup1 = store.enqueue_job(
            "org/repo",
            42,
            "sha111",
            base_ref="main",
            action_reason="pull_request.opened",
            requester="alice",
            is_fork=True,
            tier_override="strict",
            payload={"action": "opened", "number": 42},
        )
        assert sup1 == []
        assert job1.status == "queued"
        assert job1.is_fork is True
        assert job1.tier_override == "strict"
        assert job1.payload == {"action": "opened", "number": 42}

        # Same (repo, pr, head_sha) while active deduplicates
        dup_job, sup_dup = store.enqueue_job(
            "org/repo",
            42,
            "sha111",
            base_ref="main",
            action_reason="pull_request.synchronize",
        )
        assert dup_job.job_id == job1.job_id
        assert sup_dup == []

        # Explicit re-run (e.g., @anvil-review mention) supersedes active job
        rerun_job, sup_rerun = store.enqueue_job(
            "org/repo",
            42,
            "sha111",
            base_ref="main",
            action_reason="issue_comment.mention",
            requester="bob",
            allow_rerun=True,
        )
        assert rerun_job.job_id != job1.job_id
        assert sup_rerun == [job1.job_id]
        assert store.is_superseded(job1.job_id) is True
        assert store.is_superseded(rerun_job.job_id) is False

        # Claim and complete rerun_job; subsequent enqueue for same SHA creates new job
        claimed = store.claim_next_ready_job()
        assert claimed is not None and claimed.job_id == rerun_job.job_id
        assert store.complete_job(claimed.job_id, status="completed") is True

        post_complete, sup_post = store.enqueue_job(
            "org/repo",
            42,
            "sha111",
            base_ref="main",
            action_reason="pull_request.reopened",
        )
        assert post_complete.job_id != rerun_job.job_id
        assert sup_post == []


def test_supersede_in_flight_prevents_worker_overwrite(tmp_path: Path) -> None:
    db_path = tmp_path / "queue.db"
    with QueueStore(db_path) as store:
        j1, _ = store.enqueue_job("org/repo", 10, "sha-a", now_ts=100.0)
        j_other_pr, _ = store.enqueue_job("org/repo", 11, "sha-a", now_ts=100.0)
        j_other_repo, _ = store.enqueue_job("org/other", 10, "sha-a", now_ts=100.0)

        claimed = store.claim_next_ready_job(now_ts=100.0)
        assert claimed is not None and claimed.job_id == j1.job_id
        assert claimed.status == "running"

        # New push arrives for PR #10 while j1 is still running
        j2, superseded = store.enqueue_job("org/repo", 10, "sha-b", now_ts=101.0)
        assert superseded == [j1.job_id]
        assert store.is_superseded(j1.job_id) is True

        # Unrelated PR and repo remain untouched
        assert store.get_job(j_other_pr.job_id).status == "queued"  # type: ignore[union-attr]
        assert store.get_job(j_other_repo.job_id).status == "queued"  # type: ignore[union-attr]

        # Old worker finishes and tries to mark job completed/failed -> must be rejected
        assert store.complete_job(j1.job_id, status="completed") is False
        assert store.complete_job(j1.job_id, status="failed", error="late fail") is False
        j1_after = store.get_job(j1.job_id)
        assert j1_after is not None
        assert j1_after.status == "superseded"
        assert j1_after.error is None

        # Older queued jobs on unrelated PR/repo are claimed first (FIFO), then j2
        claimed2 = store.claim_next_ready_job(now_ts=101.0)
        claimed3 = store.claim_next_ready_job(now_ts=101.0)
        claimed4 = store.claim_next_ready_job(now_ts=101.0)
        assert [c.job_id for c in (claimed2, claimed3, claimed4) if c is not None] == [
            j_other_pr.job_id,
            j_other_repo.job_id,
            j2.job_id,
        ]
        assert store.complete_job(j2.job_id, status="completed") is True
        assert store.get_job(j2.job_id).status == "completed"  # type: ignore[union-attr]


def test_debounce_and_fifo_claim_ordering(tmp_path: Path) -> None:
    db_path = tmp_path / "queue.db"
    with QueueStore(db_path) as store:
        debounced, _ = store.enqueue_job(
            "org/repo",
            1,
            "sha-1",
            debounce_seconds=10.0,
            now_ts=1000.0,
        )
        assert debounced.status == "debouncing"
        assert debounced.debounce_until == pytest.approx(1010.0)

        # Not ready yet before deadline
        assert store.claim_next_ready_job(now_ts=1009.9) is None

        # Ready job on another PR added later
        immediate, _ = store.enqueue_job("org/repo", 2, "sha-2", now_ts=1005.0)
        assert immediate.status == "queued"

        # At t=1005.0 only PR #2 is claimable
        c1 = store.claim_next_ready_job(now_ts=1005.0)
        assert c1 is not None and c1.job_id == immediate.job_id
        assert store.claim_next_ready_job(now_ts=1005.0) is None

        # At t=1010.0 debounced job becomes claimable
        c2 = store.claim_next_ready_job(now_ts=1010.0)
        assert c2 is not None and c2.job_id == debounced.job_id
        assert c2.status == "running"

        # No more ready jobs
        assert store.claim_next_ready_job(now_ts=2000.0) is None


def test_pr_state_living_comments_and_persistence_across_reopen(tmp_path: Path) -> None:
    db_path = tmp_path / "queue.db"
    with QueueStore(db_path) as store:
        case_id_1, comment_id_1 = store.get_or_create_pr_case("org/repo", 99)
        assert case_id_1
        assert comment_id_1 is None

        case_id_2, comment_id_2 = store.get_or_create_pr_case("org/repo", 99)
        assert case_id_2 == case_id_1
        assert comment_id_2 is None

        store.set_living_comment_id("org/repo", 99, 555123, head_sha="sha-first")
        # Direct upsert on unseen PR also works
        store.set_living_comment_id("org/repo", 100, 777888, head_sha="sha-hundred")

        job, _ = store.enqueue_job("org/repo", 99, "sha-first", now_ts=500.0)
        claimed = store.claim_next_ready_job(now_ts=500.0)
        assert claimed is not None
        assert store.complete_job(claimed.job_id, status="failed", error="sandbox timeout") is True

    # Reopen in a fresh QueueStore instance
    with QueueStore(db_path) as reopened:
        persisted_case, persisted_comment = reopened.get_or_create_pr_case("org/repo", 99)
        assert persisted_case == case_id_1
        assert persisted_comment == 555123

        case_100, comment_100 = reopened.get_or_create_pr_case("org/repo", 100)
        assert case_100
        assert comment_100 == 777888

        persisted_job = reopened.get_job(job.job_id)
        assert persisted_job is not None
        assert persisted_job.status == "failed"
        assert persisted_job.error == "sandbox timeout"


def test_list_jobs_and_stats(tmp_path: Path) -> None:
    db_path = tmp_path / "queue.db"
    with QueueStore(db_path) as store:
        store.record_delivery_if_new("d1", "pull_request")
        j1, _ = store.enqueue_job("org/a", 1, "s1", now_ts=10.0)
        j2, _ = store.enqueue_job("org/a", 1, "s2", now_ts=11.0)
        j3, _ = store.enqueue_job("org/b", 2, "s3", debounce_seconds=5.0, now_ts=12.0)

        claimed = store.claim_next_ready_job(now_ts=12.0)
        assert claimed is not None and claimed.job_id == j2.job_id

        all_jobs = store.list_jobs()
        assert [j.job_id for j in all_jobs] == [j1.job_id, j2.job_id, j3.job_id]
        assert [j.job_id for j in store.list_jobs(repo_full_name="org/a", pr_number=1)] == [
            j1.job_id,
            j2.job_id,
        ]
        assert [j.job_id for j in store.list_jobs(status="superseded")] == [j1.job_id]
        assert len(store.list_jobs(limit=2)) == 2

        st = store.stats()
        assert st == {
            "queued": 0,
            "debouncing": 1,
            "running": 1,
            "superseded": 1,
            "completed": 0,
            "failed": 0,
            "total": 3,
            "deliveries": 1,
        }


def test_thread_safe_concurrent_claims_and_deliveries(tmp_path: Path) -> None:
    db_path = tmp_path / "queue.db"
    with QueueStore(db_path) as store:
        expected_ids = []
        for idx in range(20):
            job, _ = store.enqueue_job("org/repo", idx + 1, f"sha-{idx}", now_ts=100.0)
            expected_ids.append(job.job_id)

        def _claim_loop() -> list[str]:
            claimed: list[str] = []
            while True:
                job = store.claim_next_ready_job(now_ts=100.0)
                if job is None:
                    break
                claimed.append(job.job_id)
            return claimed

        def _record_same_delivery(_: int) -> bool:
            return store.record_delivery_if_new("race-deliv", "pull_request")

        with ThreadPoolExecutor(max_workers=8) as pool:
            claim_batches = list(pool.map(lambda _: _claim_loop(), range(8)))
            delivery_results = list(pool.map(_record_same_delivery, range(16)))

        all_claimed = [jid for batch in claim_batches for jid in batch]
        assert len(all_claimed) == 20
        assert set(all_claimed) == set(expected_ids)
        assert delivery_results.count(True) == 1
        assert delivery_results.count(False) == 15

    # Double close is safe; using after close raises RuntimeError
    store.close()
    with pytest.raises(RuntimeError):
        store.stats()


def test_multi_connection_concurrency(tmp_path: Path) -> None:
    db_path = tmp_path / "shared-wal.db"
    with QueueStore(db_path) as seed:
        expected_ids = []
        for idx in range(24):
            job, _ = seed.enqueue_job("org/repo", idx + 1, f"sha-{idx}", now_ts=100.0)
            expected_ids.append(job.job_id)

    def _worker_claim(_: int) -> list[str]:
        claimed: list[str] = []
        with QueueStore(db_path) as worker_store:
            while True:
                job = worker_store.claim_next_ready_job(now_ts=100.0)
                if job is None:
                    break
                claimed.append(job.job_id)
                assert worker_store.complete_job(job.job_id, status="completed") is True
        return claimed

    def _worker_delivery(_: int) -> bool:
        with QueueStore(db_path) as worker_store:
            return worker_store.record_delivery_if_new("shared-deliv", "pull_request")

    with ThreadPoolExecutor(max_workers=6) as pool:
        claim_batches = list(pool.map(_worker_claim, range(6)))
        delivery_results = list(pool.map(_worker_delivery, range(8)))

    all_claimed = [jid for batch in claim_batches for jid in batch]
    assert len(all_claimed) == 24
    assert set(all_claimed) == set(expected_ids)
    assert delivery_results.count(True) == 1
    assert delivery_results.count(False) == 7

    with QueueStore(db_path) as check:
        assert check.stats()["completed"] == 24
        assert check.stats()["deliveries"] == 1


def test_supersede_debouncing_and_dedup_running(tmp_path: Path) -> None:
    db_path = tmp_path / "queue.db"
    with QueueStore(db_path) as store:
        j_debouncing, _ = store.enqueue_job(
            "org/repo",
            5,
            "sha-1",
            debounce_seconds=30.0,
            now_ts=1000.0,
        )
        assert j_debouncing.status == "debouncing"

        # Newer SHA supersedes a debouncing job
        j_new, superseded = store.enqueue_job(
            "org/repo",
            5,
            "sha-2",
            now_ts=1005.0,
        )
        assert superseded == [j_debouncing.job_id]
        assert store.is_superseded(j_debouncing.job_id) is True

        # Claim j_new -> status becomes running
        running = store.claim_next_ready_job(now_ts=1005.0)
        assert running is not None and running.job_id == j_new.job_id
        assert running.status == "running"

        # Duplicate enqueue for the same SHA while running deduplicates
        dup, dup_sup = store.enqueue_job("org/repo", 5, "sha-2", now_ts=1006.0)
        assert dup.job_id == j_new.job_id
        assert dup.status == "running"
        assert dup_sup == []


def test_input_validation_and_bounds(tmp_path: Path) -> None:
    db_path = tmp_path / "queue.db"
    with QueueStore(db_path) as store:
        with pytest.raises(ValueError, match="limit"):
            store.list_jobs(limit=-1)
        with pytest.raises(ValueError, match="pr_number"):
            store.enqueue_job("org/repo", -1, "sha-1")
        with pytest.raises(ValueError, match="finite"):
            store.enqueue_job("org/repo", 1, "sha-1", now_ts=float("nan"))
        with pytest.raises(ValueError, match="finite"):
            store.enqueue_job("org/repo", 1, "sha-1", debounce_until=float("inf"))
        with pytest.raises(ValueError, match="finite"):
            store.claim_next_ready_job(now_ts=float("inf"))

        # Non-dict / invalid / oversized payloads rejected without echoing secret text
        with pytest.raises(ValueError, match="JSON object"):
            store.enqueue_job("org/repo", 1, "sha-1", payload="[1, 2, 3]")
        with pytest.raises(ValueError, match="dict"):
            store.enqueue_job("org/repo", 1, "sha-1", payload=[1, 2, 3])  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="valid JSON") as exc_info:
            store.enqueue_job("org/repo", 1, "sha-1", payload="SECRET_TOKEN_XYZ_BAD_JSON")
        assert "SECRET_TOKEN_XYZ_BAD_JSON" not in str(exc_info.value)

        oversized = {"blob": "x" * (MAX_PAYLOAD_BYTES + 100)}
        with pytest.raises(ValueError, match="maximum size"):
            store.enqueue_job("org/repo", 1, "sha-1", payload=oversized)

        # complete_job on non-running and invalid status + error truncation cap
        queued_job, _ = store.enqueue_job("org/repo", 2, "sha-q", now_ts=100.0)
        assert store.complete_job(queued_job.job_id, status="completed") is False
        assert store.complete_job("missing-job-id", status="completed") is False
        with pytest.raises(ValueError, match="status"):
            store.complete_job(queued_job.job_id, status="superseded")

        running = store.claim_next_ready_job(now_ts=100.0)
        assert running is not None
        huge_err = "E" * (MAX_ERROR_CHARS + 500)
        assert store.complete_job(running.job_id, status="failed", error=huge_err) is True
        finished = store.get_job(running.job_id)
        assert finished is not None
        assert finished.error is not None
        assert len(finished.error) == MAX_ERROR_CHARS
        assert finished.error.endswith("...")


def test_init_validation_and_corrupt_db_cleanup(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="db_path"):
        QueueStore("")
    with pytest.raises(ValueError, match="directory"):
        QueueStore(tmp_path)
    with pytest.raises(ValueError, match="timeout"):
        QueueStore(tmp_path / "x.db", timeout=0.0)
    with pytest.raises(ValueError, match="timeout"):
        QueueStore(tmp_path / "x.db", timeout=float("nan"))

    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"not a valid sqlite database file at all")

    gc.collect()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        with pytest.raises(sqlite3.DatabaseError):
            QueueStore(corrupt_db)
        gc.collect()

    resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert resource_warnings == []


def test_check_run_id_schema_migration_and_accessors(tmp_path: Path) -> None:
    # 1. Legacy database created without check_run_id migrates cleanly and preserves rows
    legacy_db = tmp_path / "legacy_queue.db"
    conn = sqlite3.connect(legacy_db)
    try:
        conn.executescript(
            """
            CREATE TABLE webhook_deliveries (
                delivery_id TEXT PRIMARY KEY,
                event_name TEXT NOT NULL,
                received_at TEXT NOT NULL
            );
            CREATE TABLE review_jobs (
                job_id TEXT PRIMARY KEY,
                repo_full_name TEXT NOT NULL,
                pr_number INTEGER NOT NULL,
                head_sha TEXT NOT NULL,
                base_ref TEXT NOT NULL,
                action_reason TEXT NOT NULL,
                requester TEXT,
                is_fork INTEGER NOT NULL DEFAULT 0,
                tier_override TEXT,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL,
                debounce_until REAL NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                error TEXT
            );
            CREATE TABLE pr_state (
                repo_full_name TEXT NOT NULL,
                pr_number INTEGER NOT NULL,
                case_id TEXT NOT NULL,
                living_comment_id INTEGER,
                last_head_sha TEXT,
                PRIMARY KEY (repo_full_name, pr_number)
            );
            INSERT INTO review_jobs (
                job_id, repo_full_name, pr_number, head_sha, base_ref,
                action_reason, requester, is_fork, tier_override, payload_json,
                status, debounce_until, created_at, updated_at, error
            ) VALUES (
                'legacy-job-1', 'org/repo', 7, 'sha-legacy', 'main',
                'pull_request.opened', 'alice', 0, NULL, '{}',
                'running', 0.0, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', NULL
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    with QueueStore(legacy_db) as store:
        legacy_job = store.get_job("legacy-job-1")
        assert legacy_job is not None
        assert legacy_job.check_run_id is None
        assert legacy_job.cleanup_pending is False
        assert legacy_job.cleanup_attempts == 0
        assert store.get_job_check_run_id("legacy-job-1") is None
        assert store.set_job_check_run_id("legacy-job-1", 43210) is True
        assert store.get_job_check_run_id("legacy-job-1") == 43210
        updated_job = store.get_job("legacy-job-1")
        assert updated_job is not None and updated_job.check_run_id == 43210

    # Reopening again is idempotent and retains migrated column/data
    with QueueStore(legacy_db) as reopened:
        assert reopened.get_job_check_run_id("legacy-job-1") == 43210
        assert reopened.set_job_check_run_id("missing-job", 99) is False
        assert reopened.get_job_check_run_id("missing-job") is None
        for bad_id in (0, -5, True):
            with pytest.raises(ValueError, match="check_run_id"):
                reopened.set_job_check_run_id("legacy-job-1", bad_id)  # type: ignore[arg-type]
        for bad_job_id in ("", "   "):
            with pytest.raises(ValueError, match="job_id"):
                reopened.set_job_check_run_id(bad_job_id, 12)
            with pytest.raises(ValueError, match="job_id"):
                reopened.get_job_check_run_id(bad_job_id)

    # 2. Fresh database has check_run_id column and survives reopen
    fresh_db = tmp_path / "fresh.db"
    with QueueStore(fresh_db) as fresh:
        job, _ = fresh.enqueue_job("org/repo", 1, "sha-fresh")
        assert job.check_run_id is None
        assert fresh.set_job_check_run_id(job.job_id, 888) is True
        assert fresh.get_job_check_run_id(job.job_id) == 888
    with QueueStore(fresh_db) as fresh_reopen:
        listed = fresh_reopen.list_jobs(repo_full_name="org/repo", pr_number=1)
        assert len(listed) == 1
        assert listed[0].check_run_id == 888


def test_fail_interrupted_jobs_transitions_only_running_and_allows_redelivery(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "queue.db"
    with QueueStore(db_path) as store:
        # Prepare all 6 statuses:
        # 1) running WITH persisted check_run_id
        r1, _ = store.enqueue_job("org/repo", 10, "sha-run-1", now_ts=100.0)
        claimed_r1 = store.claim_next_ready_job(now_ts=100.0)
        assert claimed_r1 is not None and claimed_r1.job_id == r1.job_id
        assert store.set_job_check_run_id(r1.job_id, 7001) is True

        # 2) running WITHOUT persisted check_run_id
        r2, _ = store.enqueue_job("org/repo", 11, "sha-run-2", now_ts=101.0)
        claimed_r2 = store.claim_next_ready_job(now_ts=101.0)
        assert claimed_r2 is not None and claimed_r2.job_id == r2.job_id

        # 3) completed
        j_comp, _ = store.enqueue_job("org/repo", 12, "sha-comp", now_ts=102.0)
        assert store.claim_next_ready_job(now_ts=102.0) is not None
        assert store.complete_job(j_comp.job_id, status="completed") is True

        # 4) previously failed with custom error
        j_fail, _ = store.enqueue_job("org/repo", 13, "sha-fail", now_ts=103.0)
        assert store.claim_next_ready_job(now_ts=103.0) is not None
        assert store.complete_job(j_fail.job_id, status="failed", error="original boom") is True

        # 5) superseded
        j_old, _ = store.enqueue_job("org/repo", 14, "sha-old", now_ts=104.0)
        j_queued, sup_ids = store.enqueue_job("org/repo", 14, "sha-new", now_ts=105.0)
        assert sup_ids == [j_old.job_id]

        # 6) debouncing
        j_debounce, _ = store.enqueue_job(
            "org/repo", 15, "sha-deb", debounce_seconds=60.0, now_ts=106.0
        )

    with QueueStore(db_path) as restarted:
        recovered = restarted.fail_interrupted_jobs()
        assert [j.job_id for j in recovered] == [r1.job_id, r2.job_id]
        assert recovered[0].status == "failed"
        assert recovered[0].error == "interrupted: server restarted"
        assert recovered[0].check_run_id == 7001
        assert recovered[0].cleanup_pending is True
        assert recovered[1].status == "failed"
        assert recovered[1].error == "interrupted: server restarted"
        assert recovered[1].check_run_id is None
        assert recovered[1].cleanup_pending is True

        # Bounded pending cleanup list & attempt-cap exhaustion
        pending = restarted.list_pending_interrupted_cleanups()
        assert [j.job_id for j in pending] == [r1.job_id, r2.job_id]
        assert [j.job_id for j in restarted.list_pending_interrupted_cleanups(limit=1)] == [r1.job_id]
        with pytest.raises(ValueError, match="limit"):
            restarted.list_pending_interrupted_cleanups(limit=0)

        assert restarted.record_interrupted_cleanup_attempt(r1.job_id, max_attempts=3) == (1, False)
        assert restarted.record_interrupted_cleanup_attempt(r1.job_id, max_attempts=3) == (2, False)
        assert restarted.get_job(r1.job_id).cleanup_pending is True  # type: ignore[union-attr]
        assert restarted.record_interrupted_cleanup_attempt(r1.job_id, max_attempts=3) == (3, True)
        r1_exhausted = restarted.get_job(r1.job_id)
        assert r1_exhausted is not None and r1_exhausted.cleanup_pending is False
        assert r1_exhausted.cleanup_attempts == 3
        assert restarted.record_interrupted_cleanup_attempt("missing-job") == (0, False)

        assert restarted.clear_interrupted_cleanup_pending(r2.job_id) is True
        assert restarted.clear_interrupted_cleanup_pending(r2.job_id) is False
        assert restarted.list_pending_interrupted_cleanups() == []
        assert restarted.get_job(r2.job_id).cleanup_pending is False  # type: ignore[union-attr]
        with pytest.raises(ValueError, match="job_id"):
            restarted.clear_interrupted_cleanup_pending("   ")

        # Non-running rows are untouched (and never marked cleanup_pending)
        assert restarted.get_job(j_comp.job_id).status == "completed"  # type: ignore[union-attr]
        assert restarted.get_job(j_comp.job_id).cleanup_pending is False  # type: ignore[union-attr]
        fail_row = restarted.get_job(j_fail.job_id)
        assert fail_row is not None and fail_row.status == "failed"
        assert fail_row.error == "original boom"
        assert fail_row.cleanup_pending is False
        assert restarted.get_job(j_old.job_id).status == "superseded"  # type: ignore[union-attr]
        assert restarted.get_job(j_queued.job_id).status == "queued"  # type: ignore[union-attr]
        assert restarted.get_job(j_debounce.job_id).status == "debouncing"  # type: ignore[union-attr]

        # Never auto-requeued; second call is a no-op
        assert restarted.fail_interrupted_jobs() == []
        stats = restarted.stats()
        assert stats["running"] == 0
        assert stats["queued"] == 1
        assert stats["debouncing"] == 1

        # Subsequent same-SHA webhook redelivery creates a fresh queued job
        redelivery, sup_redeliv = restarted.enqueue_job(
            "org/repo", 10, "sha-run-1", action_reason="pull_request.synchronize", now_ts=200.0
        )
        assert redelivery.job_id != r1.job_id
        assert redelivery.status == "queued"
        assert sup_redeliv == []


def test_repo_index_tables_initialized_and_migrated_on_legacy_db(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_v22.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE webhook_deliveries (
                delivery_id TEXT PRIMARY KEY,
                event_name TEXT NOT NULL,
                received_at TEXT NOT NULL
            );
            CREATE TABLE review_jobs (
                job_id TEXT PRIMARY KEY,
                repo_full_name TEXT NOT NULL,
                pr_number INTEGER NOT NULL,
                head_sha TEXT NOT NULL,
                base_ref TEXT NOT NULL,
                action_reason TEXT NOT NULL,
                requester TEXT,
                is_fork INTEGER NOT NULL DEFAULT 0,
                tier_override TEXT,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL,
                debounce_until REAL NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                error TEXT,
                check_run_id INTEGER,
                cleanup_pending INTEGER NOT NULL DEFAULT 0,
                cleanup_attempts INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE pr_state (
                repo_full_name TEXT NOT NULL,
                pr_number INTEGER NOT NULL,
                case_id TEXT NOT NULL,
                living_comment_id INTEGER,
                last_head_sha TEXT,
                PRIMARY KEY (repo_full_name, pr_number)
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    with QueueStore(db_path) as store:
        tables = {
            row[0]
            for row in store._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table';"
            ).fetchall()
        }
        assert {"pr_index", "pr_files", "issue_index", "issue_fts"}.issubset(tables)
        # Verify FTS5 virtual table is operational after migration
        with store._write_tx() as tx:
            tx.execute(
                "INSERT INTO issue_fts (repo_full_name, kind, item_number, title, summary) "
                "VALUES (?, ?, ?, ?, ?)",
                ("org/repo", "issue", 1, "Auth token check", "Migrated FTS5 works"),
            )
        hits = store._conn.execute(
            'SELECT item_number FROM issue_fts WHERE issue_fts MATCH \'"Migrated"\''
        ).fetchall()
        assert [int(r[0]) for r in hits] == [1]


def test_queue_store_degrades_gracefully_without_fts5(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from anvil_review import queue_store as qs_mod
    from anvil_review.repo_index import RepoIndex

    monkeypatch.setattr(
        qs_mod,
        "_ISSUE_FTS_SCHEMA_STATEMENT",
        "CREATE VIRTUAL TABLE IF NOT EXISTS issue_fts USING nonexistent_fts5_module(title)",
    )
    db_path = tmp_path / "no-fts5.db"
    with QueueStore(db_path) as store:
        assert store.fts_available is False
        idx = RepoIndex(store)
        idx.upsert_pr("org/repo", 7, state="open", title="No FTS", head_sha="abc123", files=["a.py"])
        assert len(idx.find_overlapping_open_prs("org/repo", ["a.py"], exclude_pr_number=8)) == 1
        idx.upsert_issue(
            "org/repo",
            12,
            kind="issue",
            state="open",
            title="Issue works without FTS5",
            summary="No crash",
        )
        assert idx.search_related_items("org/repo", ["Issue"]) == []


def test_queue_store_reply_dedup_cap_and_delivery_release(tmp_path: Path) -> None:
    from anvil_review.queue_store import (
        DEFAULT_MAX_ACTIVE_REPLY_JOBS_PER_PR,
        REPLY_FINDING_REASON,
        ReplyConcurrencyLimitError,
        is_reply_finding_reason,
    )

    assert is_reply_finding_reason(REPLY_FINDING_REASON) is True
    assert is_reply_finding_reason("reply_finding") is True
    assert is_reply_finding_reason("pull_request.opened") is False

    with QueueStore(tmp_path / "reply-cap.sqlite3") as store:
        assert store.record_delivery_if_new("deliv-1", "pull_request_review_comment") is True
        assert store.record_delivery_if_new("deliv-1", "pull_request_review_comment") is False
        store.release_delivery("deliv-1")
        assert store.record_delivery_if_new("deliv-1", "pull_request_review_comment") is True

        pr_job, _ = store.enqueue_job(
            "org/repo", 9, "sha1", action_reason="pull_request.opened"
        )
        jobs = []
        for idx in range(DEFAULT_MAX_ACTIVE_REPLY_JOBS_PER_PR):
            cid = 100 + idx
            j, sup = store.enqueue_job(
                "org/repo",
                9,
                "sha1",
                action_reason=REPLY_FINDING_REASON,
                payload={"comment": {"id": cid}},
                allow_rerun=True,
                allow_concurrent=True,
            )
            assert sup == []
            jobs.append(j)

        # Deduplicates queued/running/completed reply job with the same comment_id.
        dup_q, _ = store.enqueue_job(
            "org/repo",
            9,
            "sha1",
            action_reason=REPLY_FINDING_REASON,
            payload={"comment": {"id": 100}},
            allow_rerun=True,
            allow_concurrent=True,
        )
        assert dup_q.job_id == jobs[0].job_id

        # Non-reply PR review job stays active without being superseded by concurrent replies.
        assert store.get_job(pr_job.job_id).status == "queued"

        with pytest.raises(ReplyConcurrencyLimitError):
            store.enqueue_job(
                "org/repo",
                9,
                "sha1",
                action_reason=REPLY_FINDING_REASON,
                payload={"comment": {"id": 999}},
                allow_rerun=True,
                allow_concurrent=True,
            )

        # Completing one reply frees a slot, while keeping dedup for that completed comment_id.
        claimed_pr = store.claim_next_ready_job()
        assert claimed_pr is not None and claimed_pr.job_id == pr_job.job_id
        claimed = store.claim_next_ready_job()
        assert claimed is not None and claimed.job_id == jobs[0].job_id
        assert store.complete_job(jobs[0].job_id, status="completed") is True

        dup_done, _ = store.enqueue_job(
            "org/repo",
            9,
            "sha1",
            action_reason=REPLY_FINDING_REASON,
            payload={"comment": {"id": 100}},
            allow_rerun=True,
            allow_concurrent=True,
        )
        assert dup_done.job_id == jobs[0].job_id

        freed, _ = store.enqueue_job(
            "org/repo",
            9,
            "sha1",
            action_reason=REPLY_FINDING_REASON,
            payload={"comment": {"id": 999}},
            allow_rerun=True,
            allow_concurrent=True,
        )
        assert freed.job_id != jobs[0].job_id

        # A failed reply job does NOT block retrying that comment_id.
        claimed_fail = store.claim_next_ready_job()
        assert claimed_fail is not None and claimed_fail.job_id == jobs[1].job_id
        assert store.complete_job(jobs[1].job_id, status="failed", error="boom") is True
        retried, _ = store.enqueue_job(
            "org/repo",
            9,
            "sha1",
            action_reason=REPLY_FINDING_REASON,
            payload={"comment": {"id": 101}},
            allow_rerun=True,
            allow_concurrent=True,
        )
        assert retried.job_id != jobs[1].job_id

        # A test-plan request carried across superseding synchronize/mention jobs.
        tp_job, _ = store.enqueue_job(
            "org/repo",
            22,
            "sha-tp-1",
            action_reason="issue_comment.test_plan",
            allow_rerun=True,
        )
        assert tp_job.verification_plan_requested is True

        sync_job, superseded_tp = store.enqueue_job(
            "org/repo",
            22,
            "sha-tp-2",
            action_reason="pull_request.synchronize",
            allow_rerun=False,
        )
        assert tp_job.job_id in superseded_tp
        assert sync_job.verification_plan_requested is True

        mention_job, superseded_sync = store.enqueue_job(
            "org/repo",
            22,
            "sha-tp-2",
            action_reason="issue_comment.mention",
            allow_rerun=True,
        )
        assert sync_job.job_id in superseded_sync
        assert mention_job.verification_plan_requested is True
