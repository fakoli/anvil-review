"""Durable SQLite review queue and webhook delivery idempotency store."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import json
import logging
import math
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Iterator
import uuid

_LOGGER = logging.getLogger(__name__)


JOB_STATUSES: tuple[str, ...] = (
    "queued",
    "debouncing",
    "running",
    "superseded",
    "completed",
    "failed",
)

ACTIVE_JOB_STATUSES: tuple[str, ...] = ("queued", "debouncing", "running")
CLAIMABLE_JOB_STATUSES: tuple[str, ...] = ("queued", "debouncing")
COMPLETABLE_STATUSES: tuple[str, ...] = ("completed", "failed")
MAX_PAYLOAD_BYTES: int = 2 * 1024 * 1024
MAX_ERROR_CHARS: int = 8192
INTERRUPTED_JOB_ERROR: str = "interrupted: server restarted"
MAX_INTERRUPTED_CLEANUP_ATTEMPTS: int = 3
REPLY_FINDING_PREFIX: str = "pull_request_review_comment."
REPLY_FINDING_REASON: str = f"{REPLY_FINDING_PREFIX}created"
REPLY_FINDING_REASONS: tuple[str, ...] = (REPLY_FINDING_REASON, "reply_finding")
DEFAULT_MAX_ACTIVE_REPLY_JOBS_PER_PR: int = 5
_REPLY_REASONS_SQL_LIST: str = ", ".join(f"'{r}'" for r in REPLY_FINDING_REASONS)
_NON_REPLY_JOB_SQL: str = (
    f"action_reason NOT LIKE '{REPLY_FINDING_PREFIX}%' "
    f"AND action_reason NOT IN ({_REPLY_REASONS_SQL_LIST})"
)
_REPLY_JOB_SQL: str = (
    f"(action_reason LIKE '{REPLY_FINDING_PREFIX}%' "
    f"OR action_reason IN ({_REPLY_REASONS_SQL_LIST}))"
)


class ReplyConcurrencyLimitError(ValueError):
    """Raised when a pull request exceeds the active concurrent reply-job limit."""


def is_reply_finding_reason(action_reason: str | None) -> bool:
    """Return ``True`` when ``action_reason`` represents a review-comment reply job."""
    reason = str(action_reason or "").strip().lower()
    return reason.startswith(REPLY_FINDING_PREFIX) or reason in REPLY_FINDING_REASONS


def _extract_payload_comment_id(payload_json: str) -> int | None:
    if not payload_json:
        return None
    try:
        parsed = json.loads(payload_json)
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, dict):
        return None
    comment = parsed.get("comment")
    if not isinstance(comment, dict):
        return None
    cid = comment.get("id")
    if isinstance(cid, int) and not isinstance(cid, bool) and cid > 0:
        return cid
    return None

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS webhook_deliveries (
        delivery_id TEXT PRIMARY KEY,
        event_name TEXT NOT NULL,
        received_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS review_jobs (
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
        cleanup_attempts INTEGER NOT NULL DEFAULT 0,
        verification_plan_requested INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_review_jobs_pr_status
        ON review_jobs (repo_full_name, pr_number, status)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_review_jobs_status_debounce
        ON review_jobs (status, debounce_until, created_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS pr_state (
        repo_full_name TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        case_id TEXT NOT NULL,
        living_comment_id INTEGER,
        last_head_sha TEXT,
        PRIMARY KEY (repo_full_name, pr_number)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS pr_index (
        repo_full_name TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        state TEXT NOT NULL,
        title TEXT NOT NULL,
        head_sha TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (repo_full_name, pr_number)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_pr_index_repo_state
        ON pr_index (repo_full_name, state)
    """,
    """
    CREATE TABLE IF NOT EXISTS pr_files (
        repo_full_name TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        path TEXT NOT NULL,
        PRIMARY KEY (repo_full_name, pr_number, path)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_pr_files_repo_path
        ON pr_files (repo_full_name, path)
    """,
    """
    CREATE TABLE IF NOT EXISTS issue_index (
        repo_full_name TEXT NOT NULL,
        item_number INTEGER NOT NULL,
        kind TEXT NOT NULL,
        state TEXT NOT NULL,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (repo_full_name, kind, item_number)
    )
    """,
)

_ISSUE_FTS_SCHEMA_STATEMENT: str = """
    CREATE VIRTUAL TABLE IF NOT EXISTS issue_fts USING fts5(
        repo_full_name UNINDEXED,
        kind UNINDEXED,
        item_number UNINDEXED,
        title,
        summary
    )
"""


def _utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat()


@dataclass(slots=True)
class ReviewJob:
    """Persistent review job managed by :class:`QueueStore`."""

    job_id: str
    repo_full_name: str
    pr_number: int
    head_sha: str
    base_ref: str
    action_reason: str
    requester: str | None
    is_fork: bool
    tier_override: str | None
    payload_json: str
    status: str
    debounce_until: float
    created_at: str
    updated_at: str
    error: str | None = None
    check_run_id: int | None = None
    cleanup_pending: bool = False
    cleanup_attempts: int = 0
    verification_plan_requested: bool = False

    @property
    def payload(self) -> dict[str, Any]:
        """Return the decoded JSON webhook payload dictionary."""
        return json.loads(self.payload_json) if self.payload_json else {}

    def to_dict(self) -> dict[str, Any]:
        """Serialize the job record to a JSON-friendly dictionary."""
        return asdict(self)


def _row_to_job(row: sqlite3.Row) -> ReviewJob:
    return ReviewJob(
        job_id=str(row["job_id"]),
        repo_full_name=str(row["repo_full_name"]),
        pr_number=int(row["pr_number"]),
        head_sha=str(row["head_sha"]),
        base_ref=str(row["base_ref"]),
        action_reason=str(row["action_reason"]),
        requester=row["requester"],
        is_fork=bool(row["is_fork"]),
        tier_override=row["tier_override"],
        payload_json=str(row["payload_json"]),
        status=str(row["status"]),
        debounce_until=float(row["debounce_until"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        error=row["error"],
        check_run_id=(
            int(row["check_run_id"]) if row["check_run_id"] is not None else None
        ),
        cleanup_pending=bool(row["cleanup_pending"]),
        cleanup_attempts=int(row["cleanup_attempts"]),
        verification_plan_requested=bool(row["verification_plan_requested"]),
    )


def _validate_positive_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _validate_pr_number(pr_number: int) -> int:
    if isinstance(pr_number, bool):
        raise ValueError("pr_number must be an integer, not bool")
    pr_num = int(pr_number)
    if pr_num < 0:
        raise ValueError("pr_number must be non-negative")
    return pr_num


def _validate_finite(value: float, name: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a finite number, not bool")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite")
    return num


def _serialize_payload(
    payload: dict[str, Any] | str | None,
    *,
    max_payload_bytes: int = MAX_PAYLOAD_BYTES,
) -> str:
    if payload is None:
        return "{}"
    if isinstance(payload, str):
        if len(payload.encode("utf-8")) > max_payload_bytes:
            raise ValueError(f"payload exceeds maximum size of {max_payload_bytes} bytes")
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError:
            raise ValueError("payload string must be valid JSON") from None
        if not isinstance(parsed, dict):
            raise ValueError("payload JSON must decode to a JSON object")
        return payload
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict, JSON object string, or None")
    serialized = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    if len(serialized.encode("utf-8")) > max_payload_bytes:
        raise ValueError(f"payload exceeds maximum size of {max_payload_bytes} bytes")
    return serialized


class QueueStore:
    """Thread-safe SQLite WAL queue for webhook idempotency, review jobs, and PR state."""

    def __init__(self, db_path: str | Path, *, timeout: float = 30.0) -> None:
        timeout_val = _validate_finite(timeout, "timeout")
        if timeout_val <= 0:
            raise ValueError("timeout must be positive")

        raw_path = str(db_path)
        if not raw_path or not raw_path.strip():
            raise ValueError("db_path must be non-empty")
        if raw_path == ":memory:":
            self.db_path: Path | str = ":memory:"
        else:
            path = Path(db_path)
            if path.exists() and path.is_dir():
                raise ValueError(f"db_path must not be a directory: {path}")
            if not path.name:
                raise ValueError(f"db_path must reference a file: {path}")
            path.parent.mkdir(parents=True, exist_ok=True)
            self.db_path = path

        self._lock = threading.RLock()
        self._closed = False
        self.fts_available = False
        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=timeout_val,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        try:
            self._init_db(timeout_ms=max(1, int(timeout_val * 1000)))
        except BaseException:
            self._conn.close()
            self._closed = True
            raise

    def _init_db(self, *, timeout_ms: int) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute(f"PRAGMA busy_timeout={timeout_ms};")
            with self._write_tx() as conn:
                for stmt in _SCHEMA_STATEMENTS:
                    conn.execute(stmt)
                existing_cols = {
                    str(row["name"]).lower()
                    for row in conn.execute("PRAGMA table_info(review_jobs)").fetchall()
                }
                if "check_run_id" not in existing_cols:
                    conn.execute("ALTER TABLE review_jobs ADD COLUMN check_run_id INTEGER")
                if "cleanup_pending" not in existing_cols:
                    conn.execute(
                        "ALTER TABLE review_jobs ADD COLUMN cleanup_pending INTEGER NOT NULL DEFAULT 0"
                    )
                if "cleanup_attempts" not in existing_cols:
                    conn.execute(
                        "ALTER TABLE review_jobs ADD COLUMN cleanup_attempts INTEGER NOT NULL DEFAULT 0"
                    )
                if "verification_plan_requested" not in existing_cols:
                    conn.execute(
                        "ALTER TABLE review_jobs "
                        "ADD COLUMN verification_plan_requested INTEGER NOT NULL DEFAULT 0"
                    )
                try:
                    conn.execute(_ISSUE_FTS_SCHEMA_STATEMENT)
                except sqlite3.OperationalError as exc:
                    self.fts_available = False
                    _LOGGER.warning(
                        "SQLite FTS5 unavailable for issue_fts; full-text search disabled (%s)",
                        exc,
                    )
                else:
                    self.fts_available = True

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._closed:
                raise RuntimeError("QueueStore is closed")
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            else:
                if self._conn.in_transaction:
                    self._conn.execute("COMMIT")

    @contextmanager
    def _read_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._closed:
                raise RuntimeError("QueueStore is closed")
            self._conn.execute("BEGIN")
            try:
                yield self._conn
            finally:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")

    def close(self) -> None:
        """Close the underlying SQLite connection idempotently."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def __enter__(self) -> QueueStore:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def record_delivery_if_new(self, delivery_id: str, event_name: str) -> bool:
        """Record a GitHub ``X-GitHub-Delivery`` key atomically.

        Returns ``True`` when the delivery was unseen and recorded, or ``False``
        when ``delivery_id`` was already present.
        """
        if not delivery_id:
            raise ValueError("delivery_id must be non-empty")
        if not event_name:
            raise ValueError("event_name must be non-empty")

        with self._write_tx() as conn:
            now_iso = _utc_now_iso()
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO webhook_deliveries (delivery_id, event_name, received_at)
                VALUES (?, ?, ?)
                """,
                (delivery_id, event_name, now_iso),
            )
            return cursor.rowcount == 1

    def release_delivery(self, delivery_id: str) -> None:
        """Delete a recorded ``delivery_id`` when a request is throttled without enqueueing."""
        if not delivery_id:
            return
        with self._write_tx() as conn:
            conn.execute(
                "DELETE FROM webhook_deliveries WHERE delivery_id = ?",
                (delivery_id,),
            )

    def enqueue_job(
        self,
        repo_full_name: str,
        pr_number: int,
        head_sha: str,
        base_ref: str = "main",
        action_reason: str = "pull_request.opened",
        *,
        requester: str | None = None,
        is_fork: bool = False,
        tier_override: str | None = None,
        payload: dict[str, Any] | str | None = None,
        debounce_seconds: float = 0.0,
        debounce_until: float | None = None,
        allow_rerun: bool = False,
        allow_concurrent: bool = False,
        max_concurrent_replies: int = DEFAULT_MAX_ACTIVE_REPLY_JOBS_PER_PR,
        now_ts: float | None = None,
    ) -> tuple[ReviewJob, list[str]]:
        """Enqueue a review job and supersede older active jobs for the same PR.

        Inside an immediate transaction:
        1. When ``allow_concurrent`` is ``True``, skips PR-level deduplication and
           supersession so concurrent jobs (such as review-comment thread replies)
           run independently.
        2. Unless ``allow_rerun`` is ``True``, if an active (``queued``,
           ``debouncing``, or ``running``) job already exists for the exact same
           ``(repo_full_name, pr_number, head_sha)``, returns ``(existing_job, [])``.
        3. Marks any older active non-concurrent jobs for ``(repo_full_name, pr_number)``
           with a different ``head_sha`` (or all active non-concurrent jobs when
           ``allow_rerun`` is ``True``) as ``superseded``.
        4. Inserts the new job and returns ``(new_job, superseded_job_ids)``.
        """
        if not repo_full_name:
            raise ValueError("repo_full_name must be non-empty")
        pr_num = _validate_pr_number(pr_number)
        if not head_sha:
            raise ValueError("head_sha must be non-empty")
        if not base_ref:
            raise ValueError("base_ref must be non-empty")
        if not action_reason:
            raise ValueError("action_reason must be non-empty")

        validated_now_ts = (
            _validate_finite(now_ts, "now_ts") if now_ts is not None else None
        )
        validated_deadline = (
            _validate_finite(debounce_until, "debounce_until")
            if debounce_until is not None
            else None
        )
        validated_debounce = _validate_finite(debounce_seconds, "debounce_seconds")
        payload_json = _serialize_payload(payload)

        with self._write_tx() as conn:
            effective_now = (
                time.time() if validated_now_ts is None else validated_now_ts
            )
            deadline = (
                validated_deadline
                if validated_deadline is not None
                else effective_now + max(0.0, validated_debounce)
            )
            if not math.isfinite(deadline):
                raise ValueError("debounce_until must be finite")
            initial_status = "debouncing" if deadline > effective_now else "queued"
            now_iso = _utc_now_iso()

            if allow_concurrent:
                if is_reply_finding_reason(action_reason):
                    comment_id = _extract_payload_comment_id(payload_json)
                    if comment_id is not None:
                        existing_reply = conn.execute(
                            f"""
                            SELECT * FROM review_jobs
                            WHERE repo_full_name = ?
                              AND pr_number = ?
                              AND status IN ('queued', 'debouncing', 'running', 'completed')
                              AND {_REPLY_JOB_SQL}
                              AND json_extract(payload_json, '$.comment.id') = ?
                            ORDER BY created_at DESC, rowid DESC
                            LIMIT 1
                            """,
                            (repo_full_name, pr_num, comment_id),
                        ).fetchone()
                        if existing_reply is not None:
                            return _row_to_job(existing_reply), []

                    cap = (
                        max(1, max_concurrent_replies)
                        if isinstance(max_concurrent_replies, int)
                        and not isinstance(max_concurrent_replies, bool)
                        else DEFAULT_MAX_ACTIVE_REPLY_JOBS_PER_PR
                    )
                    active_count_row = conn.execute(
                        f"""
                        SELECT COUNT(*) AS cnt FROM review_jobs
                        WHERE repo_full_name = ?
                          AND pr_number = ?
                          AND status IN ('queued', 'debouncing', 'running')
                          AND {_REPLY_JOB_SQL}
                        """,
                        (repo_full_name, pr_num),
                    ).fetchone()
                    active_count = int(active_count_row["cnt"]) if active_count_row else 0
                    if active_count >= cap:
                        raise ReplyConcurrencyLimitError(
                            f"Active reply job limit ({cap}) reached for {repo_full_name}#{pr_num}"
                        )
                stale_rows = []
                carry_verification_plan = False
            elif not allow_rerun:
                existing = conn.execute(
                    f"""
                    SELECT * FROM review_jobs
                    WHERE repo_full_name = ?
                      AND pr_number = ?
                      AND head_sha = ?
                      AND status IN ('queued', 'debouncing', 'running')
                      AND {_NON_REPLY_JOB_SQL}
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT 1
                    """,
                    (repo_full_name, pr_num, head_sha),
                ).fetchone()
                if existing is not None:
                    return _row_to_job(existing), []

                stale_rows = conn.execute(
                    f"""
                    SELECT job_id, action_reason, verification_plan_requested FROM review_jobs
                    WHERE repo_full_name = ?
                      AND pr_number = ?
                      AND head_sha != ?
                      AND status IN ('queued', 'debouncing', 'running')
                      AND {_NON_REPLY_JOB_SQL}
                    ORDER BY created_at ASC, rowid ASC
                    """,
                    (repo_full_name, pr_num, head_sha),
                ).fetchall()
                carry_verification_plan = any(
                    str(row["action_reason"]) == "issue_comment.test_plan"
                    or bool(row["verification_plan_requested"])
                    for row in stale_rows
                )
            else:
                stale_rows = conn.execute(
                    f"""
                    SELECT job_id, action_reason, verification_plan_requested FROM review_jobs
                    WHERE repo_full_name = ?
                      AND pr_number = ?
                      AND status IN ('queued', 'debouncing', 'running')
                      AND {_NON_REPLY_JOB_SQL}
                    ORDER BY created_at ASC, rowid ASC
                    """,
                    (repo_full_name, pr_num),
                ).fetchall()
                carry_verification_plan = any(
                    str(row["action_reason"]) == "issue_comment.test_plan"
                    or bool(row["verification_plan_requested"])
                    for row in stale_rows
                )

            superseded_ids = [str(row["job_id"]) for row in stale_rows]
            if superseded_ids:
                placeholders = ",".join("?" for _ in superseded_ids)
                conn.execute(
                    f"""
                    UPDATE review_jobs
                    SET status = 'superseded', updated_at = ?
                    WHERE job_id IN ({placeholders})
                    """,
                    [now_iso, *superseded_ids],
                )

            verification_plan_requested = (
                not is_reply_finding_reason(action_reason)
                and (
                    action_reason == "issue_comment.test_plan"
                    or carry_verification_plan
                )
            )
            job = ReviewJob(
                job_id=str(uuid.uuid4()),
                repo_full_name=repo_full_name,
                pr_number=pr_num,
                head_sha=head_sha,
                base_ref=base_ref,
                action_reason=action_reason,
                requester=requester,
                is_fork=bool(is_fork),
                tier_override=tier_override,
                payload_json=payload_json,
                status=initial_status,
                debounce_until=deadline,
                created_at=now_iso,
                updated_at=now_iso,
                error=None,
                check_run_id=None,
                cleanup_pending=False,
                cleanup_attempts=0,
                verification_plan_requested=verification_plan_requested,
            )
            conn.execute(
                """
                INSERT INTO review_jobs (
                    job_id,
                    repo_full_name,
                    pr_number,
                    head_sha,
                    base_ref,
                    action_reason,
                    requester,
                    is_fork,
                    tier_override,
                    payload_json,
                    status,
                    debounce_until,
                    created_at,
                    updated_at,
                    error,
                    check_run_id,
                    cleanup_pending,
                    cleanup_attempts,
                    verification_plan_requested
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job.job_id,
                    job.repo_full_name,
                    job.pr_number,
                    job.head_sha,
                    job.base_ref,
                    job.action_reason,
                    job.requester,
                    1 if job.is_fork else 0,
                    job.tier_override,
                    job.payload_json,
                    job.status,
                    job.debounce_until,
                    job.created_at,
                    job.updated_at,
                    job.error,
                    job.check_run_id,
                    0,
                    0,
                    1 if job.verification_plan_requested else 0,
                ),
            )
            return job, superseded_ids

    def claim_next_ready_job(self, now_ts: float | None = None) -> ReviewJob | None:
        """Atomically claim the oldest ready job whose debounce window has elapsed."""
        validated_now_ts = (
            _validate_finite(now_ts, "now_ts") if now_ts is not None else None
        )
        with self._write_tx() as conn:
            effective_now = (
                time.time() if validated_now_ts is None else validated_now_ts
            )
            now_iso = _utc_now_iso()
            row = conn.execute(
                """
                SELECT * FROM review_jobs
                WHERE status IN ('queued', 'debouncing')
                  AND debounce_until <= ?
                ORDER BY created_at ASC, rowid ASC
                LIMIT 1
                """,
                (effective_now,),
            ).fetchone()
            if row is None:
                return None

            cursor = conn.execute(
                """
                UPDATE review_jobs
                SET status = 'running', updated_at = ?
                WHERE job_id = ? AND status IN ('queued', 'debouncing')
                """,
                (now_iso, row["job_id"]),
            )
            if cursor.rowcount != 1:
                return None

            updated = conn.execute(
                "SELECT * FROM review_jobs WHERE job_id = ?",
                (row["job_id"],),
            ).fetchone()
            return _row_to_job(updated) if updated is not None else None

    def complete_job(
        self,
        job_id: str,
        *,
        status: str = "completed",
        error: str | None = None,
    ) -> bool:
        """Transition a ``running`` job to ``completed`` or ``failed``.

        Returns ``False`` if the job does not exist or is no longer ``running``
        (for example, when superseded in flight).
        """
        if status not in COMPLETABLE_STATUSES:
            raise ValueError(f"status must be one of {COMPLETABLE_STATUSES}, got {status!r}")

        bounded_error: str | None = error
        if bounded_error is not None and len(bounded_error) > MAX_ERROR_CHARS:
            bounded_error = bounded_error[: MAX_ERROR_CHARS - 3] + "..."

        with self._write_tx() as conn:
            now_iso = _utc_now_iso()
            cursor = conn.execute(
                """
                UPDATE review_jobs
                SET status = ?, error = ?, updated_at = ?
                WHERE job_id = ? AND status = 'running'
                """,
                (status, bounded_error, now_iso, job_id),
            )
            return cursor.rowcount == 1

    def set_job_check_run_id(self, job_id: str, check_run_id: int) -> bool:
        """Persist the GitHub Check Run ID associated with ``job_id``."""
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id must be non-empty")
        validated_id = _validate_positive_int(check_run_id, "check_run_id")
        with self._write_tx() as conn:
            now_iso = _utc_now_iso()
            cursor = conn.execute(
                """
                UPDATE review_jobs
                SET check_run_id = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (validated_id, now_iso, job_id),
            )
            return cursor.rowcount == 1

    def get_job_check_run_id(self, job_id: str) -> int | None:
        """Return the persisted GitHub Check Run ID for ``job_id``, or ``None``."""
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id must be non-empty")
        with self._lock:
            if self._closed:
                raise RuntimeError("QueueStore is closed")
            row = self._conn.execute(
                "SELECT check_run_id FROM review_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if row is None or row["check_run_id"] is None:
                return None
            return int(row["check_run_id"])

    def fail_interrupted_jobs(self) -> list[ReviewJob]:
        """Atomically mark leftover ``running`` jobs as ``failed`` on startup.

        Returns the affected :class:`ReviewJob` records carrying any persisted
        ``check_run_id`` without requeueing them or modifying other statuses.
        """
        with self._write_tx() as conn:
            stale_rows = conn.execute(
                """
                SELECT * FROM review_jobs
                WHERE status = 'running'
                ORDER BY created_at ASC, rowid ASC
                """
            ).fetchall()
            if not stale_rows:
                return []
            now_iso = _utc_now_iso()
            conn.execute(
                """
                UPDATE review_jobs
                SET status = 'failed', error = ?, cleanup_pending = 1, updated_at = ?
                WHERE status = 'running'
                """,
                (INTERRUPTED_JOB_ERROR, now_iso),
            )
            return [
                replace(
                    _row_to_job(row),
                    status="failed",
                    error=INTERRUPTED_JOB_ERROR,
                    updated_at=now_iso,
                    cleanup_pending=True,
                )
                for row in stale_rows
            ]

    def list_pending_interrupted_cleanups(self, *, limit: int = 100) -> list[ReviewJob]:
        """Return bounded pending interrupted jobs requiring Check Run cleanup."""
        validated_limit = _validate_positive_int(limit, "limit")
        with self._lock:
            if self._closed:
                raise RuntimeError("QueueStore is closed")
            rows = self._conn.execute(
                """
                SELECT * FROM review_jobs
                WHERE status = 'failed' AND cleanup_pending = 1
                ORDER BY created_at ASC, rowid ASC
                LIMIT ?
                """,
                (validated_limit,),
            ).fetchall()
            return [_row_to_job(row) for row in rows]

    def record_interrupted_cleanup_attempt(
        self,
        job_id: str,
        *,
        max_attempts: int = MAX_INTERRUPTED_CLEANUP_ATTEMPTS,
    ) -> tuple[int, bool]:
        """Increment retry counter for a failed cleanup and clear ``cleanup_pending`` at cap.

        Returns ``(attempt_count, exhausted)`` where ``exhausted`` is ``True`` once
        ``attempt_count >= max_attempts``.
        """
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id must be non-empty")
        validated_max = _validate_positive_int(max_attempts, "max_attempts")
        with self._write_tx() as conn:
            row = conn.execute(
                """
                SELECT cleanup_attempts FROM review_jobs
                WHERE job_id = ? AND cleanup_pending = 1
                """,
                (job_id,),
            ).fetchone()
            if row is None:
                return 0, False
            next_attempts = int(row["cleanup_attempts"]) + 1
            exhausted = next_attempts >= validated_max
            now_iso = _utc_now_iso()
            conn.execute(
                """
                UPDATE review_jobs
                SET cleanup_attempts = ?, cleanup_pending = ?, updated_at = ?
                WHERE job_id = ? AND cleanup_pending = 1
                """,
                (next_attempts, 0 if exhausted else 1, now_iso, job_id),
            )
            return next_attempts, exhausted

    def clear_interrupted_cleanup_pending(self, job_id: str) -> bool:
        """Clear ``cleanup_pending`` after ``job_id``'s Check Run closure succeeds."""
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id must be non-empty")
        with self._write_tx() as conn:
            now_iso = _utc_now_iso()
            cursor = conn.execute(
                """
                UPDATE review_jobs
                SET cleanup_pending = 0, updated_at = ?
                WHERE job_id = ? AND cleanup_pending = 1
                """,
                (now_iso, job_id),
            )
            return cursor.rowcount == 1

    def is_superseded(self, job_id: str) -> bool:
        """Return ``True`` if ``job_id`` exists and has status ``superseded``."""
        with self._lock:
            if self._closed:
                raise RuntimeError("QueueStore is closed")
            row = self._conn.execute(
                "SELECT status FROM review_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            return row is not None and row["status"] == "superseded"

    def get_or_create_pr_case(
        self, repo_full_name: str, pr_number: int
    ) -> tuple[str, int | None]:
        """Return ``(case_id, living_comment_id)`` for a PR, creating state if absent."""
        if not repo_full_name:
            raise ValueError("repo_full_name must be non-empty")
        pr_num = _validate_pr_number(pr_number)

        with self._write_tx() as conn:
            row = conn.execute(
                """
                SELECT case_id, living_comment_id
                FROM pr_state
                WHERE repo_full_name = ? AND pr_number = ?
                """,
                (repo_full_name, pr_num),
            ).fetchone()
            if row is not None:
                comment_id = (
                    int(row["living_comment_id"])
                    if row["living_comment_id"] is not None
                    else None
                )
                return str(row["case_id"]), comment_id

            case_id = str(uuid.uuid4())
            conn.execute(
                """
                INSERT INTO pr_state (
                    repo_full_name, pr_number, case_id, living_comment_id, last_head_sha
                ) VALUES (?, ?, ?, NULL, NULL)
                """,
                (repo_full_name, pr_num, case_id),
            )
            return case_id, None

    def set_living_comment_id(
        self,
        repo_full_name: str,
        pr_number: int,
        comment_id: int,
        head_sha: str | None = None,
    ) -> None:
        """Persist or update the living PR summary comment ID and optional head SHA."""
        if not repo_full_name:
            raise ValueError("repo_full_name must be non-empty")
        pr_num = _validate_pr_number(pr_number)

        with self._write_tx() as conn:
            case_id = str(uuid.uuid4())
            conn.execute(
                """
                INSERT INTO pr_state (
                    repo_full_name, pr_number, case_id, living_comment_id, last_head_sha
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (repo_full_name, pr_number) DO UPDATE SET
                    living_comment_id = excluded.living_comment_id,
                    last_head_sha = COALESCE(excluded.last_head_sha, pr_state.last_head_sha)
                """,
                (
                    repo_full_name,
                    pr_num,
                    case_id,
                    int(comment_id),
                    head_sha,
                ),
            )

    def get_job(self, job_id: str) -> ReviewJob | None:
        """Fetch one job by ``job_id`` or return ``None``."""
        with self._lock:
            if self._closed:
                raise RuntimeError("QueueStore is closed")
            row = self._conn.execute(
                "SELECT * FROM review_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            return _row_to_job(row) if row is not None else None

    def list_jobs(
        self,
        *,
        repo_full_name: str | None = None,
        pr_number: int | None = None,
        status: str | None = None,
        limit: int | None = None,
    ) -> list[ReviewJob]:
        """List jobs matching optional filters ordered oldest-first."""
        clauses: list[str] = []
        params: list[Any] = []
        if repo_full_name is not None:
            clauses.append("repo_full_name = ?")
            params.append(repo_full_name)
        if pr_number is not None:
            clauses.append("pr_number = ?")
            params.append(_validate_pr_number(pr_number))
        if status is not None:
            clauses.append("status = ?")
            params.append(status)

        sql = "SELECT * FROM review_jobs"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at ASC, rowid ASC"
        if limit is not None:
            if isinstance(limit, bool):
                raise ValueError("limit must be an integer, not bool")
            limit_val = int(limit)
            if limit_val < 0:
                raise ValueError("limit must be non-negative")
            sql += " LIMIT ?"
            params.append(limit_val)

        with self._lock:
            if self._closed:
                raise RuntimeError("QueueStore is closed")
            rows = self._conn.execute(sql, params).fetchall()
            return [_row_to_job(row) for row in rows]

    def stats(self) -> dict[str, int]:
        """Return per-status job counts, total job count, and recorded delivery count."""
        counts: dict[str, int] = {status: 0 for status in JOB_STATUSES}
        with self._read_tx() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM review_jobs GROUP BY status"
            ).fetchall()
            total = 0
            for row in rows:
                st = str(row["status"])
                cnt = int(row["cnt"])
                counts[st] = cnt
                total += cnt
            deliveries_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM webhook_deliveries"
            ).fetchone()
            counts["total"] = total
            counts["deliveries"] = int(deliveries_row["cnt"]) if deliveries_row else 0
            return counts
