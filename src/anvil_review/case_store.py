"""Persistent, locked, atomic, secret-redacted multi-round Case File storage."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Iterator
import uuid

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX primary path
    msvcrt = None  # type: ignore[assignment]

from .models import CaseRecord, ReviewTarget, RoundRecord, SCHEMA_VERSION
from .redact import redact_data, redact_text


_LOCK_FILENAME = ".case.lock"
_SAFE_STAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")

_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[Path, threading.RLock] = {}
_THREAD_STATE = threading.local()


def _get_thread_lock(root: Path) -> threading.RLock:
    with _LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(root)
        if lock is None:
            lock = threading.RLock()
            _THREAD_LOCKS[root] = lock
        return lock


def _get_thread_depths() -> dict[Path, int]:
    depths = getattr(_THREAD_STATE, "depths", None)
    if depths is None:
        depths = {}
        _THREAD_STATE.depths = depths
    return depths


def _lock_fd(fd: int) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return
    if msvcrt is not None:  # pragma: no cover - Windows fallback
        deadline = time.monotonic() + 30.0
        while True:
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)


def _unlock_fd(fd: int) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN)
        return
    if msvcrt is not None:  # pragma: no cover - Windows fallback
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


@contextmanager
def case_lock(case_dir: str | Path) -> Iterator[Path]:
    """Acquire a reentrant thread-safe and cross-process advisory lock for ``case_dir``."""
    root = Path(case_dir).resolve()
    rlock = _get_thread_lock(root)
    rlock.acquire()
    depths = _get_thread_depths()
    depth = depths.get(root, 0)
    fd: int | None = None
    locked = False
    entered = False
    try:
        if depth == 0:
            root.mkdir(parents=True, exist_ok=True)
            lock_path = root / _LOCK_FILENAME
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(lock_path, flags, 0o644)
            _lock_fd(fd)
            locked = True
        depths[root] = depth + 1
        entered = True
        yield root
    finally:
        try:
            if entered:
                remaining = depths.get(root, 1) - 1
                if remaining <= 0:
                    depths.pop(root, None)
                else:
                    depths[root] = remaining
            if fd is not None:
                try:
                    if locked:
                        _unlock_fd(fd)
                finally:
                    os.close(fd)
        finally:
            rlock.release()


def _atomic_write_text(target: Path, text: str) -> Path:
    """Write ``text`` to a same-directory temp file, fsync, chmod, and atomically replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    tmp_file = None
    try:
        tmp_file = tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        )
        tmp_path = Path(tmp_file.name)
        tmp_file.write(text)
        tmp_file.flush()
        try:
            os.fsync(tmp_file.fileno())
        except OSError:
            pass
        tmp_file.close()
        tmp_file = None
        try:
            os.chmod(tmp_path, 0o644)
        except OSError:
            pass
        os.replace(tmp_path, target)
        tmp_path = None
        return target
    finally:
        if tmp_file is not None and not tmp_file.closed:
            tmp_file.close()
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _validate_round_number(round_number: int) -> int:
    if isinstance(round_number, bool) or not isinstance(round_number, int):
        raise ValueError("round_number must be an integer")
    if round_number < 1:
        raise ValueError(f"round_number must be >= 1, got {round_number}")
    return round_number


def _validate_stage_name(stage: str) -> str:
    if not isinstance(stage, str) or not stage:
        raise ValueError("stage must be a non-empty string")
    if "/" in stage or "\\" in stage or "\x00" in stage or ".." in stage:
        raise ValueError(f"Unsafe stage name (path traversal rejected): {stage!r}")
    if not _SAFE_STAGE_RE.fullmatch(stage):
        raise ValueError(f"Invalid stage name: {stage!r}")
    return stage


def _resolve_contained_path(root: Path, relpath: str) -> Path:
    raw = Path(relpath)
    if raw.is_absolute():
        raise ValueError(f"Absolute path rejected inside case directory: {relpath!r}")
    candidate = (root / raw).resolve()
    if not candidate.is_relative_to(root) or candidate == root:
        raise ValueError(f"Path escapes case directory: {relpath!r}")
    return candidate


def _parse_versioned_json(path: Path, *, label: str) -> dict[str, object]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{label} root must be a JSON object: {path}")
    version = data.get("schema_version", SCHEMA_VERSION)
    if version != SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported {label} schema_version {version!r}; expected {SCHEMA_VERSION!r}"
        )
    if label == "case.json":
        rounds = data.get("rounds")
        if isinstance(rounds, list):
            for idx, item in enumerate(rounds):
                if isinstance(item, dict):
                    rnd_version = item.get("schema_version", SCHEMA_VERSION)
                    if rnd_version != SCHEMA_VERSION:
                        raise ValueError(
                            f"Unsupported rounds[{idx}].schema_version {rnd_version!r}; "
                            f"expected {SCHEMA_VERSION!r}"
                        )
    return data


def _normalize_repo_label(repo: str, root: Path) -> str:
    if not repo:
        return str(root)
    if repo.startswith(("http://", "https://", "ssh://", "git://")):
        return redact_text(repo)
    repo_path = Path(repo)
    if repo_path.is_absolute() or repo_path.exists():
        return str(repo_path.resolve())
    if "/" in repo and repo.count("/") == 1 and not repo.startswith("."):
        return repo
    return str(repo_path.resolve())


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp without microseconds."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def read_case(case_dir: str | Path) -> CaseRecord:
    """Read an existing ``case.json`` without acquiring or creating ``.case.lock``."""
    root = Path(case_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Case file not found: {root / 'case.json'}")
    case_file = _resolve_contained_path(root, "case.json")
    if not case_file.is_file():
        raise FileNotFoundError(f"Case file not found: {case_file}")
    data = _parse_versioned_json(case_file, label="case.json")
    return CaseRecord.from_dict(data)


def load_case(case_dir: str | Path) -> CaseRecord:
    """Load an existing ``case.json`` under advisory case lock."""
    root = Path(case_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Case file not found: {root / 'case.json'}")
    with case_lock(root):
        case_file = _resolve_contained_path(root, "case.json")
        if not case_file.is_file():
            raise FileNotFoundError(f"Case file not found: {case_file}")
        data = _parse_versioned_json(case_file, label="case.json")
        return CaseRecord.from_dict(data)


def load_or_create_case(
    case_dir: str | Path,
    *,
    repo: str = "",
    base_ref: str = "HEAD",
    title: str = "",
    case_id: str | None = None,
    pr_number: int | None = None,
    target: ReviewTarget | None = None,
) -> CaseRecord:
    """Load an existing ``case.json`` or initialize a new ``CaseRecord``."""
    if target is not None:
        repo = repo or target.repo
        if base_ref == "HEAD" and target.base_ref:
            base_ref = target.base_ref
        title = title or target.title

    root = Path(case_dir).resolve()
    with case_lock(root):
        case_file = _resolve_contained_path(root, "case.json")
        if case_file.exists():
            data = _parse_versioned_json(case_file, label="case.json")
            case = CaseRecord.from_dict(data)
            if title and not case.title:
                case.title = title
            return case

        repo_value = _normalize_repo_label(repo, root)
        if title:
            resolved_title = title
        elif repo:
            base_name = Path(repo).name
            resolved_title = (
                f"Review {base_name} PR #{pr_number}"
                if pr_number is not None
                else f"Review {base_name}"
            )
        elif pr_number is not None:
            resolved_title = f"Review PR #{pr_number}"
        else:
            resolved_title = f"Review {root.name}"

        return CaseRecord(
            case_id=case_id or str(uuid.uuid4()),
            title=resolved_title,
            repo=repo_value,
            base_ref=base_ref,
            created_at=utc_now_iso(),
            rounds=[],
            schema_version=SCHEMA_VERSION,
        )


def save_case(case_dir: str | Path, case: CaseRecord) -> Path:
    """Redact secrets and atomically persist ``case.json`` under case lock."""
    root = Path(case_dir).resolve()
    payload = redact_data(case.to_dict())
    payload.setdefault("schema_version", SCHEMA_VERSION)
    serialized = json.dumps(payload, indent=2) + "\n"
    with case_lock(root):
        case_file = _resolve_contained_path(root, "case.json")
        return _atomic_write_text(case_file, serialized)


def save_round_artifact(
    case_dir: str | Path,
    round_number: int,
    stage: str,
    content: str,
) -> tuple[str, Path]:
    """Redact secrets and atomically write ``rounds/round-NN/<stage>.md``."""
    rnd_num = _validate_round_number(round_number)
    safe_stage = _validate_stage_name(stage)
    root = Path(case_dir).resolve()
    relpath = f"rounds/round-{rnd_num:02d}/{safe_stage}.md"
    redacted_body = redact_text(content).rstrip() + "\n"
    with case_lock(root):
        target = _resolve_contained_path(root, relpath)
        _atomic_write_text(target, redacted_body)
    return relpath, target


def save_round_record(case_dir: str | Path, round_record: RoundRecord) -> Path:
    """Redact secrets and atomically persist ``rounds/round-NN/round.json``."""
    rnd_num = _validate_round_number(round_record.round_number)
    root = Path(case_dir).resolve()
    relpath = f"rounds/round-{rnd_num:02d}/round.json"
    payload = redact_data(round_record.to_dict())
    payload.setdefault("schema_version", SCHEMA_VERSION)
    serialized = json.dumps(payload, indent=2) + "\n"
    with case_lock(root):
        target = _resolve_contained_path(root, relpath)
        return _atomic_write_text(target, serialized)


def load_round_record(case_dir: str | Path, round_number: int) -> RoundRecord:
    """Load ``rounds/round-NN/round.json`` under advisory case lock."""
    rnd_num = _validate_round_number(round_number)
    root = Path(case_dir).resolve()
    relpath = f"rounds/round-{rnd_num:02d}/round.json"
    if not root.is_dir():
        raise FileNotFoundError(f"Round record not found: {root / relpath}")
    with case_lock(root):
        target = _resolve_contained_path(root, relpath)
        if not target.is_file():
            raise FileNotFoundError(f"Round record not found: {target}")
        data = _parse_versioned_json(target, label="round.json")
        return RoundRecord.from_dict(data)


def read_prior_explorer(case_dir: str | Path, case: CaseRecord) -> tuple[str | None, str | None]:
    """Return ``(prior_head_sha, prior_explorer_markdown)`` from the latest round."""
    if not case.rounds:
        return None, None
    last = case.rounds[-1]
    explorer = last.stages.get("explorer")
    if explorer is None or not explorer.report_relpath:
        return last.head_sha, None
    root = Path(case_dir).resolve()
    if not root.is_dir():
        _resolve_contained_path(root, explorer.report_relpath)
        return last.head_sha, None
    with case_lock(root):
        path = _resolve_contained_path(root, explorer.report_relpath)
        if not path.is_file():
            return last.head_sha, None
        return last.head_sha, path.read_text(encoding="utf-8")
