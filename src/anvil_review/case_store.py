from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from contextlib import contextmanager, nullcontext, suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator
from uuid import uuid4

from .models import CaseRecord, RoundRecord, ReviewTarget, SCHEMA_VERSION
from .redact import redact_data, redact_text

try:
    import fcntl
except ImportError:
    fcntl = None
try:
    import msvcrt
except ImportError:
    msvcrt = None


_locks = {}
_guard = threading.Lock()
_active = threading.local()


def _windows_lock(handle, release):
    limit = time.monotonic() + 30
    while True:
        os.lseek(handle, 0, 0)
        try:
            msvcrt.locking(handle, msvcrt.LK_UNLCK if release else msvcrt.LK_NBLCK, 1)
            break
        except OSError:
            if release or time.monotonic() >= limit:
                raise
            time.sleep(.01)


@contextmanager
def case_lock(case_dir: str | Path) -> Iterator[Path]:
    directory = Path(case_dir).resolve()
    with _guard:
        mutex = _locks.setdefault(directory, threading.RLock())
    held = vars(_active).setdefault('paths', set())
    with mutex:
        if directory in held:
            yield directory
            return
        directory.mkdir(exist_ok=True, parents=True)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
        handle = os.open(directory / '.case.lock', flags, 0o644)
        try:
            if fcntl:
                fcntl.flock(handle, fcntl.LOCK_EX)
            elif msvcrt:
                _windows_lock(handle, False)
            held.add(directory)
            try:
                yield directory
            finally:
                held.remove(directory)
                if fcntl:
                    fcntl.flock(handle, fcntl.LOCK_UN)
                elif msvcrt:
                    _windows_lock(handle, True)
        finally:
            os.close(handle)


def _atomic_write_text(target: Path, text: str) -> Path:
    directory = target.parent
    directory.mkdir(exist_ok=True, parents=True)
    stream = tempfile.NamedTemporaryFile('w', dir=directory, delete=False, encoding='utf-8',
                                         prefix='.' + target.name + '.', suffix='.tmp')
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(text)
            stream.flush()
            with suppress(OSError):
                os.fsync(stream.fileno())
        with suppress(OSError):
            os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return target


def _validate_stage_name(stage: str) -> str:
    if not stage or not isinstance(stage, str):
        raise ValueError('stage must be a non-empty string')
    if any(part in stage for part in ('..', '/', '\\', '\0')):
        raise ValueError(f'Unsafe stage name (path traversal rejected): {stage!r}')
    if re.fullmatch(r'[a-zA-Z0-9][\w.-]*', stage, re.ASCII):
        return stage
    raise ValueError(f'Invalid stage name: {stage!r}')


def _resolve_contained_path(root: Path, relpath: str) -> Path:
    if Path(relpath).is_absolute():
        raise ValueError(f'Absolute path rejected inside case directory: {relpath!r}')
    path = (root / relpath).resolve()
    if root not in path.parents:
        raise ValueError(f'Path escapes case directory: {relpath!r}')
    return path


def _round_folder(number):
    if not isinstance(number, int) or isinstance(number, bool):
        raise ValueError('round_number must be an integer')
    if number <= 0:
        raise ValueError(f'round_number must be >= 1, got {number}')
    return f'rounds/round-{number:02d}/'


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _version(record, label):
    version = record.get('schema_version', SCHEMA_VERSION)
    if version != SCHEMA_VERSION:
        raise ValueError(f'Unsupported {label}schema_version {version!r}; expected {SCHEMA_VERSION!r}')


def _read(directory, relative='case.json', lock=True, initializing=False):
    root = Path(directory).resolve()
    is_case = relative == 'case.json'
    label = Path(relative).name
    missing = 'Case file not found: ' if is_case else 'Round record not found: '
    if not root.is_dir():
        raise FileNotFoundError(missing + str(root / relative))
    with case_lock(root) if lock else nullcontext():
        path = _resolve_contained_path(root, relative)
        if not initializing and not path.is_file():
            raise FileNotFoundError(missing + str(path))
        payload = json.loads(path.read_text('utf-8'))
        if not isinstance(payload, dict):
            raise ValueError(f'{label} root must be a JSON object: {path}')
        _version(payload, label + ' ')
        if is_case and isinstance(payload.get('rounds'), list):
            for index, item in enumerate(payload['rounds']):
                if isinstance(item, dict):
                    _version(item, f'rounds[{index}].')
        return (CaseRecord if is_case else RoundRecord).from_dict(payload)


def read_case(case_dir: str | Path) -> CaseRecord:
    return _read(case_dir, lock=False)


def load_case(case_dir: str | Path) -> CaseRecord:
    return _read(case_dir)


def load_round_record(case_dir: str | Path, round_number: int) -> RoundRecord:
    return _read(case_dir, _round_folder(round_number) + 'round.json')


def load_or_create_case(case_dir: str | Path, *, repo: str = '', base_ref: str = 'HEAD',
                        title: str = '', case_id: str | None = None, pr_number: int | None = None,
                        target: ReviewTarget | None = None) -> CaseRecord:
    if target is not None:
        repo, title = repo or target.repo, title or target.title
        if base_ref == 'HEAD':
            base_ref = target.base_ref or base_ref
    with case_lock(case_dir) as directory:
        if _resolve_contained_path(directory, 'case.json').exists():
            existing = _read(directory, lock=False, initializing=True)
            if not existing.title and title:
                existing.title = title
            return existing
        path = Path(repo or directory)
        if repo.startswith(('ssh://','git://','http://','https://')):
            label = redact_text(repo)
        elif repo.count('/') == 1 and not repo.startswith('.') and not path.is_absolute() and not path.exists():
            label = repo
        else:
            label = str(path.resolve())
        if not title:
            title = 'Review'
            if repo or pr_number is None:
                title += ' ' + path.name
            if pr_number is not None:
                title += f' PR #{pr_number}'
        return CaseRecord(case_id or str(uuid4()), title, label, base_ref, utc_now_iso())


def _write(directory, relative, body):
    with case_lock(directory) as root:
        return _atomic_write_text(_resolve_contained_path(root, relative), body + '\n')


def _serialize(record):
    data = redact_data(record.to_dict())
    data.setdefault('schema_version', SCHEMA_VERSION)
    return json.dumps(data, indent=2)


def save_case(case_dir: str | Path, case: CaseRecord) -> Path:
    return _write(case_dir, 'case.json', _serialize(case))


def save_round_record(case_dir: str | Path, round_record: RoundRecord) -> Path:
    return _write(case_dir, _round_folder(round_record.round_number) + 'round.json', _serialize(round_record))


def save_round_artifact(case_dir: str | Path, round_number: int, stage: str, content: str) -> tuple[str, Path]:
    relative = _round_folder(round_number) + _validate_stage_name(stage) + '.md'
    return relative, _write(case_dir, relative, redact_text(content).rstrip())


def read_prior_explorer(case_dir: str | Path, case: CaseRecord) -> tuple[str | None, str | None]:
    if not case.rounds:
        return (None, None)
    latest = case.rounds[-1]
    relative = getattr(latest.stages.get('explorer'), 'report_relpath', None)
    body = None
    if relative:
        root = Path(case_dir).resolve()
        with case_lock(root) if root.is_dir() else nullcontext():
            path = _resolve_contained_path(root, relative)
            if path.is_file():
                body = path.read_text('utf-8')
    return latest.head_sha, body
