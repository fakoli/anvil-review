"""Operator-trusted in-session host-delegated execution protocol and cache."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import threading
import time
from typing import Any

from .case_store import (
    _atomic_write_text,
    _resolve_contained_path,
    _validate_stage_name,
)
from .harnesses import (
    CommandExecutor,
    ReviewHarness,
    validate_effort_name,
    validate_model_name,
)
from .models import HarnessResult, SCHEMA_VERSION, StageTelemetry
from .prompts import serialize_json_schema


_GIT_SNAPSHOT_TIMEOUT_S = 30


class HostProtocolError(Exception):
    """Fail-closed error for malformed host-delegated files, bindings, or paths.

    Intentionally inherits directly from ``Exception`` (not ``ValueError``,
    ``RuntimeError``, ``OSError``, or ``HarnessError``) so ``pipeline._run_stage``
    never swallows malformed host answers or protocol violations.
    """


def _require_valid_stage(stage: str) -> str:
    try:
        return _validate_stage_name(stage)
    except ValueError as exc:
        raise HostProtocolError(str(exc)) from exc


def _resolve_safe_host_file(root: Path, relpath: str) -> Path:
    try:
        resolved = _resolve_contained_path(root, relpath)
    except ValueError as exc:
        raise HostProtocolError(str(exc)) from exc
    cur = root
    for part in Path(relpath).parts:
        cur = cur / part
        if cur.is_symlink():
            raise HostProtocolError(f"Symlink rejected in host session directory: {relpath!r}")
    return resolved


def _ensure_not_symlink(path: Path, *, label: str) -> None:
    if path.is_symlink():
        raise HostProtocolError(f"Symlink rejected for {label}: {path.name!r}")


def _write_text_atomic(target: Path, text: str) -> Path:
    try:
        return _atomic_write_text(target, text)
    except OSError as exc:
        raise HostProtocolError(f"Failed to write host protocol file {target.name!r}: {exc}") from exc


def _read_text_strict(target: Path, *, label: str) -> str:
    try:
        return target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise HostProtocolError(f"Failed to read {label}: {exc}") from exc


def _read_json_object(target: Path, *, label: str) -> dict[str, Any]:
    raw = _read_text_strict(target, label=label)
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HostProtocolError(f"Invalid JSON in {label}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise HostProtocolError(f"{label} root must be a JSON object")
    return parsed


def _canonical_schema_json(json_schema: dict[str, Any] | str | None) -> str | None:
    if json_schema is None:
        return None
    if isinstance(json_schema, Mapping):
        try:
            return serialize_json_schema(json_schema)
        except (TypeError, ValueError) as exc:
            raise HostProtocolError(f"Invalid json_schema mapping: {exc}") from exc
    if isinstance(json_schema, str):
        stripped = json_schema.strip()
        if not stripped:
            return None
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise HostProtocolError(f"Invalid json_schema JSON string: {exc}") from exc
        if not isinstance(parsed, dict):
            raise HostProtocolError("json_schema string must decode to a JSON object")
        return serialize_json_schema(parsed)
    raise HostProtocolError(
        f"Unsupported json_schema type: {type(json_schema).__name__}"
    )


def format_host_task_markdown(
    *,
    system_prompt: str,
    user_prompt: str,
    json_schema: dict[str, Any] | str | None = None,
) -> str:
    """Format ``tasks/<stage>.md`` with Role Instructions and canonical schema before diffs.

    Placing Role Instructions and canonical ``sort_keys=True`` ``JUDGE_VERDICT_SCHEMA``
    at the top ensures interactive subagents using bounded ``Read`` calls see all
    contract rules immediately even when large diffs require paginated reads to EOF.
    """
    sections: list[str] = [
        "## Role Instructions\n\n" + (system_prompt.strip() or "(none)"),
    ]
    schema_json = _canonical_schema_json(json_schema)
    if schema_json is not None:
        sections.append(
            "## Output Contract (JSON Schema)\n\n"
            "Return ONLY a single JSON object (raw JSON or a single ```json fenced code block) "
            "conforming strictly to this JSON Schema:\n\n"
            f"```json\n{schema_json}\n```"
        )
    sections.append("---\n\n" + user_prompt.rstrip())
    return "\n\n".join(sections) + "\n"


def compute_prompt_sha256(task_markdown: str) -> str:
    """Compute canonical SHA-256 hex digest of a formatted task prompt."""
    return hashlib.sha256(task_markdown.encode("utf-8")).hexdigest()


def compute_stage_prompt_sha256(
    *,
    system_prompt: str,
    user_prompt: str,
    json_schema: dict[str, Any] | str | None = None,
) -> str:
    """Compute canonical ``prompt_sha256`` from stage prompt inputs."""
    return compute_prompt_sha256(
        format_host_task_markdown(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            json_schema=json_schema,
        )
    )


def _validate_nonempty_path_arg(value: str | Path, *, flag_name: str) -> Path:
    if isinstance(value, str):
        if not value.strip() or "\x00" in value:
            raise HostProtocolError(f"Invalid path for {flag_name}: {value!r}")
    elif not isinstance(value, Path):
        raise HostProtocolError(
            f"{flag_name} must be a path or string, got {type(value).__name__}"
        )
    else:
        raw_str = str(value)
        if not raw_str.strip() or "\x00" in raw_str:
            raise HostProtocolError(f"Invalid path for {flag_name}: {raw_str!r}")
    try:
        return Path(value).resolve()
    except (OSError, ValueError) as exc:
        raise HostProtocolError(f"Failed to resolve {flag_name}: {exc}") from exc


_HOST_SUBDIRS = ("tasks", "answers", "cache")


def _is_owned_session_marker(
    host_path: Path,
    *,
    repo_path: Path,
    out_path: Path,
) -> bool:
    """Return True if ``host_path/session.json`` is a regular file owned by ``repo_path``/``out_path``."""
    session_file = host_path / "session.json"
    if session_file.is_symlink() or not session_file.is_file():
        return False
    try:
        payload = _read_json_object(session_file, label="session.json")
    except (HostProtocolError, OSError):
        return False
    if payload.get("schema_version") != SCHEMA_VERSION:
        return False
    binding = payload.get("binding")
    if not isinstance(binding, dict):
        return False
    return (
        binding.get("repo") == str(repo_path)
        and binding.get("out_dir") == str(out_path)
    )


def _is_owned_host_layout(
    host_path: Path,
    *,
    repo_path: Path,
    out_path: Path,
) -> bool:
    """Return True if ``host_path`` has an owned ``session.json`` or only empty owned subdirs."""
    session_file = host_path / "session.json"
    if session_file.is_symlink() or session_file.exists():
        return _is_owned_session_marker(
            host_path,
            repo_path=repo_path,
            out_path=out_path,
        )
    allowed = set(_HOST_SUBDIRS)
    for entry in host_path.iterdir():
        if entry.is_symlink() or not entry.is_dir() or entry.name not in allowed:
            return False
        if any(entry.iterdir()):
            return False
    return True


def _assert_host_dir_disjoint(
    host_path: Path,
    *,
    repo_path: Path,
    out_path: Path,
    action_desc: str,
) -> None:
    if host_path == repo_path or host_path.is_relative_to(repo_path) or repo_path.is_relative_to(host_path):
        raise HostProtocolError(
            f"Refusing to {action_desc} --host-dir inside or enclosing --repo: {host_path}"
        )
    if host_path == out_path or out_path.is_relative_to(host_path):
        raise HostProtocolError(
            f"Refusing to {action_desc} --host-dir equal to or enclosing --out: {host_path}"
        )


def resolve_host_dir(
    *,
    repo: str | Path,
    out_dir: str | Path,
    host_dir: str | Path | None = None,
) -> Path:
    """Resolve ``<host-dir>`` (default ``<out>/.host/``) and forbid in-repo paths.

    Refuses both ``--out`` inside ``--repo`` and ``--host-dir`` inside ``--repo``,
    as well as ``--host-dir`` equal to or enclosing ``--out`` (since cleanup deletes
    ``<host-dir>``).
    """
    repo_path = _validate_nonempty_path_arg(repo, flag_name="--repo")
    out_path = _validate_nonempty_path_arg(out_dir, flag_name="--out")
    if out_path == repo_path or out_path.is_relative_to(repo_path):
        raise HostProtocolError(
            f"--out ({out_path}) must be outside --repo ({repo_path}) when host mode is active"
        )

    if host_dir is None:
        host_path = (out_path / ".host").resolve()
    else:
        host_path = _validate_nonempty_path_arg(host_dir, flag_name="--host-dir")

    if host_path.exists() and not host_path.is_dir():
        raise HostProtocolError(
            f"--host-dir must be a directory, not an existing file: {host_path}"
        )
    _assert_host_dir_disjoint(
        host_path,
        repo_path=repo_path,
        out_path=out_path,
        action_desc="use",
    )
    return host_path


def _remove_owned_host_artifacts(host_path: Path) -> None:
    """Remove session.json and owned subdirs, then rmdir ``host_path`` if empty."""
    session_file = host_path / "session.json"
    if session_file.is_symlink() or session_file.is_file():
        session_file.unlink()
    for subdir in _HOST_SUBDIRS:
        sub_path = host_path / subdir
        if sub_path.is_symlink() or sub_path.is_file():
            sub_path.unlink()
        elif sub_path.is_dir():
            shutil.rmtree(sub_path)
    if not any(host_path.iterdir()):
        host_path.rmdir()


def cleanup_host_dir(
    host_dir: str | Path,
    *,
    repo: str | Path,
    out_dir: str | Path,
) -> bool:
    """Delete ``<host-dir>`` session artifacts safely on completion or terminal failure.

    When passed an unresolved symlink, removes any owned session artifacts from
    a session-marked target first (leaving unrelated target files untouched) and
    then unlinks the symlink itself.
    """
    host_path = _validate_nonempty_path_arg(host_dir, flag_name="--host-dir")
    raw_host = Path(host_dir)
    repo_path = _validate_nonempty_path_arg(repo, flag_name="--repo")
    out_path = _validate_nonempty_path_arg(out_dir, flag_name="--out")
    _assert_host_dir_disjoint(
        host_path,
        repo_path=repo_path,
        out_path=out_path,
        action_desc="delete",
    )

    try:
        if raw_host.is_symlink():
            if host_path.is_dir() and _is_owned_host_layout(
                host_path,
                repo_path=repo_path,
                out_path=out_path,
            ):
                _remove_owned_host_artifacts(host_path)
            raw_host.unlink()
            return True

        if not host_path.exists():
            return False
        if not host_path.is_dir():
            raise HostProtocolError(
                f"Refusing to delete non-directory --host-dir without session.json: {host_path}"
            )
        if not _is_owned_host_layout(
            host_path,
            repo_path=repo_path,
            out_path=out_path,
        ):
            raise HostProtocolError(
                f"Refusing to delete non-empty directory without valid session.json: {host_path}"
            )
        _remove_owned_host_artifacts(host_path)
    except OSError as exc:
        raise HostProtocolError(f"Failed to delete host directory {raw_host}: {exc}") from exc
    return True


def _run_git_bytes(
    repo_path: Path,
    args: Sequence[str],
    *,
    timeout_s: int = _GIT_SNAPSHOT_TIMEOUT_S,
) -> subprocess.CompletedProcess[bytes]:
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        return subprocess.run(
            ["git", "--no-optional-locks", "-C", str(repo_path), *args],
            capture_output=True,
            text=False,
            env=clean_env,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise HostProtocolError(f"Git snapshot command failed ({args[0]}): {exc}") from exc


def _hash_framed_chunk(hasher: Any, label: bytes, payload: bytes) -> None:
    hasher.update(len(label).to_bytes(4, "big"))
    hasher.update(label)
    hasher.update(len(payload).to_bytes(8, "big"))
    hasher.update(payload)


def _extract_untracked_paths_from_porcelain_z(status_bytes: bytes) -> list[bytes]:
    tokens = status_bytes.split(b"\x00")
    untracked: list[bytes] = []
    idx = 0
    total = len(tokens)
    while idx < total:
        entry = tokens[idx]
        idx += 1
        if not entry:
            continue
        if len(entry) < 4 or entry[2:3] != b" ":
            raise HostProtocolError(
                "Malformed git status --porcelain=v1 -z entry during tree snapshot"
            )
        xy = entry[:2]
        path_bytes = entry[3:]
        if xy == b"??":
            untracked.append(path_bytes)
        elif xy[:1] in (b"R", b"C") or xy[1:2] in (b"R", b"C"):
            # Renames/copies emit an extra NUL-terminated source path token.
            if idx < total:
                idx += 1
    return sorted(set(untracked))


def tree_snapshot(repo: str | Path) -> str:
    """Compute a content-verified SHA-256 snapshot of ``repo`` across HEAD, index, diff, and untracked bytes.

    Hashes ``HEAD``, ``git status --porcelain=v1 -z --untracked-files=all``,
    ``git ls-files -s``, ``git diff --binary --no-ext-diff``, and raw untracked
    file bytes so byte-level edits inside already-dirty tracked files or
    untracked files under ``--head WORKTREE`` are detected reliably.
    """
    repo_path = _validate_nonempty_path_arg(repo, flag_name="--repo")
    if not repo_path.is_dir():
        raise HostProtocolError(f"Repository path does not exist: {repo_path}")

    git_dir_proc = _run_git_bytes(repo_path, ["rev-parse", "--git-dir"])
    if git_dir_proc.returncode != 0:
        err = git_dir_proc.stderr.decode("utf-8", errors="replace").strip()
        raise HostProtocolError(
            f"Not a valid git repository for tree_snapshot ({repo_path}): {err or 'git rev-parse failed'}"
        )

    head_proc = _run_git_bytes(repo_path, ["rev-parse", "--verify", "--end-of-options", "HEAD"])
    if head_proc.returncode == 0:
        head_bytes = head_proc.stdout.strip()
    else:
        sym_proc = _run_git_bytes(repo_path, ["symbolic-ref", "--quiet", "HEAD"])
        if sym_proc.returncode == 0:
            head_bytes = b"UNBORN:" + sym_proc.stdout.strip()
        else:
            err = head_proc.stderr.decode("utf-8", errors="replace").strip()
            raise HostProtocolError(f"Failed to resolve HEAD in {repo_path}: {err}")

    status_proc = _run_git_bytes(
        repo_path,
        ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )
    if status_proc.returncode != 0:
        err = status_proc.stderr.decode("utf-8", errors="replace").strip()
        raise HostProtocolError(f"git status failed during tree_snapshot: {err}")

    ls_proc = _run_git_bytes(repo_path, ["ls-files", "-s", "-z"])
    if ls_proc.returncode != 0:
        err = ls_proc.stderr.decode("utf-8", errors="replace").strip()
        raise HostProtocolError(f"git ls-files -s failed during tree_snapshot: {err}")

    diff_proc = _run_git_bytes(
        repo_path,
        ["diff", "--binary", "--no-ext-diff", "--no-color", "--end-of-options"],
    )
    if diff_proc.returncode != 0:
        err = diff_proc.stderr.decode("utf-8", errors="replace").strip()
        raise HostProtocolError(f"git diff --binary failed during tree_snapshot: {err}")

    hasher = hashlib.sha256()
    _hash_framed_chunk(hasher, b"HEAD", head_bytes)
    _hash_framed_chunk(hasher, b"STATUS", status_proc.stdout)
    _hash_framed_chunk(hasher, b"LS_FILES", ls_proc.stdout)
    _hash_framed_chunk(hasher, b"DIFF_BINARY", diff_proc.stdout)

    untracked_paths = _extract_untracked_paths_from_porcelain_z(status_proc.stdout)
    for rel_bytes in untracked_paths:
        rel_str = os.fsdecode(rel_bytes)
        rel_obj = Path(rel_str)
        if rel_obj.is_absolute() or ".." in rel_obj.parts:
            raise HostProtocolError(
                f"Unsafe untracked path returned by git status: {rel_str!r}"
            )
        target = repo_path / rel_obj
        try:
            if target.is_symlink():
                kind = b"symlink"
                content = os.fsencode(os.readlink(target))
            elif target.is_file():
                kind = b"file"
                content = target.read_bytes()
            elif target.is_dir():
                kind = b"dir"
                content = b""
            else:
                kind = b"missing"
                content = b""
        except OSError as exc:
            raise HostProtocolError(
                f"Failed to read untracked file {rel_str!r} during tree_snapshot: {exc}"
            ) from exc
        _hash_framed_chunk(hasher, b"UNTRACKED_PATH", rel_bytes)
        _hash_framed_chunk(hasher, b"UNTRACKED_KIND", kind)
        _hash_framed_chunk(hasher, b"UNTRACKED_BYTES", content)

    return hasher.hexdigest()


@dataclass(frozen=True, slots=True)
class StageKey:
    """Immutable cache and work-order key for one pipeline stage invocation."""

    stage: str
    harness: str
    model: str | None
    effort: str | None
    prompt_sha256: str

    def __post_init__(self) -> None:
        _require_valid_stage(self.stage)
        if not isinstance(self.harness, str) or not self.harness.strip():
            raise HostProtocolError(f"Invalid harness in StageKey: {self.harness!r}")
        if self.model is not None:
            try:
                validate_model_name(self.model, field_name="StageKey.model")
            except ValueError as exc:
                raise HostProtocolError(str(exc)) from exc
        if self.effort is not None:
            try:
                validate_effort_name(self.effort, field_name="StageKey.effort")
            except ValueError as exc:
                raise HostProtocolError(str(exc)) from exc
        if not isinstance(self.prompt_sha256, str) or not self.prompt_sha256.strip():
            raise HostProtocolError(
                f"Invalid prompt_sha256 in StageKey: {self.prompt_sha256!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize StageKey to a JSON-friendly dictionary."""
        return {
            "stage": self.stage,
            "harness": self.harness,
            "model": self.model,
            "effort": self.effort,
            "prompt_sha256": self.prompt_sha256,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StageKey:
        """Reconstruct a StageKey from parsed JSON data, failing closed on corruption."""
        if not isinstance(data, Mapping):
            raise HostProtocolError("StageKey payload must be a JSON object")
        for req in ("stage", "harness", "prompt_sha256"):
            if req not in data:
                raise HostProtocolError(f"StageKey missing required field {req!r}")
        raw_model = data.get("model")
        raw_effort = data.get("effort")
        if raw_model is not None and not isinstance(raw_model, str):
            raise HostProtocolError("StageKey.model must be a string or null")
        if raw_effort is not None and not isinstance(raw_effort, str):
            raise HostProtocolError("StageKey.effort must be a string or null")
        return cls(
            stage=data["stage"],
            harness=data["harness"],
            model=raw_model,
            effort=raw_effort,
            prompt_sha256=data["prompt_sha256"],
        )


@dataclass(frozen=True, slots=True)
class HostSessionBinding:
    """Target, round, and execution plan binding persisted in ``session.json``."""

    repo: str
    out_dir: str
    base_ref: str
    head_ref: str
    base_sha: str
    head_sha: str
    round_number: int
    tier: str
    planned_stages: tuple[str, ...]
    stage_harnesses: dict[str, str]
    stage_models: dict[str, str | None]
    stage_efforts: dict[str, str | None]
    merge_base_sha: str = ""
    prior_head_sha: str | None = None
    case_id: str | None = None

    def normalized(self) -> HostSessionBinding:
        """Return a canonically normalized copy of the session binding."""
        repo_path = _validate_nonempty_path_arg(self.repo, flag_name="binding.repo")
        out_path = _validate_nonempty_path_arg(self.out_dir, flag_name="binding.out_dir")
        if isinstance(self.round_number, bool) or not isinstance(self.round_number, int) or self.round_number < 1:
            raise HostProtocolError(
                f"Invalid round_number in HostSessionBinding: {self.round_number!r}"
            )
        stages = tuple(_require_valid_stage(st) for st in self.planned_stages)
        harnesses = {
            _require_valid_stage(k): str(v)
            for k, v in sorted(self.stage_harnesses.items())
        }
        models = {
            _require_valid_stage(k): (str(v) if v is not None else None)
            for k, v in sorted(self.stage_models.items())
        }
        efforts = {
            _require_valid_stage(k): (str(v) if v is not None else None)
            for k, v in sorted(self.stage_efforts.items())
        }
        return HostSessionBinding(
            repo=str(repo_path),
            out_dir=str(out_path),
            base_ref=str(self.base_ref),
            head_ref=str(self.head_ref),
            base_sha=str(self.base_sha),
            head_sha=str(self.head_sha),
            round_number=self.round_number,
            tier=str(self.tier),
            planned_stages=stages,
            stage_harnesses=harnesses,
            stage_models=models,
            stage_efforts=efforts,
            merge_base_sha=str(self.merge_base_sha),
            prior_head_sha=str(self.prior_head_sha) if self.prior_head_sha is not None else None,
            case_id=str(self.case_id) if self.case_id is not None else None,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize session binding to a JSON-friendly dictionary."""
        norm = self.normalized()
        return {
            "repo": norm.repo,
            "out_dir": norm.out_dir,
            "base_ref": norm.base_ref,
            "head_ref": norm.head_ref,
            "base_sha": norm.base_sha,
            "head_sha": norm.head_sha,
            "round_number": norm.round_number,
            "tier": norm.tier,
            "planned_stages": list(norm.planned_stages),
            "stage_harnesses": dict(norm.stage_harnesses),
            "stage_models": dict(norm.stage_models),
            "stage_efforts": dict(norm.stage_efforts),
            "merge_base_sha": norm.merge_base_sha,
            "prior_head_sha": norm.prior_head_sha,
            "case_id": norm.case_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HostSessionBinding:
        """Reconstruct a HostSessionBinding from parsed ``session.json`` data."""
        if not isinstance(data, Mapping):
            raise HostProtocolError("session.json binding must be a JSON object")
        required = (
            "repo",
            "out_dir",
            "base_ref",
            "head_ref",
            "base_sha",
            "head_sha",
            "round_number",
            "tier",
            "planned_stages",
            "stage_harnesses",
            "stage_models",
            "stage_efforts",
        )
        for key in required:
            if key not in data:
                raise HostProtocolError(f"session.json missing required binding field {key!r}")
        raw_stages = data["planned_stages"]
        if not isinstance(raw_stages, list):
            raise HostProtocolError("session.json planned_stages must be a list")
        for map_key in ("stage_harnesses", "stage_models", "stage_efforts"):
            if not isinstance(data[map_key], Mapping):
                raise HostProtocolError(f"session.json {map_key} must be a JSON object")
        return cls(
            repo=str(data["repo"]),
            out_dir=str(data["out_dir"]),
            base_ref=str(data["base_ref"]),
            head_ref=str(data["head_ref"]),
            base_sha=str(data["base_sha"]),
            head_sha=str(data["head_sha"]),
            round_number=data["round_number"],
            tier=str(data["tier"]),
            planned_stages=tuple(raw_stages),
            stage_harnesses={str(k): str(v) for k, v in data["stage_harnesses"].items()},
            stage_models={
                str(k): (str(v) if v is not None else None)
                for k, v in data["stage_models"].items()
            },
            stage_efforts={
                str(k): (str(v) if v is not None else None)
                for k, v in data["stage_efforts"].items()
            },
            merge_base_sha=str(data.get("merge_base_sha") or ""),
            prior_head_sha=(
                str(data["prior_head_sha"])
                if data.get("prior_head_sha") is not None
                else None
            ),
            case_id=str(data["case_id"]) if data.get("case_id") is not None else None,
        ).normalized()


@dataclass(frozen=True, slots=True)
class HostPendingTask:
    """Metadata for one host-delegated work order awaiting subagent completion."""

    stage: str
    harness: str
    required_model: str | None
    effort: str | None
    prompt_sha256: str
    prompt_lines: int
    prompt_bytes: int
    prompt_abs_path: str
    answer_abs_path: str
    answer_meta_abs_path: str
    stale: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize work-order metadata to a JSON-friendly dictionary."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class HostStageResolution:
    """Outcome of resolving one stage against ``cache/`` and ``answers/``."""

    status: str  # "cached" | "ready" | "missing" | "stale"
    key: StageKey
    result: HarnessResult | None = None
    sandbox_receipt: dict[str, Any] | None = None
    pending_task: HostPendingTask | None = None


def _serialize_harness_result(result: HarnessResult) -> dict[str, Any]:
    return {
        "harness": result.harness,
        "model": result.model,
        "command": list(result.command),
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "duration_s": result.duration_s,
        "resolved_model": result.resolved_model,
        "telemetry": result.telemetry.to_dict() if result.telemetry is not None else None,
    }


def _deserialize_harness_result(data: Any, *, label: str) -> HarnessResult:
    if not isinstance(data, Mapping):
        raise HostProtocolError(f"{label} result must be a JSON object")
    for req in ("harness", "exit_code", "stdout", "duration_s"):
        if req not in data:
            raise HostProtocolError(f"{label} result missing required field {req!r}")
    exit_code = data["exit_code"]
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        raise HostProtocolError(f"{label} result has invalid exit_code: {exit_code!r}")
    duration_raw = data["duration_s"]
    if isinstance(duration_raw, bool) or not isinstance(duration_raw, (int, float)):
        raise HostProtocolError(f"{label} result has invalid duration_s: {duration_raw!r}")
    duration_s = float(duration_raw)
    if not math.isfinite(duration_s) or duration_s < 0.0:
        raise HostProtocolError(f"{label} result duration_s must be finite and >= 0")
    command_raw = data.get("command")
    if command_raw is None:
        command: list[str] = []
    elif isinstance(command_raw, list) and all(isinstance(x, str) for x in command_raw):
        command = list(command_raw)
    else:
        raise HostProtocolError(f"{label} result command must be a list of strings")
    stdout = data["stdout"]
    if not isinstance(stdout, str):
        raise HostProtocolError(f"{label} result stdout must be a string")
    stderr = data.get("stderr", "")
    if not isinstance(stderr, str):
        raise HostProtocolError(f"{label} result stderr must be a string")
    model = data.get("model")
    if model is not None and not isinstance(model, str):
        raise HostProtocolError(f"{label} result model must be a string or null")
    resolved_model = data.get("resolved_model")
    if resolved_model is not None and not isinstance(resolved_model, str):
        raise HostProtocolError(f"{label} result resolved_model must be a string or null")
    raw_telemetry = data.get("telemetry")
    if raw_telemetry is not None and not isinstance(raw_telemetry, Mapping):
        raise HostProtocolError(f"{label} result telemetry must be a JSON object or null")
    telemetry = (
        StageTelemetry.from_dict(raw_telemetry)
        if isinstance(raw_telemetry, Mapping)
        else None
    )
    return HarnessResult(
        harness=str(data["harness"]),
        model=model,
        command=command,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_s=duration_s,
        resolved_model=resolved_model,
        telemetry=telemetry,
    )


def _format_host_resolved_model(declared_model: str | None) -> str:
    if not declared_model:
        return "host-attested:default"
    if declared_model.startswith("host-attested:"):
        return declared_model
    return f"host-attested:{declared_model}"


class HostSession:
    """Thread-safe file-backed work-order and stage-cache session under ``<host-dir>``."""

    def __init__(
        self,
        *,
        host_dir: str | Path,
        repo: str | Path,
        out_dir: str | Path,
        binding: HostSessionBinding,
        initial_tree_snapshot: str | None = None,
    ) -> None:
        self.repo_path: Path = _validate_nonempty_path_arg(repo, flag_name="--repo")
        self.out_path: Path = _validate_nonempty_path_arg(out_dir, flag_name="--out")
        self.host_dir: Path = resolve_host_dir(
            repo=self.repo_path,
            out_dir=self.out_path,
            host_dir=host_dir,
        )
        self._raw_host_dir: Path = Path(host_dir).absolute()
        self.binding: HostSessionBinding = binding.normalized()
        if self.binding.repo != str(self.repo_path) or self.binding.out_dir != str(self.out_path):
            raise HostProtocolError(
                "HostSessionBinding repo/out_dir must match HostSession repo/out_dir"
            )
        self._lock = threading.RLock()
        self._initial_tree_snapshot = initial_tree_snapshot
        self.expected_tree_snapshot: str = ""
        self._initialized = False

    @property
    def session_file(self) -> Path:
        return self.host_dir / "session.json"

    @property
    def tasks_dir(self) -> Path:
        return self.host_dir / "tasks"

    @property
    def answers_dir(self) -> Path:
        return self.host_dir / "answers"

    @property
    def cache_dir(self) -> Path:
        return self.host_dir / "cache"

    def _ensure_layout(self) -> None:
        for path in (self.host_dir, self.tasks_dir, self.answers_dir, self.cache_dir):
            _ensure_not_symlink(path, label=path.name)
            try:
                path.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise HostProtocolError(
                    f"Failed to create host session directory {path}: {exc}"
                ) from exc

    def _stage_paths(self, stage: str) -> tuple[Path, Path, Path, Path, Path]:
        clean_stage = _require_valid_stage(stage)
        task_md = _resolve_safe_host_file(self.host_dir, f"tasks/{clean_stage}.md")
        task_json = _resolve_safe_host_file(self.host_dir, f"tasks/{clean_stage}.json")
        answer_md = _resolve_safe_host_file(self.host_dir, f"answers/{clean_stage}.md")
        answer_json = _resolve_safe_host_file(self.host_dir, f"answers/{clean_stage}.json")
        cache_json = _resolve_safe_host_file(self.host_dir, f"cache/{clean_stage}.json")
        return task_md, task_json, answer_md, answer_json, cache_json

    def initialize(self) -> None:
        """Create or validate ``session.json`` against ``binding`` and capture tree snapshot."""
        with self._lock:
            raw_session = self.host_dir / "session.json"
            try:
                has_session = raw_session.is_symlink() or raw_session.exists()
            except OSError as exc:
                raise HostProtocolError(
                    f"Failed to inspect host session directory {self.host_dir}: {exc}"
                ) from exc
            if has_session:
                session_path = _resolve_safe_host_file(self.host_dir, "session.json")
                payload = _read_json_object(session_path, label="session.json")
                version = payload.get("schema_version")
                if version != SCHEMA_VERSION:
                    raise HostProtocolError(
                        f"Unsupported session.json schema_version {version!r}; "
                        f"expected {SCHEMA_VERSION!r}"
                    )
                stored_binding = HostSessionBinding.from_dict(payload.get("binding"))
                self._assert_binding_matches(stored_binding)
                snap = payload.get("tree_snapshot")
                if not isinstance(snap, str) or not snap.strip():
                    raise HostProtocolError("session.json missing valid tree_snapshot")
                self._ensure_layout()
                self.expected_tree_snapshot = snap.strip()
            else:
                try:
                    if self.host_dir.exists() and not _is_owned_host_layout(
                        self.host_dir,
                        repo_path=self.repo_path,
                        out_path=self.out_path,
                    ):
                        raise HostProtocolError(
                            f"Refusing to initialize non-empty --host-dir with unrelated files: {self.host_dir}"
                        )
                except OSError as exc:
                    raise HostProtocolError(
                        f"Failed to inspect host session directory {self.host_dir}: {exc}"
                    ) from exc
                self._ensure_layout()
                session_path = _resolve_safe_host_file(self.host_dir, "session.json")
                snap = (
                    self._initial_tree_snapshot
                    if self._initial_tree_snapshot is not None
                    else tree_snapshot(self.repo_path)
                )
                if not isinstance(snap, str) or not snap.strip():
                    raise HostProtocolError("Initial tree_snapshot must be a non-empty string")
                payload = {
                    "schema_version": SCHEMA_VERSION,
                    "binding": self.binding.to_dict(),
                    "tree_snapshot": snap,
                }
                _write_text_atomic(session_path, json.dumps(payload, indent=2, sort_keys=True) + "\n")
                self.expected_tree_snapshot = snap
            self._initialized = True

    def _assert_binding_matches(self, stored: HostSessionBinding) -> None:
        current = self.binding
        mismatches: list[str] = []
        checks = (
            ("repo", stored.repo, current.repo),
            ("out_dir", stored.out_dir, current.out_dir),
            ("base_ref", stored.base_ref, current.base_ref),
            ("head_ref", stored.head_ref, current.head_ref),
            ("base_sha", stored.base_sha, current.base_sha),
            ("head_sha", stored.head_sha, current.head_sha),
            ("round_number", stored.round_number, current.round_number),
            ("tier", stored.tier, current.tier),
            ("planned_stages", stored.planned_stages, current.planned_stages),
            ("stage_harnesses", stored.stage_harnesses, current.stage_harnesses),
            ("stage_models", stored.stage_models, current.stage_models),
            ("stage_efforts", stored.stage_efforts, current.stage_efforts),
            ("merge_base_sha", stored.merge_base_sha, current.merge_base_sha),
            ("prior_head_sha", stored.prior_head_sha, current.prior_head_sha),
            ("case_id", stored.case_id, current.case_id),
        )
        for field_name, old_val, new_val in checks:
            if old_val != new_val:
                mismatches.append(f"{field_name} ({old_val!r} != {new_val!r})")
        if mismatches:
            joined = "; ".join(mismatches)
            raise HostProtocolError(
                f"Host session binding mismatch in session.json: {joined} "
                f"(delete {self.host_dir} to start a fresh host session)"
            )

    def _ensure_initialized(self) -> None:
        if not self._initialized:
            self.initialize()

    def check_tree_unchanged(self) -> tuple[bool, str, str]:
        """Verify working tree content matches the snapshot recorded in ``session.json``."""
        with self._lock:
            self._ensure_initialized()
            current = tree_snapshot(self.repo_path)
            return current == self.expected_tree_snapshot, self.expected_tree_snapshot, current

    def get_cached_result(
        self, key: StageKey
    ) -> tuple[HarnessResult, dict[str, Any] | None] | None:
        """Return cached ``(HarnessResult, sandbox_receipt)`` if ``key`` matches ``cache/<stage>.json``."""
        with self._lock:
            self._ensure_initialized()
            _, _, _, _, cache_json = self._stage_paths(key.stage)
            if not cache_json.exists():
                return None
            data = _read_json_object(cache_json, label=f"cache/{key.stage}.json")
            version = data.get("schema_version")
            if version != SCHEMA_VERSION:
                raise HostProtocolError(
                    f"Unsupported cache/{key.stage}.json schema_version {version!r}"
                )
            cached_key = StageKey.from_dict(data.get("key"))
            if cached_key != key:
                return None
            result = _deserialize_harness_result(
                data.get("result"), label=f"cache/{key.stage}.json"
            )
            if result.exit_code != 0 or not result.stdout.strip():
                raise HostProtocolError(
                    f"cache/{key.stage}.json contains incomplete or empty cached result"
                )
            raw_receipt = data.get("sandbox_receipt")
            if raw_receipt is not None and not isinstance(raw_receipt, Mapping):
                raise HostProtocolError(
                    f"cache/{key.stage}.json sandbox_receipt must be a JSON object or null"
                )
            receipt = dict(raw_receipt) if isinstance(raw_receipt, Mapping) else None
            return result, receipt

    def save_cached_result(
        self,
        key: StageKey,
        result: HarnessResult,
        *,
        sandbox_receipt: Mapping[str, Any] | None = None,
    ) -> Path:
        """Persist a completed stage ``HarnessResult`` and optional ``sandbox_receipt``."""
        if result.exit_code != 0 or not (result.stdout or "").strip():
            raise HostProtocolError(
                f"Refusing to cache non-completed or empty result for stage {key.stage!r}"
            )
        if sandbox_receipt is not None and not isinstance(sandbox_receipt, Mapping):
            raise HostProtocolError("sandbox_receipt must be a mapping or None")
        with self._lock:
            self._ensure_initialized()
            _, _, _, _, cache_json = self._stage_paths(key.stage)
            payload = {
                "schema_version": SCHEMA_VERSION,
                "key": key.to_dict(),
                "result": _serialize_harness_result(result),
                "sandbox_receipt": dict(sandbox_receipt) if sandbox_receipt is not None else None,
            }
            return _write_text_atomic(
                cache_json,
                json.dumps(payload, indent=2, sort_keys=True) + "\n",
            )

    def _write_task_files(
        self,
        *,
        key: StageKey,
        task_md: str,
        has_json_schema: bool,
        stale: bool = False,
    ) -> HostPendingTask:
        task_md_path, task_json_path, answer_md_path, answer_json_path, _ = self._stage_paths(
            key.stage
        )
        prompt_bytes = len(task_md.encode("utf-8"))
        prompt_lines = len(task_md.splitlines())
        abs_prompt = str(task_md_path.resolve())
        abs_answer = str(answer_md_path.resolve())
        abs_answer_meta = str(answer_json_path.resolve())
        task_meta = {
            "schema_version": SCHEMA_VERSION,
            "stage": key.stage,
            "harness": key.harness,
            "required_model": key.model,
            "effort": key.effort,
            "round_number": self.binding.round_number,
            "prompt_sha256": key.prompt_sha256,
            "prompt_lines": prompt_lines,
            "prompt_bytes": prompt_bytes,
            "prompt_abs_path": abs_prompt,
            "answer_abs_path": abs_answer,
            "answer_meta_abs_path": abs_answer_meta,
            "has_json_schema": has_json_schema,
        }
        _write_text_atomic(task_md_path, task_md)
        _write_text_atomic(task_json_path, json.dumps(task_meta, indent=2, sort_keys=True) + "\n")
        return HostPendingTask(
            stage=key.stage,
            harness=key.harness,
            required_model=key.model,
            effort=key.effort,
            prompt_sha256=key.prompt_sha256,
            prompt_lines=prompt_lines,
            prompt_bytes=prompt_bytes,
            prompt_abs_path=abs_prompt,
            answer_abs_path=abs_answer,
            answer_meta_abs_path=abs_answer_meta,
            stale=stale,
        )

    def _parse_and_validate_answer(
        self,
        *,
        key: StageKey,
        answer_md_path: Path,
        answer_json_path: Path,
        prompt_chars: int,
    ) -> tuple[str, HarnessResult | None]:
        """Validate ``answers/<stage>.{md,json}`` returning ``('ready', result)`` or ``('stale', None)``."""
        meta_exists = answer_json_path.exists()
        body_exists = answer_md_path.exists()

        if not meta_exists and not body_exists:
            return "missing", None
        if meta_exists and not body_exists:
            # Parse metadata first so corrupted JSON raises HostProtocolError as well.
            meta = _read_json_object(answer_json_path, label=f"answers/{key.stage}.json")
            ans_sha = meta.get("prompt_sha256")
            if isinstance(ans_sha, str) and ans_sha.strip() and ans_sha.strip() != key.prompt_sha256:
                return "stale", None
            raise HostProtocolError(
                f"Missing host answer body file for stage {key.stage!r}: {answer_md_path}"
            )
        if body_exists and not meta_exists:
            raise HostProtocolError(
                f"Missing host answer metadata file for stage {key.stage!r}: {answer_json_path}"
            )

        meta = _read_json_object(answer_json_path, label=f"answers/{key.stage}.json")
        ans_stage = meta.get("stage")
        if ans_stage is not None:
            if not isinstance(ans_stage, str) or ans_stage != key.stage:
                raise HostProtocolError(
                    f"answers/{key.stage}.json stage mismatch: expected {key.stage!r}, got {ans_stage!r}"
                )

        raw_sha = meta.get("prompt_sha256")
        if not isinstance(raw_sha, str) or not raw_sha.strip():
            raise HostProtocolError(
                f"answers/{key.stage}.json missing non-empty 'prompt_sha256'"
            )
        if raw_sha.strip() != key.prompt_sha256:
            return "stale", None

        raw_model = meta.get("model")
        declared_model: str | None = None
        if raw_model is not None:
            try:
                declared_model = validate_model_name(
                    raw_model, field_name=f"answers/{key.stage}.json model"
                )
            except ValueError as exc:
                raise HostProtocolError(str(exc)) from exc

        if key.model is not None:
            if declared_model != key.model:
                raise HostProtocolError(
                    f"Host model mismatch for stage {key.stage!r}: "
                    f"expected {key.model!r}, got {declared_model!r}"
                )

        raw_resolved_model = meta.get("resolved_model")
        if raw_resolved_model is not None:
            if not isinstance(raw_resolved_model, str) or not raw_resolved_model.strip():
                raise HostProtocolError(
                    f"answers/{key.stage}.json resolved_model must be a non-empty string"
                )
            norm_res = raw_resolved_model.strip()
            if key.model is not None and norm_res not in {
                key.model,
                f"host-attested:{key.model}",
            }:
                raise HostProtocolError(
                    f"Host resolved_model mismatch for stage {key.stage!r}: "
                    f"expected {key.model!r}, got {norm_res!r}"
                )
            if declared_model is None:
                declared_model = (
                    norm_res[len("host-attested:") :]
                    if norm_res.startswith("host-attested:")
                    else norm_res
                )

        raw_effort = meta.get("effort")
        declared_effort: str | None = None
        if raw_effort is not None:
            try:
                declared_effort = validate_effort_name(
                    raw_effort, field_name=f"answers/{key.stage}.json effort"
                )
            except ValueError as exc:
                raise HostProtocolError(str(exc)) from exc
        if key.effort is not None and declared_effort != key.effort:
            raise HostProtocolError(
                f"Host effort mismatch for stage {key.stage!r}: "
                f"expected {key.effort!r}, got {declared_effort!r}"
            )

        duration_raw = meta.get("duration_s", 0.0)
        if isinstance(duration_raw, bool) or not isinstance(duration_raw, (int, float)):
            raise HostProtocolError(
                f"answers/{key.stage}.json duration_s must be numeric, got {duration_raw!r}"
            )
        duration_s = float(duration_raw)
        if not math.isfinite(duration_s) or duration_s < 0.0:
            raise HostProtocolError(
                f"answers/{key.stage}.json duration_s must be finite and >= 0, got {duration_s!r}"
            )

        exit_code_raw = meta.get("exit_code", 0)
        if isinstance(exit_code_raw, bool) or not isinstance(exit_code_raw, int):
            raise HostProtocolError(
                f"answers/{key.stage}.json exit_code must be an integer, got {exit_code_raw!r}"
            )
        if exit_code_raw != 0:
            raise HostProtocolError(
                f"answers/{key.stage}.json reported non-zero exit_code={exit_code_raw}"
            )

        stderr_raw = meta.get("stderr", "")
        if not isinstance(stderr_raw, str):
            raise HostProtocolError(
                f"answers/{key.stage}.json stderr must be a string"
            )

        body = _read_text_strict(answer_md_path, label=f"answers/{key.stage}.md")
        if not body.strip():
            raise HostProtocolError(
                f"Host answer body for stage {key.stage!r} is empty or whitespace-only"
            )

        raw_telemetry = meta.get("telemetry")
        if raw_telemetry is not None and not isinstance(raw_telemetry, Mapping):
            raise HostProtocolError(
                f"answers/{key.stage}.json telemetry must be a JSON object or null"
            )
        telemetry = (
            StageTelemetry.from_dict(raw_telemetry)
            if isinstance(raw_telemetry, Mapping)
            else StageTelemetry()
        )
        if telemetry.prompt_chars <= 0:
            telemetry.prompt_chars = prompt_chars
        if telemetry.output_chars <= 0:
            telemetry.output_chars = len(body.strip())

        result = HarnessResult(
            harness="host",
            model=key.model,
            command=["host", "--stage", key.stage],
            exit_code=0,
            stdout=body,
            stderr=stderr_raw,
            duration_s=round(duration_s, 3),
            resolved_model=_format_host_resolved_model(declared_model),
            telemetry=telemetry,
        )
        return "ready", result

    def resolve_stage(
        self,
        *,
        stage: str,
        harness_name: str,
        model: str | None,
        effort: str | None,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | str | None = None,
    ) -> HostStageResolution:
        """Resolve one stage from ``cache/`` or ``answers/``, issuing ``tasks/`` if pending/stale."""
        if stage not in self.binding.planned_stages:
            raise HostProtocolError(
                f"Stage {stage!r} is not in session planned_stages {self.binding.planned_stages!r}"
            )
        expected_harness = self.binding.stage_harnesses.get(stage)
        if harness_name != expected_harness:
            raise HostProtocolError(
                f"Harness mismatch for stage {stage!r}: expected {expected_harness!r}, got {harness_name!r}"
            )
        expected_model = self.binding.stage_models.get(stage)
        if model != expected_model:
            raise HostProtocolError(
                f"Model mismatch for stage {stage!r}: expected {expected_model!r}, got {model!r}"
            )
        expected_effort = self.binding.stage_efforts.get(stage)
        if effort != expected_effort:
            raise HostProtocolError(
                f"Effort mismatch for stage {stage!r}: expected {expected_effort!r}, got {effort!r}"
            )

        task_md = format_host_task_markdown(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            json_schema=json_schema,
        )
        prompt_sha256 = compute_prompt_sha256(task_md)
        key = StageKey(
            stage=stage,
            harness=harness_name,
            model=model,
            effort=effort,
            prompt_sha256=prompt_sha256,
        )
        with self._lock:
            self._ensure_initialized()
            cached = self.get_cached_result(key)
            if cached is not None:
                res, receipt = cached
                return HostStageResolution(
                    status="cached",
                    key=key,
                    result=res,
                    sandbox_receipt=receipt,
                )

            if harness_name != "host":
                pending = HostPendingTask(
                    stage=key.stage,
                    harness=key.harness,
                    required_model=key.model,
                    effort=key.effort,
                    prompt_sha256=key.prompt_sha256,
                    prompt_lines=len(task_md.splitlines()),
                    prompt_bytes=len(task_md.encode("utf-8")),
                    prompt_abs_path="",
                    answer_abs_path="",
                    answer_meta_abs_path="",
                    stale=False,
                )
                return HostStageResolution(status="missing", key=key, pending_task=pending)

            _, _, answer_md_path, answer_json_path, _ = self._stage_paths(key.stage)
            ans_status, ans_result = self._parse_and_validate_answer(
                key=key,
                answer_md_path=answer_md_path,
                answer_json_path=answer_json_path,
                prompt_chars=len(user_prompt) + len(system_prompt),
            )
            if ans_status == "ready" and ans_result is not None:
                self.save_cached_result(key, ans_result, sandbox_receipt=None)
                return HostStageResolution(status="ready", key=key, result=ans_result)

            is_stale = ans_status == "stale"
            pending = self._write_task_files(
                key=key,
                task_md=task_md,
                has_json_schema=_canonical_schema_json(json_schema) is not None,
                stale=is_stale,
            )
            return HostStageResolution(
                status="stale" if is_stale else "missing",
                key=key,
                pending_task=pending,
            )

    def consume_host_answer(
        self,
        *,
        stage: str,
        model: str | None,
        effort: str | None,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any] | str | None = None,
    ) -> HarnessResult:
        """Load and validate a completed/cached host answer or raise ``HostProtocolError``."""
        resolution = self.resolve_stage(
            stage=stage,
            harness_name="host",
            model=model,
            effort=effort,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            json_schema=json_schema,
        )
        if resolution.status in {"cached", "ready"} and resolution.result is not None:
            return resolution.result
        if resolution.status == "stale":
            raise HostProtocolError(
                f"Host answer for stage {stage!r} is stale (prompt_sha256 mismatch)"
            )
        raise HostProtocolError(
            f"Host answer missing for stage {stage!r}"
        )

    def find_stage_by_prompt_sha256(self, prompt_sha256: str) -> str | None:
        """Find a unique planned host stage matching ``prompt_sha256`` from ``tasks/*.json``."""
        with self._lock:
            self._ensure_initialized()
            matches: list[str] = []
            for stage in self.binding.planned_stages:
                if self.binding.stage_harnesses.get(stage) != "host":
                    continue
                _, task_json_path, _, _, _ = self._stage_paths(stage)
                if not task_json_path.exists():
                    continue
                meta = _read_json_object(task_json_path, label=f"tasks/{stage}.json")
                if meta.get("prompt_sha256") == prompt_sha256:
                    matches.append(stage)
            if len(matches) == 1:
                return matches[0]
            return None

    def cleanup(self) -> bool:
        """Delete ``<host-dir>`` cleanly under session lock."""
        with self._lock:
            self._initialized = False
            try:
                if not self._raw_host_dir.is_symlink() and not self._raw_host_dir.exists():
                    return False
                current_resolved = self._raw_host_dir.resolve()
            except OSError as exc:
                raise HostProtocolError(
                    f"Failed to resolve host directory {self._raw_host_dir}: {exc}"
                ) from exc
            if current_resolved != self.host_dir:
                raise HostProtocolError(
                    f"Refusing to delete host directory: {self._raw_host_dir} now resolves to "
                    f"{current_resolved} instead of {self.host_dir}"
                )
            return cleanup_host_dir(
                self._raw_host_dir,
                repo=self.repo_path,
                out_dir=self.out_path,
            )


class HostHarness(ReviewHarness):
    """In-session host-delegated review adapter (strictly excluded from ``_REGISTRY``)."""

    name = "host"
    binary = ""
    confinement_mode = "host-delegated"

    def __init__(
        self,
        *,
        session: HostSession | None = None,
        executor: CommandExecutor | None = None,
    ) -> None:
        super().__init__(executor=executor)
        self._session = session

    @property
    def session(self) -> HostSession | None:
        return self._session

    @session.setter
    def session(self, value: HostSession | None) -> None:
        self._session = value

    def _probe_capabilities(self, path: str | None) -> tuple[str | None, bool, str]:
        del path
        return "host-v1", False, self.confinement_mode

    def build_command(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        model: str | None = None,
        effort: str | None = None,
        output_file: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
    ) -> list[str]:
        del prompt, system_prompt, output_file, json_schema
        cmd = ["host", "--cwd", str(cwd)]
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--effort", effort])
        return cmd

    def run(
        self,
        *,
        prompt: str,
        system_prompt: str,
        cwd: str | Path,
        timeout_s: int = 300,
        model: str | None = None,
        effort: str | None = None,
        json_schema: dict[str, Any] | str | None = None,
        executor: CommandExecutor | None = None,
        stage: str | None = None,
    ) -> HarnessResult:
        del cwd, timeout_s, executor
        started = time.monotonic()
        if self._session is None:
            raise HostProtocolError("HostHarness requires an active HostSession")
        try:
            validated_model = validate_model_name(model)
            validated_effort = validate_effort_name(effort)
        except ValueError as exc:
            raise HostProtocolError(str(exc)) from exc

        target_stage = stage
        if target_stage is None:
            sha = compute_stage_prompt_sha256(
                system_prompt=system_prompt,
                user_prompt=prompt,
                json_schema=json_schema,
            )
            target_stage = self._session.find_stage_by_prompt_sha256(sha)
            if target_stage is None:
                raise HostProtocolError(
                    "HostHarness.run requires 'stage' when no unique task matches prompt_sha256"
                )

        result = self._session.consume_host_answer(
            stage=target_stage,
            model=validated_model,
            effort=validated_effort,
            system_prompt=system_prompt,
            user_prompt=prompt,
            json_schema=json_schema,
        )
        if result.duration_s <= 0.0:
            result = HarnessResult(
                harness=result.harness,
                model=result.model,
                command=result.command,
                exit_code=result.exit_code,
                stdout=result.stdout,
                stderr=result.stderr,
                duration_s=round(time.monotonic() - started, 3),
                resolved_model=result.resolved_model,
                telemetry=result.telemetry,
            )
        return result


__all__ = [
    "HostHarness",
    "HostPendingTask",
    "HostProtocolError",
    "HostSession",
    "HostSessionBinding",
    "HostStageResolution",
    "StageKey",
    "cleanup_host_dir",
    "compute_prompt_sha256",
    "compute_stage_prompt_sha256",
    "format_host_task_markdown",
    "resolve_host_dir",
    "tree_snapshot",
]
