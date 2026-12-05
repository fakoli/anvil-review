"""Typed Finding schema and Stage 4 zero-LLM deterministic verification gate."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatchcase
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
from typing import Any

from .git_context import DiffContext, FileDiff
from .models import ReviewSummary
from .policy import RepoPolicy, SuppressionRule


SCHEMA_VERSION = "1.0"

VALID_SEVERITIES: tuple[str, ...] = ("blocker", "should_fix", "subtract", "nit")
SEVERITY_RANK: dict[str, int] = {
    "blocker": 3,
    "should_fix": 2,
    "subtract": 1,
    "nit": 0,
}
VALID_SIDES: tuple[str, ...] = ("RIGHT", "LEFT")
VALID_RECOMMENDATIONS: tuple[str, ...] = ("Approve", "Changes Requested", "Comment")
VALID_STATUSES: tuple[str, ...] = ("new", "persisting", "resolved", "suppressed")
INLINE_ELIGIBLE_SEVERITIES: frozenset[str] = frozenset({"blocker", "should_fix"})
DEFAULT_MAX_INLINE_COMMENTS = 5

_TOP_LEVEL_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "recommendation",
        "summary_markdown",
        "findings",
        "dropped_findings",
    }
)

_FINDING_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "finding_id",
        "severity",
        "category",
        "path",
        "line_start",
        "line_end",
        "side",
        "title",
        "evidence",
        "why_it_matters",
        "suggested_fix",
        "verification_proof",
        "source_stages",
    }
)

_FENCE_OPEN_RE = re.compile(r"```([a-zA-Z0-9_-]*)\s*\r?\n")
_LINE_REF_RE = re.compile(
    r"\b(?:lines?|ln)\s*#?\s*\d+(?:\s*[-–:]\s*\d+)?\b",
    re.IGNORECASE,
)
_COLON_LINE_RE = re.compile(r"(?<=[A-Za-z0-9_./-]):\d+(?:\s*[-–]\s*\d+)?\b")
_WS_RE = re.compile(r"\s+")


class JudgeParseError(ValueError):
    """Raised when Stage 3 Judge output cannot be parsed into a JudgeVerdict."""


@dataclass(slots=True)
class Finding:
    """Typed, versioned finding emitted by Stage 3 and verified in Stage 4."""

    finding_id: str
    severity: str
    category: str
    path: str
    line_start: int
    line_end: int
    side: str
    title: str
    evidence: str
    why_it_matters: str
    suggested_fix: str
    verification_proof: str
    source_stages: list[str] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION
    fingerprint: str = ""
    status: str = "new"
    inline_eligible: bool = False
    inline_selected: bool = False
    suppression_rule: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the Finding to a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Finding:
        """Reconstruct a Finding from a serialized dictionary."""
        if not isinstance(data, Mapping):
            raise ValueError("Finding payload must be a mapping")
        line_start = data["line_start"]
        line_end = data["line_end"]
        if not _is_strict_int(line_start) or not _is_strict_int(line_end):
            raise ValueError("Finding line_start and line_end must be integers")
        return cls(
            finding_id=str(data["finding_id"]),
            severity=str(data["severity"]),
            category=str(data["category"]),
            path=str(data["path"]),
            line_start=line_start,
            line_end=line_end,
            side=str(data["side"]),
            title=str(data["title"]),
            evidence=str(data["evidence"]),
            why_it_matters=str(data["why_it_matters"]),
            suggested_fix=str(data["suggested_fix"]),
            verification_proof=str(data["verification_proof"]),
            source_stages=[str(s) for s in data.get("source_stages", [])],
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
            fingerprint=str(data.get("fingerprint", "")),
            status=str(data.get("status", "new")),
            inline_eligible=bool(data.get("inline_eligible", False)),
            inline_selected=bool(data.get("inline_selected", False)),
            suppression_rule=(
                str(data["suppression_rule"])
                if data.get("suppression_rule") is not None
                else None
            ),
        )


@dataclass(slots=True)
class DroppedFinding:
    """Record of a finding discarded by Stage 3 Judge or Stage 4 verification."""

    title: str = ""
    path: str = ""
    line_start: int | None = None
    line_end: int | None = None
    side: str = ""
    severity: str = ""
    finding_id: str = ""
    source_stage: str = ""
    source_stages: list[str] = field(default_factory=list)
    reason: str = ""
    raw: dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Serialize the DroppedFinding to a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DroppedFinding:
        """Reconstruct a DroppedFinding from a serialized dictionary."""
        if not isinstance(data, Mapping):
            raise ValueError("DroppedFinding payload must be a mapping")
        raw_val = data.get("raw")
        line_start = data.get("line_start")
        line_end = data.get("line_end")
        return cls(
            title=str(data.get("title", "")),
            path=str(data.get("path", "")),
            line_start=line_start if _is_strict_int(line_start) else None,
            line_end=line_end if _is_strict_int(line_end) else None,
            side=str(data.get("side", "")),
            severity=str(data.get("severity", "")),
            finding_id=str(data.get("finding_id", "")),
            source_stage=str(data.get("source_stage", "")),
            source_stages=[str(s) for s in data.get("source_stages", [])],
            reason=str(data.get("reason", "")),
            raw=dict(raw_val) if isinstance(raw_val, Mapping) else {},
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
        )


@dataclass(slots=True)
class JudgeVerdict:
    """Parsed Stage 3 Judge verdict before Stage 4 repository verification."""

    schema_version: str = SCHEMA_VERSION
    recommendation: str = "Comment"
    summary_markdown: str = ""
    findings: list[Finding] = field(default_factory=list)
    dropped_findings: list[DroppedFinding] = field(default_factory=list)
    dropped_deterministic: list[DroppedFinding] = field(default_factory=list)
    parse_mode: str = "json"
    parse_errors: list[str] = field(default_factory=list)

    @property
    def verdict_summary(self) -> str:
        """Alias for ``summary_markdown``."""
        return self.summary_markdown

    @property
    def dropped_count(self) -> int:
        """Return the count of Judge-dropped claims."""
        return len(self.dropped_findings)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the JudgeVerdict to a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JudgeVerdict:
        """Reconstruct a JudgeVerdict from a serialized dictionary."""
        if not isinstance(data, Mapping):
            raise ValueError("JudgeVerdict payload must be a mapping")
        return cls(
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
            recommendation=str(data.get("recommendation", "Comment")),
            summary_markdown=str(data.get("summary_markdown", "")),
            findings=[Finding.from_dict(item) for item in data.get("findings", [])],
            dropped_findings=[
                DroppedFinding.from_dict(item)
                for item in data.get("dropped_findings", [])
            ],
            dropped_deterministic=[
                DroppedFinding.from_dict(item)
                for item in data.get("dropped_deterministic", [])
            ],
            parse_mode=str(data.get("parse_mode", "json")),
            parse_errors=[str(e) for e in data.get("parse_errors", [])],
        )


@dataclass(slots=True)
class VerificationReport:
    """Deterministic Stage 4 verification output for rendering and PR publishing."""

    schema_version: str = SCHEMA_VERSION
    recommendation: str = "Comment"
    summary_markdown: str = ""
    verified_findings: list[Finding] = field(default_factory=list)
    inline_findings: list[Finding] = field(default_factory=list)
    suppressed_findings: list[Finding] = field(default_factory=list)
    resolved_findings: list[Finding] = field(default_factory=list)
    dropped_deterministic: list[DroppedFinding] = field(default_factory=list)
    dropped_judge: list[DroppedFinding] = field(default_factory=list)
    dropped_judge_count: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    parse_mode: str = "json"

    @property
    def verdict_summary(self) -> str:
        """Alias for ``summary_markdown``."""
        return self.summary_markdown

    def to_review_summary(self) -> ReviewSummary:
        """Convert counts and recommendation to a Case File ``ReviewSummary``."""
        return ReviewSummary(
            recommendation=self.recommendation,
            blockers=int(self.counts.get("blockers", 0)),
            should_fix=int(self.counts.get("should_fix", 0)),
            subtract=int(self.counts.get("subtract", 0)),
            nits=int(self.counts.get("nits", 0)),
            dropped=int(self.counts.get("dropped", 0)),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the VerificationReport to a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VerificationReport:
        """Reconstruct a VerificationReport from a serialized dictionary."""
        if not isinstance(data, Mapping):
            raise ValueError("VerificationReport payload must be a mapping")
        return cls(
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
            recommendation=str(data.get("recommendation", "Comment")),
            summary_markdown=str(data.get("summary_markdown", "")),
            verified_findings=[
                Finding.from_dict(item) for item in data.get("verified_findings", [])
            ],
            inline_findings=[
                Finding.from_dict(item) for item in data.get("inline_findings", [])
            ],
            suppressed_findings=[
                Finding.from_dict(item) for item in data.get("suppressed_findings", [])
            ],
            resolved_findings=[
                Finding.from_dict(item) for item in data.get("resolved_findings", [])
            ],
            dropped_deterministic=[
                DroppedFinding.from_dict(item)
                for item in data.get("dropped_deterministic", [])
            ],
            dropped_judge=[
                DroppedFinding.from_dict(item)
                for item in data.get("dropped_judge", [])
            ],
            dropped_judge_count=int(data.get("dropped_judge_count", 0)),
            counts={str(k): int(v) for k, v in data.get("counts", {}).items()},
            notes=[str(n) for n in data.get("notes", [])],
            parse_mode=str(data.get("parse_mode", "json")),
        )


@dataclass(slots=True)
class _BlobInfo:
    exists: bool
    is_regular: bool
    is_binary: bool
    line_count: int
    reason: str = ""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _copy_finding(finding: Finding) -> Finding:
    return Finding(
        finding_id=finding.finding_id,
        severity=finding.severity,
        category=finding.category,
        path=finding.path,
        line_start=finding.line_start,
        line_end=finding.line_end,
        side=finding.side,
        title=finding.title,
        evidence=finding.evidence,
        why_it_matters=finding.why_it_matters,
        suggested_fix=finding.suggested_fix,
        verification_proof=finding.verification_proof,
        source_stages=list(finding.source_stages),
        schema_version=finding.schema_version,
        fingerprint=finding.fingerprint,
        status=finding.status,
        inline_eligible=finding.inline_eligible,
        inline_selected=finding.inline_selected,
        suppression_rule=finding.suppression_rule,
    )


def _sanitize_raw_item(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        return {"value": repr(raw)[:200]}
    sanitized: dict[str, Any] = {}
    for key, val in raw.items():
        skey = str(key)
        if isinstance(val, str):
            sanitized[skey] = val[:500]
        elif isinstance(val, (int, float, bool)) or val is None:
            sanitized[skey] = val
        elif isinstance(val, Sequence) and not isinstance(val, (bytes, bytearray)):
            sanitized[skey] = [str(item)[:200] for item in val[:20]]
        else:
            sanitized[skey] = repr(val)[:200]
    return sanitized


def _make_dropped_from_raw(raw: Any, *, reason: str) -> DroppedFinding:
    if not isinstance(raw, Mapping):
        return DroppedFinding(
            reason=reason,
            raw=_sanitize_raw_item(raw),
        )
    raw_ls = raw.get("line_start")
    raw_le = raw.get("line_end")
    raw_stages = raw.get("source_stages")
    stages = (
        [str(s) for s in raw_stages if isinstance(s, str)]
        if isinstance(raw_stages, list)
        else []
    )
    return DroppedFinding(
        title=str(raw.get("title", "")) if raw.get("title") is not None else "",
        path=str(raw.get("path", "")) if raw.get("path") is not None else "",
        line_start=raw_ls if _is_strict_int(raw_ls) else None,
        line_end=raw_le if _is_strict_int(raw_le) else None,
        side=str(raw.get("side", "")) if raw.get("side") is not None else "",
        severity=str(raw.get("severity", "")) if raw.get("severity") is not None else "",
        finding_id=(
            str(raw.get("finding_id", "")) if raw.get("finding_id") is not None else ""
        ),
        source_stage=stages[0] if stages else "",
        source_stages=stages,
        reason=reason,
        raw=_sanitize_raw_item(raw),
    )


def _make_dropped_from_finding(
    finding: Finding,
    *,
    reason: str,
    raw: dict[str, Any] | None = None,
) -> DroppedFinding:
    return DroppedFinding(
        title=finding.title,
        path=finding.path,
        line_start=finding.line_start,
        line_end=finding.line_end,
        side=finding.side,
        severity=finding.severity,
        finding_id=finding.finding_id,
        source_stage=finding.source_stages[0] if finding.source_stages else "",
        source_stages=list(finding.source_stages),
        reason=reason,
        raw=raw if raw is not None else {},
        schema_version=finding.schema_version,
    )


def _extract_json_payload(raw_output: str) -> tuple[dict[str, Any], str]:
    if not isinstance(raw_output, str) or not raw_output.strip():
        raise JudgeParseError("Judge output is empty")

    stripped = raw_output.strip()
    try:
        direct = json.loads(stripped)
    except json.JSONDecodeError as direct_exc:
        direct_err = str(direct_exc)
    else:
        if isinstance(direct, dict):
            return direct, "json"
        raise JudgeParseError(
            f"Judge JSON root must be an object, got {type(direct).__name__}"
        )

    decoder = json.JSONDecoder()
    fenced_candidates: list[tuple[int, dict[str, Any]]] = []
    for match in _FENCE_OPEN_RE.finditer(raw_output):
        lang = match.group(1).strip().lower()
        priority = 0 if lang == "json" else (1 if lang == "" else 2)
        body_start = match.end()
        brace_idx = raw_output.find("{", body_start)
        if brace_idx == -1:
            continue
        if raw_output[body_start:brace_idx].strip():
            continue
        try:
            parsed, end_idx = decoder.raw_decode(raw_output, brace_idx)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            after = raw_output[end_idx:].lstrip()
            if after.startswith("```"):
                fenced_candidates.append((priority, parsed))

    fenced_candidates.sort(key=lambda item: item[0])
    if fenced_candidates:
        return fenced_candidates[0][1], "fenced_json"

    extracted_dicts: list[dict[str, Any]] = []
    idx = 0
    length = len(raw_output)
    while idx < length:
        brace_idx = raw_output.find("{", idx)
        if brace_idx == -1:
            break
        try:
            parsed, end_idx = decoder.raw_decode(raw_output, brace_idx)
        except json.JSONDecodeError:
            idx = brace_idx + 1
            continue
        if isinstance(parsed, dict):
            extracted_dicts.append(parsed)
        idx = max(end_idx, brace_idx + 1)

    for candidate in extracted_dicts:
        if any(
            key in candidate
            for key in ("findings", "recommendation", "schema_version")
        ):
            return candidate, "extracted_json"
    if len(extracted_dicts) == 1:
        return extracted_dicts[0], "extracted_json"

    raise JudgeParseError(f"Could not parse Judge JSON verdict: {direct_err}")


def _validate_candidate_finding(raw: Any) -> tuple[Finding | None, DroppedFinding | None]:
    if not isinstance(raw, Mapping):
        return None, _make_dropped_from_raw(raw, reason="invalid_schema_fields")

    missing = sorted(_FINDING_REQUIRED_KEYS - set(raw.keys()))
    if missing:
        return None, _make_dropped_from_raw(
            raw, reason=f"invalid_schema_fields: missing {', '.join(missing)}"
        )

    str_fields = (
        "finding_id",
        "severity",
        "category",
        "path",
        "side",
        "title",
        "evidence",
        "why_it_matters",
        "suggested_fix",
        "verification_proof",
    )
    non_empty_str_fields = ("finding_id", "category", "path", "title")
    for field_name in str_fields:
        val = raw.get(field_name)
        if not isinstance(val, str):
            return None, _make_dropped_from_raw(
                raw, reason=f"invalid_schema_fields: {field_name} must be a string"
            )
        if field_name in non_empty_str_fields and not val.strip():
            return None, _make_dropped_from_raw(
                raw, reason=f"invalid_schema_fields: {field_name} must be non-empty"
            )

    severity = raw["severity"]
    if severity not in VALID_SEVERITIES:
        return None, _make_dropped_from_raw(raw, reason="invalid_severity")

    side = raw["side"]
    if side not in VALID_SIDES:
        return None, _make_dropped_from_raw(raw, reason="invalid_side")

    line_start = raw["line_start"]
    line_end = raw["line_end"]
    if not _is_strict_int(line_start) or not _is_strict_int(line_end):
        return None, _make_dropped_from_raw(
            raw, reason="invalid_schema_fields: line_start/line_end must be integers"
        )
    if line_start < 1 or line_end < 1 or line_start > line_end:
        return None, _make_dropped_from_raw(raw, reason="invalid_line_range")

    source_stages = raw["source_stages"]
    if not isinstance(source_stages, list) or not all(
        isinstance(item, str) for item in source_stages
    ):
        return None, _make_dropped_from_raw(
            raw, reason="invalid_schema_fields: source_stages must be a list of strings"
        )

    finding = Finding(
        finding_id=raw["finding_id"].strip(),
        severity=severity,
        category=raw["category"].strip(),
        path=raw["path"],
        line_start=line_start,
        line_end=line_end,
        side=side,
        title=raw["title"].strip(),
        evidence=raw["evidence"],
        why_it_matters=raw["why_it_matters"],
        suggested_fix=raw["suggested_fix"],
        verification_proof=raw["verification_proof"],
        source_stages=list(source_stages),
        schema_version=SCHEMA_VERSION,
    )
    return finding, None


def parse_judge_verdict(raw_output: str) -> JudgeVerdict:
    """Parse raw Stage 3 Judge output into a typed ``JudgeVerdict``.

    Supports direct JSON, fenced Markdown JSON, or extracted JSON objects.
    Raises ``JudgeParseError`` when the root verdict structure is missing or
    malformed; invalid individual candidate items in ``findings`` are demoted
    to ``dropped_deterministic`` instead of discarding valid sibling findings.
    """
    payload, parse_mode = _extract_json_payload(raw_output)

    missing_top = sorted(_TOP_LEVEL_REQUIRED_KEYS - set(payload.keys()))
    if missing_top:
        raise JudgeParseError(
            f"Judge verdict missing required keys: {', '.join(missing_top)}"
        )

    schema_version = payload.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise JudgeParseError(
            f"Unsupported Judge verdict schema_version: {schema_version!r}"
        )

    recommendation = payload.get("recommendation")
    if recommendation not in VALID_RECOMMENDATIONS:
        raise JudgeParseError(
            f"Invalid Judge recommendation {recommendation!r}; "
            f"expected one of {', '.join(VALID_RECOMMENDATIONS)}"
        )

    summary_markdown = payload.get("summary_markdown")
    if not isinstance(summary_markdown, str):
        raise JudgeParseError("Judge summary_markdown must be a string")

    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        raise JudgeParseError("Judge findings must be a list")

    raw_dropped = payload.get("dropped_findings")
    if not isinstance(raw_dropped, list):
        raise JudgeParseError("Judge dropped_findings must be a list")

    parse_errors: list[str] = []
    extra_keys = sorted(set(payload.keys()) - _TOP_LEVEL_REQUIRED_KEYS)
    if extra_keys:
        parse_errors.append(
            f"Ignored unexpected top-level Judge keys: {', '.join(extra_keys)}"
        )

    findings: list[Finding] = []
    dropped_deterministic: list[DroppedFinding] = []
    for idx, item in enumerate(raw_findings):
        finding, dropped = _validate_candidate_finding(item)
        if finding is not None:
            findings.append(finding)
        elif dropped is not None:
            dropped_deterministic.append(dropped)
            parse_errors.append(f"findings[{idx}] demoted: {dropped.reason}")

    dropped_judge: list[DroppedFinding] = []
    for idx, item in enumerate(raw_dropped):
        if not isinstance(item, Mapping):
            parse_errors.append(
                f"dropped_findings[{idx}] ignored: expected object, got {type(item).__name__}"
            )
            continue
        ls_raw = item.get("line_start")
        line_start = ls_raw if _is_strict_int(ls_raw) and ls_raw >= 1 else None
        src_stage = item.get("source_stage")
        src_stage_str = src_stage if isinstance(src_stage, str) else ""
        dropped_judge.append(
            DroppedFinding(
                title=str(item.get("title", "")) if item.get("title") is not None else "",
                path=str(item.get("path", "")) if item.get("path") is not None else "",
                line_start=line_start,
                source_stage=src_stage_str,
                source_stages=[src_stage_str] if src_stage_str else [],
                reason=str(item.get("reason", "")) if item.get("reason") is not None else "",
                raw=_sanitize_raw_item(item),
                schema_version=SCHEMA_VERSION,
            )
        )

    return JudgeVerdict(
        schema_version=schema_version,
        recommendation=recommendation,
        summary_markdown=summary_markdown,
        findings=findings,
        dropped_findings=dropped_judge,
        dropped_deterministic=dropped_deterministic,
        parse_mode=parse_mode,
        parse_errors=parse_errors,
    )


def _normalize_finding_path(raw_path: str) -> str | None:
    """Validate and normalize a repo-relative POSIX path, or return None if unsafe."""
    if not isinstance(raw_path, str):
        return None
    stripped = raw_path.strip()
    if not stripped:
        return None
    if "\x00" in stripped or "\\" in stripped or stripped.startswith("/"):
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in stripped):
        return None
    if len(stripped) >= 2 and stripped[1] == ":" and stripped[0].isalpha():
        return None
    if stripped.endswith("/"):
        return None
    while stripped.startswith("./"):
        stripped = stripped[2:]
    if not stripped:
        return None
    parts = stripped.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return "/".join(parts)


def _validate_git_ref(ref: str, *, allow_worktree: bool = False) -> str:
    if not isinstance(ref, str) or not ref:
        raise ValueError("Git ref must be a non-empty string")
    if ref.startswith("-"):
        raise ValueError(f"Git ref must not start with '-': {ref!r}")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in ref):
        raise ValueError(f"Git ref contains whitespace or control chars: {ref!r}")
    if ref == "WORKTREE" and not allow_worktree:
        raise ValueError("'WORKTREE' is not valid in this git ref position")
    return ref


def _run_git_bytes(repo_path: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo_path), "-c", "core.fsmonitor=false", *args],
        capture_output=True,
        check=False,
    )


def _inspect_worktree_file(repo_path: Path, relpath: str) -> _BlobInfo:
    parts = relpath.split("/")
    current = repo_path
    for part in parts:
        current = current / part
        if current.is_symlink():
            return _BlobInfo(
                exists=True,
                is_regular=False,
                is_binary=False,
                line_count=0,
                reason="non_regular_file",
            )
    resolved = current.resolve()
    if not resolved.is_relative_to(repo_path):
        return _BlobInfo(
            exists=False,
            is_regular=False,
            is_binary=False,
            line_count=0,
            reason="invalid_path",
        )
    if not resolved.exists():
        return _BlobInfo(
            exists=False,
            is_regular=False,
            is_binary=False,
            line_count=0,
            reason="missing_path_at_head",
        )
    if not resolved.is_file():
        return _BlobInfo(
            exists=True,
            is_regular=False,
            is_binary=False,
            line_count=0,
            reason="non_regular_file",
        )
    raw_bytes = resolved.read_bytes()
    if b"\x00" in raw_bytes:
        return _BlobInfo(
            exists=True,
            is_regular=True,
            is_binary=True,
            line_count=0,
            reason="binary_file",
        )
    return _BlobInfo(
        exists=True,
        is_regular=True,
        is_binary=False,
        line_count=len(raw_bytes.splitlines()),
    )


def _inspect_git_blob(
    repo_path: Path,
    rev: str,
    relpath: str,
    *,
    missing_reason: str,
    cache: dict[tuple[str, str], _BlobInfo],
) -> _BlobInfo:
    cache_key = (rev, relpath)
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    if rev == "WORKTREE":
        info = _inspect_worktree_file(repo_path, relpath)
        cache[cache_key] = info
        return info

    tree_proc = _run_git_bytes(
        repo_path, ["ls-tree", "-z", "--end-of-options", rev, "--", relpath]
    )
    if tree_proc.returncode != 0:
        err = tree_proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git ls-tree failed for {rev!r}: {err}")

    listing = tree_proc.stdout
    if not listing:
        info = _BlobInfo(
            exists=False,
            is_regular=False,
            is_binary=False,
            line_count=0,
            reason=missing_reason,
        )
        cache[cache_key] = info
        return info

    first_entry = listing.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    header, _, entry_path = first_entry.partition("\t")
    parts = header.split()
    if len(parts) < 3 or entry_path != relpath:
        info = _BlobInfo(
            exists=False,
            is_regular=False,
            is_binary=False,
            line_count=0,
            reason=missing_reason,
        )
        cache[cache_key] = info
        return info

    mode, obj_type, blob_sha = parts[0], parts[1], parts[2]
    if obj_type != "blob" or mode not in ("100644", "100755"):
        info = _BlobInfo(
            exists=True,
            is_regular=False,
            is_binary=False,
            line_count=0,
            reason="non_regular_file",
        )
        cache[cache_key] = info
        return info

    blob_proc = _run_git_bytes(
        repo_path, ["cat-file", "-p", "--end-of-options", blob_sha]
    )
    if blob_proc.returncode != 0:
        info = _BlobInfo(
            exists=True,
            is_regular=False,
            is_binary=False,
            line_count=0,
            reason="binary_or_unreadable",
        )
        cache[cache_key] = info
        return info

    raw_bytes = blob_proc.stdout
    if b"\x00" in raw_bytes:
        info = _BlobInfo(
            exists=True,
            is_regular=True,
            is_binary=True,
            line_count=0,
            reason="binary_file",
        )
        cache[cache_key] = info
        return info

    info = _BlobInfo(
        exists=True,
        is_regular=True,
        is_binary=False,
        line_count=len(raw_bytes.splitlines()),
    )
    cache[cache_key] = info
    return info


def _build_file_diff_indexes(
    file_diffs: Sequence[FileDiff],
) -> tuple[dict[str, FileDiff], dict[str, FileDiff]]:
    by_path: dict[str, FileDiff] = {}
    by_old_path: dict[str, FileDiff] = {}
    for fd in file_diffs:
        norm = _normalize_finding_path(fd.path)
        if norm is not None:
            by_path[norm] = fd
        if fd.old_path:
            norm_old = _normalize_finding_path(fd.old_path)
            if norm_old is not None:
                by_old_path[norm_old] = fd
    return by_path, by_old_path


def _commentable_lines_for_side(fd: FileDiff, side: str) -> set[int]:
    if fd.is_binary:
        return set()
    if side == "RIGHT":
        if fd.right_commentable_lines:
            return fd.right_commentable_lines
        lines: set[int] = set()
        for hunk in fd.hunks:
            if hunk.right_lines:
                lines |= hunk.right_lines
            elif hunk.new_count > 0:
                lines.update(range(hunk.new_start, hunk.new_start + hunk.new_count))
        return lines

    if fd.left_commentable_lines:
        return fd.left_commentable_lines
    lines = set()
    for hunk in fd.hunks:
        if hunk.left_lines:
            lines |= hunk.left_lines
        elif hunk.old_count > 0:
            lines.update(range(hunk.old_start, hunk.old_start + hunk.old_count))
    return lines


def _is_inline_eligible(
    finding: Finding,
    by_path: dict[str, FileDiff],
    by_old_path: dict[str, FileDiff],
) -> bool:
    fd = by_path.get(finding.path)
    if fd is None and finding.side == "LEFT":
        fd = by_old_path.get(finding.path)
    if fd is None or fd.is_binary:
        return False
    commentable = _commentable_lines_for_side(fd, finding.side)
    if not commentable:
        return False
    return any(finding.line_start <= ln <= finding.line_end for ln in commentable)


def _normalize_anchor_text(text: str) -> str:
    lowered = text.strip().lower()
    lowered = _LINE_REF_RE.sub("line", lowered)
    lowered = _COLON_LINE_RE.sub("", lowered)
    return _WS_RE.sub(" ", lowered).strip()


def compute_finding_fingerprint(finding: Finding) -> str:
    """Compute a stable cross-round SHA-256 fingerprint resilient to line shifts."""
    norm_path = _normalize_finding_path(finding.path) or finding.path.strip()
    norm_category = _WS_RE.sub(" ", finding.category.strip().lower())
    norm_title = _normalize_anchor_text(finding.title)
    norm_evidence = _normalize_anchor_text(finding.evidence)
    canonical = "\x1f".join(
        (
            norm_path,
            finding.side,
            norm_category,
            norm_title,
            norm_evidence,
        )
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def _ranges_overlap(a: Finding, b: Finding) -> bool:
    return a.line_start <= b.line_end and b.line_start <= a.line_end


def _are_duplicates(a: Finding, b: Finding) -> bool:
    if a.path != b.path or a.side != b.side:
        return False
    if a.fingerprint == b.fingerprint:
        return True
    if not _ranges_overlap(a, b):
        return False
    norm_cat_a = _WS_RE.sub(" ", a.category.strip().lower())
    norm_cat_b = _WS_RE.sub(" ", b.category.strip().lower())
    if norm_cat_a == norm_cat_b:
        return True
    return _normalize_anchor_text(a.title) == _normalize_anchor_text(b.title)


def _deduplicate_findings(
    findings: list[Finding],
) -> tuple[list[Finding], list[DroppedFinding]]:
    if len(findings) <= 1:
        return list(findings), []

    indexed = list(enumerate(findings))
    indexed.sort(
        key=lambda item: (-SEVERITY_RANK[item[1].severity], item[0])
    )

    kept: list[tuple[int, Finding]] = []
    dropped: list[DroppedFinding] = []

    for orig_idx, candidate in indexed:
        matched_winner: Finding | None = None
        for _, existing in kept:
            if _are_duplicates(existing, candidate):
                matched_winner = existing
                break
        if matched_winner is None:
            kept.append((orig_idx, candidate))
        else:
            merged_stages = list(
                dict.fromkeys([*matched_winner.source_stages, *candidate.source_stages])
            )
            matched_winner.source_stages = merged_stages
            dropped.append(_make_dropped_from_finding(candidate, reason="duplicate"))

    kept.sort(key=lambda item: item[0])
    return [item[1] for item in kept], dropped


def _glob_match(pattern: str, relpath: str) -> bool:
    norm_pat = pattern.replace("\\", "/").lstrip("/")
    norm_path = relpath.replace("\\", "/").lstrip("/")
    if not norm_pat or not norm_path:
        return False

    pat_parts = [p for p in norm_pat.split("/") if p]
    path_parts = [p for p in norm_path.split("/") if p]
    if not pat_parts or not path_parts:
        return False

    if len(pat_parts) == 1 and "**" not in pat_parts[0]:
        return fnmatchcase(path_parts[-1], pat_parts[0])

    memo: dict[tuple[int, int], bool] = {}

    def match_at(pi: int, si: int) -> bool:
        key = (pi, si)
        if key in memo:
            return memo[key]
        if pi == len(pat_parts) and si == len(path_parts):
            res = True
        elif pi == len(pat_parts):
            res = False
        elif pat_parts[pi] == "**":
            res = match_at(pi + 1, si) or (
                si < len(path_parts) and match_at(pi, si + 1)
            )
        elif si == len(path_parts):
            res = False
        else:
            res = fnmatchcase(path_parts[si], pat_parts[pi]) and match_at(
                pi + 1, si + 1
            )
        memo[key] = res
        return res

    return match_at(0, 0)


def _format_suppression_rule(rule: SuppressionRule) -> str:
    parts: list[str] = []
    if rule.path_glob is not None:
        parts.append(f"path_glob={rule.path_glob}")
    if rule.category is not None:
        parts.append(f"category={rule.category}")
    if rule.severity is not None:
        parts.append(f"severity={rule.severity}")
    if rule.title_pattern is not None:
        parts.append(f"title_pattern={rule.title_pattern}")
    summary = ", ".join(parts) if parts else "suppression_rule"
    if rule.reason:
        return f"{summary} ({rule.reason})"
    return summary


def _matches_suppression_rule(finding: Finding, rule: SuppressionRule) -> bool:
    if rule.path_glob is not None and not _glob_match(rule.path_glob, finding.path):
        return False
    if rule.category is not None:
        if finding.category.strip().lower() != rule.category.strip().lower():
            return False
    if rule.severity is not None:
        if finding.severity.lower() != rule.severity.strip().lower():
            return False
    if rule.title_pattern is not None:
        try:
            if re.search(rule.title_pattern, finding.title) is None:
                return False
        except re.error:
            return False
    return True


def _apply_suppressions(
    findings: list[Finding],
    suppressions: Sequence[SuppressionRule],
) -> tuple[list[Finding], list[Finding]]:
    if not suppressions:
        return findings, []

    active: list[Finding] = []
    suppressed: list[Finding] = []
    for finding in findings:
        matched_rule: SuppressionRule | None = None
        for rule in suppressions:
            if _matches_suppression_rule(finding, rule):
                matched_rule = rule
                break
        if matched_rule is None:
            active.append(finding)
        else:
            finding.status = "suppressed"
            finding.inline_selected = False
            finding.suppression_rule = _format_suppression_rule(matched_rule)
            suppressed.append(finding)
    return active, suppressed


def _apply_cross_round_lifecycle(
    active_findings: list[Finding],
    suppressed_findings: list[Finding],
    prior_findings: Sequence[Finding | Mapping[str, Any]] | None,
) -> list[Finding]:
    if not prior_findings:
        for finding in active_findings:
            finding.status = "new"
        return []

    prior_active: dict[str, Finding] = {}
    for item in prior_findings:
        pf = _copy_finding(item) if isinstance(item, Finding) else Finding.from_dict(item)
        if not pf.fingerprint:
            pf.fingerprint = compute_finding_fingerprint(pf)
        if pf.status in {"new", "persisting"} and pf.fingerprint not in prior_active:
            prior_active[pf.fingerprint] = pf

    current_active_fps = {f.fingerprint for f in active_findings}
    current_suppressed_fps = {f.fingerprint for f in suppressed_findings}

    for finding in active_findings:
        finding.status = "persisting" if finding.fingerprint in prior_active else "new"

    resolved: list[Finding] = []
    for fp, prior in prior_active.items():
        if fp not in current_active_fps and fp not in current_suppressed_fps:
            resolved_copy = _copy_finding(prior)
            resolved_copy.status = "resolved"
            resolved_copy.inline_selected = False
            resolved.append(resolved_copy)
    return resolved


def _select_inline_findings(
    verified_findings: list[Finding],
    *,
    max_inline_comments: int,
) -> list[Finding]:
    budget = max(0, max_inline_comments)
    for finding in verified_findings:
        finding.inline_selected = False
    if budget == 0:
        return []

    candidates = [
        finding
        for finding in verified_findings
        if finding.inline_eligible and finding.severity in INLINE_ELIGIBLE_SEVERITIES
    ]
    candidates.sort(
        key=lambda f: (
            -SEVERITY_RANK[f.severity],
            f.path,
            f.line_start,
            f.line_end,
            f.finding_id,
        )
    )
    selected = candidates[:budget]
    for finding in selected:
        finding.inline_selected = True
    return selected


def verify_judge_verdict(
    verdict: JudgeVerdict | str,
    *,
    repo: str | Path,
    diff_ctx: DiffContext,
    repo_policy: RepoPolicy | None = None,
    prior_findings: Sequence[Finding | Mapping[str, Any]] | None = None,
) -> VerificationReport:
    """Run zero-LLM deterministic Stage 4 verification on a Stage 3 Judge verdict."""
    parsed_verdict = (
        parse_judge_verdict(verdict) if isinstance(verdict, str) else verdict
    )

    repo_path = Path(repo).resolve()
    head_rev = _validate_git_ref(diff_ctx.head_sha, allow_worktree=True)
    left_source = diff_ctx.merge_base_sha or diff_ctx.base_sha
    left_rev = _validate_git_ref(left_source, allow_worktree=False)

    by_path, by_old_path = _build_file_diff_indexes(diff_ctx.file_diffs)
    blob_cache: dict[tuple[str, str], _BlobInfo] = {}

    dropped_deterministic: list[DroppedFinding] = [
        DroppedFinding.from_dict(d.to_dict())
        for d in parsed_verdict.dropped_deterministic
    ]
    notes: list[str] = list(parsed_verdict.parse_errors)

    valid_findings: list[Finding] = []
    for raw_finding in parsed_verdict.findings:
        finding = _copy_finding(raw_finding)

        if finding.severity not in VALID_SEVERITIES:
            dropped_deterministic.append(
                _make_dropped_from_finding(finding, reason="invalid_severity")
            )
            continue
        if finding.side not in VALID_SIDES:
            dropped_deterministic.append(
                _make_dropped_from_finding(finding, reason="invalid_side")
            )
            continue
        if (
            not _is_strict_int(finding.line_start)
            or not _is_strict_int(finding.line_end)
            or finding.line_start < 1
            or finding.line_end < 1
            or finding.line_start > finding.line_end
        ):
            dropped_deterministic.append(
                _make_dropped_from_finding(finding, reason="invalid_line_range")
            )
            continue

        norm_path = _normalize_finding_path(finding.path)
        if norm_path is None:
            dropped_deterministic.append(
                _make_dropped_from_finding(finding, reason="invalid_path")
            )
            continue
        finding.path = norm_path

        if finding.side == "RIGHT":
            rev = head_rev
            lookup_path = norm_path
            missing_reason = "missing_path_at_head"
        else:
            rev = left_rev
            fd_match = by_path.get(norm_path)
            if (
                fd_match is not None
                and fd_match.status in ("R", "C")
                and fd_match.old_path
            ):
                norm_old = _normalize_finding_path(fd_match.old_path)
                lookup_path = norm_old or norm_path
            else:
                lookup_path = norm_path
            missing_reason = "missing_path_at_base"

        blob = _inspect_git_blob(
            repo_path,
            rev,
            lookup_path,
            missing_reason=missing_reason,
            cache=blob_cache,
        )
        if not blob.exists or not blob.is_regular:
            dropped_deterministic.append(
                _make_dropped_from_finding(finding, reason=blob.reason or missing_reason)
            )
            continue

        fd_diff = by_path.get(norm_path)
        if fd_diff is None and finding.side == "LEFT":
            fd_diff = by_old_path.get(norm_path)
        if blob.is_binary or (fd_diff is not None and fd_diff.is_binary):
            dropped_deterministic.append(
                _make_dropped_from_finding(finding, reason="binary_file")
            )
            continue

        if blob.line_count == 0:
            dropped_deterministic.append(
                _make_dropped_from_finding(finding, reason="empty_file")
            )
            continue

        if finding.line_end > blob.line_count:
            dropped_deterministic.append(
                _make_dropped_from_finding(
                    finding,
                    reason=(
                        f"line_out_of_bounds: cited {finding.line_start}-{finding.line_end} "
                        f"> max_lines={blob.line_count}"
                    ),
                )
            )
            continue

        finding.inline_eligible = _is_inline_eligible(finding, by_path, by_old_path)
        finding.fingerprint = compute_finding_fingerprint(finding)
        valid_findings.append(finding)

    deduped_findings, duplicate_drops = _deduplicate_findings(valid_findings)
    dropped_deterministic.extend(duplicate_drops)

    suppressions = repo_policy.suppressions if repo_policy is not None else []
    active_findings, suppressed_findings = _apply_suppressions(
        deduped_findings, suppressions
    )

    resolved_findings = _apply_cross_round_lifecycle(
        active_findings, suppressed_findings, prior_findings
    )

    max_inline = (
        repo_policy.max_inline_comments
        if repo_policy is not None
        else DEFAULT_MAX_INLINE_COMMENTS
    )
    inline_findings = _select_inline_findings(
        active_findings, max_inline_comments=max_inline
    )

    blockers = sum(1 for f in active_findings if f.severity == "blocker")
    should_fix = sum(1 for f in active_findings if f.severity == "should_fix")
    subtract = sum(1 for f in active_findings if f.severity == "subtract")
    nits = sum(1 for f in active_findings if f.severity == "nit")
    dropped_judge_count = len(parsed_verdict.dropped_findings)

    counts = {
        "blockers": blockers,
        "should_fix": should_fix,
        "subtract": subtract,
        "nits": nits,
        "verified": len(active_findings),
        "new": sum(1 for f in active_findings if f.status == "new"),
        "persisting": sum(1 for f in active_findings if f.status == "persisting"),
        "suppressed": len(suppressed_findings),
        "resolved": len(resolved_findings),
        "dropped_deterministic": len(dropped_deterministic),
        "dropped_judge": dropped_judge_count,
        "dropped": len(dropped_deterministic) + dropped_judge_count,
        "inline_eligible": sum(1 for f in active_findings if f.inline_eligible),
        "inline_selected": len(inline_findings),
    }

    recommendation = parsed_verdict.recommendation
    if blockers > 0 and recommendation != "Changes Requested":
        notes.append(
            f"Recommendation adjusted from {recommendation!r} to 'Changes Requested' "
            f"because {blockers} verified blocker(s) remain."
        )
        recommendation = "Changes Requested"
    elif (
        recommendation == "Changes Requested"
        and blockers == 0
        and should_fix == 0
        and (dropped_deterministic or suppressed_findings)
    ):
        notes.append(
            "Recommendation adjusted from 'Changes Requested' to 'Comment' because "
            "all blocking/should-fix claims were dropped or suppressed."
        )
        recommendation = "Comment"

    dropped_judge_copies = [
        DroppedFinding.from_dict(d.to_dict()) for d in parsed_verdict.dropped_findings
    ]

    return VerificationReport(
        schema_version=SCHEMA_VERSION,
        recommendation=recommendation,
        summary_markdown=parsed_verdict.summary_markdown,
        verified_findings=active_findings,
        inline_findings=inline_findings,
        suppressed_findings=suppressed_findings,
        resolved_findings=resolved_findings,
        dropped_deterministic=dropped_deterministic,
        dropped_judge=dropped_judge_copies,
        dropped_judge_count=dropped_judge_count,
        counts=counts,
        notes=notes,
        parse_mode=parsed_verdict.parse_mode,
    )
