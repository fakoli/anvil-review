"""Typed Finding schema and Stage 4 zero-LLM deterministic verification gate."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
from typing import Any

from .git_context import DiffContext, FileDiff
from .models import ReviewSummary
from .policy import (
    RepoPolicy,
    SuppressionRule,
    _normalize_safe_repo_relpath,
    glob_match,
)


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

PROVENANCE_STAGE_NAME = "evidence_provenance"
PROVENANCE_CATEGORIES: frozenset[str] = frozenset({"governance", "evidence"})
PROVENANCE_SEVERITIES: tuple[str, ...] = ("blocker", "should_fix", "nit")
_PROVENANCE_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "summary_markdown",
        "findings",
    }
)

_TOP_LEVEL_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "recommendation",
        "summary_markdown",
        "findings",
        "dropped_findings",
    }
)

CANDIDATE_CLAIM_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "path",
        "side",
        "line_start",
        "line_end",
        "severity",
        "category",
        "title",
    }
)
DEFAULT_PREFILTER_LINE_TOLERANCE = 3
_MAX_CANDIDATE_CLAIMS = 500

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
_PROVENANCE_FINDING_REQUIRED_KEYS: frozenset[str] = (
    _FINDING_REQUIRED_KEYS - {"source_stages"}
)

_MAX_JUDGE_OUTPUT_CHARS = 2_000_000
_MAX_JSON_DECODE_ATTEMPTS = 64
_MAX_JSON_CANDIDATES = 32
_MAX_TITLE_PATTERN_LEN = 256
_MAX_RAW_KEYS = 32
_MAX_RAW_KEY_LEN = 100

_FENCE_OPEN_RE = re.compile(r"```([a-zA-Z0-9_-]*)\s*\r?\n")
_CANDIDATE_CLAIMS_MARKER_RE = re.compile(
    r"(?im)^[ \t]*(?:#{1,6}[ \t]+)?(?:(?P<fence>`{3,})[ \t]*)?"
    r"(?:\*{1,2}|_{1,2})?CANDIDATE_CLAIMS_JSON(?:\*{1,2}|_{1,2})?[ \t]*:?[ \t]*"
    r"(?:\*{1,2}|_{1,2})?[ \t]*(?P<tail>.*)$"
)
_LINE_REF_RE = re.compile(
    r"\b(?:lines?|ln)\s*(?:#\s*)?\d+(?:\s*[-–:]\s*\d+)?\b",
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
    contract_ref: str | None = None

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
            contract_ref=_normalize_raw_contract_ref(data.get("contract_ref")),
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
    fingerprint: str = ""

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
            fingerprint=str(data.get("fingerprint", "")),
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
class PriorRoundContext:
    """Bounded prior-round verification and convergence-guard state."""

    prior_findings: list[Finding] = field(default_factory=list)
    prior_resolved: list[Finding] = field(default_factory=list)
    prior_suppressed: list[Finding] = field(default_factory=list)
    prior_dropped: list[DroppedFinding] = field(default_factory=list)


@dataclass(slots=True)
class CandidateClaim:
    """Normalized Stage 2 candidate claim parsed from ``CANDIDATE_CLAIMS_JSON``."""

    path: str
    side: str
    line_start: int
    line_end: int
    severity: str
    category: str
    title: str
    source_stages: list[str] = field(default_factory=list)
    related_titles: list[str] = field(default_factory=list)
    inline_eligible: bool = False
    suppression_rule: str | None = None
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Serialize the CandidateClaim to a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CandidateClaim:
        """Reconstruct a CandidateClaim from a serialized dictionary."""
        if not isinstance(data, Mapping):
            raise ValueError("CandidateClaim payload must be a mapping")
        line_start = data["line_start"]
        line_end = data["line_end"]
        if not _is_strict_int(line_start) or not _is_strict_int(line_end):
            raise ValueError("CandidateClaim line_start and line_end must be integers")
        return cls(
            path=str(data["path"]),
            side=str(data["side"]),
            line_start=line_start,
            line_end=line_end,
            severity=str(data["severity"]),
            category=str(data["category"]),
            title=str(data["title"]),
            source_stages=[str(s) for s in data.get("source_stages", [])],
            related_titles=[str(t) for t in data.get("related_titles", [])],
            inline_eligible=bool(data.get("inline_eligible", False)),
            suppression_rule=(
                str(data["suppression_rule"])
                if data.get("suppression_rule") is not None
                else None
            ),
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
        )


@dataclass(slots=True)
class PreFilterResult:
    """Zero-LLM Stage 2.5 deterministic pre-filter output."""

    schema_version: str = SCHEMA_VERSION
    specialist_status: dict[str, str] = field(default_factory=dict)
    all_structured_valid: bool = False
    has_any_structured: bool = False
    candidates: list[CandidateClaim] = field(default_factory=list)
    suppressed_claims: list[CandidateClaim] = field(default_factory=list)
    dropped_claims: list[DroppedFinding] = field(default_factory=list)
    actionable_count: int = 0
    non_actionable_count: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the PreFilterResult to a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PreFilterResult:
        """Reconstruct a PreFilterResult from a serialized dictionary."""
        if not isinstance(data, Mapping):
            raise ValueError("PreFilterResult payload must be a mapping")
        return cls(
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
            specialist_status={
                str(k): str(v) for k, v in (data.get("specialist_status") or {}).items()
            },
            all_structured_valid=bool(data.get("all_structured_valid", False)),
            has_any_structured=bool(data.get("has_any_structured", False)),
            candidates=[
                CandidateClaim.from_dict(item)
                for item in (data.get("candidates") or [])
            ],
            suppressed_claims=[
                CandidateClaim.from_dict(item)
                for item in (data.get("suppressed_claims") or [])
            ],
            dropped_claims=[
                DroppedFinding.from_dict(item)
                for item in (data.get("dropped_claims") or [])
            ],
            actionable_count=int(data.get("actionable_count", 0)),
            non_actionable_count=int(data.get("non_actionable_count", 0)),
            counts={str(k): int(v) for k, v in (data.get("counts") or {}).items()},
            notes=[str(n) for n in (data.get("notes") or [])],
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


def _normalize_raw_contract_ref(value: Any) -> str | None:
    """Normalize an optional Finding.contract_ref string, returning None when absent/empty."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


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
        contract_ref=_normalize_raw_contract_ref(finding.contract_ref),
    )


def _sanitize_raw_item(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        return {"value": repr(raw)[:200]}
    sanitized: dict[str, Any] = {}
    for idx, (key, val) in enumerate(raw.items()):
        if idx >= _MAX_RAW_KEYS:
            break
        skey = str(key)[:_MAX_RAW_KEY_LEN]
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
    dropped_title = str(raw.get("title", "")) if raw.get("title") is not None else ""
    dropped_path = str(raw.get("path", "")) if raw.get("path") is not None else ""
    return DroppedFinding(
        title=dropped_title,
        path=dropped_path,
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
        fingerprint=compute_dropped_fingerprint(
            {"path": dropped_path, "title": dropped_title}
        ),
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
        fingerprint=compute_dropped_fingerprint(
            {"path": finding.path, "title": finding.title}
        ),
    )


def _candidate_verdict_rank(
    candidate: dict[str, Any],
    source_priority: int,
    *,
    required_keys: frozenset[str] = _TOP_LEVEL_REQUIRED_KEYS,
    signal_keys: tuple[str, ...] = ("findings", "recommendation", "schema_version"),
) -> tuple[int, int]:
    keys = set(candidate.keys())
    if required_keys <= keys and candidate.get("schema_version") == SCHEMA_VERSION:
        tier = 0
    elif required_keys <= keys:
        tier = 1
    elif any(key in keys for key in signal_keys):
        tier = 2
    else:
        tier = 3
    return tier, source_priority


def _has_closing_fence(text: str, pos: int) -> bool:
    length = len(text)
    while pos < length and text[pos].isspace():
        pos += 1
    return text.startswith("```", pos)


def _extract_json_payload(
    raw_output: str,
    *,
    required_keys: frozenset[str] = _TOP_LEVEL_REQUIRED_KEYS,
    signal_keys: tuple[str, ...] = ("findings", "recommendation", "schema_version"),
    error_label: str = "Judge",
) -> tuple[dict[str, Any], str]:
    if not isinstance(raw_output, str) or not raw_output.strip():
        raise JudgeParseError(f"{error_label} output is empty")
    if len(raw_output) > _MAX_JUDGE_OUTPUT_CHARS:
        raise JudgeParseError(
            f"{error_label} output exceeds maximum size ({len(raw_output)} > {_MAX_JUDGE_OUTPUT_CHARS})"
        )

    stripped = raw_output.strip()
    try:
        direct = json.loads(stripped)
    except json.JSONDecodeError as direct_exc:
        direct_err = str(direct_exc)
    else:
        if isinstance(direct, dict):
            return direct, "json"
        raise JudgeParseError(
            f"{error_label} JSON root must be an object, got {type(direct).__name__}"
        )

    decoder = json.JSONDecoder()
    length = len(raw_output)
    candidates: list[tuple[tuple[int, int], int, dict[str, Any], str]] = []
    decode_failures = 0
    order = 0

    for match in _FENCE_OPEN_RE.finditer(raw_output):
        if len(candidates) >= _MAX_JSON_CANDIDATES or decode_failures >= _MAX_JSON_DECODE_ATTEMPTS:
            break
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
            decode_failures += 1
            continue
        if isinstance(parsed, dict) and _has_closing_fence(raw_output, end_idx):
            rank = _candidate_verdict_rank(
                parsed,
                priority,
                required_keys=required_keys,
                signal_keys=signal_keys,
            )
            candidates.append((rank, order, parsed, "fenced_json"))
            order += 1

    # Return immediately only when a fenced block is already a complete verdict candidate.
    if candidates:
        best_fenced = min(candidates, key=lambda item: (item[0], item[1]))
        if best_fenced[0][0] <= 1:
            return best_fenced[2], "fenced_json"

    idx = 0
    while (
        idx < length
        and len(candidates) < _MAX_JSON_CANDIDATES
        and decode_failures < _MAX_JSON_DECODE_ATTEMPTS
    ):
        brace_idx = raw_output.find("{", idx)
        if brace_idx == -1:
            break
        try:
            parsed, end_idx = decoder.raw_decode(raw_output, brace_idx)
        except json.JSONDecodeError as exc:
            decode_failures += 1
            # If raw_decode failed at EOF, inner nested '{' prefixes would only re-scan to EOF.
            if exc.pos >= length - 1:
                break
            idx = brace_idx + 1
            continue
        if isinstance(parsed, dict):
            rank = _candidate_verdict_rank(
                parsed,
                3,
                required_keys=required_keys,
                signal_keys=signal_keys,
            )
            candidates.append((rank, order, parsed, "extracted_json"))
            order += 1
        idx = max(end_idx, brace_idx + 1)

    if candidates:
        best = min(candidates, key=lambda item: (item[0], item[1]))
        if best[0][0] <= 2 or len(candidates) == 1:
            return best[2], best[3]

    raise JudgeParseError(f"Could not parse {error_label} JSON output: {direct_err}")


def _validate_candidate_finding(
    raw: Any,
    *,
    provenance_mode: bool = False,
) -> tuple[Finding | None, DroppedFinding | None]:
    def _drop(reason: str) -> DroppedFinding:
        dropped = _make_dropped_from_raw(raw, reason=reason)
        if provenance_mode:
            dropped.source_stage = PROVENANCE_STAGE_NAME
            dropped.source_stages = [PROVENANCE_STAGE_NAME]
        return dropped

    if not isinstance(raw, Mapping):
        return None, _drop("invalid_schema_fields")

    required_keys = (
        _PROVENANCE_FINDING_REQUIRED_KEYS if provenance_mode else _FINDING_REQUIRED_KEYS
    )
    missing = sorted(required_keys - set(raw.keys()))
    if missing:
        return None, _drop(f"invalid_schema_fields: missing {', '.join(missing)}")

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
    non_empty_str_fields = (
        ("finding_id", "path", "title")
        if provenance_mode
        else ("finding_id", "category", "path", "title")
    )
    for field_name in str_fields:
        val = raw.get(field_name)
        if not isinstance(val, str):
            return None, _drop(f"invalid_schema_fields: {field_name} must be a string")
        if field_name in non_empty_str_fields and not val.strip():
            return None, _drop(f"invalid_schema_fields: {field_name} must be non-empty")

    severity = raw["severity"]
    allowed_sevs = PROVENANCE_SEVERITIES if provenance_mode else VALID_SEVERITIES
    if severity not in allowed_sevs:
        return None, _drop("invalid_severity")

    side = raw["side"]
    if side not in VALID_SIDES:
        return None, _drop("invalid_side")

    line_start = raw["line_start"]
    line_end = raw["line_end"]
    if not _is_strict_int(line_start) or not _is_strict_int(line_end):
        return None, _drop("invalid_schema_fields: line_start/line_end must be integers")
    if line_start < 1 or line_end < 1 or line_start > line_end:
        return None, _drop("invalid_line_range")

    if provenance_mode:
        raw_cat = raw["category"].strip().lower()
        category = raw_cat if raw_cat in PROVENANCE_CATEGORIES else "evidence"
        norm_stages = [PROVENANCE_STAGE_NAME]
    else:
        category = raw["category"].strip()
        source_stages = raw["source_stages"]
        if not isinstance(source_stages, list) or not all(
            isinstance(item, str) for item in source_stages
        ):
            return None, _drop("invalid_schema_fields: source_stages must be a list of strings")
        norm_stages = list(source_stages)

    finding = Finding(
        finding_id=raw["finding_id"].strip(),
        severity=severity,
        category=category,
        path=raw["path"],
        line_start=line_start,
        line_end=line_end,
        side=side,
        title=raw["title"].strip(),
        evidence=raw["evidence"],
        why_it_matters=raw["why_it_matters"],
        suggested_fix=raw["suggested_fix"],
        verification_proof=raw["verification_proof"],
        source_stages=norm_stages,
        schema_version=SCHEMA_VERSION,
        contract_ref=_normalize_raw_contract_ref(raw.get("contract_ref")),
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
        dropped_title = str(item.get("title", "")) if item.get("title") is not None else ""
        dropped_path = str(item.get("path", "")) if item.get("path") is not None else ""
        dropped_judge.append(
            DroppedFinding(
                title=dropped_title,
                path=dropped_path,
                line_start=line_start,
                source_stage=src_stage_str,
                source_stages=[src_stage_str] if src_stage_str else [],
                reason=str(item.get("reason", "")) if item.get("reason") is not None else "",
                raw=_sanitize_raw_item(item),
                schema_version=SCHEMA_VERSION,
                fingerprint=compute_dropped_fingerprint(
                    {"path": dropped_path, "title": dropped_title}
                ),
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
    if any(part in ("", ".", "..") or part.lower() == ".git" for part in parts):
        return None
    return "/".join(parts)


_CONTRACT_ANCHOR_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _normalize_contract_ref_path(raw_doc_path: str) -> str | None:
    """Validate and normalize a contract_ref document path relative to base_sha."""
    if not isinstance(raw_doc_path, str):
        return None
    stripped = raw_doc_path.strip()
    if not stripped:
        return None
    if len(stripped) >= 2 and stripped[1] == ":" and stripped[0].isalpha():
        return None
    norm = _normalize_safe_repo_relpath(stripped)
    if norm is None:
        return None
    if any(part.lower() == ".git" for part in norm.split("/")):
        return None
    return norm


def _ls_tree_entry(
    repo_path: Path,
    rev: str,
    relpath: str,
) -> tuple[bool, bool, str | None]:
    """Return ``(exists, is_regular, blob_sha)`` for ``relpath`` at ``rev`` via ``git ls-tree``."""
    tree_proc = _run_git_bytes(
        repo_path, ["ls-tree", "-z", "--end-of-options", rev, "--", relpath]
    )
    if tree_proc.returncode != 0:
        err = tree_proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git ls-tree failed for {rev!r}: {err}")

    listing = tree_proc.stdout
    if not listing:
        return False, False, None

    first_entry = listing.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    header, _, entry_path = first_entry.partition("\t")
    parts = header.split()
    if len(parts) < 3 or entry_path != relpath:
        return False, False, None

    mode, obj_type, blob_sha = parts[0], parts[1], parts[2]
    if obj_type != "blob" or mode not in ("100644", "100755"):
        return True, False, None
    return True, True, blob_sha


def _check_base_regular_blob(
    repo_path: Path,
    base_rev: str,
    relpath: str,
    *,
    cache: dict[str, tuple[bool, str]],
) -> tuple[bool, str]:
    cached = cache.get(relpath)
    if cached is not None:
        return cached

    exists, is_regular, _ = _ls_tree_entry(repo_path, base_rev, relpath)
    if not exists:
        res = (False, "missing_path_at_base")
    elif not is_regular:
        res = (False, "non_regular_file")
    else:
        res = (True, "")
    cache[relpath] = res
    return res


def _verify_finding_contract_ref(
    finding: Finding,
    *,
    repo_path: Path,
    base_rev: str,
    contract_cache: dict[str, tuple[bool, str]],
    notes: list[str],
) -> None:
    """Verify finding.contract_ref strictly against base_rev; strip invalid refs with a note."""
    raw_ref = _normalize_raw_contract_ref(finding.contract_ref)
    if raw_ref is None:
        finding.contract_ref = None
        return

    raw_doc_path, has_hash, raw_anchor = raw_ref.partition("#")
    norm_doc_path = _normalize_contract_ref_path(raw_doc_path)
    if norm_doc_path is None:
        finding.contract_ref = None
        notes.append(
            f"stripped_invalid_contract_ref: {finding.finding_id} ({raw_ref!r}) -> invalid_path"
        )
        return

    anchor = ""
    if has_hash:
        anchor = raw_anchor.strip()
        if not anchor or not _CONTRACT_ANCHOR_RE.fullmatch(anchor):
            finding.contract_ref = None
            notes.append(
                f"stripped_invalid_contract_ref: {finding.finding_id} ({raw_ref!r}) -> invalid_anchor"
            )
            return

    ok, reason = _check_base_regular_blob(
        repo_path, base_rev, norm_doc_path, cache=contract_cache
    )
    if not ok:
        finding.contract_ref = None
        notes.append(
            f"stripped_invalid_contract_ref: {finding.finding_id} ({raw_ref!r}) -> {reason}"
        )
        return

    finding.contract_ref = f"{norm_doc_path}#{anchor}" if has_hash else norm_doc_path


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
        [
            "git",
            "--literal-pathspecs",
            "-C",
            str(repo_path),
            "-c",
            "core.fsmonitor=false",
            *args,
        ],
        capture_output=True,
        check=False,
    )


def _inspect_worktree_file(repo_path: Path, relpath: str) -> _BlobInfo:
    parts = relpath.split("/")
    current = repo_path
    try:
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
    except OSError:
        return _BlobInfo(
            exists=True,
            is_regular=False,
            is_binary=False,
            line_count=0,
            reason="binary_or_unreadable",
        )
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

    exists, is_regular, blob_sha = _ls_tree_entry(repo_path, rev, relpath)
    if not exists:
        info = _BlobInfo(
            exists=False,
            is_regular=False,
            is_binary=False,
            line_count=0,
            reason=missing_reason,
        )
        cache[cache_key] = info
        return info

    if not is_regular or blob_sha is None:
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


def _lookup_file_diff(
    path: str,
    side: str,
    by_path: dict[str, FileDiff],
    by_old_path: dict[str, FileDiff],
) -> FileDiff | None:
    if side == "LEFT":
        return by_old_path.get(path) or by_path.get(path)
    return by_path.get(path)


def _is_inline_eligible_span(
    path: str,
    side: str,
    line_start: int,
    line_end: int,
    by_path: dict[str, FileDiff],
    by_old_path: dict[str, FileDiff],
) -> bool:
    fd = _lookup_file_diff(path, side, by_path, by_old_path)
    if fd is None or fd.is_binary:
        return False

    span_len = line_end - line_start + 1

    if fd.hunks:
        if side == "RIGHT":
            for hunk in fd.hunks:
                if hunk.right_lines:
                    if span_len <= len(hunk.right_lines) and all(
                        ln in hunk.right_lines for ln in range(line_start, line_end + 1)
                    ):
                        return True
                elif not hunk.lines and hunk.new_count > 0:
                    if (
                        hunk.new_start <= line_start
                        and line_end <= hunk.new_start + hunk.new_count - 1
                    ):
                        return True
            return False

        for hunk in fd.hunks:
            if hunk.old_count <= 0:
                continue
            old_end = hunk.old_start + hunk.old_count - 1
            if not (hunk.old_start <= line_start and line_end <= old_end):
                continue
            if hunk.left_lines:
                if any(line_start <= ln <= line_end for ln in hunk.left_lines):
                    return True
            elif not hunk.lines:
                return True
        return False

    commentable = (
        fd.right_commentable_lines
        if side == "RIGHT"
        else fd.left_commentable_lines
    )
    if not commentable or span_len > len(commentable):
        return False
    return all(ln in commentable for ln in range(line_start, line_end + 1))


def _check_claim_repo_grounding(
    *,
    path: str,
    side: str,
    line_start: int,
    line_end: int,
    severity: str,
    repo_path: Path,
    head_rev: str,
    left_rev: str,
    by_path: dict[str, FileDiff],
    by_old_path: dict[str, FileDiff],
    blob_cache: dict[tuple[str, str], _BlobInfo],
) -> tuple[str | None, bool, str | None]:
    """Validate claim fields against git blobs and return ``(norm_path, inline_eligible, drop_reason)``."""
    if severity not in VALID_SEVERITIES:
        return None, False, "invalid_severity"
    if side not in VALID_SIDES:
        return None, False, "invalid_side"
    if (
        not _is_strict_int(line_start)
        or not _is_strict_int(line_end)
        or line_start < 1
        or line_end < 1
        or line_start > line_end
    ):
        return None, False, "invalid_line_range"

    norm_path = _normalize_finding_path(path)
    if norm_path is None:
        return None, False, "invalid_path"

    if side == "RIGHT":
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
        return norm_path, False, blob.reason or missing_reason

    fd_diff = _lookup_file_diff(norm_path, side, by_path, by_old_path)
    if blob.is_binary or (fd_diff is not None and fd_diff.is_binary):
        return norm_path, False, "binary_file"

    if blob.line_count == 0:
        return norm_path, False, "empty_file"

    if line_end > blob.line_count:
        return (
            norm_path,
            False,
            f"line_out_of_bounds: cited {line_start}-{line_end} > max_lines={blob.line_count}",
        )

    inline_eligible = _is_inline_eligible_span(
        norm_path, side, line_start, line_end, by_path, by_old_path
    )
    return norm_path, inline_eligible, None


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


def compute_dropped_fingerprint(dropped: DroppedFinding | Mapping[str, Any]) -> str:
    """Compute a stable cross-round SHA-256 fingerprint for a dropped claim."""
    if isinstance(dropped, DroppedFinding):
        raw_path = dropped.path
        raw_title = dropped.title
    elif isinstance(dropped, Mapping):
        raw_path = str(dropped.get("path", "") or "")
        raw_title = str(dropped.get("title", "") or "")
    else:
        raise TypeError(f"Unsupported dropped finding object: {type(dropped).__name__}")
    norm_path = _normalize_finding_path(raw_path) or raw_path.strip()
    norm_title = _normalize_anchor_text(raw_title)
    canonical = "\x1f".join((norm_path, norm_title))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def _coerce_finding(item: Finding | Mapping[str, Any]) -> Finding | None:
    if isinstance(item, Finding):
        pf = _copy_finding(item)
    elif isinstance(item, Mapping):
        try:
            pf = Finding.from_dict(item)
        except (KeyError, TypeError, ValueError):
            return None
    else:
        return None
    if not pf.fingerprint:
        pf.fingerprint = compute_finding_fingerprint(pf)
    return pf


def _coerce_dropped_finding(item: DroppedFinding | Mapping[str, Any]) -> DroppedFinding | None:
    if isinstance(item, DroppedFinding):
        df = DroppedFinding.from_dict(item.to_dict())
    elif isinstance(item, Mapping):
        try:
            df = DroppedFinding.from_dict(item)
        except (TypeError, ValueError):
            return None
    else:
        return None
    if not df.fingerprint:
        df.fingerprint = compute_dropped_fingerprint(df)
    return df


def build_prior_round_context(
    verification_reports: Sequence[Mapping[str, Any]],
    *,
    latest_findings: Sequence[Finding | Mapping[str, Any]] | None = None,
    extra_dropped: Sequence[DroppedFinding | Mapping[str, Any]] | None = None,
) -> PriorRoundContext:
    """Collect active, resolved, suppressed, and dropped records across prior rounds."""
    raw_latest: Sequence[Finding | Mapping[str, Any]]
    if latest_findings is not None:
        raw_latest = latest_findings
    elif verification_reports:
        raw_val = verification_reports[-1].get("verified_findings", [])
        raw_latest = raw_val if isinstance(raw_val, Sequence) else []
    else:
        raw_latest = []

    prior_findings: list[Finding] = []
    active_fps: set[str] = set()
    active_claim_fps: set[str] = set()
    resolved_seed: list[Finding] = []
    suppressed_seed: list[Finding] = []

    for item in raw_latest:
        pf = _coerce_finding(item)
        if pf is None:
            continue
        if pf.status == "resolved":
            resolved_seed.append(pf)
        elif pf.status == "suppressed":
            suppressed_seed.append(pf)
        elif pf.fingerprint not in active_fps:
            active_fps.add(pf.fingerprint)
            active_claim_fps.add(
                compute_dropped_fingerprint({"path": pf.path, "title": pf.title})
            )
            prior_findings.append(pf)

    prior_resolved: list[Finding] = []
    seen_resolved_fps: set[str] = set()
    for candidate in resolved_seed:
        if candidate.fingerprint not in active_fps and candidate.fingerprint not in seen_resolved_fps:
            seen_resolved_fps.add(candidate.fingerprint)
            prior_resolved.append(candidate)

    prior_suppressed: list[Finding] = []
    seen_suppressed_fps: set[str] = set()
    for candidate in suppressed_seed:
        if (
            candidate.fingerprint not in active_fps
            and candidate.fingerprint not in seen_suppressed_fps
        ):
            seen_suppressed_fps.add(candidate.fingerprint)
            prior_suppressed.append(candidate)

    raw_judge_dropped: list[DroppedFinding] = []
    if extra_dropped:
        for item in extra_dropped:
            df = _coerce_dropped_finding(item)
            if df is not None:
                raw_judge_dropped.append(df)

    for report in reversed(verification_reports):
        if not isinstance(report, Mapping):
            continue
        for item in report.get("resolved_findings", []) or ():
            pf = _coerce_finding(item)
            if (
                pf is not None
                and pf.fingerprint not in active_fps
                and pf.fingerprint not in seen_resolved_fps
            ):
                seen_resolved_fps.add(pf.fingerprint)
                prior_resolved.append(pf)
        for item in report.get("suppressed_findings", []) or ():
            pf = _coerce_finding(item)
            if (
                pf is not None
                and pf.fingerprint not in active_fps
                and pf.fingerprint not in seen_suppressed_fps
            ):
                seen_suppressed_fps.add(pf.fingerprint)
                prior_suppressed.append(pf)
        # Only Stage 3 judge-disproved drops (`dropped_judge`) belong in the
        # convergence guard; mechanical `dropped_deterministic` rejections
        # (e.g. bad line bounds, missing path, duplicate) were never disproved.
        for item in report.get("dropped_judge", []) or ():
            df = _coerce_dropped_finding(item)
            if df is not None:
                raw_judge_dropped.append(df)

    excluded_claim_fps = set(active_claim_fps)
    for pf in (*prior_resolved, *prior_suppressed):
        excluded_claim_fps.add(
            compute_dropped_fingerprint({"path": pf.path, "title": pf.title})
        )

    prior_dropped: list[DroppedFinding] = []
    seen_dropped_fps: set[str] = set()
    for df in raw_judge_dropped:
        if df.fingerprint not in excluded_claim_fps and df.fingerprint not in seen_dropped_fps:
            seen_dropped_fps.add(df.fingerprint)
            prior_dropped.append(df)

    return PriorRoundContext(
        prior_findings=prior_findings,
        prior_resolved=prior_resolved,
        prior_suppressed=prior_suppressed,
        prior_dropped=prior_dropped,
    )


def _ranges_overlap(a: Finding, b: Finding) -> bool:
    return a.line_start <= b.line_end and b.line_start <= a.line_end


def _are_duplicates(
    a: Finding,
    b: Finding,
    *,
    match_category_overlap: bool = True,
) -> bool:
    if a.path != b.path or a.side != b.side:
        return False
    if a.fingerprint == b.fingerprint:
        return True
    if not _ranges_overlap(a, b):
        return False
    if match_category_overlap:
        norm_cat_a = _WS_RE.sub(" ", a.category.strip().lower())
        norm_cat_b = _WS_RE.sub(" ", b.category.strip().lower())
        if norm_cat_a == norm_cat_b:
            return True
    return _normalize_anchor_text(a.title) == _normalize_anchor_text(b.title)


def _deduplicate_findings(
    findings: list[Finding],
    *,
    match_category_overlap: bool = True,
) -> tuple[list[Finding], list[DroppedFinding]]:
    if len(findings) <= 1:
        return list(findings), []

    buckets: dict[tuple[str, str], list[tuple[int, Finding]]] = {}
    for orig_idx, finding in enumerate(findings):
        buckets.setdefault((finding.path, finding.side), []).append((orig_idx, finding))

    kept: list[tuple[int, Finding]] = []
    dropped: list[DroppedFinding] = []

    for bucket in buckets.values():
        if len(bucket) == 1:
            kept.append(bucket[0])
            continue
        bucket.sort(key=lambda item: (-SEVERITY_RANK[item[1].severity], item[0]))
        bucket_kept: list[tuple[int, Finding]] = []
        for orig_idx, candidate in bucket:
            matched_winner: Finding | None = None
            for _, existing in bucket_kept:
                if _are_duplicates(
                    existing,
                    candidate,
                    match_category_overlap=match_category_overlap,
                ):
                    matched_winner = existing
                    break
            if matched_winner is None:
                bucket_kept.append((orig_idx, candidate))
            else:
                merged_stages = list(
                    dict.fromkeys(
                        [*matched_winner.source_stages, *candidate.source_stages]
                    )
                )
                matched_winner.source_stages = merged_stages
                if not matched_winner.contract_ref and candidate.contract_ref:
                    matched_winner.contract_ref = candidate.contract_ref
                dropped.append(_make_dropped_from_finding(candidate, reason="duplicate"))
        kept.extend(bucket_kept)

    kept.sort(key=lambda item: item[0])
    return [item[1] for item in kept], dropped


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


def _is_safe_title_regex(pattern: str) -> bool:
    if not pattern or len(pattern) > _MAX_TITLE_PATTERN_LEN:
        return False
    group_has_quantifier: list[bool] = []
    in_char_class = False
    escaped = False
    prev_was_quantifier = False
    last_group_had_quantifier = False
    i = 0
    length = len(pattern)

    while i < length:
        ch = pattern[i]
        if escaped:
            escaped = False
            prev_was_quantifier = False
            last_group_had_quantifier = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            prev_was_quantifier = False
            last_group_had_quantifier = False
            i += 1
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            prev_was_quantifier = False
            last_group_had_quantifier = False
            i += 1
            continue
        if ch == "(":
            group_has_quantifier.append(False)
            prev_was_quantifier = False
            last_group_had_quantifier = False
            i += 1
            continue
        if ch == ")":
            last_group_had_quantifier = (
                group_has_quantifier.pop() if group_has_quantifier else False
            )
            prev_was_quantifier = False
            i += 1
            continue
        if ch in ("*", "+", "{"):
            is_brace_quantifier = True
            next_i = i + 1
            if ch == "{":
                close_brace = pattern.find("}", i + 1)
                if close_brace == -1 or not re.fullmatch(
                    r"\d+(?:,\d*)?", pattern[i + 1 : close_brace]
                ):
                    is_brace_quantifier = False
                else:
                    next_i = close_brace + 1
            if is_brace_quantifier:
                if prev_was_quantifier or last_group_had_quantifier:
                    return False
                for idx in range(len(group_has_quantifier)):
                    group_has_quantifier[idx] = True
                prev_was_quantifier = True
                last_group_had_quantifier = False
                i = next_i
                continue
        if ch == "?":
            # '(?...' starts a group extension, not a quantifier; otherwise '?' is a quantifier or lazy modifier.
            if i > 0 and pattern[i - 1] == "(":
                prev_was_quantifier = False
            else:
                prev_was_quantifier = True
            last_group_had_quantifier = False
            i += 1
            continue
        prev_was_quantifier = False
        last_group_had_quantifier = False
        i += 1

    return True


def _matches_suppression_rule(
    finding: Finding | CandidateClaim,
    rule: SuppressionRule,
) -> bool:
    if not any((rule.path_glob, rule.category, rule.severity, rule.title_pattern)):
        return False
    if rule.path_glob is not None and not glob_match(rule.path_glob, finding.path):
        return False
    if rule.category is not None:
        if finding.category.strip().lower() != rule.category.strip().lower():
            return False
    if rule.severity is not None:
        if finding.severity.lower() != rule.severity.strip().lower():
            return False
    if rule.title_pattern is not None:
        if not _is_safe_title_regex(rule.title_pattern):
            return False
        try:
            if re.search(rule.title_pattern, finding.title) is None:
                return False
        except re.error:
            return False
    return True


def _find_matching_suppression_rule(
    claim: Finding | CandidateClaim,
    suppressions: Sequence[SuppressionRule],
) -> SuppressionRule | None:
    for rule in suppressions:
        if _matches_suppression_rule(claim, rule):
            return rule
    return None


def _apply_suppressions(
    findings: list[Finding],
    suppressions: Sequence[SuppressionRule],
) -> tuple[list[Finding], list[Finding]]:
    if not suppressions:
        return findings, []

    active: list[Finding] = []
    suppressed: list[Finding] = []
    for finding in findings:
        matched_rule = _find_matching_suppression_rule(finding, suppressions)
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
    prior_dropped_findings: Sequence[DroppedFinding | Mapping[str, Any]] | None = None,
) -> VerificationReport:
    """Run zero-LLM deterministic Stage 4 verification on a Stage 3 Judge verdict."""
    parsed_verdict = (
        parse_judge_verdict(verdict) if isinstance(verdict, str) else verdict
    )

    repo_path = Path(repo).resolve()
    head_rev = _validate_git_ref(diff_ctx.head_sha, allow_worktree=True)
    left_source = diff_ctx.merge_base_sha or diff_ctx.base_sha
    left_rev = _validate_git_ref(left_source, allow_worktree=False)
    base_rev = _validate_git_ref(diff_ctx.base_sha, allow_worktree=False)

    by_path, by_old_path = _build_file_diff_indexes(diff_ctx.file_diffs)
    blob_cache: dict[tuple[str, str], _BlobInfo] = {}
    contract_cache: dict[str, tuple[bool, str]] = {}

    dropped_deterministic: list[DroppedFinding] = []
    for d in parsed_verdict.dropped_deterministic:
        copied = DroppedFinding.from_dict(d.to_dict())
        if not copied.fingerprint:
            copied.fingerprint = compute_dropped_fingerprint(copied)
        dropped_deterministic.append(copied)
    notes: list[str] = list(parsed_verdict.parse_errors)

    valid_findings: list[Finding] = []
    for raw_finding in parsed_verdict.findings:
        finding = _copy_finding(raw_finding)
        norm_path, inline_eligible, drop_reason = _check_claim_repo_grounding(
            path=finding.path,
            side=finding.side,
            line_start=finding.line_start,
            line_end=finding.line_end,
            severity=finding.severity,
            repo_path=repo_path,
            head_rev=head_rev,
            left_rev=left_rev,
            by_path=by_path,
            by_old_path=by_old_path,
            blob_cache=blob_cache,
        )
        if norm_path is not None:
            finding.path = norm_path
        if drop_reason is not None:
            dropped_deterministic.append(
                _make_dropped_from_finding(finding, reason=drop_reason)
            )
            continue

        _verify_finding_contract_ref(
            finding,
            repo_path=repo_path,
            base_rev=base_rev,
            contract_cache=contract_cache,
            notes=notes,
        )
        finding.inline_eligible = inline_eligible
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

    if prior_dropped_findings:
        prior_dropped_by_fp: dict[str, DroppedFinding] = {}
        for item in prior_dropped_findings:
            df = _coerce_dropped_finding(item)
            if df is None:
                continue
            norm_path = _normalize_finding_path(df.path) or df.path.strip()
            norm_title = _normalize_anchor_text(df.title)
            if norm_path and norm_title and df.fingerprint not in prior_dropped_by_fp:
                prior_dropped_by_fp[df.fingerprint] = df
        for finding in active_findings:
            if finding.status != "new":
                continue
            claim_fp = compute_dropped_fingerprint(
                {"path": finding.path, "title": finding.title}
            )
            matched_drop = prior_dropped_by_fp.get(claim_fp)
            if matched_drop is not None:
                reason_hint = (
                    f" ({matched_drop.reason})" if matched_drop.reason else ""
                )
                notes.append(
                    f"Convergence notice: finding {finding.finding_id} ({finding.path}) "
                    f"matches previously dropped claim {claim_fp}{reason_hint}."
                )

    max_inline = (
        repo_policy.max_inline_comments
        if repo_policy is not None
        else DEFAULT_MAX_INLINE_COMMENTS
    )
    inline_findings = _select_inline_findings(
        active_findings, max_inline_comments=max_inline
    )

    dropped_judge_count = len(parsed_verdict.dropped_findings)
    counts = _compute_report_counts(
        verified_findings=active_findings,
        suppressed_findings=suppressed_findings,
        resolved_findings=resolved_findings,
        dropped_deterministic=dropped_deterministic,
        dropped_judge_count=dropped_judge_count,
        inline_findings=inline_findings,
    )
    blockers = counts["blockers"]
    should_fix = counts["should_fix"]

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

    dropped_judge_copies: list[DroppedFinding] = []
    for d in parsed_verdict.dropped_findings:
        copied = DroppedFinding.from_dict(d.to_dict())
        if not copied.fingerprint:
            copied.fingerprint = compute_dropped_fingerprint(copied)
        dropped_judge_copies.append(copied)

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


@dataclass(slots=True)
class ProvenanceVerdict:
    """Parsed output from the isolated ``evidence_provenance`` Stage 2 pass."""

    schema_version: str = SCHEMA_VERSION
    summary_markdown: str = ""
    findings: list[Finding] = field(default_factory=list)
    dropped_deterministic: list[DroppedFinding] = field(default_factory=list)
    parse_mode: str = "json"
    parse_errors: list[str] = field(default_factory=list)


def _compute_report_counts(
    *,
    verified_findings: Sequence[Finding],
    suppressed_findings: Sequence[Finding],
    resolved_findings: Sequence[Finding],
    dropped_deterministic: Sequence[DroppedFinding],
    dropped_judge_count: int,
    inline_findings: Sequence[Finding],
) -> dict[str, int]:
    """Build the standardized 14-key verification counts summary dictionary."""
    return {
        "blockers": sum(1 for f in verified_findings if f.severity == "blocker"),
        "should_fix": sum(1 for f in verified_findings if f.severity == "should_fix"),
        "subtract": sum(1 for f in verified_findings if f.severity == "subtract"),
        "nits": sum(1 for f in verified_findings if f.severity == "nit"),
        "verified": len(verified_findings),
        "new": sum(1 for f in verified_findings if f.status == "new"),
        "persisting": sum(1 for f in verified_findings if f.status == "persisting"),
        "suppressed": len(suppressed_findings),
        "resolved": len(resolved_findings),
        "dropped_deterministic": len(dropped_deterministic),
        "dropped_judge": dropped_judge_count,
        "dropped": len(dropped_deterministic) + dropped_judge_count,
        "inline_eligible": sum(1 for f in verified_findings if f.inline_eligible),
        "inline_selected": len(inline_findings),
    }


@dataclass(slots=True)
class VerifiedProvenance:
    """Deterministically grounded provenance findings ready for non-waiving append."""

    summary_markdown: str = ""
    active_findings: list[Finding] = field(default_factory=list)
    suppressed_findings: list[Finding] = field(default_factory=list)
    resolved_findings: list[Finding] = field(default_factory=list)
    dropped_deterministic: list[DroppedFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def parse_evidence_provenance_output(raw_output: str) -> ProvenanceVerdict:
    """Parse raw ``evidence_provenance`` output into a typed ``ProvenanceVerdict``."""
    payload, parse_mode = _extract_json_payload(
        raw_output,
        required_keys=_PROVENANCE_TOP_LEVEL_KEYS,
        signal_keys=("findings", "summary_markdown", "schema_version"),
        error_label="Evidence Provenance",
    )

    missing_top = sorted(_PROVENANCE_TOP_LEVEL_KEYS - set(payload.keys()))
    if missing_top:
        raise JudgeParseError(
            f"Evidence Provenance payload missing required keys: {', '.join(missing_top)}"
        )

    schema_version = payload.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise JudgeParseError(
            f"Unsupported Evidence Provenance schema_version: {schema_version!r}"
        )

    summary_markdown = payload.get("summary_markdown")
    if not isinstance(summary_markdown, str):
        raise JudgeParseError("Evidence Provenance summary_markdown must be a string")

    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        raise JudgeParseError("Evidence Provenance findings must be a list")

    parse_errors: list[str] = []
    extra_keys = sorted(set(payload.keys()) - _PROVENANCE_TOP_LEVEL_KEYS)
    if extra_keys:
        parse_errors.append(
            f"Ignored unexpected top-level Evidence Provenance keys: {', '.join(extra_keys)}"
        )

    findings: list[Finding] = []
    dropped_deterministic: list[DroppedFinding] = []
    for idx, item in enumerate(raw_findings):
        finding, dropped = _validate_candidate_finding(item, provenance_mode=True)
        if finding is not None:
            findings.append(finding)
        elif dropped is not None:
            dropped_deterministic.append(dropped)
            parse_errors.append(
                f"evidence_provenance findings[{idx}] demoted: {dropped.reason}"
            )

    return ProvenanceVerdict(
        schema_version=schema_version,
        summary_markdown=summary_markdown,
        findings=findings,
        dropped_deterministic=dropped_deterministic,
        parse_mode=parse_mode,
        parse_errors=parse_errors,
    )


def verify_provenance_findings(
    provenance: ProvenanceVerdict | str,
    *,
    repo: str | Path,
    diff_ctx: DiffContext,
    repo_policy: RepoPolicy | None = None,
    prior_findings: Sequence[Finding | Mapping[str, Any]] | None = None,
) -> VerifiedProvenance:
    """Deterministically ground ``evidence_provenance`` claims against the repo."""
    parsed = (
        parse_evidence_provenance_output(provenance)
        if isinstance(provenance, str)
        else provenance
    )

    repo_path = Path(repo).resolve()
    head_rev = _validate_git_ref(diff_ctx.head_sha, allow_worktree=True)
    left_source = diff_ctx.merge_base_sha or diff_ctx.base_sha
    left_rev = _validate_git_ref(left_source, allow_worktree=False)
    base_rev = _validate_git_ref(diff_ctx.base_sha, allow_worktree=False)

    by_path, by_old_path = _build_file_diff_indexes(diff_ctx.file_diffs)
    blob_cache: dict[tuple[str, str], _BlobInfo] = {}
    contract_cache: dict[str, tuple[bool, str]] = {}

    dropped_deterministic: list[DroppedFinding] = []
    for d in parsed.dropped_deterministic:
        copied = DroppedFinding.from_dict(d.to_dict())
        copied.source_stage = PROVENANCE_STAGE_NAME
        copied.source_stages = [PROVENANCE_STAGE_NAME]
        if not copied.fingerprint:
            copied.fingerprint = compute_dropped_fingerprint(copied)
        dropped_deterministic.append(copied)
    notes: list[str] = list(parsed.parse_errors)

    valid_findings: list[Finding] = []
    for raw_finding in parsed.findings:
        finding = _copy_finding(raw_finding)
        norm_cat = finding.category.strip().lower()
        finding.category = norm_cat if norm_cat in PROVENANCE_CATEGORIES else "evidence"
        finding.source_stages = [PROVENANCE_STAGE_NAME]

        norm_path, inline_eligible, drop_reason = _check_claim_repo_grounding(
            path=finding.path,
            side=finding.side,
            line_start=finding.line_start,
            line_end=finding.line_end,
            severity=finding.severity,
            repo_path=repo_path,
            head_rev=head_rev,
            left_rev=left_rev,
            by_path=by_path,
            by_old_path=by_old_path,
            blob_cache=blob_cache,
        )
        if norm_path is not None:
            finding.path = norm_path
        if drop_reason is not None:
            dropped_deterministic.append(
                _make_dropped_from_finding(finding, reason=drop_reason)
            )
            continue

        _verify_finding_contract_ref(
            finding,
            repo_path=repo_path,
            base_rev=base_rev,
            contract_cache=contract_cache,
            notes=notes,
        )
        finding.inline_eligible = inline_eligible
        finding.fingerprint = compute_finding_fingerprint(finding)
        valid_findings.append(finding)

    deduped_findings, duplicate_drops = _deduplicate_findings(
        valid_findings,
        match_category_overlap=False,
    )
    dropped_deterministic.extend(duplicate_drops)

    suppressions = repo_policy.suppressions if repo_policy is not None else []
    active_findings, suppressed_findings = _apply_suppressions(
        deduped_findings, suppressions
    )

    prior_active_items: list[Finding] = []
    prior_active_fps: set[str] = set()
    for item in prior_findings or ():
        pf = _coerce_finding(item)
        if pf is not None and pf.status in {"new", "persisting"}:
            prior_active_items.append(pf)
            if pf.fingerprint:
                prior_active_fps.add(pf.fingerprint)

    for finding in active_findings:
        finding.status = "persisting" if finding.fingerprint in prior_active_fps else "new"

    current_or_suppressed_fps = {
        f.fingerprint for f in active_findings if f.fingerprint
    } | {f.fingerprint for f in suppressed_findings if f.fingerprint}
    resolved_findings: list[Finding] = []
    seen_resolved_fps: set[str] = set()
    for pf in prior_active_items:
        if pf.fingerprint in current_or_suppressed_fps or pf.fingerprint in seen_resolved_fps:
            continue
        if pf.fingerprint:
            seen_resolved_fps.add(pf.fingerprint)
        resolved = _copy_finding(pf)
        resolved.status = "resolved"
        resolved.inline_selected = False
        resolved_findings.append(resolved)

    return VerifiedProvenance(
        summary_markdown=parsed.summary_markdown,
        active_findings=active_findings,
        suppressed_findings=suppressed_findings,
        resolved_findings=resolved_findings,
        dropped_deterministic=dropped_deterministic,
        notes=notes,
    )


def append_verified_provenance(
    report: VerificationReport,
    provenance: VerifiedProvenance,
    *,
    repo_policy: RepoPolicy | None = None,
) -> VerificationReport:
    """Append verified provenance findings onto a Stage 4 report with non-waiving guarantees.

    Never deletes, downgrades, suppresses, or resolves any existing Stage 4 code
    finding, and never softens ``Changes Requested`` to ``Approve`` or ``Comment``.
    """
    existing_fps = {f.fingerprint for f in report.verified_findings if f.fingerprint}
    existing_suppressed_fps = {
        f.fingerprint for f in report.suppressed_findings if f.fingerprint
    }

    added_active: list[Finding] = []
    for finding in provenance.active_findings:
        copied = _copy_finding(finding)
        if copied.fingerprint and copied.fingerprint in existing_fps:
            report.dropped_deterministic.append(
                _make_dropped_from_finding(copied, reason="duplicate")
            )
            continue
        if copied.fingerprint:
            existing_fps.add(copied.fingerprint)
        copied.inline_selected = False
        added_active.append(copied)

    for sup in provenance.suppressed_findings:
        copied_sup = _copy_finding(sup)
        copied_sup.status = "suppressed"
        copied_sup.inline_selected = False
        if copied_sup.fingerprint and copied_sup.fingerprint in existing_suppressed_fps:
            continue
        if copied_sup.fingerprint:
            existing_suppressed_fps.add(copied_sup.fingerprint)
        report.suppressed_findings.append(copied_sup)

    existing_resolved_fps = {
        f.fingerprint for f in report.resolved_findings if f.fingerprint
    }
    for res in provenance.resolved_findings:
        copied_res = _copy_finding(res)
        copied_res.status = "resolved"
        copied_res.inline_selected = False
        if copied_res.fingerprint and copied_res.fingerprint in existing_resolved_fps:
            continue
        if copied_res.fingerprint:
            existing_resolved_fps.add(copied_res.fingerprint)
        report.resolved_findings.append(copied_res)

    report.dropped_deterministic.extend(
        DroppedFinding.from_dict(d.to_dict()) for d in provenance.dropped_deterministic
    )
    report.notes.extend(provenance.notes)

    max_inline = (
        repo_policy.max_inline_comments
        if repo_policy is not None
        else DEFAULT_MAX_INLINE_COMMENTS
    )
    remaining_slots = max(0, max_inline - len(report.inline_findings))
    if remaining_slots > 0 and added_active:
        inline_candidates = [
            f
            for f in added_active
            if f.inline_eligible and f.severity in INLINE_ELIGIBLE_SEVERITIES
        ]
        inline_candidates.sort(
            key=lambda f: (
                -SEVERITY_RANK[f.severity],
                f.path,
                f.line_start,
                f.line_end,
                f.finding_id,
            )
        )
        for cand in inline_candidates[:remaining_slots]:
            cand.inline_selected = True
            report.inline_findings.append(cand)

    report.verified_findings.extend(added_active)

    report.counts = _compute_report_counts(
        verified_findings=report.verified_findings,
        suppressed_findings=report.suppressed_findings,
        resolved_findings=report.resolved_findings,
        dropped_deterministic=report.dropped_deterministic,
        dropped_judge_count=report.dropped_judge_count,
        inline_findings=report.inline_findings,
    )

    prov_blockers = sum(1 for f in added_active if f.severity == "blocker")
    prov_should_fix = sum(1 for f in added_active if f.severity == "should_fix")
    if prov_blockers > 0 and report.recommendation != "Changes Requested":
        report.notes.append(
            f"Recommendation adjusted from {report.recommendation!r} to 'Changes Requested' "
            f"because {prov_blockers} verified provenance blocker(s) were found."
        )
        report.recommendation = "Changes Requested"
    elif report.recommendation == "Approve" and prov_should_fix > 0:
        report.notes.append(
            f"Recommendation adjusted from 'Approve' to 'Comment' because "
            f"{prov_should_fix} verified provenance should_fix finding(s) were found."
        )
        report.recommendation = "Comment"

    return report


def _sanitize_inline_text(value: str) -> str:
    """Escape control characters and XML/HTML angle brackets on one line."""
    out: list[str] = []
    for ch in value:
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\x{ord(ch):02x}")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        else:
            out.append(ch)
    return "".join(out)


def _has_closing_fence_len(text: str, pos: int, fence_len: int = 3) -> bool:
    length = len(text)
    while pos < length and text[pos].isspace():
        pos += 1
    end = pos
    while end < length and text[end] == "`":
        end += 1
    return (end - pos) >= fence_len


def _extract_candidate_claims_json(
    raw_output: str,
) -> tuple[str, Any, str | None]:
    """Locate and decode the trailing ``CANDIDATE_CLAIMS_JSON`` block, if present."""
    if not isinstance(raw_output, str) or not raw_output.strip():
        return "absent", None, None
    if len(raw_output) > _MAX_JUDGE_OUTPUT_CHARS:
        return "malformed", None, "Candidate output exceeds maximum size"

    matches = list(_CANDIDATE_CLAIMS_MARKER_RE.finditer(raw_output))
    if not matches:
        return "absent", None, None

    match = matches[-1]
    fence = match.group("fence")
    tail = match.group("tail")
    tail_stripped = tail.strip()
    decoder = json.JSONDecoder()

    def _decode_at(start_pos: int, *, fence_len: int | None) -> tuple[str, Any, str | None]:
        pos = start_pos
        length = len(raw_output)
        while pos < length and raw_output[pos].isspace():
            pos += 1
        if pos >= length or raw_output[pos] not in ("[", "{"):
            return "malformed", None, "expected '[' or '{' in CANDIDATE_CLAIMS_JSON block"
        try:
            parsed, end_idx = decoder.raw_decode(raw_output, pos)
        except json.JSONDecodeError as exc:
            return "malformed", None, f"invalid JSON in CANDIDATE_CLAIMS_JSON: {exc}"
        if fence_len is not None and not _has_closing_fence_len(raw_output, end_idx, fence_len):
            return "malformed", None, "missing closing code fence for CANDIDATE_CLAIMS_JSON"
        return "json", parsed, None

    if fence:
        if tail_stripped:
            if tail_stripped[0] in ("[", "{"):
                return _decode_at(match.start("tail"), fence_len=len(fence))
            return "malformed", None, "unexpected header text on CANDIDATE_CLAIMS_JSON fence"
        return _decode_at(match.end(), fence_len=len(fence))

    if tail_stripped:
        if tail_stripped[0] in ("[", "{"):
            return _decode_at(match.start("tail"), fence_len=None)
        fence_tail = re.match(r"^[ \t]*(`{3,})[a-zA-Z0-9_-]*[ \t]*$", tail)
        if fence_tail:
            return _decode_at(match.end(), fence_len=len(fence_tail.group(1)))
        return "malformed", None, "unexpected text after CANDIDATE_CLAIMS_JSON marker"

    pos = match.end()
    length = len(raw_output)
    while pos < length and raw_output[pos].isspace():
        pos += 1
    if pos >= length:
        return "malformed", None, "empty CANDIDATE_CLAIMS_JSON block"

    open_fence = re.match(r"(`{3,})[a-zA-Z0-9_-]*[ \t]*(?:\r?\n|$)", raw_output[pos:])
    if open_fence:
        return _decode_at(pos + open_fence.end(), fence_len=len(open_fence.group(1)))
    if raw_output[pos] in ("[", "{"):
        return _decode_at(pos, fence_len=None)
    return "malformed", None, "missing JSON payload after CANDIDATE_CLAIMS_JSON marker"


def _make_dropped_candidate_from_raw(
    raw: Any,
    *,
    stage_name: str,
    reason: str,
) -> DroppedFinding:
    dropped = _make_dropped_from_raw(raw, reason=reason)
    if stage_name:
        if not dropped.source_stage:
            dropped.source_stage = stage_name
        if stage_name not in dropped.source_stages:
            dropped.source_stages = [stage_name, *dropped.source_stages]
    return dropped


def _validate_candidate_claim_item(
    raw: Any,
    *,
    stage_name: str,
) -> tuple[CandidateClaim | None, DroppedFinding | None]:
    if not isinstance(raw, Mapping):
        return None, _make_dropped_candidate_from_raw(
            raw, stage_name=stage_name, reason="invalid_schema_fields"
        )

    missing = sorted(CANDIDATE_CLAIM_REQUIRED_KEYS - set(raw.keys()))
    if missing:
        return None, _make_dropped_candidate_from_raw(
            raw,
            stage_name=stage_name,
            reason=f"invalid_schema_fields: missing {', '.join(missing)}",
        )

    for field_name in ("path", "side", "severity", "category", "title"):
        val = raw.get(field_name)
        if not isinstance(val, str) or not val.strip():
            return None, _make_dropped_candidate_from_raw(
                raw,
                stage_name=stage_name,
                reason=f"invalid_schema_fields: {field_name} must be a non-empty string",
            )

    side = raw["side"].strip().upper()
    if side not in VALID_SIDES:
        return None, _make_dropped_candidate_from_raw(
            raw, stage_name=stage_name, reason="invalid_side"
        )

    severity = raw["severity"].strip().lower()
    if severity not in VALID_SEVERITIES:
        return None, _make_dropped_candidate_from_raw(
            raw, stage_name=stage_name, reason="invalid_severity"
        )

    line_start = raw["line_start"]
    line_end = raw["line_end"]
    if not _is_strict_int(line_start) or not _is_strict_int(line_end):
        return None, _make_dropped_candidate_from_raw(
            raw,
            stage_name=stage_name,
            reason="invalid_schema_fields: line_start/line_end must be integers",
        )
    if line_start < 1 or line_end < 1 or line_start > line_end:
        return None, _make_dropped_candidate_from_raw(
            raw, stage_name=stage_name, reason="invalid_line_range"
        )

    claim = CandidateClaim(
        path=raw["path"],
        side=side,
        line_start=line_start,
        line_end=line_end,
        severity=severity,
        category=raw["category"].strip(),
        title=raw["title"].strip(),
        source_stages=[stage_name] if stage_name else [],
        schema_version=SCHEMA_VERSION,
    )
    return claim, None


def parse_candidate_claims(
    raw_output: str,
    *,
    stage_name: str = "",
) -> tuple[str, list[CandidateClaim], list[DroppedFinding], list[str]]:
    """Parse one Stage 2 specialist's optional ``CANDIDATE_CLAIMS_JSON`` block.

    Returns ``(status, claims, invalid_drops, notes)`` where ``status`` is one of
    ``"parsed"``, ``"parsed_partial"``, ``"malformed"``, or ``"absent"``.
    """
    mode, parsed, err = _extract_candidate_claims_json(raw_output)
    if mode == "absent":
        return "absent", [], [], []
    label = stage_name or "specialist"
    if mode == "malformed":
        return "malformed", [], [], [f"Stage {label}: {err}"]

    raw_items: list[Any] | None = None
    if isinstance(parsed, list):
        raw_items = parsed
    elif isinstance(parsed, dict):
        for key in ("claims", "candidate_claims", "findings"):
            candidate_list = parsed.get(key)
            if isinstance(candidate_list, list):
                raw_items = candidate_list
                break

    if raw_items is None:
        return (
            "malformed",
            [],
            [],
            [f"Stage {label}: CANDIDATE_CLAIMS_JSON must be a JSON array"],
        )

    notes: list[str] = []
    truncated = False
    if len(raw_items) > _MAX_CANDIDATE_CLAIMS:
        raw_items = raw_items[:_MAX_CANDIDATE_CLAIMS]
        truncated = True
        notes.append(
            f"Stage {label}: CANDIDATE_CLAIMS_JSON exceeded {_MAX_CANDIDATE_CLAIMS} items; truncated."
        )

    claims: list[CandidateClaim] = []
    invalid_drops: list[DroppedFinding] = []
    for idx, item in enumerate(raw_items):
        claim, dropped = _validate_candidate_claim_item(item, stage_name=stage_name)
        if claim is not None:
            claims.append(claim)
        elif dropped is not None:
            invalid_drops.append(dropped)
            notes.append(
                f"Stage {label} candidate[{idx}] malformed: {dropped.reason}"
            )

    status = "parsed_partial" if (invalid_drops or truncated) else "parsed"
    return status, claims, invalid_drops, notes


def _collapse_near_duplicate_claims(
    claims: Sequence[CandidateClaim],
    *,
    line_tolerance: int = DEFAULT_PREFILTER_LINE_TOLERANCE,
) -> tuple[list[CandidateClaim], list[DroppedFinding]]:
    """Collapse near-duplicate claims on the same ``(path, side)`` within ``+/- line_tolerance`` lines."""
    if len(claims) <= 1:
        return [
            CandidateClaim.from_dict(c.to_dict()) for c in claims
        ], []

    tol = max(0, int(line_tolerance))
    buckets: dict[tuple[str, str], list[tuple[int, CandidateClaim]]] = {}
    for orig_idx, claim in enumerate(claims):
        buckets.setdefault((claim.path, claim.side), []).append(
            (orig_idx, CandidateClaim.from_dict(claim.to_dict()))
        )

    kept: list[CandidateClaim] = []
    dropped: list[DroppedFinding] = []

    for bucket in buckets.values():
        if len(bucket) == 1:
            kept.append(bucket[0][1])
            continue
        bucket.sort(
            key=lambda item: (
                -SEVERITY_RANK[item[1].severity],
                item[1].line_start,
                item[1].line_end,
                item[0],
            )
        )
        bucket_kept: list[CandidateClaim] = []
        for _, candidate in bucket:
            winner: CandidateClaim | None = None
            for existing in bucket_kept:
                if (
                    existing.line_start <= candidate.line_end + tol
                    and candidate.line_start <= existing.line_end + tol
                ):
                    winner = existing
                    break
            if winner is None:
                bucket_kept.append(candidate)
            else:
                winner.source_stages = list(
                    dict.fromkeys([*winner.source_stages, *candidate.source_stages])
                )
                if (
                    candidate.title
                    and candidate.title != winner.title
                    and candidate.title not in winner.related_titles
                ):
                    winner.related_titles.append(candidate.title)
                dropped.append(
                    DroppedFinding(
                        title=candidate.title,
                        path=candidate.path,
                        line_start=candidate.line_start,
                        line_end=candidate.line_end,
                        side=candidate.side,
                        severity=candidate.severity,
                        source_stage=(
                            candidate.source_stages[0] if candidate.source_stages else ""
                        ),
                        source_stages=list(candidate.source_stages),
                        reason=(
                            f"near_duplicate (within +/-{tol} lines of "
                            f"{winner.path}:{winner.line_start})"
                        ),
                        schema_version=SCHEMA_VERSION,
                    )
                )
        kept.extend(bucket_kept)

    kept.sort(
        key=lambda c: (
            -SEVERITY_RANK[c.severity],
            c.path,
            c.line_start,
            c.line_end,
            c.title,
        )
    )
    return kept, dropped


def prefilter_candidate_claims(
    specialist_outputs: Mapping[str, str],
    *,
    repo: str | Path,
    diff_ctx: DiffContext,
    repo_policy: RepoPolicy | None = None,
    expected_specialists: Sequence[str] | None = None,
    line_tolerance: int = DEFAULT_PREFILTER_LINE_TOLERANCE,
) -> PreFilterResult:
    """Run zero-LLM Stage 2.5 pre-filtering on Stage 2 ``CANDIDATE_CLAIMS_JSON`` blocks."""
    repo_path = Path(repo).resolve()
    head_rev = _validate_git_ref(diff_ctx.head_sha, allow_worktree=True)
    left_source = diff_ctx.merge_base_sha or diff_ctx.base_sha
    left_rev = _validate_git_ref(left_source, allow_worktree=False)
    base_rev = _validate_git_ref(diff_ctx.base_sha, allow_worktree=False)

    by_path, by_old_path = _build_file_diff_indexes(diff_ctx.file_diffs)
    blob_cache: dict[tuple[str, str], _BlobInfo] = {}

    ordered_present = sorted(specialist_outputs.keys())
    expected = (
        list(expected_specialists)
        if expected_specialists is not None
        else ordered_present
    )

    specialist_status: dict[str, str] = {}
    parsed_claims: list[CandidateClaim] = []
    dropped_claims: list[DroppedFinding] = []
    notes: list[str] = []
    dropped_invalid = 0
    dropped_missing_path = 0
    dropped_out_of_bounds = 0

    for spec in ordered_present:
        st, claims, invalid_drops, parse_notes = parse_candidate_claims(
            specialist_outputs[spec], stage_name=spec
        )
        specialist_status[spec] = st
        parsed_claims.extend(claims)
        dropped_claims.extend(invalid_drops)
        dropped_invalid += len(invalid_drops)
        notes.extend(parse_notes)

    for spec in expected:
        if spec not in specialist_status:
            specialist_status[spec] = "missing"

    has_any_structured = any(
        st in {"parsed", "parsed_partial", "malformed"}
        for st in specialist_status.values()
    )
    all_structured_valid = bool(expected) and all(
        specialist_status.get(spec) == "parsed" for spec in expected
    )

    raw_candidates_count = len(parsed_claims) + len(dropped_claims)
    grounded_claims: list[CandidateClaim] = []
    for claim in parsed_claims:
        norm_path, inline_eligible, drop_reason = _check_claim_repo_grounding(
            path=claim.path,
            side=claim.side,
            line_start=claim.line_start,
            line_end=claim.line_end,
            severity=claim.severity,
            repo_path=repo_path,
            head_rev=head_rev,
            left_rev=left_rev,
            by_path=by_path,
            by_old_path=by_old_path,
            blob_cache=blob_cache,
        )
        if norm_path is not None:
            claim.path = norm_path
        if drop_reason is not None:
            if drop_reason in {"invalid_path", "invalid_line_range", "invalid_severity", "invalid_side"}:
                dropped_invalid += 1
            elif drop_reason.startswith("line_out_of_bounds"):
                dropped_out_of_bounds += 1
            else:
                dropped_missing_path += 1
            dropped_claims.append(
                DroppedFinding(
                    title=claim.title,
                    path=claim.path,
                    line_start=claim.line_start,
                    line_end=claim.line_end,
                    side=claim.side,
                    severity=claim.severity,
                    source_stage=claim.source_stages[0] if claim.source_stages else "",
                    source_stages=list(claim.source_stages),
                    reason=drop_reason,
                    schema_version=SCHEMA_VERSION,
                )
            )
            continue

        claim.inline_eligible = inline_eligible
        grounded_claims.append(claim)

    suppressions = repo_policy.suppressions if repo_policy is not None else []
    unsuppressed_claims: list[CandidateClaim] = []
    suppressed_claims: list[CandidateClaim] = []
    for claim in grounded_claims:
        matched_rule = _find_matching_suppression_rule(claim, suppressions)
        if matched_rule is None:
            unsuppressed_claims.append(claim)
        else:
            claim.suppression_rule = _format_suppression_rule(matched_rule)
            suppressed_claims.append(claim)

    merged_claims, duplicate_drops = _collapse_near_duplicate_claims(
        unsuppressed_claims, line_tolerance=line_tolerance
    )
    dropped_claims.extend(duplicate_drops)
    dropped_duplicate = len(duplicate_drops)

    blockers = sum(1 for c in merged_claims if c.severity == "blocker")
    should_fix = sum(1 for c in merged_claims if c.severity == "should_fix")
    subtract = sum(1 for c in merged_claims if c.severity == "subtract")
    nits = sum(1 for c in merged_claims if c.severity == "nit")
    actionable_count = blockers + should_fix
    non_actionable_count = subtract + nits

    counts = {
        "raw_candidates": raw_candidates_count,
        "merged_candidates": len(merged_claims),
        "actionable": actionable_count,
        "non_actionable": non_actionable_count,
        "blockers": blockers,
        "should_fix": should_fix,
        "subtract": subtract,
        "nits": nits,
        "dropped_invalid": dropped_invalid,
        "dropped_missing_path": dropped_missing_path,
        "dropped_out_of_bounds": dropped_out_of_bounds,
        "dropped_suppressed": len(suppressed_claims),
        "dropped_duplicate": dropped_duplicate,
        "dropped_total": len(dropped_claims) + len(suppressed_claims),
    }

    return PreFilterResult(
        schema_version=SCHEMA_VERSION,
        specialist_status={k: specialist_status[k] for k in sorted(specialist_status)},
        all_structured_valid=all_structured_valid,
        has_any_structured=has_any_structured,
        candidates=merged_claims,
        suppressed_claims=suppressed_claims,
        dropped_claims=dropped_claims,
        actionable_count=actionable_count,
        non_actionable_count=non_actionable_count,
        counts=counts,
        notes=notes,
    )


def format_prefilter_summary_markdown(
    result: PreFilterResult,
    *,
    clean_pr_fast_path: bool = False,
) -> str:
    """Format a sanitized, bounded Markdown summary of Stage 2.5 pre-filter output."""
    counts = result.counts
    status_items = ", ".join(
        f"{_sanitize_inline_text(k)}={_sanitize_inline_text(v)}"
        for k, v in sorted(result.specialist_status.items())
    ) or "(none)"
    lines = [
        "## Stage 2.5 Deterministic Pre-Filter Summary",
        f"- Clean-PR fast path: `{'active' if clean_pr_fast_path else 'inactive'}`",
        f"- Specialist structured claims status: {status_items}",
        (
            "- Candidate counts: "
            f"raw={int(counts.get('raw_candidates', 0))}, "
            f"remaining={int(counts.get('merged_candidates', len(result.candidates)))} "
            f"(actionable={result.actionable_count}, "
            f"non_actionable={result.non_actionable_count}), "
            f"dropped_invalid={int(counts.get('dropped_invalid', 0))}, "
            f"dropped_missing_path={int(counts.get('dropped_missing_path', 0))}, "
            f"dropped_out_of_bounds={int(counts.get('dropped_out_of_bounds', 0))}, "
            f"dropped_suppressed={int(counts.get('dropped_suppressed', len(result.suppressed_claims)))}, "
            f"dropped_duplicate={int(counts.get('dropped_duplicate', 0))}"
        ),
    ]

    if result.candidates:
        lines.append("- Merged candidate claims (verify against repository lines):")
        for idx, claim in enumerate(result.candidates, start=1):
            span = (
                f"{claim.line_start}"
                if claim.line_start == claim.line_end
                else f"{claim.line_start}-{claim.line_end}"
            )
            hunk_tag = "in_diff_hunk" if claim.inline_eligible else "outside_diff_hunk"
            sources = ", ".join(
                _sanitize_inline_text(s) for s in claim.source_stages
            ) or "unknown"
            safe_path = _sanitize_inline_text(claim.path).replace("`", "\\`")
            safe_cat = _sanitize_inline_text(claim.category)
            safe_title = _sanitize_inline_text(claim.title)
            entry = (
                f"  {idx}. [{claim.severity}] `{safe_path}:{span}` "
                f"({claim.side}, {safe_cat}, {hunk_tag}) — {safe_title} "
                f"(sources: {sources})"
            )
            if claim.related_titles:
                also = "; ".join(
                    _sanitize_inline_text(t) for t in claim.related_titles[:5]
                )
                entry += f" [collapsed titles: {also}]"
            lines.append(entry)
    else:
        lines.append("- Merged candidate claims: none")

    pruned_items: list[str] = []
    for sup in result.suppressed_claims[:10]:
        safe_path = _sanitize_inline_text(sup.path).replace("`", "\\`")
        safe_title = _sanitize_inline_text(sup.title)
        safe_rule = _sanitize_inline_text(sup.suppression_rule or "policy_suppression")
        pruned_items.append(
            f"  - `[suppressed]` `{safe_path}:{sup.line_start}` {safe_title} ({safe_rule})"
        )
    for drop in result.dropped_claims[:15]:
        safe_path = _sanitize_inline_text(drop.path or "(unlocated)").replace("`", "\\`")
        loc = f"{safe_path}:{drop.line_start}" if drop.line_start else safe_path
        safe_title = _sanitize_inline_text(drop.title or "(untitled)")
        safe_reason = _sanitize_inline_text(drop.reason)
        pruned_items.append(f"  - `[dropped]` `{loc}` {safe_title} — {safe_reason}")
    if pruned_items:
        lines.append("- Pre-filtered (suppressed/dropped before Stage 3):")
        lines.extend(pruned_items)

    return "\n".join(lines) + "\n"


VALID_THREAD_REPLY_VERDICTS: tuple[str, ...] = ("maintained", "withdrawn", "clarified")
_THREAD_REPLY_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "verdict",
        "reply_markdown",
        "cited_path",
        "cited_line",
        "unreachability_proof",
    }
)
_ANTI_SYCOPHANCY_NOTE = "anti_sycophancy_downgrade: withdrawal lacked verified file:line at head_sha"
_DEF_SYMBOL_RE = re.compile(
    r"\b(?:async\s+def|def|class|function|func|fn)\s+([A-Za-z_][A-Za-z0-9_]{2,})\b"
)
_CALL_SYMBOL_RE = re.compile(r"(?<![.\w])([A-Za-z_][A-Za-z0-9_]{2,})\s*\(")
_GENERIC_CALL_NAMES = frozenset(
    {
        "abs",
        "add",
        "all",
        "any",
        "append",
        "bool",
        "build",
        "call",
        "close",
        "create",
        "decode",
        "delete",
        "dict",
        "dump",
        "dumps",
        "elif",
        "encode",
        "enumerate",
        "extend",
        "fetch",
        "filter",
        "float",
        "for",
        "format",
        "get",
        "getattr",
        "handle",
        "hasattr",
        "if",
        "init",
        "int",
        "isinstance",
        "issubclass",
        "items",
        "join",
        "keys",
        "len",
        "list",
        "load",
        "loads",
        "main",
        "map",
        "max",
        "min",
        "next",
        "open",
        "parse",
        "pop",
        "print",
        "process",
        "put",
        "range",
        "read",
        "render",
        "repr",
        "reset",
        "return",
        "reversed",
        "round",
        "run",
        "save",
        "send",
        "set",
        "setattr",
        "setup",
        "sorted",
        "split",
        "str",
        "strip",
        "sum",
        "super",
        "teardown",
        "tuple",
        "type",
        "update",
        "values",
        "while",
        "with",
        "write",
        "zip",
    }
)
_SOURCE_CODE_CITATION_EXTENSIONS = frozenset(
    {
        ".bash",
        ".c",
        ".cc",
        ".cjs",
        ".cpp",
        ".cs",
        ".cxx",
        ".go",
        ".h",
        ".hh",
        ".hpp",
        ".java",
        ".js",
        ".jsx",
        ".kt",
        ".kts",
        ".mjs",
        ".php",
        ".py",
        ".pyi",
        ".rb",
        ".rs",
        ".scala",
        ".sh",
        ".swift",
        ".ts",
        ".tsx",
        ".zsh",
    }
)


def _strip_code_comments_and_strings(text: str) -> str:
    """Strip comments and string literals in a single O(n) pass while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if text.startswith('"""', i) or text.startswith("'''", i):
            delim = text[i : i + 3]
            end = text.find(delim, i + 3)
            seg_end = n if end == -1 else end + 3
            nl_count = text.count("\n", i, seg_end)
            out.append("\n" * nl_count if nl_count else " ")
            i = seg_end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            seg_end = n if end == -1 else end + 2
            nl_count = text.count("\n", i, seg_end)
            out.append("\n" * nl_count if nl_count else " ")
            i = seg_end
            continue
        if ch == "#" or text.startswith("//", i) or text.startswith("-- ", i):
            nl = text.find("\n", i)
            if nl == -1:
                out.append(" ")
                i = n
            else:
                out.append(" ")
                i = nl
            continue
        if ch in ('"', "'", "`"):
            quote = ch
            j = i + 1
            while j < n:
                cur = text[j]
                if cur == "\\" and j + 1 < n and text[j + 1] != "\n":
                    j += 2
                    continue
                if cur == quote:
                    j += 1
                    break
                if cur == "\n" and quote != "`":
                    break
                j += 1
            nl_count = text.count("\n", i, j)
            out.append("\n" * nl_count if nl_count else " ")
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_test_citation_path(relpath: str) -> bool:
    parts = PurePosixPath(relpath).parts
    lowered_dirs = {p.lower() for p in parts[:-1]}
    if lowered_dirs & {"test", "tests", "__tests__", "spec", "specs"}:
        return True
    name = parts[-1] if parts else ""
    name_lower = name.lower()
    stem = PurePosixPath(name).stem
    stem_lower = stem.lower()
    return (
        name_lower.startswith("test_")
        or name_lower in {"tests.py", "conftest.py"}
        or stem_lower.endswith(("_test", "_tests", "_spec", ".test", ".spec"))
        or stem.endswith(("Test", "Tests", "Spec"))
    )


def _is_linkable_symbol(sym: str | None) -> bool:
    return bool(
        sym
        and not (sym.startswith("__") and sym.endswith("__"))
        and sym not in _GENERIC_CALL_NAMES
    )


def _read_git_blob_lines(
    repo_path: Path,
    rev: str,
    relpath: str,
) -> list[str] | None:
    if rev == "WORKTREE":
        candidate = repo_path / relpath
        try:
            resolved = candidate.resolve(strict=False)
            if not resolved.is_relative_to(repo_path) or not resolved.is_file():
                return None
            raw_bytes = resolved.read_bytes()
        except OSError:
            return None
    else:
        exists, is_regular, blob_sha = _ls_tree_entry(repo_path, rev, relpath)
        if not exists or not is_regular or blob_sha is None:
            return None
        blob_proc = _run_git_bytes(
            repo_path, ["cat-file", "-p", "--end-of-options", blob_sha]
        )
        if blob_proc.returncode != 0:
            return None
        raw_bytes = blob_proc.stdout
    if b"\x00" in raw_bytes:
        return None
    return raw_bytes.decode("utf-8", errors="replace").splitlines()


def _is_cited_path_linked_to_finding(
    repo_path: Path,
    head_rev: str,
    finding: Finding,
    verified_path: str,
    verified_line: int,
) -> bool:
    norm_finding_path = _normalize_finding_path(finding.path)
    if norm_finding_path is None:
        return False

    finding_lines = _read_git_blob_lines(repo_path, head_rev, norm_finding_path)
    if not finding_lines:
        return False

    start_idx = max(0, finding.line_start - 1)
    end_idx = min(len(finding_lines), max(finding.line_start, finding.line_end))

    scan_top = max(0, start_idx - 120)
    enclosing_idx: int | None = None
    enclosing_sym: str | None = None
    for idx in range(end_idx - 1, scan_top - 1, -1):
        m = _DEF_SYMBOL_RE.search(finding_lines[idx])
        if m:
            enclosing_idx = idx
            enclosing_sym = m.group(1)
            break

    block_end_idx: int | None = None
    if enclosing_idx is not None:
        def_line = finding_lines[enclosing_idx]
        def_indent = len(def_line) - len(def_line.lstrip())
        header_end_idx = enclosing_idx
        one_line_body = False
        paren_depth = 0
        scan_limit = min(len(finding_lines), enclosing_idx + 25)
        for idx in range(enclosing_idx, scan_limit):
            s_code = _strip_code_comments_and_strings(finding_lines[idx]).strip()
            paren_depth += (
                s_code.count("(")
                - s_code.count(")")
                + s_code.count("[")
                - s_code.count("]")
            )
            if paren_depth > 0:
                continue

            header_end_idx = idx
            if s_code.endswith((":", "{")):
                break

            if "{" in s_code:
                one_line_body = "}" in s_code[s_code.find("{") :]
                break

            rparen = s_code.rfind(")")
            tail = s_code[rparen + 1 :] if rparen != -1 else s_code
            in_where = bool(re.search(r"\bwhere\b", tail))
            found_brace = False
            for look in range(idx + 1, scan_limit):
                next_code = _strip_code_comments_and_strings(
                    finding_lines[look]
                ).strip()
                if not next_code:
                    continue
                if next_code.startswith("{"):
                    header_end_idx = look
                    one_line_body = "}" in next_code[1:]
                    found_brace = True
                    break
                if re.match(r"where\b", next_code):
                    in_where = True
                    continue
                if in_where and not re.match(
                    r"(?:async\s+def|def|class|function|func|fn|if|for|while)\b",
                    next_code,
                ):
                    continue
                break

            if not found_brace and def_line.lstrip().startswith(("def ", "async def ")):
                one_line_body = ":" in tail and not tail.endswith(":")
            break

        block_end_idx = header_end_idx
        if not one_line_body:
            for idx in range(
                header_end_idx + 1, min(len(finding_lines), header_end_idx + 200)
            ):
                raw = finding_lines[idx]
                stripped = raw.lstrip()
                if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                    continue
                if stripped.startswith((")", "]", "{", "->")):
                    block_end_idx = idx
                    continue
                indent = len(raw) - len(stripped)
                if indent <= def_indent:
                    break
                block_end_idx = idx

        # If a dedent or one-line body ended the function before the finding starts,
        # treat it as a module-level finding outside that earlier function.
        if start_idx > block_end_idx:
            enclosing_idx = None
            enclosing_sym = None
            block_end_idx = None
        elif end_idx - 1 > block_end_idx:
            block_end_idx = end_idx - 1

    if verified_path == norm_finding_path:
        if enclosing_idx is not None and block_end_idx is not None:
            span_start = max(enclosing_idx + 1, finding.line_start - 80)
            span_end = min(block_end_idx + 1, finding.line_end + 80)
            return span_start <= verified_line <= span_end

        window_start = max(1, finding.line_start - 15)
        window_end = min(len(finding_lines), finding.line_end + 15)
        return window_start <= verified_line <= window_end

    if (
        PurePosixPath(verified_path).suffix.lower() not in _SOURCE_CODE_CITATION_EXTENSIONS
        or _is_test_citation_path(verified_path)
    ):
        return False

    cited_lines = _read_git_blob_lines(repo_path, head_rev, verified_path)
    if not cited_lines:
        return False

    symbols: set[str] = set()
    if enclosing_sym is not None and _is_linkable_symbol(enclosing_sym):
        symbols.add(enclosing_sym)

    ctx_top = max(0, start_idx - 2)
    ctx_bot = min(len(finding_lines), end_idx + 2)
    for line in finding_lines[ctx_top:ctx_bot]:
        for m in _CALL_SYMBOL_RE.finditer(line):
            cand = m.group(1)
            if _is_linkable_symbol(cand):
                symbols.add(cand)

    if not symbols:
        return False

    # Strip comments & string literals over the bounded prefix (up to cited_line + 10)
    # using the O(n) single-pass scanner so unclosed delimiters stay linear-time.
    prefix_end = min(len(cited_lines), verified_line + 10)
    stripped_lines = _strip_code_comments_and_strings(
        "\n".join(cited_lines[:prefix_end])
    ).split("\n")
    cite_win_top = max(0, verified_line - 1 - 10)
    cited_window_text = "\n".join(stripped_lines[cite_win_top:prefix_end])
    pattern = re.compile(
        r"\b(?:" + "|".join(re.escape(sym) for sym in sorted(symbols)) + r")\b"
    )
    return pattern.search(cited_window_text) is not None


@dataclass(slots=True)
class ThreadReplyVerdict:
    """Verified outcome of a cold anti-sycophancy PR review-comment thread check."""

    schema_version: str = SCHEMA_VERSION
    verdict: str = "maintained"
    reply_markdown: str = ""
    cited_path: str | None = None
    cited_line: int | None = None
    unreachability_proof: str | None = None
    downgraded: bool = False
    notes: list[str] = field(default_factory=list)
    parse_mode: str = "json"

    def to_dict(self) -> dict[str, Any]:
        """Serialize the ThreadReplyVerdict to a JSON-compatible dictionary."""
        return asdict(self)


def _thread_reply_fallback(reason: str) -> ThreadReplyVerdict:
    return ThreadReplyVerdict(
        schema_version=SCHEMA_VERSION,
        verdict="maintained",
        reply_markdown=(
            "Unable to parse structured verification output; maintaining the original finding "
            "pending valid code-level verification at the head commit."
        ),
        cited_path=None,
        cited_line=None,
        unreachability_proof=None,
        downgraded=False,
        notes=[f"thread_reply_parse_error: {reason}"],
        parse_mode="fallback",
    )


def verify_thread_reply_verdict(
    raw_output: str,
    *,
    repo: str | Path,
    head_sha: str,
    finding: Finding | None = None,
) -> ThreadReplyVerdict:
    """Parse and deterministically verify a cold thread-reply verdict against ``head_sha``."""
    try:
        payload, parse_mode = _extract_json_payload(
            raw_output,
            required_keys=_THREAD_REPLY_REQUIRED_KEYS,
            signal_keys=("verdict", "reply_markdown", "schema_version"),
            error_label="ThreadReply",
        )
    except JudgeParseError as exc:
        return _thread_reply_fallback(str(exc))

    missing = sorted(_THREAD_REPLY_REQUIRED_KEYS - set(payload.keys()))
    if missing:
        return _thread_reply_fallback(f"missing required keys: {', '.join(missing)}")

    schema_version = payload.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        return _thread_reply_fallback(f"unsupported schema_version: {schema_version!r}")

    verdict = payload.get("verdict")
    if not isinstance(verdict, str) or verdict not in VALID_THREAD_REPLY_VERDICTS:
        return _thread_reply_fallback(f"invalid verdict: {verdict!r}")

    reply_markdown = payload.get("reply_markdown")
    if not isinstance(reply_markdown, str) or not reply_markdown.strip():
        return _thread_reply_fallback("reply_markdown must be a non-empty string")
    cleaned_reply = reply_markdown.strip()

    notes: list[str] = []
    extra_keys = sorted(set(payload.keys()) - _THREAD_REPLY_REQUIRED_KEYS)
    if extra_keys:
        notes.append(f"ignored_unexpected_keys: {', '.join(extra_keys)}")

    raw_cited_path = payload.get("cited_path")
    raw_cited_line = payload.get("cited_line")
    raw_proof = payload.get("unreachability_proof")

    if verdict != "withdrawn":
        norm_path: str | None = None
        if isinstance(raw_cited_path, str) and raw_cited_path.strip():
            norm_path = _normalize_finding_path(raw_cited_path)
            if norm_path is None:
                notes.append("stripped_invalid_cited_path")
        elif raw_cited_path is not None:
            notes.append("stripped_invalid_cited_path")

        cited_line: int | None = None
        if raw_cited_line is not None:
            if _is_strict_int(raw_cited_line) and raw_cited_line >= 1:
                cited_line = int(raw_cited_line)
            else:
                notes.append("stripped_invalid_cited_line")

        proof: str | None = None
        if isinstance(raw_proof, str) and raw_proof.strip():
            proof = raw_proof.strip()
        elif raw_proof is not None:
            notes.append("stripped_invalid_unreachability_proof")

        return ThreadReplyVerdict(
            schema_version=SCHEMA_VERSION,
            verdict=verdict,
            reply_markdown=cleaned_reply,
            cited_path=norm_path,
            cited_line=cited_line,
            unreachability_proof=proof,
            downgraded=False,
            notes=notes,
            parse_mode=parse_mode,
        )

    # Deterministic anti-sycophancy gate for verdict == "withdrawn".
    fail_reason: str | None = None
    verified_path: str | None = None
    verified_line: int | None = None
    verified_proof: str | None = None

    if not isinstance(raw_proof, str) or not raw_proof.strip():
        fail_reason = "missing_unreachability_proof"
    else:
        verified_proof = raw_proof.strip()

    if fail_reason is None:
        if not isinstance(raw_cited_path, str) or not raw_cited_path.strip():
            fail_reason = "missing_cited_path"
        else:
            verified_path = _normalize_finding_path(raw_cited_path)
            if verified_path is None:
                fail_reason = "invalid_cited_path"

    if fail_reason is None:
        if not _is_strict_int(raw_cited_line) or raw_cited_line < 1:
            fail_reason = "invalid_cited_line"
        else:
            verified_line = int(raw_cited_line)

    if fail_reason is None:
        assert verified_path is not None and verified_line is not None
        try:
            repo_path = Path(repo).resolve()
            head_rev = _validate_git_ref(head_sha, allow_worktree=True)
            blob_cache: dict[tuple[str, str], _BlobInfo] = {}
            blob = _inspect_git_blob(
                repo_path,
                head_rev,
                verified_path,
                missing_reason="missing_path_at_head",
                cache=blob_cache,
            )
            if not blob.exists or not blob.is_regular:
                fail_reason = blob.reason or "missing_path_at_head"
            elif blob.is_binary:
                fail_reason = "binary_file"
            elif blob.line_count == 0:
                fail_reason = "empty_file"
            elif verified_line > blob.line_count:
                fail_reason = (
                    f"line_out_of_bounds: cited {verified_line} > max_lines={blob.line_count}"
                )
            elif finding is not None and not _is_cited_path_linked_to_finding(
                repo_path, head_rev, finding, verified_path, verified_line
            ):
                fail_reason = (
                    f"unrelated_cited_path: {verified_path}:{verified_line} is not linked to {finding.path}"
                )
        except (RuntimeError, ValueError, OSError) as exc:
            fail_reason = f"git_verification_error: {exc}"

    if fail_reason is not None:
        notes.append(f"{_ANTI_SYCOPHANCY_NOTE} ({fail_reason})")
        annotated_reply = (
            f"{cleaned_reply}\n\n"
            f"> **{_ANTI_SYCOPHANCY_NOTE}** (`{fail_reason}`). Finding remains maintained."
        )
        return ThreadReplyVerdict(
            schema_version=SCHEMA_VERSION,
            verdict="maintained",
            reply_markdown=annotated_reply,
            cited_path=None,
            cited_line=None,
            unreachability_proof=None,
            downgraded=True,
            notes=notes,
            parse_mode=parse_mode,
        )

    return ThreadReplyVerdict(
        schema_version=SCHEMA_VERSION,
        verdict="withdrawn",
        reply_markdown=cleaned_reply,
        cited_path=verified_path,
        cited_line=verified_line,
        unreachability_proof=verified_proof,
        downgraded=False,
        notes=notes,
        parse_mode=parse_mode,
    )
