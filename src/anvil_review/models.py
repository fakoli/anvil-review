"""Typed data models for Case Files, pipeline rounds, and webhooks."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from typing import Any


SCHEMA_VERSION = "1.0"

REVIEW_TIERS: tuple[str, ...] = ("auto", "skip", "light", "standard", "deep")
RESOLVED_TIERS: tuple[str, ...] = ("skip", "light", "standard", "deep")
ROUND_STATUSES: tuple[str, ...] = ("completed", "skipped", "degraded", "failed")

STAGE_ORDER: tuple[str, ...] = (
    "explorer",
    "value_charter",
    "subtraction",
    "contracts_hygiene",
    "simplicity_scope",
    "contracts_simplicity",
    "correctness_invariants",
    "contracts_gates",
    "code_correctness",
    "verifier_judge",
)

SPECIALIST_STAGES: tuple[str, ...] = (
    "value_charter",
    "subtraction",
    "contracts_gates",
    "code_correctness",
)


@dataclass(slots=True)
class ReviewTarget:
    """Resolved git repository and commit range under review."""

    repo: str
    base_ref: str
    head_ref: str
    base_sha: str
    head_sha: str
    title: str = ""


@dataclass(slots=True)
class HarnessResult:
    """Captured output and execution metadata from one CLI harness call."""

    harness: str
    model: str | None
    command: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize harness execution metadata to a JSON-friendly dict."""
        return asdict(self)


@dataclass(slots=True)
class StageArtifact:
    """Persisted output and metadata for one pipeline stage."""

    stage: str
    harness: str
    model: str | None
    exit_code: int
    duration_s: float
    report_relpath: str
    stderr: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StageArtifact:
        """Reconstruct a StageArtifact from serialized JSON data."""
        return cls(
            stage=str(data["stage"]),
            harness=str(data["harness"]),
            model=str(data["model"]) if data.get("model") is not None else None,
            exit_code=int(data["exit_code"]),
            duration_s=float(data["duration_s"]),
            report_relpath=str(data["report_relpath"]),
            stderr=str(data.get("stderr", "")),
        )


@dataclass(slots=True)
class ReviewSummary:
    """Structured final verdict counts parsed from the Verification Judge."""

    recommendation: str = "Comment"
    blockers: int = 0
    should_fix: int = 0
    subtract: int = 0
    nits: int = 0
    dropped: int = 0
    verified: int = 0
    suppressed: int = 0
    resolved: int = 0
    inline_selected: int = 0
    dropped_deterministic: int = 0
    dropped_judge: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize summary counts to a JSON-friendly dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReviewSummary:
        """Reconstruct a ReviewSummary from serialized JSON data."""
        return cls(
            recommendation=str(data.get("recommendation", "Comment")),
            blockers=int(data.get("blockers", 0)),
            should_fix=int(data.get("should_fix", 0)),
            subtract=int(data.get("subtract", 0)),
            nits=int(data.get("nits", 0)),
            dropped=int(data.get("dropped", 0)),
            verified=int(data.get("verified", 0)),
            suppressed=int(data.get("suppressed", 0)),
            resolved=int(data.get("resolved", 0)),
            inline_selected=int(data.get("inline_selected", 0)),
            dropped_deterministic=int(data.get("dropped_deterministic", 0)),
            dropped_judge=int(data.get("dropped_judge", 0)),
        )


@dataclass(slots=True)
class RoundRecord:
    """Record of one complete, skipped, degraded, or failed review round."""

    round_number: int
    created_at: str
    base_sha: str
    head_sha: str
    prior_head_sha: str | None
    harness: str
    stage_harnesses: dict[str, str] = field(default_factory=dict)
    stages: dict[str, StageArtifact] = field(default_factory=dict)
    summary: ReviewSummary = field(default_factory=ReviewSummary)
    schema_version: str = SCHEMA_VERSION
    status: str = "completed"
    tier: str = "standard"
    review_tier: str = "auto"
    sandbox_backend: str = "local"
    status_reason: str = ""
    sandbox_receipt: dict[str, Any] | None = None
    policy_warnings: list[str] = field(default_factory=list)
    verification_report: dict[str, Any] | None = None
    diff_summary: dict[str, Any] = field(default_factory=dict)
    delta_mode: str = "none"
    merge_base_sha: str = ""
    language_hints: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def round_status(self) -> str:
        """Alias for ``status``."""
        return self.status

    @property
    def resolved_tier(self) -> str:
        """Alias for ``tier``."""
        return self.tier

    @property
    def failure_reason(self) -> str:
        """Alias for ``status_reason``."""
        return self.status_reason

    def to_dict(self) -> dict[str, Any]:
        """Serialize the round record to a JSON-friendly dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RoundRecord:
        """Reconstruct a RoundRecord from parsed JSON data."""
        stages = {
            str(k): StageArtifact.from_dict(v)
            for k, v in data.get("stages", {}).items()
        }
        summary = ReviewSummary.from_dict(data.get("summary", {}))
        raw_receipt = data.get("sandbox_receipt")
        raw_vreport = data.get("verification_report")
        raw_diff_summary = data.get("diff_summary")
        return cls(
            round_number=int(data["round_number"]),
            created_at=str(data["created_at"]),
            base_sha=str(data["base_sha"]),
            head_sha=str(data["head_sha"]),
            prior_head_sha=(
                str(data["prior_head_sha"])
                if data.get("prior_head_sha") is not None
                else None
            ),
            harness=str(data["harness"]),
            stage_harnesses={
                str(k): str(v) for k, v in data.get("stage_harnesses", {}).items()
            },
            stages=stages,
            summary=summary,
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
            status=str(data.get("status") or data.get("round_status") or "completed"),
            tier=str(data.get("tier") or data.get("resolved_tier") or "standard"),
            review_tier=str(data.get("review_tier", "auto")),
            sandbox_backend=str(data.get("sandbox_backend", "local")),
            status_reason=str(
                data.get("status_reason") or data.get("failure_reason") or ""
            ),
            sandbox_receipt=dict(raw_receipt) if isinstance(raw_receipt, Mapping) else None,
            policy_warnings=[str(w) for w in data.get("policy_warnings", [])],
            verification_report=(
                dict(raw_vreport) if isinstance(raw_vreport, Mapping) else None
            ),
            diff_summary=(
                dict(raw_diff_summary) if isinstance(raw_diff_summary, Mapping) else {}
            ),
            delta_mode=str(data.get("delta_mode", "none")),
            merge_base_sha=str(data.get("merge_base_sha", "")),
            language_hints=[str(h) for h in data.get("language_hints", [])],
            notes=[str(n) for n in data.get("notes", [])],
        )


@dataclass(slots=True)
class CaseRecord:
    """Persistent multi-round Case File tracking a review target."""

    case_id: str
    title: str
    repo: str
    base_ref: str
    created_at: str
    rounds: list[RoundRecord] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete CaseRecord."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CaseRecord:
        """Reconstruct a CaseRecord from parsed JSON data."""
        return cls(
            case_id=str(data["case_id"]),
            title=str(data["title"]),
            repo=str(data["repo"]),
            base_ref=str(data["base_ref"]),
            created_at=str(data["created_at"]),
            rounds=[RoundRecord.from_dict(r) for r in data.get("rounds", [])],
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
        )


@dataclass(slots=True)
class WebhookAction:
    """Decision returned by GitHub App webhook routing."""

    action: str
    reason: str
    repo_full_name: str | None = None
    pr_number: int | None = None
    head_sha: str | None = None
    base_ref: str | None = None
    requester: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the webhook routing outcome."""
        return asdict(self)
