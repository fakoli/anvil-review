"""Typed data models for Case Files, pipeline rounds, and webhooks."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


STAGE_ORDER: tuple[str, ...] = (
    "explorer",
    "value_charter",
    "subtraction",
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
    def from_dict(cls, data: dict[str, Any]) -> StageArtifact:
        """Reconstruct a StageArtifact from serialized JSON data."""
        return cls(**data)


@dataclass(slots=True)
class ReviewSummary:
    """Structured final verdict counts parsed from the Verification Judge."""

    recommendation: str = "Comment"
    blockers: int = 0
    should_fix: int = 0
    subtract: int = 0
    nits: int = 0
    dropped: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReviewSummary:
        """Reconstruct a ReviewSummary from serialized JSON data."""
        return cls(**data)


@dataclass(slots=True)
class RoundRecord:
    """Record of one complete or partial review round on a target commit."""

    round_number: int
    created_at: str
    base_sha: str
    head_sha: str
    prior_head_sha: str | None
    harness: str
    stage_harnesses: dict[str, str] = field(default_factory=dict)
    stages: dict[str, StageArtifact] = field(default_factory=dict)
    summary: ReviewSummary = field(default_factory=ReviewSummary)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the round record to a JSON-friendly dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RoundRecord:
        """Reconstruct a RoundRecord from parsed JSON data."""
        stages = {
            k: StageArtifact.from_dict(v) for k, v in data.get("stages", {}).items()
        }
        summary = ReviewSummary.from_dict(data.get("summary", {}))
        return cls(
            round_number=data["round_number"],
            created_at=data["created_at"],
            base_sha=data["base_sha"],
            head_sha=data["head_sha"],
            prior_head_sha=data.get("prior_head_sha"),
            harness=data["harness"],
            stage_harnesses=dict(data.get("stage_harnesses", {})),
            stages=stages,
            summary=summary,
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

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete CaseRecord."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CaseRecord:
        """Reconstruct a CaseRecord from parsed JSON data."""
        return cls(
            case_id=data["case_id"],
            title=data["title"],
            repo=data["repo"],
            base_ref=data["base_ref"],
            created_at=data["created_at"],
            rounds=[RoundRecord.from_dict(r) for r in data.get("rounds", [])],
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
