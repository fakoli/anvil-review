"""Typed data models for Case Files, pipeline rounds, and webhooks."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
import math
from typing import Any


SCHEMA_VERSION = "1.0"

REVIEW_TIERS: tuple[str, ...] = ("auto", "skip", "light", "standard", "deep")
RESOLVED_TIERS: tuple[str, ...] = ("skip", "light", "standard", "deep")
CONCURRENCY_PRESETS: tuple[str, ...] = ("auto", "local-serialized", "parallel")
ROUND_STATUSES: tuple[str, ...] = ("completed", "skipped", "degraded", "failed")
EXECUTION_MODES: tuple[str, ...] = ("cli", "host", "mixed")

STAGE_ORDER: tuple[str, ...] = (
    "charter_gate",
    "explorer",
    "value_charter",
    "subtraction",
    "contracts_hygiene",
    "simplicity_scope",
    "contracts_simplicity",
    "correctness_invariants",
    "contracts_gates",
    "code_correctness",
    "evidence_provenance",
    "verifier_judge",
    "verification_plan",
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


def _opt_int_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) and value.is_integer() else None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            return int(stripped)
        except ValueError:
            return None
    return None


def _opt_float_or_none(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if math.isfinite(parsed) else None


def _nonneg_int_or_none(value: Any) -> int | None:
    parsed = _opt_int_or_none(value)
    return parsed if parsed is not None and parsed >= 0 else None


def _nonneg_float_or_none(value: Any) -> float | None:
    parsed = _opt_float_or_none(value)
    return parsed if parsed is not None and parsed >= 0.0 else None


@dataclass(slots=True)
class StageTelemetry:
    """Normalized execution and token-cache breakdown for one CLI stage."""

    prompt_chars: int = 0
    output_chars: int = 0
    ttft_s: float | None = None
    model_duration_s: float | None = None
    turn_count: int | None = None
    tool_call_count: int | None = None
    input_tokens: int | None = None
    cached_input_tokens: int | None = None
    output_tokens: int | None = None
    sandbox_setup_s: float | None = None
    sandbox_teardown_s: float | None = None
    cost_usd: float | None = None
    cost_source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize stage telemetry to a JSON-friendly dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> StageTelemetry | None:
        """Reconstruct a StageTelemetry object from serialized JSON data."""
        if not isinstance(data, Mapping):
            return None
        prompt_chars = _opt_int_or_none(data.get("prompt_chars"))
        output_chars = _opt_int_or_none(data.get("output_chars"))
        raw_cost_source = data.get("cost_source")
        cost_source = (
            str(raw_cost_source).strip()
            if isinstance(raw_cost_source, str)
            and raw_cost_source.strip() in {"reported", "estimated", "local"}
            else None
        )
        return cls(
            prompt_chars=max(0, prompt_chars or 0),
            output_chars=max(0, output_chars or 0),
            ttft_s=_nonneg_float_or_none(data.get("ttft_s")),
            model_duration_s=_nonneg_float_or_none(data.get("model_duration_s")),
            turn_count=_nonneg_int_or_none(data.get("turn_count")),
            tool_call_count=_nonneg_int_or_none(data.get("tool_call_count")),
            input_tokens=_nonneg_int_or_none(data.get("input_tokens")),
            cached_input_tokens=_nonneg_int_or_none(data.get("cached_input_tokens")),
            output_tokens=_nonneg_int_or_none(data.get("output_tokens")),
            sandbox_setup_s=_nonneg_float_or_none(data.get("sandbox_setup_s")),
            sandbox_teardown_s=_nonneg_float_or_none(data.get("sandbox_teardown_s")),
            cost_usd=_nonneg_float_or_none(data.get("cost_usd")),
            cost_source=cost_source,
        )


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
    resolved_model: str | None = None
    telemetry: StageTelemetry | None = None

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
    resolved_model: str | None = None
    effort: str | None = None
    telemetry: StageTelemetry | None = None
    prompt_sha256: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StageArtifact:
        """Reconstruct a StageArtifact from serialized JSON data."""
        try:
            raw_dur = float(data["duration_s"])
        except OverflowError:
            raw_dur = float("inf")
        duration_s = raw_dur if math.isfinite(raw_dur) and raw_dur >= 0.0 else 0.0
        exit_code = _opt_int_or_none(data.get("exit_code"))
        if exit_code is None:
            raise ValueError(
                f"Invalid exit_code in StageArtifact: {data.get('exit_code')!r}"
            )
        return cls(
            stage=str(data["stage"]),
            harness=str(data["harness"]),
            model=str(data["model"]) if data.get("model") is not None else None,
            exit_code=exit_code,
            duration_s=duration_s,
            report_relpath=str(data["report_relpath"]),
            stderr=str(data.get("stderr", "")),
            resolved_model=(
                str(data["resolved_model"])
                if data.get("resolved_model") is not None
                else None
            ),
            effort=str(data["effort"]) if data.get("effort") is not None else None,
            telemetry=StageTelemetry.from_dict(data.get("telemetry")),
            prompt_sha256=(
                str(data["prompt_sha256"])
                if data.get("prompt_sha256") is not None
                else None
            ),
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
    def from_dict(cls, data: Mapping[str, Any] | None) -> ReviewSummary:
        """Reconstruct a ReviewSummary from serialized JSON data."""
        raw = data or {}
        return cls(
            recommendation=str(raw.get("recommendation") or "Comment"),
            blockers=int(raw.get("blockers") or 0),
            should_fix=int(raw.get("should_fix") or 0),
            subtract=int(raw.get("subtract") or 0),
            nits=int(raw.get("nits") or 0),
            dropped=int(raw.get("dropped") or 0),
            verified=int(raw.get("verified") or 0),
            suppressed=int(raw.get("suppressed") or 0),
            resolved=int(raw.get("resolved") or 0),
            inline_selected=int(raw.get("inline_selected") or 0),
            dropped_deterministic=int(raw.get("dropped_deterministic") or 0),
            dropped_judge=int(raw.get("dropped_judge") or 0),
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
    stage_models: dict[str, str] = field(default_factory=dict)
    stage_efforts: dict[str, str] = field(default_factory=dict)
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
    diff_collect_s: float | None = None
    policy_load_s: float | None = None
    context_pack_s: float | None = None
    verify_s: float | None = None
    render_s: float | None = None
    execution_mode: str = "cli"
    cost_usd: float | None = None
    cost_summary: dict[str, Any] | None = None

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
        raw_stages = data.get("stages") or {}
        stages = {
            str(k): StageArtifact.from_dict(v)
            for k, v in raw_stages.items()
        }
        raw_summary = data.get("summary")
        summary = ReviewSummary.from_dict(
            raw_summary if isinstance(raw_summary, Mapping) else {}
        )
        raw_stage_harnesses = data.get("stage_harnesses") or {}
        raw_stage_models = data.get("stage_models") or {}
        raw_stage_efforts = data.get("stage_efforts") or {}
        raw_receipt = data.get("sandbox_receipt")
        raw_vreport = data.get("verification_report")
        raw_diff_summary = data.get("diff_summary")
        raw_cost_summary = data.get("cost_summary")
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
                str(k): str(v) for k, v in raw_stage_harnesses.items()
            },
            stage_models={
                str(k): str(v)
                for k, v in raw_stage_models.items()
                if v is not None
            },
            stage_efforts={
                str(k): str(v)
                for k, v in raw_stage_efforts.items()
                if v is not None
            },
            stages=stages,
            summary=summary,
            schema_version=str(data.get("schema_version") or SCHEMA_VERSION),
            status=str(data.get("status") or data.get("round_status") or "completed"),
            tier=str(data.get("tier") or data.get("resolved_tier") or "standard"),
            review_tier=str(data.get("review_tier") or "auto"),
            sandbox_backend=str(data.get("sandbox_backend") or "local"),
            status_reason=str(
                data.get("status_reason") or data.get("failure_reason") or ""
            ),
            sandbox_receipt=dict(raw_receipt) if isinstance(raw_receipt, Mapping) else None,
            policy_warnings=[str(w) for w in (data.get("policy_warnings") or [])],
            verification_report=(
                dict(raw_vreport) if isinstance(raw_vreport, Mapping) else None
            ),
            diff_summary=(
                dict(raw_diff_summary) if isinstance(raw_diff_summary, Mapping) else {}
            ),
            delta_mode=str(data.get("delta_mode") or "none"),
            merge_base_sha=str(data.get("merge_base_sha") or ""),
            language_hints=[str(h) for h in (data.get("language_hints") or [])],
            notes=[str(n) for n in (data.get("notes") or [])],
            diff_collect_s=_nonneg_float_or_none(data.get("diff_collect_s")),
            policy_load_s=_nonneg_float_or_none(data.get("policy_load_s")),
            context_pack_s=_nonneg_float_or_none(data.get("context_pack_s")),
            verify_s=_nonneg_float_or_none(data.get("verify_s")),
            render_s=_nonneg_float_or_none(data.get("render_s")),
            execution_mode=(
                str(data["execution_mode"])
                if data.get("execution_mode")
                else "cli"
            ),
            cost_usd=_nonneg_float_or_none(data.get("cost_usd")),
            cost_summary=(
                dict(raw_cost_summary) if isinstance(raw_cost_summary, Mapping) else None
            ),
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
            rounds=[RoundRecord.from_dict(r) for r in (data.get("rounds") or [])],
            schema_version=str(data.get("schema_version") or SCHEMA_VERSION),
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
