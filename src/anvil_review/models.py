from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field, asdict, fields
from typing import Any

SCHEMA_VERSION = '1.0'
RESOLVED_TIERS = ('skip', 'light', 'standard', 'deep')
REVIEW_TIERS = ('auto', *RESOLVED_TIERS)
CONCURRENCY_PRESETS = ('auto', 'local-serialized', 'parallel')
ROUND_STATUSES = ('completed', 'skipped', 'degraded', 'failed')
EXECUTION_MODES = ('cli', 'host', 'mixed')
STAGE_ORDER = (
    'charter_gate', 'explorer', 'value_charter', 'subtraction', 'contracts_hygiene',
    'simplicity_scope', 'contracts_simplicity', 'correctness_invariants', 'contracts_gates',
    'code_correctness', 'evidence_provenance', 'verifier_judge', 'verification_plan'
)
SPECIALIST_STAGES = ('value_charter', 'subtraction', 'contracts_gates', 'code_correctness')


def _number(value, kind=float):
    if isinstance(value, bool):
        return None
    if kind is int and not (isinstance(value, (int, str)) or isinstance(value, float) and value.is_integer()):
        return None
    try:
        number = kind(value)
    except (ValueError, OverflowError, TypeError):
        return None
    if kind is int or math.isfinite(number):
        return number


def _positive(value, kind=float):
    number = _number(value, kind)
    return number if number is not None and number >= 0 else None


def _optional(value):
    return None if value is None else str(value)


class _Serializable:
    __slots__ = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ReviewTarget:
    repo: str
    base_ref: str
    head_ref: str
    base_sha: str
    head_sha: str
    title: str = ''


@dataclass(slots=True)
class StageTelemetry(_Serializable):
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
    stop_reason: str | None = None
    last_output_tokens: int | None = None
    last_reasoning_tokens: int | None = None
    thinking_budget: int | None = None
    answer_reserve: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> StageTelemetry | None:
        if isinstance(data, Mapping):
            result = cls()
            for key, value in data.items():
                if key not in cls.__slots__:
                    continue
                if key == 'cost_source':
                    if isinstance(value, str) and value.strip() in ('estimated','local','reported'):
                        result.cost_source = value.strip()
                elif key == 'stop_reason':
                    if isinstance(value, str):
                        result.stop_reason = value
                elif key.endswith('_chars'):
                    setattr(result, key, _positive(value, int) or 0)
                else:
                    setattr(result, key, _positive(value, float if key.endswith(('_s','_usd')) else int))
            return result


@dataclass(slots=True)
class HarnessResult(_Serializable):
    harness: str
    model: str | None
    command: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    resolved_model: str | None = None
    telemetry: StageTelemetry | None = None


@dataclass(slots=True)
class StageArtifact:
    stage: str
    harness: str
    model: str | None
    exit_code: int
    duration_s: float
    report_relpath: str
    stderr: str = ''
    resolved_model: str | None = None
    effort: str | None = None
    telemetry: StageTelemetry | None = None
    prompt_sha256: str | None = None

    @property
    def output_budget_exhausted(self) -> bool:
        return self.exit_code != 124 and getattr(self.telemetry, 'stop_reason', None) == 'length'

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StageArtifact:
        try:
            elapsed = float(data['duration_s'])
        except OverflowError:
            elapsed = 0.
        code = _number(data.get('exit_code'), int)
        if code is None:
            raise ValueError(f"Invalid exit_code in StageArtifact: {data.get('exit_code')!r}")
        return cls(str(data['stage']), str(data['harness']), _optional(data.get('model')),
                   code, elapsed if 0 <= elapsed < math.inf else 0., str(data['report_relpath']),
                   str(data.get('stderr', '')), _optional(data.get('resolved_model')),
                   _optional(data.get('effort')), StageTelemetry.from_dict(data.get('telemetry')),
                   _optional(data.get('prompt_sha256')))


@dataclass(slots=True)
class ReviewSummary(_Serializable):
    recommendation: str = 'Comment'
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

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> ReviewSummary:
        return cls(*(type(f.default)((data or {}).get(f.name) or f.default) for f in fields(cls)))


@dataclass(slots=True)
class RoundRecord(_Serializable):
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
    status: str = 'completed'
    tier: str = 'standard'
    review_tier: str = 'auto'
    sandbox_backend: str = 'local'
    status_reason: str = ''
    sandbox_receipt: dict[str, Any] | None = None
    policy_warnings: list[str] = field(default_factory=list)
    verification_report: dict[str, Any] | None = None
    diff_summary: dict[str, Any] = field(default_factory=dict)
    delta_mode: str = 'none'
    merge_base_sha: str = ''
    language_hints: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    diff_collect_s: float | None = None
    policy_load_s: float | None = None
    context_pack_s: float | None = None
    verify_s: float | None = None
    render_s: float | None = None
    execution_mode: str = 'cli'
    cost_usd: float | None = None
    cost_summary: dict[str, Any] | None = None

    @property
    def round_status(self) -> str:
        return self.status

    @property
    def resolved_tier(self) -> str:
        return self.tier

    @property
    def failure_reason(self) -> str:
        return self.status_reason

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RoundRecord:
        record = cls(int(data['round_number']), str(data['created_at']), str(data['base_sha']),
                     str(data['head_sha']), _optional(data.get('prior_head_sha')), str(data['harness']))
        aliases = dict(status='round_status', tier='resolved_tier', status_reason='failure_reason')
        for key in cls.__slots__[6:]:
            value = data.get(key)
            if key == 'summary':
                value = ReviewSummary.from_dict(value if isinstance(value, Mapping) else None)
            elif key == 'stages':
                value = {str(stage): StageArtifact.from_dict(info) for stage, info in (value or {}).items()}
            elif key.startswith('stage_'):
                value = {str(k): str(v) for k, v in (value or {}).items()
                         if v is not None or key == 'stage_harnesses'}
            elif key in ('notes', 'language_hints', 'policy_warnings'):
                value = list(map(str, value or []))
            elif key in ('sandbox_receipt','verification_report','diff_summary','cost_summary'):
                value = dict(value) if isinstance(value, Mapping) else getattr(record, key)
            elif key.endswith(('_s','_usd')):
                value = _positive(value)
            else:
                value = str(value or data.get(aliases.get(key, key)) or getattr(record, key))
            setattr(record, key, value)
        return record


@dataclass(slots=True)
class CaseRecord(_Serializable):
    case_id: str
    title: str
    repo: str
    base_ref: str
    created_at: str
    rounds: list[RoundRecord] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CaseRecord:
        return cls(*(str(data[name]) for name in cls.__slots__[:5]),
                   list(map(RoundRecord.from_dict, data.get('rounds') or [])),
                   str(data.get('schema_version') or SCHEMA_VERSION))


@dataclass(slots=True)
class WebhookAction(_Serializable):
    action: str
    reason: str
    repo_full_name: str | None = None
    pr_number: int | None = None
    head_sha: str | None = None
    base_ref: str | None = None
    requester: str | None = None
