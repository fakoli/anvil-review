"""Empirical evaluation harness and stage-count ablation engine."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from typing import Any

from .case_store import utc_now_iso
from .git_context import DiffContext, parse_unified_diff
from .harnesses import (
    HarnessError,
    MockHarness,
    ReviewHarness,
    build_sanitized_env,
    get_harness,
    reject_host_harness,
    validate_effort_name,
    validate_model_name,
    validate_stage_value_map,
)
from .pipeline import (
    resolve_stage_model,
    run_review_pipeline,
    validate_explicit_stage_models,
)
from .prompts import DEEP_SPECIALISTS, LIGHT_SPECIALISTS, STANDARD_SPECIALISTS
from .redact import redact_text
from .verify import VALID_SEVERITIES, VALID_SIDES


SCHEMA_VERSION = "1.0"

VALID_CORPUS_SOURCES: tuple[str, ...] = (
    "swr_bench",
    "aacr_bench",
    "martian",
    "local",
)

DEFAULT_SCORED_SEVERITIES: tuple[str, ...] = ("blocker", "should_fix")
DEFAULT_LINE_TOLERANCE = 3

TARGET_PRECISION_PCT = 75
TARGET_CLEAN_FPR_PCT = 10
TARGET_RECALL_PCT = 50
TARGET_STANDARD_P50_S = 360
TARGET_LIGHT_P50_S = 180

_VALID_PROFILE_TIERS: frozenset[str] = frozenset({"light", "standard", "deep"})

_PROMPT_STAGE_MARKERS: tuple[tuple[str, str], ...] = (
    ("stage 1 (codebase explorer)", "explorer"),
    ("stage 2 specialist (code correctness & invariants auditor)", "correctness_invariants"),
    ("stage 2 specialist (contracts & hygiene auditor)", "contracts_hygiene"),
    ("stage 2 specialist (simplicity & scope auditor)", "simplicity_scope"),
    ("stage 2 specialist (contracts, hygiene & simplicity auditor)", "contracts_simplicity"),
    ("stage 2a (value & charter analyst)", "value_charter"),
    ("stage 2b (subtraction & simplicity auditor)", "subtraction"),
    ("stage 2c (contracts, docs & gates auditor)", "contracts_gates"),
    ("stage 2d (deep code correctness & invariants auditor)", "code_correctness"),
    ("stage 3 (skeptical verification judge)", "verifier_judge"),
)


class EvalConfigError(ValueError):
    """Raised when an evaluation manifest, profile, or judge configuration is invalid."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _validate_safe_segment(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or _has_control_chars(value):
        raise EvalConfigError(f"{field_name} must be a non-empty safe single-segment identifier")
    cleaned = value.strip()
    if not cleaned or cleaned != value:
        raise EvalConfigError(
            f"{field_name} must be a non-empty single-segment identifier without surrounding whitespace"
        )
    if (
        cleaned in {".", ".."}
        or cleaned.startswith(".")
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ":" in cleaned
    ):
        raise EvalConfigError(
            f"{field_name} must be a safe single path segment, got {value!r}"
        )
    return cleaned


def _validate_git_ref(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or _has_control_chars(value):
        raise EvalConfigError(f"{field_name} must be a safe non-empty git ref or SHA")
    cleaned = value.strip()
    if (
        not cleaned
        or cleaned != value
        or cleaned.startswith("-")
        or ".." in cleaned
        or any(ch.isspace() for ch in cleaned)
    ):
        raise EvalConfigError(f"Invalid git ref or SHA for {field_name}: {value!r}")
    return cleaned


def _normalize_relpath(raw_path: Any, *, field_name: str = "path") -> str:
    if not isinstance(raw_path, str) or _has_control_chars(raw_path):
        raise EvalConfigError(f"{field_name} must be a non-empty safe relative path")
    stripped = raw_path.strip()
    if not stripped or "\\" in stripped or "//" in stripped or stripped.startswith("/"):
        raise EvalConfigError(f"{field_name} must be a safe relative path, got {raw_path!r}")
    first_seg = stripped.split("/", 1)[0]
    if ":" in first_seg:
        raise EvalConfigError(f"{field_name} must not contain drive or scheme prefixes, got {raw_path!r}")

    norm = stripped
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm.startswith("/"):
        raise EvalConfigError(f"{field_name} must be a safe relative path, got {raw_path!r}")

    parts = norm.split("/")
    for part in parts:
        if not part or part in {".", ".."} or part.lower() == ".git":
            raise EvalConfigError(f"{field_name} contains unsafe path segment {part!r}: {raw_path!r}")
    return norm


def _ensure_opt_mapping(
    data: Mapping[str, Any],
    key: str,
    *,
    owner: str,
) -> dict[str, Any]:
    if key not in data or data[key] is None:
        return {}
    val = data[key]
    if not isinstance(val, Mapping):
        raise EvalConfigError(f"{owner}.{key} must be a mapping/object")
    return dict(val)


@dataclass(frozen=True, slots=True)
class EvalProfile:
    """Named pipeline topology evaluated by the empirical benchmark harness."""

    name: str
    pipeline_tier: str
    specialists: tuple[str, ...]
    run_explorer: bool
    description: str
    p50_target_s: int = TARGET_STANDARD_P50_S

    def __post_init__(self) -> None:
        safe_name = _validate_safe_segment(self.name, field_name="EvalProfile.name")
        object.__setattr__(self, "name", safe_name)
        if not isinstance(self.pipeline_tier, str) or self.pipeline_tier not in _VALID_PROFILE_TIERS:
            valid = ", ".join(sorted(_VALID_PROFILE_TIERS))
            raise EvalConfigError(
                f"EvalProfile {safe_name!r} pipeline_tier must be one of: {valid}"
            )
        if not isinstance(self.run_explorer, bool):
            raise EvalConfigError(
                f"EvalProfile {safe_name!r} run_explorer must be a boolean"
            )
        if not isinstance(self.specialists, tuple) or any(
            not isinstance(s, str) or not s.strip() for s in self.specialists
        ):
            raise EvalConfigError(
                f"EvalProfile {safe_name!r} specialists must be a tuple of non-empty stage names"
            )
        if not _is_strict_int(self.p50_target_s) or self.p50_target_s <= 0:
            raise EvalConfigError(
                f"EvalProfile {safe_name!r} p50_target_s must be a positive integer"
            )

    @property
    def expected_llm_calls(self) -> int:
        """Return expected LLM stage invocations per non-skipped PR."""
        return (1 if self.run_explorer else 0) + len(self.specialists) + 1

    def to_dict(self) -> dict[str, Any]:
        """Serialize the profile definition."""
        return {
            "name": self.name,
            "pipeline_tier": self.pipeline_tier,
            "specialists": list(self.specialists),
            "run_explorer": self.run_explorer,
            "expected_llm_calls": self.expected_llm_calls,
            "p50_target_s": self.p50_target_s,
            "description": self.description,
        }


EVAL_PROFILES: dict[str, EvalProfile] = {
    "single_pass": EvalProfile(
        name="single_pass",
        pipeline_tier="light",
        specialists=(),
        run_explorer=False,
        p50_target_s=TARGET_LIGHT_P50_S,
        description="Single-pass baseline (1 LLM review call + Stage 4 deterministic gate).",
    ),
    "light_2spec": EvalProfile(
        name="light_2spec",
        pipeline_tier="light",
        specialists=LIGHT_SPECIALISTS,
        run_explorer=False,
        p50_target_s=TARGET_LIGHT_P50_S,
        description="Light tier (no Explorer, 2 parallel specialists + Judge + Stage 4).",
    ),
    "standard_3spec": EvalProfile(
        name="standard_3spec",
        pipeline_tier="standard",
        specialists=STANDARD_SPECIALISTS,
        run_explorer=True,
        p50_target_s=TARGET_STANDARD_P50_S,
        description="Standard tier (Explorer + 3 non-overlapping specialists + Judge + Stage 4).",
    ),
    "deep_4spec": EvalProfile(
        name="deep_4spec",
        pipeline_tier="deep",
        specialists=DEEP_SPECIALISTS,
        run_explorer=True,
        p50_target_s=TARGET_STANDARD_P50_S,
        description="Deep tier (Explorer + 4 specialists + Judge + Stage 4).",
    ),
    "no_explorer_ablation": EvalProfile(
        name="no_explorer_ablation",
        pipeline_tier="standard",
        specialists=STANDARD_SPECIALISTS,
        run_explorer=False,
        p50_target_s=TARGET_STANDARD_P50_S,
        description="Standard default topology (3 specialists + Judge with Stage 1 Explorer disabled).",
    ),
}

DEFAULT_ABLATION_PROFILES: tuple[str, ...] = (
    "single_pass",
    "light_2spec",
    "standard_3spec",
    "deep_4spec",
    "no_explorer_ablation",
)

DEFAULT_SELECTION_ORDER: tuple[str, ...] = (
    "single_pass",
    "light_2spec",
    "no_explorer_ablation",
    "standard_3spec",
    "deep_4spec",
)


def get_eval_profile(name: str) -> EvalProfile:
    """Return a named pipeline ablation profile or raise ``EvalConfigError``."""
    key = name.strip() if isinstance(name, str) else ""
    profile = EVAL_PROFILES.get(key)
    if profile is None:
        valid = ", ".join(EVAL_PROFILES)
        raise EvalConfigError(
            f"Unknown evaluation profile {name!r}; expected one of: {valid}"
        )
    return profile


@dataclass(frozen=True, slots=True)
class DefectSpan:
    """Alternate file/line span where the same ground-truth defect is validly surfaced."""

    path: str
    line_start: int
    line_end: int
    side: str = "RIGHT"

    def __post_init__(self) -> None:
        norm_path = _normalize_relpath(self.path, field_name="DefectSpan.path")
        object.__setattr__(self, "path", norm_path)
        if not _is_strict_int(self.line_start) or not _is_strict_int(self.line_end):
            raise EvalConfigError("DefectSpan line_start and line_end must be integers")
        if self.line_start < 1 or self.line_end < self.line_start:
            raise EvalConfigError(
                f"DefectSpan has invalid line range {self.line_start}..{self.line_end}"
            )
        if self.side not in VALID_SIDES:
            valid = ", ".join(VALID_SIDES)
            raise EvalConfigError(
                f"DefectSpan has invalid side {self.side!r}; expected one of: {valid}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this span specification."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DefectSpan:
        """Parse and validate a span entry from JSON data."""
        if not isinstance(data, Mapping):
            raise EvalConfigError("DefectSpan entry must be an object")
        if "line_start" not in data or "line_end" not in data:
            raise EvalConfigError("DefectSpan must specify both line_start and line_end")
        return cls(
            path=data.get("path"),  # type: ignore[arg-type]
            line_start=data["line_start"],
            line_end=data["line_end"],
            side=data.get("side", "RIGHT"),
        )


@dataclass(slots=True)
class ExpectedDefect:
    """Ground-truth defect specification for one corpus PR."""

    id: str
    path: str
    line_start: int
    line_end: int
    severity: str = "should_fix"
    description: str = ""
    keywords: list[str] = field(default_factory=list)
    side: str = "RIGHT"
    category: str | None = None
    extra_spans: list[DefectSpan] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id.strip():
            raise EvalConfigError("ExpectedDefect.id must be a non-empty string")
        self.id = self.id.strip()
        self.path = _normalize_relpath(self.path, field_name="ExpectedDefect.path")
        if not _is_strict_int(self.line_start) or not _is_strict_int(self.line_end):
            raise EvalConfigError(
                f"ExpectedDefect {self.id!r} line_start and line_end must be integers"
            )
        if self.line_start < 1 or self.line_end < self.line_start:
            raise EvalConfigError(
                f"ExpectedDefect {self.id!r} has invalid line range "
                f"{self.line_start}..{self.line_end}"
            )
        if self.severity not in VALID_SEVERITIES:
            valid = ", ".join(VALID_SEVERITIES)
            raise EvalConfigError(
                f"ExpectedDefect {self.id!r} has invalid severity {self.severity!r}; "
                f"expected one of: {valid}"
            )
        if self.side not in VALID_SIDES:
            valid = ", ".join(VALID_SIDES)
            raise EvalConfigError(
                f"ExpectedDefect {self.id!r} has invalid side {self.side!r}; "
                f"expected one of: {valid}"
            )
        if not isinstance(self.description, str):
            raise EvalConfigError(
                f"ExpectedDefect {self.id!r} description must be a string"
            )
        if not isinstance(self.keywords, list) or any(
            not isinstance(kw, str) or not kw.strip() for kw in self.keywords
        ):
            raise EvalConfigError(
                f"ExpectedDefect {self.id!r} keywords must be a list of non-empty strings"
            )
        self.keywords = [kw.strip() for kw in self.keywords]
        if self.category is not None and (
            not isinstance(self.category, str) or not self.category.strip()
        ):
            raise EvalConfigError(
                f"ExpectedDefect {self.id!r} category must be a non-empty string when set"
            )
        if not isinstance(self.extra_spans, list):
            raise EvalConfigError(
                f"ExpectedDefect {self.id!r} extra_spans must be a list"
            )
        normalized_spans: list[DefectSpan] = []
        for item in self.extra_spans:
            if isinstance(item, DefectSpan):
                normalized_spans.append(item)
            elif isinstance(item, Mapping):
                normalized_spans.append(DefectSpan.from_dict(item))
            else:
                raise EvalConfigError(
                    f"ExpectedDefect {self.id!r} extra_spans entries must be DefectSpan objects"
                )
        self.extra_spans = normalized_spans

    def all_spans(self) -> tuple[DefectSpan, ...]:
        """Return primary span followed by any alternate fix-site spans."""
        primary = DefectSpan(
            path=self.path,
            line_start=self.line_start,
            line_end=self.line_end,
            side=self.side,
        )
        return (primary, *self.extra_spans)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the expected defect specification."""
        out = asdict(self)
        if not self.extra_spans:
            out.pop("extra_spans", None)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExpectedDefect:
        """Parse and validate an expected defect entry from JSON data."""
        if not isinstance(data, Mapping):
            raise EvalConfigError("ExpectedDefect entry must be an object")
        raw_id = data.get("id") if "id" in data else data.get("defect_id")
        if "line_start" not in data or "line_end" not in data:
            raise EvalConfigError(
                f"ExpectedDefect {raw_id!r} must specify both line_start and line_end"
            )
        raw_keywords = data.get("keywords")
        keywords = [] if raw_keywords is None else raw_keywords
        raw_desc = data.get("description")
        description = "" if raw_desc is None else raw_desc
        raw_extra = data.get("extra_spans")
        if raw_extra is None:
            extra_spans: list[DefectSpan] = []
        elif isinstance(raw_extra, list):
            extra_spans = [DefectSpan.from_dict(item) for item in raw_extra]
        else:
            raise EvalConfigError(
                f"ExpectedDefect {raw_id!r} extra_spans must be a list"
            )
        return cls(
            id=raw_id,  # type: ignore[arg-type]
            path=data.get("path"),  # type: ignore[arg-type]
            line_start=data["line_start"],
            line_end=data["line_end"],
            severity=data.get("severity", "should_fix"),
            description=description,
            keywords=keywords,
            side=data.get("side", "RIGHT"),
            category=data.get("category"),
            extra_spans=extra_spans,
        )


@dataclass(slots=True)
class EvalCase:
    """Single defect or clean zero-defect control PR in an evaluation corpus."""

    case_id: str
    is_clean_control: bool
    expected_defects: list[ExpectedDefect] = field(default_factory=list)
    repo_path: str | None = None
    base_ref: str = "main"
    head_ref: str = "HEAD"
    base_sha: str | None = None
    head_sha: str | None = None
    diff_text: str | None = None
    fixtures: dict[str, Any] = field(default_factory=dict)
    mock_responses: dict[str, Any] = field(default_factory=dict)
    title: str = ""
    ground_truth_command: str | list[str] | None = None
    language: str | None = None
    source: str = "local"
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.case_id = _validate_safe_segment(self.case_id, field_name="EvalCase.case_id")
        if not isinstance(self.is_clean_control, bool):
            raise EvalConfigError(
                f"EvalCase {self.case_id!r} is_clean_control must be a boolean"
            )
        if not isinstance(self.expected_defects, list):
            raise EvalConfigError(
                f"EvalCase {self.case_id!r} expected_defects must be a list"
            )
        seen_defect_ids: set[str] = set()
        for defect in self.expected_defects:
            if not isinstance(defect, ExpectedDefect):
                raise EvalConfigError(
                    f"EvalCase {self.case_id!r} expected_defects must contain ExpectedDefect items"
                )
            if defect.id in seen_defect_ids:
                raise EvalConfigError(
                    f"EvalCase {self.case_id!r} has duplicate expected defect id {defect.id!r}"
                )
            seen_defect_ids.add(defect.id)

        if self.is_clean_control and self.expected_defects:
            raise EvalConfigError(
                f"Clean control case {self.case_id!r} must have empty expected_defects"
            )
        if not self.is_clean_control and not self.expected_defects:
            raise EvalConfigError(
                f"Defect case {self.case_id!r} must declare at least one expected defect"
            )

        if self.repo_path is not None and (
            not isinstance(self.repo_path, str)
            or not self.repo_path.strip()
            or _has_control_chars(self.repo_path)
        ):
            raise EvalConfigError(
                f"EvalCase {self.case_id!r} repo_path must be a non-empty safe string when set"
            )
        self.base_ref = _validate_git_ref(
            self.base_ref, field_name=f"EvalCase[{self.case_id}].base_ref"
        )
        self.head_ref = _validate_git_ref(
            self.head_ref, field_name=f"EvalCase[{self.case_id}].head_ref"
        )
        if self.base_sha is not None:
            self.base_sha = _validate_git_ref(
                self.base_sha, field_name=f"EvalCase[{self.case_id}].base_sha"
            )
        if self.head_sha is not None:
            self.head_sha = _validate_git_ref(
                self.head_sha, field_name=f"EvalCase[{self.case_id}].head_sha"
            )
        if self.diff_text is not None and not isinstance(self.diff_text, str):
            raise EvalConfigError(
                f"EvalCase {self.case_id!r} diff_text must be a string when set"
            )

        if not isinstance(self.source, str) or not self.source.strip():
            raise EvalConfigError(
                f"EvalCase {self.case_id!r} source must be a non-empty string"
            )
        self.source = self.source.strip().lower()
        if self.source not in VALID_CORPUS_SOURCES:
            valid = ", ".join(VALID_CORPUS_SOURCES)
            raise EvalConfigError(
                f"EvalCase {self.case_id!r} has invalid source {self.source!r}; "
                f"expected one of: {valid}"
            )

        if self.ground_truth_command is not None:
            if isinstance(self.ground_truth_command, str):
                if not self.ground_truth_command.strip():
                    raise EvalConfigError(
                        f"EvalCase {self.case_id!r} ground_truth_command cannot be empty"
                    )
            elif isinstance(self.ground_truth_command, list):
                if not self.ground_truth_command or any(
                    not isinstance(arg, str) or not arg for arg in self.ground_truth_command
                ):
                    raise EvalConfigError(
                        f"EvalCase {self.case_id!r} ground_truth_command list must contain non-empty strings"
                    )
            else:
                raise EvalConfigError(
                    f"EvalCase {self.case_id!r} ground_truth_command must be a string or string list"
                )
        if not isinstance(self.fixtures, dict):
            raise EvalConfigError(
                f"EvalCase {self.case_id!r} fixtures must be a mapping"
            )
        if not isinstance(self.mock_responses, dict):
            raise EvalConfigError(
                f"EvalCase {self.case_id!r} mock_responses must be a mapping"
            )
        if not isinstance(self.metadata, dict):
            raise EvalConfigError(
                f"EvalCase {self.case_id!r} metadata must be a mapping"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the evaluation case."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvalCase:
        """Parse and validate an evaluation case from JSON data."""
        if not isinstance(data, Mapping):
            raise EvalConfigError("EvalCase entry must be an object")
        raw_case_id = data.get("case_id") if "case_id" in data else data.get("id")
        owner = f"EvalCase[{raw_case_id!r}]"
        if "is_clean_control" not in data:
            raise EvalConfigError(
                f"EvalCase {raw_case_id!r} must specify is_clean_control"
            )
        raw_defects = data.get("expected_defects", [])
        if not isinstance(raw_defects, list):
            raise EvalConfigError(
                f"EvalCase {raw_case_id!r} expected_defects must be a list"
            )
        defects = [ExpectedDefect.from_dict(item) for item in raw_defects]
        raw_base_sha = data.get("base_sha")
        raw_head_sha = data.get("head_sha")
        if raw_base_sha is not None and not isinstance(raw_base_sha, str):
            raise EvalConfigError(f"{owner}.base_sha must be a string")
        if raw_head_sha is not None and not isinstance(raw_head_sha, str):
            raise EvalConfigError(f"{owner}.head_sha must be a string")
        raw_base_ref = data.get("base_ref")
        raw_head_ref = data.get("head_ref")
        if raw_base_ref is not None and not isinstance(raw_base_ref, str):
            raise EvalConfigError(f"{owner}.base_ref must be a string")
        if raw_head_ref is not None and not isinstance(raw_head_ref, str):
            raise EvalConfigError(f"{owner}.head_ref must be a string")

        return cls(
            case_id=raw_case_id,  # type: ignore[arg-type]
            is_clean_control=data["is_clean_control"],
            expected_defects=defects,
            repo_path=data.get("repo_path"),
            base_ref=raw_base_ref if raw_base_ref is not None else "main",
            head_ref=raw_head_ref if raw_head_ref is not None else "HEAD",
            base_sha=raw_base_sha,
            head_sha=raw_head_sha,
            diff_text=data.get("diff_text"),
            fixtures=_ensure_opt_mapping(data, "fixtures", owner=owner),
            mock_responses=_ensure_opt_mapping(data, "mock_responses", owner=owner),
            title=str(data.get("title") or ""),
            ground_truth_command=data.get("ground_truth_command"),
            language=(
                str(data["language"]) if data.get("language") is not None else None
            ),
            source=data.get("source", "local"),
            metadata=_ensure_opt_mapping(data, "metadata", owner=owner),
        )


def _canonical_case_payload(case: EvalCase) -> dict[str, Any]:
    return {
        "case_id": case.case_id,
        "is_clean_control": case.is_clean_control,
        "expected_defects": [d.to_dict() for d in case.expected_defects],
        "repo_path": case.repo_path,
        "base_ref": case.base_ref,
        "head_ref": case.head_ref,
        "base_sha": case.base_sha,
        "head_sha": case.head_sha,
        "diff_text": case.diff_text,
        "fixtures": case.fixtures,
        "title": case.title,
        "ground_truth_command": case.ground_truth_command,
        "language": case.language,
        "source": case.source,
    }


def compute_corpus_digest(
    corpus_id: str,
    version: str,
    cases: Sequence[EvalCase],
) -> str:
    """Compute a deterministic SHA-256 hex digest over normalized corpus metadata and cases."""
    payload = {
        "corpus_id": corpus_id,
        "version": version,
        "cases": [_canonical_case_payload(case) for case in cases],
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(slots=True)
class CorpusManifest:
    """Frozen evaluation corpus manifest combining defect and clean-control PRs."""

    corpus_id: str
    version: str
    cases: list[EvalCase]
    corpus_digest: str = ""
    schema_version: str = SCHEMA_VERSION
    description: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    base_dir: Path | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.corpus_id, str) or not self.corpus_id.strip():
            raise EvalConfigError("CorpusManifest.corpus_id must be a non-empty string")
        self.corpus_id = self.corpus_id.strip()
        if not isinstance(self.version, str) or not self.version.strip():
            raise EvalConfigError("CorpusManifest.version must be a non-empty string")
        self.version = self.version.strip()
        if not isinstance(self.cases, list) or not self.cases:
            raise EvalConfigError("CorpusManifest.cases must be a non-empty list")
        if not isinstance(self.metadata, dict):
            raise EvalConfigError("CorpusManifest.metadata must be a mapping")

        seen_ids: set[str] = set()
        for case in self.cases:
            if not isinstance(case, EvalCase):
                raise EvalConfigError("CorpusManifest.cases must contain EvalCase items")
            if case.case_id in seen_ids:
                raise EvalConfigError(
                    f"Duplicate case_id {case.case_id!r} in corpus {self.corpus_id!r}"
                )
            seen_ids.add(case.case_id)

        computed = compute_corpus_digest(self.corpus_id, self.version, self.cases)
        if self.corpus_digest:
            if self.corpus_digest != computed:
                raise EvalConfigError(
                    f"CorpusManifest {self.corpus_id!r} corpus_digest mismatch: "
                    f"expected {computed}, got {self.corpus_digest}"
                )
        else:
            self.corpus_digest = computed

    @property
    def defect_pr_count(self) -> int:
        """Number of defect-bearing PR cases in the corpus."""
        return sum(1 for case in self.cases if not case.is_clean_control)

    @property
    def clean_control_count(self) -> int:
        """Number of clean zero-defect control PR cases in the corpus."""
        return sum(1 for case in self.cases if case.is_clean_control)

    @property
    def total_expected_defects(self) -> int:
        """Total number of expected defects across all corpus cases."""
        return sum(len(case.expected_defects) for case in self.cases)

    def summary_dict(self) -> dict[str, Any]:
        """Return the receipt ``corpus`` metadata summary."""
        return {
            "corpus_id": self.corpus_id,
            "version": self.version,
            "digest": self.corpus_digest,
            "total_cases": len(self.cases),
            "defect_pr_count": self.defect_pr_count,
            "clean_control_count": self.clean_control_count,
            "total_expected_defects": self.total_expected_defects,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the manifest to a JSON-compatible dict."""
        return {
            "schema_version": self.schema_version,
            "corpus_id": self.corpus_id,
            "version": self.version,
            "corpus_digest": self.corpus_digest,
            "description": self.description,
            "metadata": dict(self.metadata),
            "cases": [case.to_dict() for case in self.cases],
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        base_dir: Path | None = None,
    ) -> CorpusManifest:
        """Parse and validate a CorpusManifest from JSON data."""
        if not isinstance(data, Mapping):
            raise EvalConfigError("Corpus manifest must be a JSON object")
        raw_cases = data.get("cases")
        if not isinstance(raw_cases, list) or not raw_cases:
            raise EvalConfigError("Corpus manifest must define a non-empty cases list")
        cases = [EvalCase.from_dict(item) for item in raw_cases]

        if "corpus_digest" in data and data["corpus_digest"] is not None:
            raw_digest = data["corpus_digest"]
            if not isinstance(raw_digest, str) or not raw_digest.strip():
                raise EvalConfigError(
                    "CorpusManifest.corpus_digest must be a non-empty string when provided"
                )
            digest = raw_digest.strip()
        else:
            digest = ""

        return cls(
            corpus_id=data.get("corpus_id"),  # type: ignore[arg-type]
            version=str(data.get("version") or "1.0"),
            cases=cases,
            corpus_digest=digest,
            schema_version=str(data.get("schema_version") or SCHEMA_VERSION),
            description=str(data.get("description") or ""),
            metadata=_ensure_opt_mapping(data, "metadata", owner="CorpusManifest"),
            base_dir=base_dir,
        )


def load_corpus_manifest(path: str | Path) -> CorpusManifest:
    """Load, validate, and digest a frozen JSON evaluation corpus manifest."""
    manifest_path = Path(path).resolve()
    if not manifest_path.is_file():
        raise EvalConfigError(f"Corpus manifest not found: {manifest_path}")
    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
        payload = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvalConfigError(
            f"Failed to parse corpus manifest {manifest_path}: {exc}"
        ) from exc
    return CorpusManifest.from_dict(payload, base_dir=manifest_path.parent)


def _norm_opt_str(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip().lower()
    return stripped or None


def _check_evaluated_pair(
    *,
    source_label: str,
    eval_harness: str,
    eval_model: str | None,
    judge_harness: str | None,
    norm_judge_harness: str,
    judge_model: str | None,
    norm_judge_model: str | None,
) -> None:
    if norm_judge_harness == eval_harness:
        raise EvalConfigError(
            "Self-judging configuration rejected when independent_judge=True: "
            f"judge_harness={judge_harness!r} matches evaluated {source_label} "
            f"harness={eval_harness!r} (judge_model={judge_model!r}, "
            f"evaluated_model={eval_model!r})"
        )
    if (
        norm_judge_model is not None
        and eval_model is not None
        and norm_judge_model == eval_model
    ):
        raise EvalConfigError(
            "Self-judging configuration rejected when independent_judge=True: "
            f"judge_model={judge_model!r} matches evaluated {source_label} "
            f"model={eval_model!r}"
        )


def validate_judge_independence(
    *,
    review_harness: str,
    review_model: str | None = None,
    harness_models: Mapping[str, str | None] | None = None,
    stage_harnesses: Mapping[str, str] | None = None,
    stage_models: Mapping[str, str | None] | None = None,
    judge_harness: str | None = None,
    judge_model: str | None = None,
    independent_judge: bool = True,
    uses_llm_judge: bool | None = None,
    harness_instances: Mapping[str, ReviewHarness] | None = None,
) -> None:
    """Enforce non-self evaluation judging when ``independent_judge=True``.

    When an LLM scorer (``judge_harness``, ``judge_model``, or
    ``uses_llm_judge=True``) is configured, rejects any configuration where
    ``judge_harness`` matches the default review harness, any entry across
    ``stage_harnesses``/``harness_models``/``stage_models`` (including Stage 3
    ``verifier_judge``), or any concrete ``harness_instances`` implementation
    name, or where an explicit ``judge_model`` matches an evaluated model.
    """
    if not independent_judge:
        return

    norm_judge_harness = _norm_opt_str(judge_harness)
    norm_judge_model = _norm_opt_str(judge_model)

    if norm_judge_harness is None:
        if uses_llm_judge or norm_judge_model is not None:
            raise EvalConfigError(
                "independent_judge=True requires a non-empty judge_harness when an LLM scorer or judge_model is specified"
            )
        return

    norm_review_harness = _norm_opt_str(review_harness)
    if norm_review_harness is None:
        raise EvalConfigError("review_harness must be a non-empty string")
    norm_review_model = _norm_opt_str(review_model)
    norm_harness_models: dict[str, str] = {}
    for raw_h, raw_m in (harness_models or {}).items():
        h_key = _norm_opt_str(raw_h)
        m_val = _norm_opt_str(raw_m)
        if h_key and m_val:
            norm_harness_models[h_key] = m_val

    default_effective_model = norm_review_model or norm_harness_models.get(norm_review_harness)
    evaluated_pairs: list[tuple[str, str, str | None]] = [
        ("default", norm_review_harness, default_effective_model)
    ]
    for h_key, h_model in sorted(norm_harness_models.items()):
        evaluated_pairs.append((f"harness:{h_key}", h_key, h_model))

    stage_keys = sorted(set(stage_harnesses or {}) | set(stage_models or {}))
    for stage_name in stage_keys:
        raw_stage_h = (stage_harnesses or {}).get(stage_name)
        norm_stage_h = _norm_opt_str(raw_stage_h) or norm_review_harness
        explicit_stage_m = (
            _norm_opt_str(stage_models.get(stage_name))
            if stage_models is not None and stage_name in stage_models
            else None
        )
        if explicit_stage_m is not None:
            stage_m: str | None = explicit_stage_m
        elif norm_stage_h in norm_harness_models:
            stage_m = norm_harness_models[norm_stage_h]
        elif norm_stage_h == norm_review_harness:
            stage_m = norm_review_model
        else:
            stage_m = None
        evaluated_pairs.append((f"stage:{stage_name}", norm_stage_h, stage_m))

    for slot_name, inst in (harness_instances or {}).items():
        inst_name = _norm_opt_str(getattr(inst, "name", None))
        if inst_name:
            inst_model = (
                norm_harness_models.get(inst_name)
                or (norm_review_model if inst_name == norm_review_harness else None)
            )
            evaluated_pairs.append(
                (f"instance:{slot_name}", inst_name, inst_model)
            )

    for source_label, eval_harness, eval_model in evaluated_pairs:
        _check_evaluated_pair(
            source_label=source_label,
            eval_harness=eval_harness,
            eval_model=eval_model,
            judge_harness=judge_harness,
            norm_judge_harness=norm_judge_harness,
            judge_model=judge_model,
            norm_judge_model=norm_judge_model,
        )


@dataclass(slots=True)
class CaseMatchResult:
    """Deterministic 1-to-1 matching outcome for one evaluation case."""

    tp: int
    fp: int
    fn: int
    matched_pairs: list[tuple[int, str]]
    missed_defect_ids: list[str]
    unmatched_finding_indices: list[int]


def _finding_text(finding: Mapping[str, Any]) -> str:
    parts = [
        str(finding.get("title", "")),
        str(finding.get("category", "")),
        str(finding.get("evidence", "")),
        str(finding.get("why_it_matters", "")),
        str(finding.get("suggested_fix", "")),
    ]
    return " ".join(parts).lower()


def _keyword_hits(finding: Mapping[str, Any], defect: ExpectedDefect) -> int:
    if not defect.keywords:
        return 0
    haystack = _finding_text(finding)
    return sum(1 for kw in defect.keywords if kw.lower() in haystack)


def _line_distance(
    p_start: int,
    p_end: int,
    d_start: int,
    d_end: int,
) -> int:
    if p_start <= d_end and d_start <= p_end:
        return 0
    if p_end < d_start:
        return d_start - p_end
    return p_start - d_end


def _default_finding_matches(
    finding: Mapping[str, Any],
    defect: ExpectedDefect,
    *,
    line_tolerance: int,
    require_keywords: bool,
) -> tuple[bool, int, int]:
    raw_path = finding.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return False, 0, 0
    try:
        pred_path = _normalize_relpath(raw_path, field_name="finding.path")
    except EvalConfigError:
        return False, 0, 0

    pred_side = str(finding.get("side") or "RIGHT")
    p_start = finding.get("line_start")
    p_end = finding.get("line_end", p_start)
    if not _is_strict_int(p_start) or not _is_strict_int(p_end) or p_start < 1 or p_end < p_start:
        return False, 0, 0

    best_dist: int | None = None
    for span in defect.all_spans():
        if pred_path != span.path:
            continue
        if span.side and pred_side != span.side:
            continue
        dist = _line_distance(p_start, p_end, span.line_start, span.line_end)
        if dist <= line_tolerance and (best_dist is None or dist < best_dist):
            best_dist = dist

    if best_dist is None:
        return False, 0, 0

    hits = _keyword_hits(finding, defect)
    if require_keywords and defect.keywords and hits == 0:
        return False, 0, 0
    return True, best_dist, hits


DefectMatcher = Callable[[EvalCase, Mapping[str, Any], ExpectedDefect], bool]


def match_case_findings(
    predicted: Sequence[Mapping[str, Any]],
    expected: Sequence[ExpectedDefect],
    *,
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
    require_keywords: bool = False,
    defect_matcher: DefectMatcher | None = None,
    case: EvalCase | None = None,
) -> CaseMatchResult:
    """Perform deterministic 1-to-1 maximum-cardinality bipartite matching."""
    if line_tolerance < 0:
        raise EvalConfigError("line_tolerance must be non-negative")

    num_pred = len(predicted)
    num_exp = len(expected)
    if num_pred == 0 or num_exp == 0:
        return CaseMatchResult(
            tp=0,
            fp=num_pred,
            fn=num_exp,
            matched_pairs=[],
            missed_defect_ids=[d.id for d in expected],
            unmatched_finding_indices=list(range(num_pred)),
        )

    adj: list[list[tuple[int, int, int]]] = [[] for _ in range(num_pred)]
    for p_idx, finding in enumerate(predicted):
        candidates: list[tuple[int, int, int]] = []
        for e_idx, defect in enumerate(expected):
            if defect_matcher is not None:
                if case is None:
                    raise EvalConfigError(
                        "case must be provided when defect_matcher is used"
                    )
                matched = bool(defect_matcher(case, finding, defect))
                if not matched:
                    continue
                p_start = finding.get("line_start")
                p_end = finding.get("line_end", p_start)
                if _is_strict_int(p_start) and _is_strict_int(p_end):
                    raw_path = finding.get("path")
                    pred_path = None
                    if isinstance(raw_path, str) and raw_path.strip():
                        try:
                            pred_path = _normalize_relpath(raw_path, field_name="finding.path")
                        except EvalConfigError:
                            pred_path = None
                    matching_spans = [
                        sp for sp in defect.all_spans()
                        if pred_path is None or sp.path == pred_path
                    ] or [defect.all_spans()[0]]
                    dist = min(
                        _line_distance(p_start, p_end, sp.line_start, sp.line_end)
                        for sp in matching_spans
                    )
                else:
                    dist = 0
                hits = _keyword_hits(finding, defect)
            else:
                matched, dist, hits = _default_finding_matches(
                    finding,
                    defect,
                    line_tolerance=line_tolerance,
                    require_keywords=require_keywords,
                )
                if not matched:
                    continue
            candidates.append((dist, -hits, e_idx))
        candidates.sort()
        adj[p_idx] = candidates

    # Maximum-cardinality bipartite matching (Kuhn's algorithm) ordered by best-fit edges.
    match_exp_to_pred: list[int] = [-1] * num_exp
    pred_order = sorted(
        range(num_pred),
        key=lambda idx: (
            adj[idx][0] if adj[idx] else (1_000_000, 0, 1_000_000),
            idx,
        ),
    )

    def _augment(p_idx: int, seen: list[bool]) -> bool:
        for _, _, e_idx in adj[p_idx]:
            if seen[e_idx]:
                continue
            seen[e_idx] = True
            if match_exp_to_pred[e_idx] == -1 or _augment(
                match_exp_to_pred[e_idx], seen
            ):
                match_exp_to_pred[e_idx] = p_idx
                return True
        return False

    for p_idx in pred_order:
        if adj[p_idx]:
            _augment(p_idx, [False] * num_exp)

    matched_pred_indices: set[int] = set()
    matched_pairs: list[tuple[int, str]] = []
    missed_defect_ids: list[str] = []
    for e_idx, defect in enumerate(expected):
        p_idx = match_exp_to_pred[e_idx]
        if p_idx == -1:
            missed_defect_ids.append(defect.id)
        else:
            matched_pred_indices.add(p_idx)
            matched_pairs.append((p_idx, defect.id))

    unmatched_finding_indices = [
        idx for idx in range(num_pred) if idx not in matched_pred_indices
    ]
    tp = len(matched_pairs)
    fp = len(unmatched_finding_indices)
    fn = len(missed_defect_ids)
    return CaseMatchResult(
        tp=tp,
        fp=fp,
        fn=fn,
        matched_pairs=sorted(matched_pairs),
        missed_defect_ids=missed_defect_ids,
        unmatched_finding_indices=unmatched_finding_indices,
    )


def compute_latency_percentiles(latencies: Sequence[float]) -> tuple[int, int]:
    """Return integer ``(p50_latency_s, p95_latency_s)`` using nearest-rank quantiles."""
    if not latencies:
        return 0, 0
    ordered = sorted(max(0.0, float(val)) for val in latencies)
    n = len(ordered)
    p50_idx = max(0, min(n - 1, math.ceil(0.50 * n) - 1))
    p95_idx = max(0, min(n - 1, math.ceil(0.95 * n) - 1))
    return int(round(ordered[p50_idx])), int(round(ordered[p95_idx]))


def _round_pct(numerator: int, denominator: int) -> int:
    if denominator <= 0:
        return 0
    return int(round((100 * numerator) / denominator))


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "core.fsmonitor=false", *args],
        env=build_sanitized_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout.strip()


def _clear_repo_worktree(repo: Path) -> None:
    for entry in list(repo.iterdir()):
        if entry.name == ".git":
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()


def _write_repo_files(repo: Path, files: Mapping[str, str]) -> None:
    repo_root = repo.resolve()
    for rel, content in files.items():
        if not isinstance(content, str):
            raise EvalConfigError(
                f"Fixture file {rel!r} content must be a string"
            )
        norm = _normalize_relpath(rel, field_name="fixture file path")
        target = (repo_root / norm).resolve()
        if not target.is_relative_to(repo_root):
            raise EvalConfigError(f"Fixture file escapes repo root: {rel!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _materialize_fixture_repo(
    case: EvalCase,
    scratch_root: Path,
) -> tuple[Path, str, str, DiffContext | None]:
    repo = scratch_root / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Anvil Eval")
    _git(repo, "config", "user.email", "eval@example.invalid")

    fixtures = case.fixtures
    base_files = fixtures.get("base_files")
    if base_files is not None and not isinstance(base_files, Mapping):
        raise EvalConfigError(
            f"EvalCase {case.case_id!r} fixtures.base_files must be a mapping"
        )
    if "head_files" in fixtures:
        head_files = fixtures["head_files"]
    elif "files" in fixtures:
        head_files = fixtures["files"]
    else:
        head_files = None
    if head_files is not None and not isinstance(head_files, Mapping):
        raise EvalConfigError(
            f"EvalCase {case.case_id!r} fixtures.head_files must be a mapping"
        )

    if isinstance(base_files, Mapping) and base_files:
        _write_repo_files(repo, base_files)
    else:
        (repo / ".gitkeep").write_text("", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    if isinstance(head_files, Mapping):
        _clear_repo_worktree(repo)
        if head_files:
            _write_repo_files(repo, head_files)
        _git(repo, "add", "-A")
        _git(repo, "commit", "--allow-empty", "-m", "head")
    elif case.diff_text:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "core.fsmonitor=false",
                "apply",
                "--index",
                "-",
            ],
            input=case.diff_text,
            env=build_sanitized_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.strip() or f"exit code {proc.returncode}"
            raise EvalConfigError(
                f"EvalCase {case.case_id!r} diff_text failed to apply cleanly: {err}"
            )
        _git(repo, "commit", "--allow-empty", "-m", "head")
    else:
        _git(repo, "commit", "--allow-empty", "-m", "head")
    head_sha = _git(repo, "rev-parse", "HEAD")

    diff_ctx: DiffContext | None = None
    if case.diff_text and not isinstance(head_files, Mapping):
        file_diffs = parse_unified_diff(case.diff_text)
        changed = [fd.path for fd in file_diffs]
        diff_ctx = DiffContext(
            repo=str(repo),
            base_ref=case.base_ref,
            head_ref=case.head_ref,
            base_sha=base_sha,
            head_sha=head_sha,
            changed_files=changed,
            diff_stat="",
            commit_log="",
            diff_text=case.diff_text,
            merge_base_sha=base_sha,
            file_diffs=file_diffs,
        )
    return repo, base_sha, head_sha, diff_ctx


def _resolve_case_repo(
    case: EvalCase,
    *,
    base_dir: Path | None,
    scratch_root: Path,
) -> tuple[Path, str, str, DiffContext | None]:
    if case.repo_path:
        raw = Path(case.repo_path)
        if not raw.is_absolute() and base_dir is not None:
            candidate = (base_dir / raw).resolve()
            if candidate.exists():
                raw = candidate
            else:
                raw = raw.resolve()
        else:
            raw = raw.resolve()
        if not raw.exists():
            raise EvalConfigError(
                f"EvalCase {case.case_id!r} repo_path does not exist: {raw}"
            )
        base_ref = case.base_sha or case.base_ref
        head_ref = case.head_sha or case.head_ref
        return raw, base_ref, head_ref, None

    if case.fixtures or case.diff_text:
        return _materialize_fixture_repo(case, scratch_root)

    raise EvalConfigError(
        f"EvalCase {case.case_id!r} requires repo_path, fixtures, or diff_text when running without review_runner"
    )


def _detect_stage_from_prompt(system_prompt: str) -> str:
    lower = system_prompt.lower()
    for marker, stage_name in _PROMPT_STAGE_MARKERS:
        if marker in lower:
            return stage_name
    return "specialist"


def _build_case_mock_harness(case: EvalCase, profile: EvalProfile) -> MockHarness:
    responses = case.mock_responses
    profile_bucket = responses.get(profile.name)
    active_map: Mapping[str, Any] = (
        profile_bucket if isinstance(profile_bucket, Mapping) else responses
    )

    def _responder(system_prompt: str, user_prompt: str) -> str:
        _ = user_prompt
        stage = _detect_stage_from_prompt(system_prompt)
        payload = active_map.get(stage)
        if payload is None and stage != "verifier_judge":
            payload = active_map.get("specialist")
        if isinstance(payload, Mapping):
            return json.dumps(payload)
        if isinstance(payload, str):
            return payload
        if stage == "verifier_judge":
            return json.dumps(
                {
                    "schema_version": SCHEMA_VERSION,
                    "recommendation": "Approve",
                    "summary_markdown": "No defects verified.",
                    "findings": [],
                    "dropped_findings": [],
                }
            )
        return "### Findings\nNo verified issues found in this stage.\n"

    return MockHarness(responder=_responder)


def _extract_scored_findings(
    result: Mapping[str, Any],
    *,
    scored_severities: frozenset[str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    vreport = result.get("verification_report")
    summary = result.get("summary")
    summary_map = summary if isinstance(summary, Mapping) else {}

    if isinstance(vreport, Mapping):
        raw_findings = vreport.get("verified_findings", [])
        dropped_judge_items = vreport.get("dropped_judge", [])
        dropped_det_items = vreport.get("dropped_deterministic", [])
        suppressed_items = vreport.get("suppressed_findings", [])
        counts_map = vreport.get("counts")
        counts = counts_map if isinstance(counts_map, Mapping) else {}

        dropped_judge = int(
            vreport.get(
                "dropped_judge_count",
                len(dropped_judge_items)
                if isinstance(dropped_judge_items, Sequence)
                else counts.get("dropped_judge", 0),
            )
        )
        dropped_det = (
            len(dropped_det_items)
            if isinstance(dropped_det_items, Sequence)
            else int(counts.get("dropped_deterministic", 0))
        )
        suppressed = (
            len(suppressed_items)
            if isinstance(suppressed_items, Sequence)
            else int(counts.get("suppressed", 0))
        )
        by_reason: dict[str, int] = {}
        if isinstance(dropped_det_items, Sequence):
            for item in dropped_det_items:
                if isinstance(item, Mapping):
                    reason = str(item.get("reason") or "unknown")
                    by_reason[reason] = by_reason.get(reason, 0) + 1
    else:
        raw_findings = result.get("findings", [])
        dropped_judge = int(summary_map.get("dropped_judge", 0))
        dropped_det = int(summary_map.get("dropped_deterministic", 0))
        suppressed = int(summary_map.get("suppressed", 0))
        by_reason = {}

    predicted: list[dict[str, Any]] = []
    if isinstance(raw_findings, Sequence):
        for item in raw_findings:
            if not isinstance(item, Mapping):
                continue
            sev = str(item.get("severity") or "")
            if sev in scored_severities:
                predicted.append(dict(item))

    dropped_info = {
        "dropped_judge": dropped_judge,
        "dropped_deterministic": dropped_det,
        "dropped_deterministic_by_reason": dict(sorted(by_reason.items())),
        "suppressed": suppressed,
        "total_dropped": dropped_judge + dropped_det,
    }
    return predicted, dropped_info


def _extract_case_latency_s(
    result: Mapping[str, Any],
    *,
    wall_elapsed_s: float,
    case_dir: Path | None,
) -> float:
    for key in ("duration_s", "latency_s"):
        val = result.get(key)
        if _is_finite_number(val):
            return max(0.0, float(val))

    stage_critical_s = 0.0
    if case_dir is not None:
        raw_round = result.get("round_number", 1)
        round_num = raw_round if _is_strict_int(raw_round) and raw_round >= 1 else 1
        round_path = case_dir / "rounds" / f"round-{round_num:02d}" / "round.json"
        if round_path.is_file():
            try:
                round_data = json.loads(round_path.read_text(encoding="utf-8"))
                stages = round_data.get("stages") or {}
                if isinstance(stages, Mapping):
                    cg_raw = (stages.get("charter_gate") or {}).get("duration_s", 0.0)
                    exp_raw = (stages.get("explorer") or {}).get("duration_s", 0.0)
                    prov_raw = (stages.get("evidence_provenance") or {}).get("duration_s", 0.0)
                    judge_raw = (stages.get("verifier_judge") or {}).get("duration_s", 0.0)
                    vp_raw = (stages.get("verification_plan") or {}).get("duration_s", 0.0)
                    cg_s = float(cg_raw) if _is_finite_number(cg_raw) else 0.0
                    exp_s = float(exp_raw) if _is_finite_number(exp_raw) else 0.0
                    prov_s = float(prov_raw) if _is_finite_number(prov_raw) else 0.0
                    judge_s = float(judge_raw) if _is_finite_number(judge_raw) else 0.0
                    vp_s = float(vp_raw) if _is_finite_number(vp_raw) else 0.0
                    spec_durs = [
                        float(art.get("duration_s", 0.0))
                        for name, art in stages.items()
                        if name
                        not in {
                            "charter_gate",
                            "explorer",
                            "evidence_provenance",
                            "verifier_judge",
                            "verification_plan",
                        }
                        and isinstance(art, Mapping)
                        and _is_finite_number(art.get("duration_s", 0.0))
                    ]
                    spec_s = max(spec_durs) if spec_durs else 0.0
                    stage_critical_s = cg_s + exp_s + spec_s + prov_s + judge_s + vp_s
            except (OSError, ValueError, TypeError):
                stage_critical_s = 0.0
    return max(0.0, wall_elapsed_s, stage_critical_s)


def _extract_stage_calls(result: Mapping[str, Any], profile: EvalProfile) -> int:
    if "stage_calls" in result and _is_strict_int(result["stage_calls"]):
        return max(0, int(result["stage_calls"]))
    stages = result.get("stages")
    status = str(result.get("status") or "completed")
    if isinstance(stages, Mapping):
        if stages or status in {"failed", "skipped"}:
            return len(stages)
    if status in {"failed", "skipped"}:
        return 0
    return profile.expected_llm_calls


def _collect_harness_versions(
    *,
    review_harness: str,
    stage_harnesses: Mapping[str, str] | None,
    judge_harness: str | None,
    probe_versions: bool,
    explicit_versions: Mapping[str, Any] | None,
) -> dict[str, Any]:
    if explicit_versions is not None:
        return dict(explicit_versions)
    names: list[str] = [review_harness]
    for h in (stage_harnesses or {}).values():
        if h not in names:
            names.append(h)
    if judge_harness and judge_harness not in names:
        names.append(judge_harness)

    versions: dict[str, Any] = {}
    for name in names:
        norm = _norm_opt_str(name)
        if norm == "mock":
            versions[name] = {
                "version": "mock-v1",
                "available": True,
                "confinement_mode": "in-memory",
            }
            continue
        if not probe_versions:
            versions[name] = {
                "version": None,
                "available": None,
                "confinement_mode": None,
            }
            continue
        try:
            info = get_harness(name).probe()
            versions[name] = {
                "version": info.get("version"),
                "available": info.get("available"),
                "confinement_mode": info.get("confinement_mode"),
            }
        except HarnessError as exc:
            versions[name] = {
                "version": None,
                "available": False,
                "error": str(exc),
            }
    return versions


def _is_mock_harness_instance(inst: Any) -> bool:
    return isinstance(inst, MockHarness) or _norm_opt_str(getattr(inst, "name", None)) == "mock"


VALID_ADJUDICATION_VERDICTS: tuple[str, str] = (
    "valid_unannotated_defect",
    "false_positive",
)

ADJUDICATION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdicts": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "finding_index": {"type": "integer", "minimum": 0},
                    "verdict": {
                        "type": "string",
                        "enum": list(VALID_ADJUDICATION_VERDICTS),
                    },
                    "reason": {"type": "string"},
                },
                "required": ["finding_index", "verdict", "reason"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["verdicts"],
    "additionalProperties": False,
}


def _detect_mock_execution(
    *,
    review_harness: str,
    stage_harnesses: Mapping[str, str] | None,
    judge_harness: str | None,
    harness_instances: Mapping[str, ReviewHarness] | None,
    judge_harness_instance: ReviewHarness | None = None,
    uses_review_runner: bool,
) -> bool:
    if uses_review_runner:
        return True
    if _norm_opt_str(review_harness) == "mock":
        return True
    if _norm_opt_str(judge_harness) == "mock":
        return True
    if any(_norm_opt_str(val) == "mock" for val in (stage_harnesses or {}).values()):
        return True
    if any(_is_mock_harness_instance(inst) for inst in (harness_instances or {}).values()):
        return True
    if judge_harness_instance is not None and _is_mock_harness_instance(judge_harness_instance):
        return True
    return False


def _resolve_status(
    *,
    status: str | None,
    review_harness: str,
    stage_harnesses: Mapping[str, str] | None,
    judge_harness: str | None,
    harness_instances: Mapping[str, ReviewHarness] | None,
    judge_harness_instance: ReviewHarness | None = None,
    uses_review_runner: bool,
) -> tuple[str, bool]:
    is_mock = _detect_mock_execution(
        review_harness=review_harness,
        stage_harnesses=stage_harnesses,
        judge_harness=judge_harness,
        harness_instances=harness_instances,
        judge_harness_instance=judge_harness_instance,
        uses_review_runner=uses_review_runner,
    )
    if status is not None:
        cleaned = _norm_opt_str(status)
        if cleaned is None:
            raise EvalConfigError("status must be a non-empty string")
        if cleaned == "measured" and is_mock:
            raise EvalConfigError(
                "status='measured' is not allowed when mock harnesses or review_runner are used"
            )
        return cleaned, False
    return ("mock" if is_mock else "measured"), True


def _build_adjudication_prompt(
    case: EvalCase,
    unmatched_items: Sequence[tuple[int, Mapping[str, Any]]],
    *,
    base_ref: str,
    head_ref: str,
) -> tuple[str, str]:
    system_prompt = (
        "You are an independent offline evaluation adjudicator auditing candidate code-review findings.\n"
        "For each candidate finding below, inspect the actual repository files at the checked-out HEAD "
        f"and `git diff {base_ref}...{head_ref}` directly (do not trust the finding summary unverified).\n"
        "Classify each candidate finding strictly into one of two verdicts:\n"
        "- `valid_unannotated_defect`: A concrete, demonstrable, non-trivial defect (correctness bug, "
        "crash/null-deref, security/fail-open flaw, data loss/corruption, race condition, resource/file-descriptor leak, "
        "or broken runtime API/state contract) that actually exists in the code changed or exposed by "
        f"`git diff {base_ref}...{head_ref}` at the cited location.\n"
        "- `false_positive`: Anything else — including false or misread code claims, unreachable scenarios, "
        "intentional documented behavior, pre-existing untouched code unrelated to the diff, documentation/changelog/"
        "comment nits, test-only suggestions, style/refactor preferences, speculative defensive hardening, or duplicates "
        "of another finding for the same root cause.\n"
        "Emit ONLY valid JSON conforming to the provided schema."
    )
    rendered_candidates: list[dict[str, Any]] = []
    for f_idx, item in unmatched_items:
        rendered_candidates.append(
            {
                "finding_index": int(f_idx),
                "severity": str(item.get("severity") or ""),
                "category": str(item.get("category") or ""),
                "path": str(item.get("path") or ""),
                "line_start": item.get("line_start"),
                "line_end": item.get("line_end"),
                "title": redact_text(str(item.get("title") or "")),
                "evidence": redact_text(str(item.get("evidence") or "")),
                "why_it_matters": redact_text(str(item.get("why_it_matters") or "")),
                "suggested_fix": redact_text(str(item.get("suggested_fix") or "")),
            }
        )
    user_prompt = (
        f"Case ID: {case.case_id}\n"
        f"Git diff range: {base_ref}...{head_ref}\n"
        f"PR Title: {redact_text(case.title)}\n\n"
        "Verify each unmatched finding below against the repository source files and diff, then return "
        "`{\"verdicts\": [{\"finding_index\": ..., \"verdict\": ..., \"reason\": ...}]}` covering every "
        "finding_index once.\n\n"
        f"{json.dumps(rendered_candidates, indent=2)}\n"
    )
    return system_prompt, user_prompt


def _parse_adjudication_response(
    stdout: str,
    expected_indices: Sequence[int],
) -> tuple[dict[int, tuple[str, str]], list[str]]:
    errors: list[str] = []
    text = (stdout or "").strip()
    if not text:
        return {}, ["Adjudicator returned empty output"]

    parsed: dict[str, Any] | None = None
    try:
        raw_obj = json.loads(text)
        if isinstance(raw_obj, dict):
            parsed = raw_obj
    except json.JSONDecodeError:
        parsed = None

    if parsed is None:
        decoder = json.JSONDecoder()
        idx = 0
        while idx < len(text):
            brace = text.find("{", idx)
            if brace == -1:
                break
            try:
                candidate, end_idx = decoder.raw_decode(text, brace)
            except json.JSONDecodeError:
                idx = brace + 1
                continue
            if isinstance(candidate, dict) and isinstance(candidate.get("verdicts"), list):
                parsed = candidate
                break
            idx = end_idx

    if parsed is None or not isinstance(parsed.get("verdicts"), list):
        return {}, ["Adjudicator output did not contain a valid JSON object with 'verdicts'"]

    expected_set = set(expected_indices)
    seen_indices: set[int] = set()
    out: dict[int, tuple[str, str]] = {}
    for entry in parsed["verdicts"]:
        if not isinstance(entry, Mapping):
            errors.append("Adjudicator emitted non-object verdict entry")
            continue
        f_idx = entry.get("finding_index")
        if not _is_strict_int(f_idx) or f_idx not in expected_set:
            errors.append(f"Adjudicator emitted unexpected finding_index={f_idx!r}")
            continue
        if f_idx in seen_indices:
            out.pop(f_idx, None)
            errors.append(f"Adjudicator emitted duplicate finding_index={f_idx}")
            continue
        seen_indices.add(f_idx)
        verdict = entry.get("verdict")
        reason = redact_text(str(entry.get("reason") or "").strip())[:400]
        if verdict not in VALID_ADJUDICATION_VERDICTS:
            errors.append(f"Invalid adjudication verdict {verdict!r} for index {f_idx}")
            continue
        out[f_idx] = (str(verdict), reason or f"Classified as {verdict}.")

    for expected_idx in expected_indices:
        if expected_idx not in out:
            errors.append(f"Adjudicator omitted finding_index={expected_idx}")
    return out, errors


def _adjudicate_unmatched_findings(
    *,
    case: EvalCase,
    unmatched_items: Sequence[tuple[int, Mapping[str, Any]]],
    repo_path: Path,
    base_ref: str,
    head_ref: str,
    judge_harness: ReviewHarness,
    judge_model: str | None,
    judge_effort: str | None,
    timeout_s: int,
) -> tuple[list[dict[str, Any]], int, str | None, list[str]]:
    expected_indices = [idx for idx, _ in unmatched_items]
    system_prompt, user_prompt = _build_adjudication_prompt(
        case,
        unmatched_items,
        base_ref=base_ref,
        head_ref=head_ref,
    )
    try:
        res = judge_harness.run(
            prompt=user_prompt,
            system_prompt=system_prompt,
            cwd=repo_path,
            timeout_s=timeout_s,
            model=judge_model,
            effort=judge_effort,
            json_schema=ADJUDICATION_SCHEMA,
        )
    except Exception as exc:
        err = redact_text(f"{case.case_id}: adjudicator invocation failed: {exc}")[:240]
        verdicts = [
            {
                "finding_index": idx,
                "verdict": "false_positive",
                "reason": "Fail-closed: adjudicator invocation error.",
            }
            for idx in expected_indices
        ]
        return verdicts, 0, None, [err]

    resolved_model = res.resolved_model.strip() if isinstance(res.resolved_model, str) and res.resolved_model.strip() else None
    if res.exit_code != 0:
        detail = redact_text((res.stderr or res.stdout or "").strip())[:180]
        err = redact_text(
            f"{case.case_id}: adjudicator exited with code {res.exit_code}: {detail}"
        )[:240]
        verdicts = [
            {
                "finding_index": idx,
                "verdict": "false_positive",
                "reason": f"Fail-closed: adjudicator exited with code {res.exit_code}.",
            }
            for idx in expected_indices
        ]
        return verdicts, 0, resolved_model, [err]

    parsed_map, parse_errors = _parse_adjudication_response(res.stdout, expected_indices)
    errors = [redact_text(f"{case.case_id}: {msg}")[:240] for msg in parse_errors]
    verdicts: list[dict[str, Any]] = []
    valid_extra = 0
    for idx in expected_indices:
        if idx in parsed_map:
            verdict, reason = parsed_map[idx]
        else:
            verdict = "false_positive"
            reason = "Fail-closed: adjudicator omitted or invalidated verdict."
        if verdict == "valid_unannotated_defect":
            valid_extra += 1
        verdicts.append(
            {
                "finding_index": idx,
                "verdict": verdict,
                "reason": reason,
            }
        )
    return verdicts, valid_extra, resolved_model, errors


ReviewRunner = Callable[[EvalCase, EvalProfile], Mapping[str, Any]]
HarnessFactory = Callable[[EvalCase, EvalProfile], ReviewHarness | dict[str, ReviewHarness]]


def _profile_stage_list(profile: EvalProfile) -> list[str]:
    return (
        (["explorer"] if profile.run_explorer else [])
        + list(profile.specialists)
        + ["verifier_judge"]
    )


def _clean_optional_token_map(
    mapping: Mapping[str, str | None] | None,
    *,
    field_name: str,
    validator: Callable[[str | None], str | None],
) -> dict[str, str]:
    if not mapping:
        return {}
    filtered: dict[str, str] = {}
    for k, v in mapping.items():
        if v is not None:
            filtered[str(k)] = v
    try:
        return validate_stage_value_map(
            filtered, field_name=field_name, validator=validator
        )
    except ValueError as exc:
        raise EvalConfigError(str(exc)) from exc


def _validate_adjudication_config(
    *,
    adjudicate_unmatched: bool,
    judge_harness: str | None,
    judge_harness_instance: ReviewHarness | None,
    clean_judge_model: str | None,
    allow_default_model: bool,
    review_harness: str,
    clean_review_model: str | None,
    clean_harness_models: Mapping[str, str],
    stage_harnesses: Mapping[str, str] | None,
    clean_stage_models: Mapping[str, str],
    independent_judge: bool,
    uses_llm_judge: bool | None,
    harness_instances: Mapping[str, ReviewHarness] | None,
) -> str | None:
    """Resolve and validate adjudication judge harness, instance name, and independence."""
    instance_judge_name = (
        getattr(judge_harness_instance, "name", None)
        if judge_harness_instance is not None
        else None
    )
    if (
        judge_harness
        and instance_judge_name
        and _norm_opt_str(judge_harness) != _norm_opt_str(instance_judge_name)
    ):
        raise EvalConfigError(
            f"judge_harness={judge_harness!r} conflicts with judge_harness_instance.name={instance_judge_name!r}"
        )
    resolved_judge_name = judge_harness or instance_judge_name
    reject_host_harness(resolved_judge_name, exc_type=EvalConfigError)
    if adjudicate_unmatched and not resolved_judge_name:
        raise EvalConfigError(
            "adjudicate_unmatched=True requires judge_harness (or judge_harness_instance)"
        )
    if adjudicate_unmatched:
        judge_is_mock = (
            _norm_opt_str(resolved_judge_name) == "mock"
            or (
                judge_harness_instance is not None
                and _is_mock_harness_instance(judge_harness_instance)
            )
        )
        if not allow_default_model and not judge_is_mock and clean_judge_model is None:
            raise EvalConfigError(
                "adjudicate_unmatched=True requires explicit judge_model "
                "(or allow_default_model=True)"
            )

    validate_judge_independence(
        review_harness=review_harness,
        review_model=clean_review_model,
        harness_models=clean_harness_models,
        stage_harnesses=stage_harnesses,
        stage_models=clean_stage_models,
        judge_harness=resolved_judge_name,
        judge_model=clean_judge_model,
        independent_judge=independent_judge,
        uses_llm_judge=bool(uses_llm_judge or adjudicate_unmatched),
        harness_instances=harness_instances,
    )
    return resolved_judge_name


def run_evaluation(
    manifest: CorpusManifest | str | Path,
    *,
    profile: str | EvalProfile = "standard_3spec",
    review_harness: str = "claude",
    review_model: str | None = None,
    effort: str | None = None,
    harness_models: Mapping[str, str | None] | None = None,
    stage_harnesses: Mapping[str, str] | None = None,
    stage_models: Mapping[str, str | None] | None = None,
    stage_efforts: Mapping[str, str | None] | None = None,
    allow_default_model: bool = False,
    judge_harness: str | None = None,
    judge_model: str | None = None,
    judge_effort: str | None = None,
    adjudicate_unmatched: bool = False,
    judge_harness_instance: ReviewHarness | None = None,
    independent_judge: bool = True,
    uses_llm_judge: bool | None = None,
    scored_severities: Sequence[str] = DEFAULT_SCORED_SEVERITIES,
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
    require_keywords: bool = False,
    defect_matcher: DefectMatcher | None = None,
    review_runner: ReviewRunner | None = None,
    harness_factory: HarnessFactory | None = None,
    harness_instances: Mapping[str, ReviewHarness] | None = None,
    out_dir: str | Path | None = None,
    sandbox_backend: str = "local",
    timeout_s: int = 300,
    max_workers: int = 4,
    status: str | None = None,
    probe_versions: bool | None = None,
    harness_versions: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate one named pipeline profile over a frozen corpus manifest."""
    reject_host_harness(
        review_harness,
        judge_harness,
        stage_harnesses=stage_harnesses,
        harness_models=harness_models,
        exc_type=EvalConfigError,
    )
    resolved_manifest = (
        load_corpus_manifest(manifest)
        if isinstance(manifest, (str, Path))
        else manifest
    )
    resolved_profile = (
        get_eval_profile(profile) if isinstance(profile, str) else profile
    )

    sev_set = frozenset(scored_severities)
    if not sev_set or not (sev_set <= set(VALID_SEVERITIES)):
        valid = ", ".join(VALID_SEVERITIES)
        raise EvalConfigError(
            f"scored_severities must be a non-empty subset of: {valid}"
        )

    try:
        clean_review_model = validate_model_name(review_model, field_name="review_model")
        clean_effort = validate_effort_name(effort, field_name="effort")
        clean_judge_model = validate_model_name(judge_model, field_name="judge_model")
        clean_judge_effort = validate_effort_name(judge_effort, field_name="judge_effort")
    except ValueError as exc:
        raise EvalConfigError(str(exc)) from exc
    clean_harness_models = _clean_optional_token_map(
        harness_models, field_name="harness_models", validator=validate_model_name
    )
    clean_stage_models = _clean_optional_token_map(
        stage_models, field_name="stage_models", validator=validate_model_name
    )
    clean_stage_efforts = _clean_optional_token_map(
        stage_efforts, field_name="stage_efforts", validator=validate_effort_name
    )

    resolved_judge_name = _validate_adjudication_config(
        adjudicate_unmatched=adjudicate_unmatched,
        judge_harness=judge_harness,
        judge_harness_instance=judge_harness_instance,
        clean_judge_model=clean_judge_model,
        allow_default_model=allow_default_model,
        review_harness=review_harness,
        clean_review_model=clean_review_model,
        clean_harness_models=clean_harness_models,
        stage_harnesses=stage_harnesses,
        clean_stage_models=clean_stage_models,
        independent_judge=independent_judge,
        uses_llm_judge=uses_llm_judge,
        harness_instances=harness_instances,
    )

    overrides = dict(stage_harnesses or {})
    base_instances = dict(harness_instances or {})
    norm_review_harness = _norm_opt_str(review_harness) or "claude"
    profile_stages = _profile_stage_list(resolved_profile)
    if review_runner is None and harness_factory is None:
        try:
            validate_explicit_stage_models(
                profile_stages,
                default_harness=norm_review_harness,
                stage_harnesses=overrides,
                model=clean_review_model,
                harness_models=clean_harness_models,
                stage_models=clean_stage_models,
                allow_default_model=allow_default_model,
                instances=base_instances,
            )
        except ValueError as exc:
            raise EvalConfigError(str(exc)) from exc

    active_judge_harness: ReviewHarness | None = None
    if adjudicate_unmatched:
        active_judge_harness = (
            judge_harness_instance
            if judge_harness_instance is not None
            else get_harness(str(resolved_judge_name))
        )

    effective_status, status_is_auto = _resolve_status(
        status=status,
        review_harness=review_harness,
        stage_harnesses=stage_harnesses,
        judge_harness=resolved_judge_name,
        harness_instances=harness_instances,
        judge_harness_instance=judge_harness_instance,
        uses_review_runner=review_runner is not None,
    )
    should_probe = (
        probe_versions
        if probe_versions is not None
        else (
            effective_status == "measured"
            and harness_factory is None
            and harness_instances is None
            and judge_harness_instance is None
        )
    )
    versions = _collect_harness_versions(
        review_harness=review_harness,
        stage_harnesses=stage_harnesses,
        judge_harness=resolved_judge_name,
        probe_versions=should_probe,
        explicit_versions=harness_versions,
    )

    total_tp = 0
    total_fp = 0
    total_raw_fp = 0
    total_valid_extra = 0
    total_fn = 0
    clean_fp_prs = 0
    clean_fp_findings = 0
    failed_cases = 0
    skipped_cases = 0
    total_stage_calls = 0
    adjudication_calls = 0
    adjudication_errors: list[str] = []
    observed_judge_models: set[str] = set()
    dropped_judge_total = 0
    dropped_det_total = 0
    suppressed_total = 0
    dropped_det_reasons: dict[str, int] = {}
    latencies: list[float] = []
    case_outcomes: list[dict[str, Any]] = []
    observed_stage_models: dict[str, set[str]] = {}

    with tempfile.TemporaryDirectory(prefix="anvil-review-eval-") as tmp_root_str:
        tmp_root = Path(tmp_root_str).resolve()
        eval_out_root = (
            (Path(out_dir).resolve() / resolved_profile.name).resolve()
            if out_dir is not None
            else (tmp_root / "cases" / resolved_profile.name).resolve()
        )
        repos_root = (tmp_root / "repos").resolve()

        for case in resolved_manifest.cases:
            case_dir: Path | None = None
            case_repo_path: Path | None = None
            case_base_ref = case.base_sha or case.base_ref
            case_head_ref = case.head_sha or case.head_ref
            started = time.monotonic()
            if review_runner is not None:
                raw_result = dict(review_runner(case, resolved_profile))
                if adjudicate_unmatched and not case.is_clean_control and (case.repo_path or case.fixtures or case.diff_text):
                    case_scratch = (repos_root / case.case_id).resolve()
                    if not case_scratch.is_relative_to(repos_root):
                        raise EvalConfigError(
                            f"EvalCase {case.case_id!r} scratch path escapes workspace"
                        )
                    case_repo_path, case_base_ref, case_head_ref, _ = _resolve_case_repo(
                        case,
                        base_dir=resolved_manifest.base_dir,
                        scratch_root=case_scratch,
                    )
            else:
                case_scratch = (repos_root / case.case_id).resolve()
                if not case_scratch.is_relative_to(repos_root):
                    raise EvalConfigError(
                        f"EvalCase {case.case_id!r} scratch path escapes workspace"
                    )
                repo_path, base_ref, head_ref, diff_ctx = _resolve_case_repo(
                    case,
                    base_dir=resolved_manifest.base_dir,
                    scratch_root=case_scratch,
                )
                case_repo_path = repo_path
                case_base_ref = base_ref
                case_head_ref = head_ref
                case_dir = (eval_out_root / case.case_id).resolve()
                if not case_dir.is_relative_to(eval_out_root):
                    raise EvalConfigError(
                        f"EvalCase {case.case_id!r} output directory escapes evaluation root"
                    )
                case_instances = dict(base_instances)
                if harness_factory is not None:
                    built = harness_factory(case, resolved_profile)
                    if isinstance(built, ReviewHarness):
                        case_instances[built.name] = built
                    elif isinstance(built, Mapping):
                        case_instances.update(built)
                    else:
                        raise EvalConfigError(
                            "harness_factory must return a ReviewHarness or dict[str, ReviewHarness]"
                        )
                    validate_judge_independence(
                        review_harness=review_harness,
                        review_model=clean_review_model,
                        harness_models=clean_harness_models,
                        stage_harnesses=stage_harnesses,
                        stage_models=clean_stage_models,
                        judge_harness=resolved_judge_name,
                        judge_model=clean_judge_model,
                        independent_judge=independent_judge,
                        uses_llm_judge=bool(uses_llm_judge or adjudicate_unmatched),
                        harness_instances=case_instances,
                    )
                    if any(_is_mock_harness_instance(inst) for inst in case_instances.values()):
                        if not status_is_auto and effective_status == "measured":
                            raise EvalConfigError(
                                "status='measured' is not allowed when harness_factory returns MockHarness"
                            )
                        if status_is_auto:
                            effective_status = "mock"
                    try:
                        validate_explicit_stage_models(
                            profile_stages,
                            default_harness=norm_review_harness,
                            stage_harnesses=overrides,
                            model=clean_review_model,
                            harness_models=clean_harness_models,
                            stage_models=clean_stage_models,
                            allow_default_model=allow_default_model,
                            instances=case_instances,
                        )
                    except ValueError as exc:
                        raise EvalConfigError(str(exc)) from exc
                elif norm_review_harness == "mock" and "mock" not in case_instances:
                    case_instances["mock"] = _build_case_mock_harness(
                        case, resolved_profile
                    )

                raw_result = run_review_pipeline(
                    repo=repo_path,
                    base_ref=base_ref,
                    head_ref=head_ref,
                    out_dir=case_dir,
                    harness_name=review_harness,
                    stage_harnesses=overrides,
                    model=clean_review_model,
                    effort=clean_effort,
                    harness_models=clean_harness_models or None,
                    stage_models=clean_stage_models or None,
                    stage_efforts=clean_stage_efforts or None,
                    allow_default_model=allow_default_model,
                    title=case.title or case.case_id,
                    timeout_s=timeout_s,
                    max_workers=max_workers,
                    specialists=resolved_profile.specialists,
                    run_explorer=resolved_profile.run_explorer,
                    harness_instances=case_instances or None,
                    tier=resolved_profile.pipeline_tier,
                    sandbox_backend=sandbox_backend,
                    diff_ctx=diff_ctx,
                )
            wall_elapsed = time.monotonic() - started
            case_latency_s = _extract_case_latency_s(
                raw_result,
                wall_elapsed_s=wall_elapsed,
                case_dir=case_dir,
            )
            latencies.append(case_latency_s)

            case_status = str(raw_result.get("status") or "completed")
            if case_status == "failed":
                failed_cases += 1
            elif case_status == "skipped":
                skipped_cases += 1

            stage_calls = _extract_stage_calls(raw_result, resolved_profile)
            total_stage_calls += stage_calls

            raw_stage_models = raw_result.get("stage_models")
            if isinstance(raw_stage_models, Mapping):
                for st_name, m_val in raw_stage_models.items():
                    if isinstance(m_val, str) and m_val.strip():
                        observed_stage_models.setdefault(str(st_name), set()).add(
                            m_val.strip()
                        )

            predicted, dropped_info = _extract_scored_findings(
                raw_result, scored_severities=sev_set
            )
            dropped_judge_total += dropped_info["dropped_judge"]
            dropped_det_total += dropped_info["dropped_deterministic"]
            suppressed_total += dropped_info["suppressed"]
            for reason, count in dropped_info[
                "dropped_deterministic_by_reason"
            ].items():
                dropped_det_reasons[reason] = (
                    dropped_det_reasons.get(reason, 0) + count
                )

            match_res = match_case_findings(
                predicted,
                case.expected_defects,
                line_tolerance=line_tolerance,
                require_keywords=require_keywords,
                defect_matcher=defect_matcher,
                case=case,
            )
            raw_fp = match_res.fp
            valid_extra = 0
            case_adjudications: list[dict[str, Any]] = []
            if (
                adjudicate_unmatched
                and active_judge_harness is not None
                and not case.is_clean_control
                and match_res.unmatched_finding_indices
            ):
                unmatched_items = [
                    (idx, predicted[idx]) for idx in match_res.unmatched_finding_indices
                ]
                adjudication_calls += 1
                case_adjudications, valid_extra, obs_j_model, adj_errs = _adjudicate_unmatched_findings(
                    case=case,
                    unmatched_items=unmatched_items,
                    repo_path=case_repo_path or tmp_root,
                    base_ref=case_base_ref,
                    head_ref=case_head_ref,
                    judge_harness=active_judge_harness,
                    judge_model=clean_judge_model,
                    judge_effort=clean_judge_effort,
                    timeout_s=timeout_s,
                )
                if obs_j_model:
                    observed_judge_models.add(obs_j_model)
                adjudication_errors.extend(adj_errs)

            confirmed_fp = raw_fp - valid_extra
            total_tp += match_res.tp
            total_raw_fp += raw_fp
            total_valid_extra += valid_extra
            total_fp += confirmed_fp
            total_fn += match_res.fn

            fp_on_clean = case.is_clean_control and len(predicted) > 0
            if fp_on_clean:
                clean_fp_prs += 1
                clean_fp_findings += len(predicted)

            case_outcomes.append(
                {
                    "case_id": case.case_id,
                    "is_clean_control": case.is_clean_control,
                    "status": case_status,
                    "tp": match_res.tp,
                    "fp": confirmed_fp,
                    "raw_fp": raw_fp,
                    "adjudicated_valid_extra": valid_extra,
                    "fn": match_res.fn,
                    "predicted_count": len(predicted),
                    "expected_count": len(case.expected_defects),
                    "false_positive_on_clean": fp_on_clean,
                    "latency_s": round(case_latency_s, 3),
                    "stage_calls": stage_calls,
                    "matched_defects": [
                        {"finding_index": p_idx, "defect_id": d_id}
                        for p_idx, d_id in match_res.matched_pairs
                    ],
                    "missed_defects": match_res.missed_defect_ids,
                    "unmatched_finding_indices": match_res.unmatched_finding_indices,
                    "adjudications": case_adjudications,
                    "dropped_by_stage": dropped_info,
                }
            )

    if failed_cases == len(resolved_manifest.cases) > 0 and effective_status == "measured":
        effective_status = "failed"

    strict_precision_pct = _round_pct(total_tp, total_tp + total_raw_fp)
    precision_num = total_tp + total_valid_extra
    precision_den = precision_num + total_fp
    precision_pct = _round_pct(precision_num, precision_den)
    recall_pct = _round_pct(total_tp, total_tp + total_fn)
    if total_valid_extra == 0:
        f1_pct = _round_pct(2 * total_tp, 2 * total_tp + total_fp + total_fn)
    elif precision_den > 0 and (total_tp + total_fn) > 0 and precision_num > 0 and total_tp > 0:
        p_exact = precision_num / precision_den
        r_exact = total_tp / (total_tp + total_fn)
        f1_pct = int(round(100.0 * (2.0 * p_exact * r_exact) / (p_exact + r_exact)))
    else:
        f1_pct = 0
    clean_pr_fpr_pct = _round_pct(
        clean_fp_prs, resolved_manifest.clean_control_count
    )
    p50_latency_s, p95_latency_s = compute_latency_percentiles(latencies)
    avg_stage_calls = (
        int(round(total_stage_calls / len(resolved_manifest.cases)))
        if resolved_manifest.cases
        else 0
    )

    resolved_stage_models_summary: dict[str, str | list[str]] = {}
    for st_name, model_set in sorted(observed_stage_models.items()):
        ordered_models = sorted(model_set)
        resolved_stage_models_summary[st_name] = (
            ordered_models[0] if len(ordered_models) == 1 else ordered_models
        )

    ordered_judge_models = sorted(observed_judge_models)
    resolved_judge_model_summary: str | list[str] | None = (
        ordered_judge_models[0]
        if len(ordered_judge_models) == 1
        else (ordered_judge_models if ordered_judge_models else None)
    )

    selected_summary = {
        "profile": resolved_profile.name,
        "pipeline_tier": resolved_profile.pipeline_tier,
        "specialists": list(resolved_profile.specialists),
        "specialist_count": len(resolved_profile.specialists),
        "run_explorer": resolved_profile.run_explorer,
        "harness": review_harness,
        "model": clean_review_model,
        "harness_models": clean_harness_models,
        "stage_harnesses": overrides,
        "stage_models": clean_stage_models,
        "stage_efforts": clean_stage_efforts,
        "resolved_stage_models": resolved_stage_models_summary,
        "allow_default_model": allow_default_model,
        "judge_harness": resolved_judge_name,
        "judge_model": clean_judge_model,
        "judge_effort": clean_judge_effort,
        "adjudicate_unmatched": bool(adjudicate_unmatched),
        "resolved_judge_model": resolved_judge_model_summary,
        "adjudication_calls": adjudication_calls,
        "adjudication_errors": adjudication_errors,
        "precision_pct": precision_pct,
        "strict_precision_pct": strict_precision_pct,
        "recall_pct": recall_pct,
        "f1_pct": f1_pct,
        "clean_pr_fpr_pct": clean_pr_fpr_pct,
        "p50_latency_s": p50_latency_s,
        "p95_latency_s": p95_latency_s,
        "stage_call_count": total_stage_calls,
        "avg_stage_calls_per_case": avg_stage_calls,
        "tp": total_tp,
        "adjudicated_valid_extra": total_valid_extra,
        "raw_fp": total_raw_fp,
        "fp": total_fp,
        "fn": total_fn,
        "clean_control_false_positive_prs": clean_fp_prs,
        "clean_control_false_positive_findings": clean_fp_findings,
        "failed_cases": failed_cases,
        "skipped_cases": skipped_cases,
        "dropped_by_stage": {
            "dropped_judge": dropped_judge_total,
            "dropped_deterministic": dropped_det_total,
            "dropped_deterministic_by_reason": dict(sorted(dropped_det_reasons.items())),
            "suppressed": suppressed_total,
            "total_dropped": dropped_judge_total + dropped_det_total,
        },
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "created_at": utc_now_iso(),
        "status": effective_status,
        "independent_judge": independent_judge,
        "harness_versions": versions,
        "corpus": resolved_manifest.summary_dict(),
        "selected_profile": selected_summary,
        "cases": case_outcomes,
    }


def _meets_v1_targets(summary: Mapping[str, Any]) -> bool:
    profile_name = str(summary.get("profile") or "")
    profile_obj = EVAL_PROFILES.get(profile_name)
    p50_limit = profile_obj.p50_target_s if profile_obj else TARGET_STANDARD_P50_S
    return (
        int(summary.get("precision_pct", 0)) >= TARGET_PRECISION_PCT
        and int(summary.get("clean_pr_fpr_pct", 100)) <= TARGET_CLEAN_FPR_PCT
        and int(summary.get("recall_pct", 0)) >= TARGET_RECALL_PCT
        and int(summary.get("p50_latency_s", 1_000_000)) <= p50_limit
    )


def _select_ablation_profile(
    profile_summaries: Mapping[str, Mapping[str, Any]],
    *,
    select_profile: str | None,
) -> tuple[dict[str, Any], str]:
    if select_profile is not None:
        if select_profile not in profile_summaries:
            valid = ", ".join(profile_summaries)
            raise EvalConfigError(
                f"select_profile {select_profile!r} was not evaluated; available: {valid}"
            )
        return (
            dict(profile_summaries[select_profile]),
            f"Explicitly selected profile {select_profile!r}.",
        )

    simplicity_rank = {name: idx for idx, name in enumerate(DEFAULT_SELECTION_ORDER)}
    ordered = sorted(
        profile_summaries.values(),
        key=lambda row: (
            simplicity_rank.get(str(row["profile"]), 100),
            int(row["specialist_count"]),
            1 if row["run_explorer"] else 0,
        ),
    )

    for row in ordered:
        if _meets_v1_targets(row):
            return (
                dict(row),
                (
                    f"Selected simplest topology meeting all v1 targets "
                    f"(precision_pct={row['precision_pct']} >= {TARGET_PRECISION_PCT}, "
                    f"clean_pr_fpr_pct={row['clean_pr_fpr_pct']} <= {TARGET_CLEAN_FPR_PCT}, "
                    f"recall_pct={row['recall_pct']} >= {TARGET_RECALL_PCT}, "
                    f"p50_latency_s={row['p50_latency_s']})."
                ),
            )

    best = max(
        ordered,
        key=lambda row: (
            int(row["f1_pct"]),
            -int(row["clean_pr_fpr_pct"]),
            -simplicity_rank.get(str(row["profile"]), 100),
        ),
    )
    return (
        dict(best),
        (
            f"No profile met all v1 targets; selected highest-F1 topology "
            f"{best['profile']!r} (f1_pct={best['f1_pct']}, "
            f"clean_pr_fpr_pct={best['clean_pr_fpr_pct']})."
        ),
    )


def format_ablation_markdown(comparison: Sequence[Mapping[str, Any]]) -> str:
    """Render a side-by-side Markdown comparison table for evaluated ablation profiles."""
    headers = (
        "| Profile | Tier | Specialists | Explorer | Precision (%) | "
        "Recall (%) | F1 (%) | Clean FPR (%) | p50 (s) | p95 (s) | Stage Calls |"
    )
    divider = (
        "| --- | --- | ---: | :---: | ---: | "
        "---: | ---: | ---: | ---: | ---: | ---: |"
    )
    lines = [headers, divider]
    for row in comparison:
        explorer_label = "yes" if row.get("run_explorer") else "no"
        lines.append(
            f"| `{row['profile']}` "
            f"| `{row['pipeline_tier']}` "
            f"| {int(row['specialist_count'])} "
            f"| {explorer_label} "
            f"| {int(row['precision_pct'])} "
            f"| {int(row['recall_pct'])} "
            f"| {int(row['f1_pct'])} "
            f"| {int(row['clean_pr_fpr_pct'])} "
            f"| {int(row['p50_latency_s'])} "
            f"| {int(row['p95_latency_s'])} "
            f"| {int(row['stage_call_count'])} |"
        )
    return "\n".join(lines) + "\n"


def run_ablation(
    manifest: CorpusManifest | str | Path,
    *,
    profiles: Sequence[str] = DEFAULT_ABLATION_PROFILES,
    select_profile: str | None = None,
    review_harness: str = "claude",
    review_model: str | None = None,
    effort: str | None = None,
    harness_models: Mapping[str, str | None] | None = None,
    stage_harnesses: Mapping[str, str] | None = None,
    stage_models: Mapping[str, str | None] | None = None,
    stage_efforts: Mapping[str, str | None] | None = None,
    allow_default_model: bool = False,
    judge_harness: str | None = None,
    judge_model: str | None = None,
    judge_effort: str | None = None,
    adjudicate_unmatched: bool = False,
    judge_harness_instance: ReviewHarness | None = None,
    independent_judge: bool = True,
    uses_llm_judge: bool | None = None,
    scored_severities: Sequence[str] = DEFAULT_SCORED_SEVERITIES,
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
    require_keywords: bool = False,
    defect_matcher: DefectMatcher | None = None,
    review_runner: ReviewRunner | None = None,
    harness_factory: HarnessFactory | None = None,
    harness_instances: Mapping[str, ReviewHarness] | None = None,
    out_dir: str | Path | None = None,
    sandbox_backend: str = "local",
    timeout_s: int = 300,
    max_workers: int = 4,
    status: str | None = None,
    probe_versions: bool | None = None,
    harness_versions: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate multiple named profiles over the same frozen corpus and compare results."""
    reject_host_harness(
        review_harness,
        judge_harness,
        stage_harnesses=stage_harnesses,
        harness_models=harness_models,
        exc_type=EvalConfigError,
    )
    if not profiles:
        raise EvalConfigError("profiles must be a non-empty sequence of profile names")

    resolved_manifest = (
        load_corpus_manifest(manifest)
        if isinstance(manifest, (str, Path))
        else manifest
    )
    resolved_profiles: list[EvalProfile] = []
    seen_profiles: set[str] = set()
    for prof_name in profiles:
        prof = get_eval_profile(prof_name)
        if prof.name in seen_profiles:
            raise EvalConfigError(f"Duplicate ablation profile {prof.name!r}")
        seen_profiles.add(prof.name)
        resolved_profiles.append(prof)

    try:
        clean_review_model = validate_model_name(review_model, field_name="review_model")
        clean_effort = validate_effort_name(effort, field_name="effort")
        clean_judge_model = validate_model_name(judge_model, field_name="judge_model")
        clean_judge_effort = validate_effort_name(judge_effort, field_name="judge_effort")
    except ValueError as exc:
        raise EvalConfigError(str(exc)) from exc
    clean_harness_models = _clean_optional_token_map(
        harness_models, field_name="harness_models", validator=validate_model_name
    )
    clean_stage_models = _clean_optional_token_map(
        stage_models, field_name="stage_models", validator=validate_model_name
    )
    clean_stage_efforts = _clean_optional_token_map(
        stage_efforts, field_name="stage_efforts", validator=validate_effort_name
    )

    resolved_judge_name = _validate_adjudication_config(
        adjudicate_unmatched=adjudicate_unmatched,
        judge_harness=judge_harness,
        judge_harness_instance=judge_harness_instance,
        clean_judge_model=clean_judge_model,
        allow_default_model=allow_default_model,
        review_harness=review_harness,
        clean_review_model=clean_review_model,
        clean_harness_models=clean_harness_models,
        stage_harnesses=stage_harnesses,
        clean_stage_models=clean_stage_models,
        independent_judge=independent_judge,
        uses_llm_judge=uses_llm_judge,
        harness_instances=harness_instances,
    )

    if review_runner is None and harness_factory is None:
        all_stages: list[str] = []
        seen_stages: set[str] = set()
        for prof in resolved_profiles:
            for st in _profile_stage_list(prof):
                if st not in seen_stages:
                    seen_stages.add(st)
                    all_stages.append(st)
        try:
            validate_explicit_stage_models(
                all_stages,
                default_harness=_norm_opt_str(review_harness) or "claude",
                stage_harnesses=stage_harnesses,
                model=clean_review_model,
                harness_models=clean_harness_models,
                stage_models=clean_stage_models,
                allow_default_model=allow_default_model,
                instances=harness_instances,
            )
        except ValueError as exc:
            raise EvalConfigError(str(exc)) from exc

    effective_status, status_is_auto = _resolve_status(
        status=status,
        review_harness=review_harness,
        stage_harnesses=stage_harnesses,
        judge_harness=resolved_judge_name,
        harness_instances=harness_instances,
        judge_harness_instance=judge_harness_instance,
        uses_review_runner=review_runner is not None,
    )
    should_probe = (
        probe_versions
        if probe_versions is not None
        else (
            effective_status == "measured"
            and harness_factory is None
            and harness_instances is None
            and judge_harness_instance is None
        )
    )
    versions = _collect_harness_versions(
        review_harness=review_harness,
        stage_harnesses=stage_harnesses,
        judge_harness=resolved_judge_name,
        probe_versions=should_probe,
        explicit_versions=harness_versions,
    )

    profile_results: dict[str, dict[str, Any]] = {}
    profile_summaries: dict[str, dict[str, Any]] = {}
    comparison: list[dict[str, Any]] = []

    for prof in resolved_profiles:
        res = run_evaluation(
            resolved_manifest,
            profile=prof,
            review_harness=review_harness,
            review_model=clean_review_model,
            effort=clean_effort,
            harness_models=clean_harness_models,
            stage_harnesses=stage_harnesses,
            stage_models=clean_stage_models,
            stage_efforts=clean_stage_efforts,
            allow_default_model=allow_default_model,
            judge_harness=resolved_judge_name,
            judge_model=clean_judge_model,
            judge_effort=clean_judge_effort,
            adjudicate_unmatched=adjudicate_unmatched,
            judge_harness_instance=judge_harness_instance,
            independent_judge=independent_judge,
            uses_llm_judge=uses_llm_judge,
            scored_severities=scored_severities,
            line_tolerance=line_tolerance,
            require_keywords=require_keywords,
            defect_matcher=defect_matcher,
            review_runner=review_runner,
            harness_factory=harness_factory,
            harness_instances=harness_instances,
            out_dir=out_dir,
            sandbox_backend=sandbox_backend,
            timeout_s=timeout_s,
            max_workers=max_workers,
            status=None if status_is_auto else effective_status,
            probe_versions=False,
            harness_versions=versions,
        )
        profile_results[prof.name] = res
        summary_row = dict(res["selected_profile"])
        profile_summaries[prof.name] = summary_row
        comparison.append(summary_row)

    observed_statuses = {str(res["status"]) for res in profile_results.values()}
    if status_is_auto:
        if "failed" in observed_statuses and effective_status == "measured":
            effective_status = "failed"
        elif "mock" in observed_statuses:
            effective_status = "mock"
    elif "failed" in observed_statuses and effective_status == "measured":
        effective_status = "failed"

    selected_summary, selection_reason = _select_ablation_profile(
        profile_summaries, select_profile=select_profile
    )
    markdown_table = format_ablation_markdown(comparison)

    return {
        "schema_version": SCHEMA_VERSION,
        "created_at": utc_now_iso(),
        "status": effective_status,
        "independent_judge": independent_judge,
        "harness_versions": versions,
        "corpus": resolved_manifest.summary_dict(),
        "profiles": profile_results,
        "selected_profile": selected_summary,
        "selection_reason": selection_reason,
        "comparison": comparison,
        "markdown_table": markdown_table,
    }


def write_eval_receipt(path: str | Path, receipt: Mapping[str, Any]) -> Path:
    """Atomically write an evaluation or ablation receipt JSON file."""
    target = Path(path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(dict(receipt), indent=2, sort_keys=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return target
