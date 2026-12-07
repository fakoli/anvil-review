"""Deterministic multi-model comparison and matrix evaluation for Anvil Review."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
import html
import json
from pathlib import Path
import re
import tempfile
import time
import tomllib
from typing import Any

from .case_store import _atomic_write_text, utc_now_iso
from .eval_harness import (
    DEFAULT_LINE_TOLERANCE,
    EVAL_PROFILES,
    TARGET_CLEAN_FPR_PCT,
    TARGET_PRECISION_PCT,
    TARGET_RECALL_PCT,
    TARGET_STANDARD_P50_S,
    EvalCase,
    EvalConfigError,
    CorpusManifest,
    load_corpus_manifest,
    run_evaluation,
    validate_judge_independence,
)
from .git_context import collect_diff_context
from .harnesses import (
    ReviewHarness,
    get_harness,
    reject_host_harness,
    validate_effort_name,
    validate_model_name,
    validate_stage_value_map,
)
from .models import REVIEW_TIERS
from .pipeline import (
    resolve_concurrency_settings,
    run_review_pipeline,
    validate_explicit_stage_models,
)
from .prompts import TIER_SPECIALISTS
from .redact import redact_data, redact_text
from .render import _CSS
from .verify import SEVERITY_RANK


COMPARE_SCHEMA_VERSION = "1.0"
DEFAULT_DIFF_OVERLAP_TOLERANCE = 5

_SAFE_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_VALID_SANDBOX_BACKENDS: frozenset[str] = frozenset({"local", "openshell"})
_KNOWN_HARNESSES: frozenset[str] = frozenset({"claude", "codex", "agy", "pi", "mock"})


class CompareConfigError(ValueError):
    """Raised when a model-comparison candidate spec or matrix is invalid."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _round_pct(num: int, den: int) -> int:
    if den <= 0:
        return 0
    return int(round((100.0 * num) / den))


def _validate_candidate_name(raw_name: Any) -> str:
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise CompareConfigError("Candidate name must be a non-empty string")
    cleaned = raw_name.strip()
    if cleaned != raw_name or not _SAFE_CANDIDATE_RE.fullmatch(cleaned):
        raise CompareConfigError(
            f"Candidate name must match {_SAFE_CANDIDATE_RE.pattern!r}, got {raw_name!r}"
        )
    if cleaned in {".", ".."} or ".." in cleaned:
        raise CompareConfigError(f"Unsafe candidate name {raw_name!r}")
    return cleaned


def _parse_bool_flag(raw_value: Any, *, field_name: str) -> bool:
    if isinstance(raw_value, bool):
        return raw_value
    if isinstance(raw_value, str):
        lowered = raw_value.strip().lower()
        if lowered in {"true", "1", "yes", "on"}:
            return True
        if lowered in {"false", "0", "no", "off"}:
            return False
    raise CompareConfigError(f"{field_name} must be a boolean, got {raw_value!r}")


def _parse_positive_int(raw_value: Any, *, field_name: str) -> int:
    if isinstance(raw_value, bool):
        raise CompareConfigError(f"{field_name} must be a positive integer, got {raw_value!r}")
    if isinstance(raw_value, int):
        val = raw_value
    elif isinstance(raw_value, str):
        try:
            val = int(raw_value.strip())
        except ValueError as exc:
            raise CompareConfigError(
                f"{field_name} must be a positive integer, got {raw_value!r}"
            ) from exc
    else:
        raise CompareConfigError(f"{field_name} must be a positive integer, got {raw_value!r}")
    if val <= 0:
        raise CompareConfigError(f"{field_name} must be > 0, got {val}")
    return val


def _validate_stages_list(raw_stages: Any) -> tuple[str, ...] | None:
    if raw_stages is None:
        return None
    if isinstance(raw_stages, str):
        items = [part.strip() for part in raw_stages.split(",") if part.strip()]
    elif isinstance(raw_stages, Sequence):
        items = [str(part).strip() for part in raw_stages if str(part).strip()]
    else:
        raise CompareConfigError("Candidate stages must be a comma-separated string or list")
    if not items:
        raise CompareConfigError("Candidate stages cannot be empty when specified")
    return tuple(items)


@dataclass(slots=True)
class CandidateSpec:
    """Normalized configuration for one model/harness candidate in a comparison."""

    name: str
    harness: str
    model: str | None = None
    effort: str | None = None
    tier: str = "standard"
    profile: str = "no_explorer_ablation"
    stages: tuple[str, ...] | None = None
    run_explorer: bool | None = None
    harness_models: dict[str, str] = field(default_factory=dict)
    stage_harnesses: dict[str, str] = field(default_factory=dict)
    stage_models: dict[str, str] = field(default_factory=dict)
    stage_efforts: dict[str, str] = field(default_factory=dict)
    allow_default_model: bool = False
    timeout_s: int = 300
    max_workers: int | None = None
    concurrency_preset: str = "auto"
    sandbox_backend: str = "local"
    notes: str = ""
    warnings: list[str] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        self.name = _validate_candidate_name(self.name)
        if not isinstance(self.harness, str) or not self.harness.strip():
            raise CompareConfigError(f"Candidate {self.name!r} requires a non-empty harness")
        self.harness = self.harness.strip().lower()
        reject_host_harness(
            self.harness,
            stage_harnesses=self.stage_harnesses,
            harness_models=self.harness_models,
            exc_type=CompareConfigError,
        )
        if self.harness not in _KNOWN_HARNESSES:
            valid = ", ".join(sorted(_KNOWN_HARNESSES))
            raise CompareConfigError(
                f"Candidate {self.name!r} has unknown harness {self.harness!r}; expected one of: {valid}"
            )
        try:
            self.model = validate_model_name(self.model, field_name=f"{self.name}.model")
            self.effort = validate_effort_name(self.effort, field_name=f"{self.name}.effort")
            self.harness_models = validate_stage_value_map(
                dict(self.harness_models),
                field_name=f"{self.name}.harness_models",
                validator=validate_model_name,
            )
            self.stage_harnesses = {
                str(k).strip(): str(v).strip().lower()
                for k, v in dict(self.stage_harnesses).items()
                if str(k).strip() and str(v).strip()
            }
            self.stage_models = validate_stage_value_map(
                dict(self.stage_models),
                field_name=f"{self.name}.stage_models",
                validator=validate_model_name,
            )
            self.stage_efforts = validate_stage_value_map(
                dict(self.stage_efforts),
                field_name=f"{self.name}.stage_efforts",
                validator=validate_effort_name,
            )
        except ValueError as exc:
            raise CompareConfigError(str(exc)) from exc

        for st, st_harness in self.stage_harnesses.items():
            if st_harness not in _KNOWN_HARNESSES:
                raise CompareConfigError(
                    f"Candidate {self.name!r} stage {st!r} has unknown harness {st_harness!r}"
                )

        if not isinstance(self.tier, str) or self.tier.strip().lower() not in REVIEW_TIERS:
            raise CompareConfigError(
                f"Candidate {self.name!r} has invalid tier {self.tier!r}; expected one of {REVIEW_TIERS}"
            )
        self.tier = self.tier.strip().lower()

        if not isinstance(self.profile, str) or self.profile.strip() not in EVAL_PROFILES:
            valid_profs = ", ".join(EVAL_PROFILES)
            raise CompareConfigError(
                f"Candidate {self.name!r} has invalid profile {self.profile!r}; expected one of: {valid_profs}"
            )
        self.profile = self.profile.strip()

        self.stages = _validate_stages_list(self.stages)
        if self.run_explorer is not None and not isinstance(self.run_explorer, bool):
            self.run_explorer = _parse_bool_flag(
                self.run_explorer, field_name=f"{self.name}.run_explorer"
            )
        self.allow_default_model = bool(self.allow_default_model)
        if not _is_strict_int(self.timeout_s) or self.timeout_s <= 0:
            raise CompareConfigError(
                f"Candidate {self.name!r} timeout_s must be > 0, got {self.timeout_s!r}"
            )
        explicit_workers = self.max_workers is not None
        if (
            not isinstance(self.sandbox_backend, str)
            or self.sandbox_backend.strip().lower() not in _VALID_SANDBOX_BACKENDS
        ):
            raise CompareConfigError(
                f"Candidate {self.name!r} sandbox_backend must be local or openshell"
            )
        self.sandbox_backend = self.sandbox_backend.strip().lower()
        self.notes = str(self.notes or "").strip()

        if self.stages is not None:
            specialist_stages: Sequence[str] = self.stages
        elif self.tier == "skip":
            specialist_stages = ()
        else:
            specialist_stages = TIER_SPECIALISTS.get(
                self.tier, TIER_SPECIALISTS["standard"]
            )
        try:
            resolved_workers, resolved_preset, concurrency_warning = (
                resolve_concurrency_settings(
                    max_workers=self.max_workers,
                    concurrency_preset=self.concurrency_preset,
                    stages=specialist_stages,
                    default_harness=self.harness,
                    stage_harnesses=self.stage_harnesses,
                    model=self.model,
                    harness_models=self.harness_models,
                    stage_models=self.stage_models,
                    explicit_max_workers=explicit_workers,
                    auto_serialize_local=True,
                    context_label=f"Candidate {self.name!r} Stage 2",
                )
            )
        except ValueError as exc:
            raise CompareConfigError(f"Candidate {self.name!r}: {exc}") from exc
        self.max_workers = resolved_workers
        self.concurrency_preset = resolved_preset
        if concurrency_warning:
            self.warnings.append(concurrency_warning)

        # Require explicit model pinning across all non-mock stages unless allow_default_model.
        if not self.allow_default_model:
            stage_list = self._diff_stage_list()
            try:
                validate_explicit_stage_models(
                    stage_list,
                    default_harness=self.harness,
                    stage_harnesses=self.stage_harnesses,
                    model=self.model,
                    harness_models=self.harness_models,
                    stage_models=self.stage_models,
                    allow_default_model=self.allow_default_model,
                )
            except ValueError as exc:
                raise CompareConfigError(
                    f"Candidate {self.name!r} must pin an explicit model "
                    "(or set allow_default_model=true): "
                    f"{exc}"
                ) from exc

    def _diff_stage_list(self) -> list[str]:
        if self.tier == "skip" and self.stages is None:
            return []
        if self.stages is not None:
            specs: Sequence[str] = self.stages
        elif self.tier == "auto":
            specs = TIER_SPECIALISTS["deep"]
        else:
            specs = TIER_SPECIALISTS.get(self.tier, ())
        explorer = (
            (self.tier in {"deep", "auto"})
            if self.run_explorer is None
            else self.run_explorer
        )
        ordered = (["explorer"] if explorer else []) + list(specs) + ["verifier_judge"]
        return ordered

    def to_dict(self) -> dict[str, Any]:
        """Return serialized configuration dictionary."""
        raw = asdict(self)
        if self.stages is not None:
            raw["stages"] = list(self.stages)
        return raw


@dataclass(frozen=True, slots=True)
class ComparisonThresholds:
    """Deterministic acceptance gates applied to corpus/comparison evaluation."""

    min_precision_pct: int = TARGET_PRECISION_PCT
    min_recall_pct: int = TARGET_RECALL_PCT
    max_clean_fpr_pct: int = TARGET_CLEAN_FPR_PCT
    max_p50_latency_s: int = TARGET_STANDARD_P50_S
    max_failed_cases: int = 0
    require_no_degraded: bool = True

    def __post_init__(self) -> None:
        for attr in (
            "min_precision_pct",
            "min_recall_pct",
            "max_clean_fpr_pct",
            "max_p50_latency_s",
            "max_failed_cases",
        ):
            val = getattr(self, attr)
            if not _is_strict_int(val) or val < 0:
                raise CompareConfigError(f"Threshold {attr} must be a non-negative integer")
        if self.min_precision_pct > 100 or self.min_recall_pct > 100 or self.max_clean_fpr_pct > 100:
            raise CompareConfigError("Percentage thresholds must be in [0, 100]")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any] | None) -> ComparisonThresholds:
        """Build thresholds from optional mapping values."""
        if not data:
            return cls()
        return cls(
            min_precision_pct=int(data.get("min_precision_pct", TARGET_PRECISION_PCT)),
            min_recall_pct=int(data.get("min_recall_pct", TARGET_RECALL_PCT)),
            max_clean_fpr_pct=int(data.get("max_clean_fpr_pct", TARGET_CLEAN_FPR_PCT)),
            max_p50_latency_s=int(data.get("max_p50_latency_s", TARGET_STANDARD_P50_S)),
            max_failed_cases=int(data.get("max_failed_cases", 0)),
            require_no_degraded=_parse_bool_flag(
                data.get("require_no_degraded", True),
                field_name="thresholds.require_no_degraded",
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize threshold settings."""
        return {
            "min_precision_pct": self.min_precision_pct,
            "min_recall_pct": self.min_recall_pct,
            "max_clean_fpr_pct": self.max_clean_fpr_pct,
            "max_p50_latency_s": self.max_p50_latency_s,
            "max_failed_cases": self.max_failed_cases,
            "require_no_degraded": self.require_no_degraded,
        }


def parse_candidate_spec(raw: str) -> CandidateSpec:
    """Parse a CLI ``key=value,...`` candidate definition into a ``CandidateSpec``."""
    if not isinstance(raw, str) or not raw.strip():
        raise CompareConfigError("Candidate specification string cannot be empty")
    fields: dict[str, str] = {}
    stage_harnesses: dict[str, str] = {}
    stage_models: dict[str, str] = {}
    stage_efforts: dict[str, str] = {}
    harness_models: dict[str, str] = {}
    stages_items: list[str] = []

    for token in raw.split(","):
        part = token.strip()
        if not part:
            continue
        if "=" not in part:
            raise CompareConfigError(
                f"Expected key=value pair in --candidate spec, got {part!r}"
            )
        key, value = part.split("=", 1)
        k = key.strip().lower()
        v = value.strip()
        if not k or not v:
            raise CompareConfigError(
                f"Expected non-empty key and value in --candidate spec, got {part!r}"
            )
        if k in {"stage_harness", "stage_model", "stage_effort", "harness_model"}:
            if ":" not in v:
                raise CompareConfigError(
                    f"Expected KEY:VALUE for {k} inside --candidate, got {v!r}"
                )
            sub_k, sub_v = v.split(":", 1)
            sub_k = sub_k.strip()
            sub_v = sub_v.strip()
            if not sub_k or not sub_v:
                raise CompareConfigError(f"Empty {k} mapping entry {v!r}")
            if k == "stage_harness":
                stage_harnesses[sub_k] = sub_v
            elif k == "stage_model":
                stage_models[sub_k] = sub_v
            elif k == "stage_effort":
                stage_efforts[sub_k] = sub_v
            else:
                harness_models[sub_k] = sub_v
        elif k == "stage":
            stages_items.append(v)
        elif k == "stages":
            stages_items.extend(s.strip() for s in v.replace(";", "+").split("+") if s.strip())
        else:
            fields[k] = v

    if "harness" not in fields:
        raise CompareConfigError(
            f"--candidate spec must include harness=..., got {raw!r}"
        )
    harness = fields["harness"].strip().lower()
    model = fields.get("model")
    effort = fields.get("effort")
    default_name = harness
    if model:
        sanitized_model = re.sub(r"[^A-Za-z0-9._-]+", "-", model).strip("-")
        if sanitized_model:
            default_name = f"{harness}-{sanitized_model}"
        if effort:
            default_name = f"{default_name}-{effort}"
    name = fields.get("name") or default_name

    kwargs: dict[str, Any] = {
        "name": name,
        "harness": harness,
        "model": model,
        "effort": effort,
        "tier": fields.get("tier", "standard"),
        "profile": fields.get("profile", "no_explorer_ablation"),
        "stages": tuple(stages_items) if stages_items else None,
        "harness_models": harness_models,
        "stage_harnesses": stage_harnesses,
        "stage_models": stage_models,
        "stage_efforts": stage_efforts,
        "concurrency_preset": fields.get("concurrency_preset", "auto"),
        "notes": fields.get("notes", ""),
        "sandbox_backend": fields.get("sandbox_backend", "local"),
    }
    if "run_explorer" in fields:
        kwargs["run_explorer"] = _parse_bool_flag(
            fields["run_explorer"], field_name="run_explorer"
        )
    if "allow_default_model" in fields:
        kwargs["allow_default_model"] = _parse_bool_flag(
            fields["allow_default_model"], field_name="allow_default_model"
        )
    if "timeout" in fields or "timeout_s" in fields:
        kwargs["timeout_s"] = _parse_positive_int(
            fields.get("timeout_s", fields.get("timeout")),
            field_name="timeout",
        )
    if "max_workers" in fields:
        kwargs["max_workers"] = _parse_positive_int(
            fields["max_workers"], field_name="max_workers"
        )
    return CandidateSpec(**kwargs)


def _candidate_from_mapping(entry: Mapping[str, Any]) -> CandidateSpec:
    if not isinstance(entry, Mapping):
        raise CompareConfigError("Matrix candidate entry must be a table/object")
    if "name" not in entry or "harness" not in entry:
        raise CompareConfigError("Each matrix candidate must define 'name' and 'harness'")
    timeout_val = entry.get("timeout_s", entry.get("timeout", 300))
    raw_workers = entry.get("max_workers")
    parsed_workers = (
        _parse_positive_int(raw_workers, field_name="max_workers")
        if raw_workers is not None
        else None
    )
    return CandidateSpec(
        name=str(entry["name"]),
        harness=str(entry["harness"]),
        model=entry.get("model"),
        effort=entry.get("effort"),
        tier=str(entry.get("tier", "standard")),
        profile=str(entry.get("profile", "no_explorer_ablation")),
        stages=entry.get("stages"),
        run_explorer=entry.get("run_explorer"),
        harness_models=dict(entry.get("harness_models") or {}),
        stage_harnesses=dict(entry.get("stage_harnesses") or {}),
        stage_models=dict(entry.get("stage_models") or {}),
        stage_efforts=dict(entry.get("stage_efforts") or {}),
        allow_default_model=bool(entry.get("allow_default_model", False)),
        timeout_s=_parse_positive_int(timeout_val, field_name="timeout_s"),
        max_workers=parsed_workers,
        concurrency_preset=str(entry.get("concurrency_preset", "auto")),
        sandbox_backend=str(entry.get("sandbox_backend", "local")),
        notes=str(entry.get("notes") or ""),
    )


def load_candidate_matrix(
    path: str | Path,
) -> tuple[list[CandidateSpec], str | None, dict[str, Any]]:
    """Load a declarative ``.toml`` or ``.json`` model-comparison matrix file."""
    matrix_path = Path(path).resolve()
    if not matrix_path.is_file():
        raise CompareConfigError(f"Model matrix file not found: {matrix_path}")
    suffix = matrix_path.suffix.lower()
    try:
        raw_bytes = matrix_path.read_bytes()
        if suffix == ".toml":
            data = tomllib.loads(raw_bytes.decode("utf-8"))
        elif suffix == ".json":
            data = json.loads(raw_bytes.decode("utf-8"))
        else:
            raise CompareConfigError(
                f"Unsupported matrix format {suffix!r}; expected .toml or .json"
            )
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, json.JSONDecodeError) as exc:
        raise CompareConfigError(
            f"Failed to parse model matrix {matrix_path}: {exc}"
        ) from exc

    if not isinstance(data, Mapping):
        raise CompareConfigError("Model matrix root must be a table or JSON object")

    raw_candidates = data.get("candidates")
    if not isinstance(raw_candidates, list) or not raw_candidates:
        raise CompareConfigError("Model matrix must define a non-empty 'candidates' list")

    candidates: list[CandidateSpec] = []
    seen_names: set[str] = set()
    for entry in raw_candidates:
        spec = _candidate_from_mapping(entry)
        if spec.name in seen_names:
            raise CompareConfigError(f"Duplicate candidate name {spec.name!r} in matrix")
        seen_names.add(spec.name)
        candidates.append(spec)

    baseline_receipt_raw = data.get("baseline_receipt")
    resolved_baseline_receipt: str | None = None
    if baseline_receipt_raw is not None:
        if not isinstance(baseline_receipt_raw, str) or not baseline_receipt_raw.strip():
            raise CompareConfigError("Matrix 'baseline_receipt' must be a non-empty string path")
        cand_path = Path(baseline_receipt_raw.strip())
        if cand_path.is_absolute():
            resolved_baseline_receipt = str(cand_path)
        else:
            rel_to_matrix = (matrix_path.parent / cand_path).resolve()
            rel_to_cwd = cand_path.resolve()
            resolved_baseline_receipt = (
                str(rel_to_matrix) if rel_to_matrix.is_file() or not rel_to_cwd.is_file() else str(rel_to_cwd)
            )

    baseline_profile_raw = data.get("baseline_profile")
    resolved_baseline_profile: str | None = None
    if baseline_profile_raw is not None:
        if not isinstance(baseline_profile_raw, str) or not baseline_profile_raw.strip():
            raise CompareConfigError("Matrix 'baseline_profile' must be a non-empty string")
        resolved_baseline_profile = baseline_profile_raw.strip()

    baseline = data.get("baseline")
    if baseline is not None:
        if resolved_baseline_receipt is not None:
            baseline = _validate_candidate_name(baseline)
            if baseline in seen_names:
                raise CompareConfigError(
                    f"Matrix baseline {baseline!r} collides with challenger candidate name in matrix"
                )
        else:
            if not isinstance(baseline, str) or baseline.strip() not in seen_names:
                raise CompareConfigError(
                    f"Matrix baseline {baseline!r} must match one of: {', '.join(sorted(seen_names))}"
                )
            baseline = baseline.strip()

    meta: dict[str, Any] = {}
    if resolved_baseline_receipt is not None:
        meta["baseline_receipt"] = resolved_baseline_receipt
    if resolved_baseline_profile is not None:
        meta["baseline_profile"] = resolved_baseline_profile
    if "title" in data and data["title"] is not None:
        meta["title"] = str(data["title"]).strip()
    if "thresholds" in data and data["thresholds"] is not None:
        if not isinstance(data["thresholds"], Mapping):
            raise CompareConfigError("Matrix 'thresholds' must be a table/object")
        meta["thresholds"] = ComparisonThresholds.from_mapping(data["thresholds"])
    if "judge" in data and data["judge"] is not None:
        if not isinstance(data["judge"], Mapping):
            raise CompareConfigError("Matrix 'judge' must be a table/object")
        reject_host_harness(data["judge"].get("harness"), exc_type=CompareConfigError)
        meta["judge"] = dict(data["judge"])
    return candidates, baseline, meta


def _validate_candidate_list(
    candidates: Sequence[CandidateSpec],
    *,
    baseline: str | None = None,
) -> tuple[list[CandidateSpec], str]:
    specs = list(candidates)
    if len(specs) < 2:
        raise CompareConfigError(
            "Comparison requires at least 2 distinct candidates (baseline and challenger)"
        )
    seen: set[str] = set()
    for spec in specs:
        if spec.name in seen:
            raise CompareConfigError(f"Duplicate candidate name {spec.name!r}")
        seen.add(spec.name)
    if baseline is None:
        resolved_baseline = specs[0].name
    else:
        if baseline not in seen:
            raise CompareConfigError(
                f"Baseline {baseline!r} is not in candidates: {', '.join(sorted(seen))}"
            )
        resolved_baseline = baseline
    return specs, resolved_baseline


def load_baseline_receipt_row(
    receipt_path: str | Path,
    *,
    manifest: CorpusManifest,
    thresholds: ComparisonThresholds,
    baseline_name: str | None = None,
    baseline_profile: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any], str, dict[str, Any]]:
    """Load a measured/eval receipt JSON as the frozen baseline row for corpus comparison."""
    resolved_path = Path(receipt_path).resolve()
    if not resolved_path.is_file():
        raise CompareConfigError(f"Baseline receipt file not found: {resolved_path.name}")
    try:
        payload = json.loads(resolved_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CompareConfigError(
            f"Failed to parse baseline receipt {resolved_path.name}: {exc}"
        ) from exc
    if not isinstance(payload, Mapping):
        raise CompareConfigError(
            f"Baseline receipt {resolved_path.name} JSON root must be an object"
        )
    if payload.get("schema_version") != "1.0":
        raise CompareConfigError(
            f"Baseline receipt {resolved_path.name} has unsupported schema_version "
            f"{payload.get('schema_version')!r}; expected '1.0'"
        )

    corpus_info = payload.get("corpus")
    receipt_digest = (
        str(corpus_info.get("digest") or "") if isinstance(corpus_info, Mapping) else ""
    )
    if not receipt_digest:
        raise CompareConfigError(
            f"Baseline receipt {resolved_path.name} is missing corpus.digest"
        )
    if receipt_digest != manifest.corpus_digest:
        raise CompareConfigError(
            f"Baseline receipt corpus.digest {receipt_digest[:12]} does not match "
            f"manifest corpus_digest {manifest.corpus_digest[:12]}"
        )

    summary: Mapping[str, Any] | None = None
    cases: list[Any] = []
    profiles_map = payload.get("profiles")
    if baseline_profile is not None:
        target_prof = baseline_profile.strip()
        if not target_prof:
            raise CompareConfigError("baseline_profile cannot be empty")
        if (
            isinstance(profiles_map, Mapping)
            and target_prof in profiles_map
            and isinstance(profiles_map[target_prof], Mapping)
        ):
            prof_entry = profiles_map[target_prof]
            raw_sel = prof_entry.get("selected_profile")
            if isinstance(raw_sel, Mapping):
                summary = raw_sel
            raw_cases = prof_entry.get("cases")
            if isinstance(raw_cases, list):
                cases = list(raw_cases)
        elif (
            isinstance(payload.get("selected_profile"), Mapping)
            and str(payload["selected_profile"].get("profile") or "") == target_prof
        ):
            summary = payload["selected_profile"]
            raw_cases = payload.get("cases")
            if isinstance(raw_cases, list):
                cases = list(raw_cases)
        if summary is None:
            raise CompareConfigError(
                f"Baseline receipt {resolved_path.name} does not contain profile {target_prof!r}"
            )
    else:
        raw_sel = payload.get("selected_profile")
        if not isinstance(raw_sel, Mapping):
            raise CompareConfigError(
                f"Baseline receipt {resolved_path.name} is missing selected_profile"
            )
        summary = raw_sel
        prof_name = str(summary.get("profile") or "").strip()
        if (
            isinstance(profiles_map, Mapping)
            and prof_name in profiles_map
            and isinstance(profiles_map[prof_name], Mapping)
            and isinstance(profiles_map[prof_name].get("cases"), list)
        ):
            cases = list(profiles_map[prof_name]["cases"])
        elif isinstance(payload.get("cases"), list):
            cases = list(payload["cases"])

    harness_val = str(summary.get("harness") or "unknown").strip().lower()
    model_val = summary.get("model")
    model_str = str(model_val).strip() if isinstance(model_val, str) and model_val.strip() else None
    prof_str = str(summary.get("profile") or baseline_profile or "standard").strip()

    if baseline_name is not None:
        resolved_name = _validate_candidate_name(baseline_name)
    else:
        if model_str:
            sanitized_model = re.sub(r"[^A-Za-z0-9._-]+", "-", model_str).strip(".-_")
            raw_name = f"{harness_val}-{sanitized_model}" if sanitized_model else harness_val
        elif prof_str:
            sanitized_prof = re.sub(r"[^A-Za-z0-9._-]+", "-", prof_str).strip(".-_")
            raw_name = f"{harness_val}-{sanitized_prof}" if sanitized_prof else "baseline-receipt"
        else:
            raw_name = "baseline-receipt"
        resolved_name = _validate_candidate_name(raw_name[:64])

    effort_val: str | None = None
    if isinstance(summary.get("effort"), str) and summary["effort"].strip():
        effort_val = summary["effort"].strip()
    elif isinstance(summary.get("stage_efforts"), Mapping):
        for v in summary["stage_efforts"].values():
            if isinstance(v, str) and v.strip():
                effort_val = v.strip()
                break

    degraded_cases = sum(
        1
        for c in cases
        if isinstance(c, Mapping) and str(c.get("status") or "") not in {"completed", "skipped"}
    )
    adj_errs = summary.get("adjudication_errors") or []
    adj_err_count = len(adj_errs) if isinstance(adj_errs, list) else int(adj_errs or 0)
    summary_for_gate = dict(summary)
    summary_for_gate["degraded_cases"] = degraded_cases
    summary_for_gate["adjudication_errors"] = adj_err_count
    gate_passed, gate_failures = _evaluate_candidate_gates(summary_for_gate, thresholds)

    row = {
        "name": resolved_name,
        "source": "baseline_receipt",
        "baseline_receipt_path": resolved_path.name,
        "harness": harness_val,
        "model": model_str,
        "effort": effort_val,
        "profile": prof_str,
        "max_workers": None,
        "timeout_s": None,
        "precision_pct": int(summary["precision_pct"]),
        "strict_precision_pct": int(summary["strict_precision_pct"]),
        "recall_pct": int(summary["recall_pct"]),
        "f1_pct": int(summary["f1_pct"]),
        "clean_pr_fpr_pct": int(summary["clean_pr_fpr_pct"]),
        "p50_latency_s": int(summary["p50_latency_s"]),
        "p95_latency_s": int(summary["p95_latency_s"]),
        "tp": int(summary["tp"]),
        "adjudicated_valid_extra": int(summary.get("adjudicated_valid_extra", 0)),
        "fp": int(summary["fp"]),
        "raw_fp": int(summary.get("raw_fp", summary["fp"])),
        "fn": int(summary["fn"]),
        "failed_cases": int(summary.get("failed_cases", 0)),
        "degraded_cases": degraded_cases,
        "adjudication_errors": adj_err_count,
        "stage_call_count": int(summary.get("stage_call_count", 0)),
        "gate_passed": gate_passed,
        "gate_failures": gate_failures,
        "receipt_relpath": None,
    }
    receipt_status = str(payload.get("status") or "measured")
    detail = {
        "status": receipt_status,
        "source": "baseline_receipt",
        "baseline_receipt_path": resolved_path.name,
        "selected_profile": dict(summary),
        "cases": cases,
    }
    harness_versions = (
        dict(payload.get("harness_versions") or {})
        if isinstance(payload.get("harness_versions"), Mapping)
        else {}
    )
    return row, detail, receipt_status, harness_versions


def _spans_overlap(
    a_start: int,
    a_end: int,
    b_start: int,
    b_end: int,
    tolerance: int,
) -> bool:
    return (a_start - tolerance) <= b_end and (b_start - tolerance) <= a_end


def build_finding_overlap_matrix(
    candidate_findings: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    baseline: str,
    candidate_wall_times: Mapping[str, float] | None = None,
    line_tolerance: int = DEFAULT_DIFF_OVERLAP_TOLERANCE,
) -> dict[str, Any]:
    """Cluster verified findings by location overlap and compute pairwise baseline stats."""
    clusters: list[dict[str, Any]] = []
    for cand_name, findings in candidate_findings.items():
        for idx, item in enumerate(findings):
            path = str(item.get("path") or "").strip()
            side = str(item.get("side") or "RIGHT").strip().upper() or "RIGHT"
            line_start = int(item.get("line_start") or 1)
            line_end = int(item.get("line_end") or line_start)
            if line_end < line_start:
                line_end = line_start
            severity = str(item.get("severity") or "nit").strip().lower()
            title = redact_text(str(item.get("title") or "").strip())

            matched_cluster: dict[str, Any] | None = None
            for cluster in clusters:
                if cluster["path"] == path and cluster["side"] == side and _spans_overlap(
                    cluster["line_start"],
                    cluster["line_end"],
                    line_start,
                    line_end,
                    line_tolerance,
                ):
                    matched_cluster = cluster
                    break

            occ = {
                "candidate": cand_name,
                "finding_index": idx,
                "finding_id": str(item.get("finding_id") or ""),
                "severity": severity,
                "title": title,
                "line_start": line_start,
                "line_end": line_end,
            }
            if matched_cluster is None:
                clusters.append(
                    {
                        "cluster_id": f"C{len(clusters) + 1:02d}",
                        "path": path,
                        "side": side,
                        "line_start": line_start,
                        "line_end": line_end,
                        "max_severity": severity,
                        "candidates": {cand_name: occ},
                    }
                )
            else:
                matched_cluster["line_start"] = min(matched_cluster["line_start"], line_start)
                matched_cluster["line_end"] = max(matched_cluster["line_end"], line_end)
                if SEVERITY_RANK.get(severity, -1) > SEVERITY_RANK.get(
                    matched_cluster["max_severity"], -1
                ):
                    matched_cluster["max_severity"] = severity
                existing = matched_cluster["candidates"].get(cand_name)
                if existing is None or SEVERITY_RANK.get(severity, -1) > SEVERITY_RANK.get(
                    existing["severity"], -1
                ):
                    matched_cluster["candidates"][cand_name] = occ

    clusters.sort(
        key=lambda c: (
            -SEVERITY_RANK.get(c["max_severity"], -1),
            c["path"],
            c["line_start"],
            c["cluster_id"],
        )
    )
    for idx, cluster in enumerate(clusters, start=1):
        cluster["cluster_id"] = f"C{idx:02d}"
        cluster["detected_by"] = sorted(cluster["candidates"].keys())
        cluster["representative_title"] = next(
            iter(cluster["candidates"].values())
        )["title"]

    baseline_clusters = {
        c["cluster_id"] for c in clusters if baseline in c["candidates"]
    }
    baseline_actionable = {
        c["cluster_id"]
        for c in clusters
        if baseline in c["candidates"]
        and c["candidates"][baseline]["severity"] in {"blocker", "should_fix"}
    }
    wall_times = candidate_wall_times or {}
    base_wall = float(wall_times.get(baseline, 0.0) or 0.0)

    pairwise: dict[str, dict[str, Any]] = {}
    for cand_name in candidate_findings:
        cand_clusters = {
            c["cluster_id"] for c in clusters if cand_name in c["candidates"]
        }
        overlap = baseline_clusters & cand_clusters
        union = baseline_clusters | cand_clusters
        actionable_overlap = baseline_actionable & cand_clusters
        cand_wall = float(wall_times.get(cand_name, 0.0) or 0.0)
        speed_ratio = round(cand_wall / base_wall, 3) if base_wall > 0 else None
        pairwise[cand_name] = {
            "baseline": baseline,
            "overlap_count": len(overlap),
            "baseline_only_count": len(baseline_clusters - cand_clusters),
            "challenger_only_count": len(cand_clusters - baseline_clusters),
            "jaccard_pct": _round_pct(len(overlap), len(union)) if union else 100,
            "actionable_overlap_pct": (
                _round_pct(len(actionable_overlap), len(baseline_actionable))
                if baseline_actionable
                else 100
            ),
            "wall_time_ratio_vs_baseline": speed_ratio,
        }

    return {
        "line_tolerance": line_tolerance,
        "total_clusters": len(clusters),
        "clusters": clusters,
        "pairwise_vs_baseline": pairwise,
    }


def _validate_diff_adjudication_judge(
    specs: Sequence[CandidateSpec],
    *,
    judge_harness: str | None,
    judge_model: str | None,
    judge_effort: str | None,
    allow_default_model: bool,
) -> tuple[str, str | None, str | None]:
    clean_judge_harness = (judge_harness or "").strip().lower()
    if not clean_judge_harness:
        raise CompareConfigError(
            "Cross-family adjudication requires --judge-harness"
        )
    if clean_judge_harness not in _KNOWN_HARNESSES:
        raise CompareConfigError(f"Unknown judge_harness {judge_harness!r}")
    try:
        clean_judge_model = validate_model_name(judge_model, field_name="judge_model")
        clean_judge_effort = validate_effort_name(judge_effort, field_name="judge_effort")
    except ValueError as exc:
        raise CompareConfigError(str(exc)) from exc
    if clean_judge_harness != "mock" and not allow_default_model and clean_judge_model is None:
        raise CompareConfigError(
            "Cross-family adjudication requires explicit --judge-model "
            "(or allow_default_model=True)"
        )
    for spec in specs:
        try:
            validate_judge_independence(
                review_harness=spec.harness,
                review_model=spec.model,
                harness_models=spec.harness_models,
                stage_harnesses=spec.stage_harnesses,
                stage_models=spec.stage_models,
                judge_harness=clean_judge_harness,
                judge_model=clean_judge_model,
                independent_judge=True,
                uses_llm_judge=True,
            )
        except EvalConfigError as exc:
            raise CompareConfigError(
                f"Judge conflicts with candidate {spec.name!r}: {exc}"
            ) from exc
    return clean_judge_harness, clean_judge_model, clean_judge_effort


def _adjudicate_diff_clusters(
    *,
    repo_path: Path,
    base_ref: str,
    head_ref: str,
    title: str,
    clusters: list[dict[str, Any]],
    judge_harness: ReviewHarness,
    judge_model: str | None,
    judge_effort: str | None,
    timeout_s: int,
) -> tuple[str | None, list[str]]:
    if not clusters:
        return judge_model, []
    synthetic_items: list[tuple[int, dict[str, Any]]] = []
    for idx, cluster in enumerate(clusters):
        first_occ = next(iter(cluster["candidates"].values()))
        synthetic_items.append(
            (
                idx,
                {
                    "severity": cluster["max_severity"],
                    "category": "bug",
                    "path": cluster["path"],
                    "line_start": cluster["line_start"],
                    "line_end": cluster["line_end"],
                    "title": cluster["representative_title"],
                    "evidence": f"Detected by: {', '.join(cluster['detected_by'])}",
                    "why_it_matters": f"Reported finding {first_occ.get('finding_id') or idx}.",
                    "suggested_fix": "Verify cited behavior directly against the repository diff.",
                },
            )
        )
    # Reuse the three-dot diff adjudicator from eval_harness via EvalCase container.
    synthetic_case = EvalCase(
        case_id="diff-comparison",
        is_clean_control=False,
        expected_defects=[],
        base_ref=base_ref,
        head_ref=head_ref,
        source="local",
        title=title or "Diff Comparison Adjudication",
    )
    from .eval_harness import _adjudicate_unmatched_findings

    verdicts, _valid_extra, resolved_model, errors = _adjudicate_unmatched_findings(
        case=synthetic_case,
        unmatched_items=synthetic_items,
        repo_path=repo_path,
        base_ref=base_ref,
        head_ref=head_ref,
        judge_harness=judge_harness,
        judge_model=judge_model,
        judge_effort=judge_effort,
        timeout_s=timeout_s,
    )
    verdict_by_idx = {int(v["finding_index"]): v for v in verdicts}
    for idx, cluster in enumerate(clusters):
        entry = verdict_by_idx.get(idx, {})
        cluster["adjudication"] = {
            "verdict": str(entry.get("verdict") or "false_positive"),
            "reason": str(entry.get("reason") or ""),
        }
    return resolved_model, errors


def _summarize_diff_candidate(
    spec: CandidateSpec,
    result: Mapping[str, Any],
    *,
    wall_time_s: float,
    case_relpath: str | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    verification = result.get("verification_report")
    findings: list[dict[str, Any]] = []
    counts: dict[str, int] = {
        "blockers": 0,
        "should_fix": 0,
        "subtract": 0,
        "nits": 0,
        "verified": 0,
        "dropped": 0,
        "dropped_judge": 0,
        "dropped_deterministic": 0,
        "inline_selected": 0,
    }
    recommendation = "Comment"
    parse_mode = "none"
    if isinstance(verification, Mapping):
        raw_findings = verification.get("findings") or []
        findings = [dict(f) for f in raw_findings if isinstance(f, Mapping)]
        recommendation = str(verification.get("recommendation") or "Comment")
        parse_mode = str(verification.get("parse_mode") or "none")
        raw_counts = verification.get("counts")
        if isinstance(raw_counts, Mapping):
            for key in counts:
                counts[key] = int(raw_counts.get(key, 0) or 0)
    elif isinstance(result.get("summary"), Mapping):
        summary = result["summary"]
        recommendation = str(summary.get("recommendation") or "Comment")
        for key in counts:
            counts[key] = int(summary.get(key, 0) or 0)

    sandbox_receipt = result.get("sandbox_receipt") or {}
    receipt_stages = (
        sandbox_receipt.get("stages")
        if isinstance(sandbox_receipt, Mapping)
        else {}
    )
    if not isinstance(receipt_stages, Mapping):
        receipt_stages = {}

    raw_stage_codes = result.get("stages") or {}
    stage_models = result.get("stage_models") or {}
    stage_efforts = result.get("stage_efforts") or {}
    stage_harnesses = result.get("stage_harnesses") or {}

    stage_details: dict[str, dict[str, Any]] = {}
    timed_out_stages: list[str] = []
    failed_stages: list[str] = []
    all_stage_names = list(dict.fromkeys([*raw_stage_codes.keys(), *receipt_stages.keys()]))
    for st_name in all_stage_names:
        rc_info = receipt_stages.get(st_name)
        rc_dict = rc_info if isinstance(rc_info, Mapping) else {}
        exit_code = int(
            rc_dict.get("exit_code", raw_stage_codes.get(st_name, 0)) or 0
        )
        duration_s = round(float(rc_dict.get("duration_s", 0.0) or 0.0), 3)
        stderr_str = str(rc_dict.get("stderr") or "")
        timed_out = exit_code == 124 or "timed out" in stderr_str.lower()
        if timed_out:
            timed_out_stages.append(st_name)
        elif exit_code != 0:
            failed_stages.append(st_name)
        stage_details[st_name] = {
            "harness": str(stage_harnesses.get(st_name) or spec.harness),
            "model": str(stage_models.get(st_name) or spec.model or ""),
            "effort": str(stage_efforts.get(st_name) or spec.effort or ""),
            "exit_code": exit_code,
            "duration_s": duration_s,
            "timed_out": timed_out,
        }

    round_status = str(result.get("round_status") or result.get("status") or "unknown")
    degraded = round_status != "completed"
    row = {
        "name": spec.name,
        "harness": spec.harness,
        "model": spec.model,
        "effort": spec.effort,
        "tier": str(result.get("resolved_tier") or result.get("tier") or spec.tier),
        "max_workers": spec.max_workers,
        "concurrency_preset": spec.concurrency_preset,
        "timeout_s": spec.timeout_s,
        "sandbox_backend": spec.sandbox_backend,
        "notes": spec.notes,
        "warnings": list(spec.warnings),
        "round_status": round_status,
        "status_reason": str(result.get("status_reason") or ""),
        "degraded": degraded,
        "recommendation": recommendation,
        "parse_mode": parse_mode,
        "custody_verified": bool(
            isinstance(sandbox_receipt, Mapping)
            and sandbox_receipt.get("custody_verified", True)
        ),
        "teardown_status": str(
            sandbox_receipt.get("teardown_status") or "completed"
            if isinstance(sandbox_receipt, Mapping)
            else "completed"
        ),
        "wall_time_s": round(wall_time_s, 3),
        "counts": counts,
        "timed_out_stages": timed_out_stages,
        "failed_stages": failed_stages,
        "stages": stage_details,
        "case_relpath": case_relpath,
    }
    return row, findings


DiffReviewRunner = Callable[..., Mapping[str, Any]]


def run_diff_comparison(
    *,
    repo: str | Path,
    base_ref: str,
    head_ref: str = "HEAD",
    candidates: Sequence[CandidateSpec],
    baseline: str | None = None,
    title: str = "",
    out_dir: str | Path | None = None,
    line_tolerance: int = DEFAULT_DIFF_OVERLAP_TOLERANCE,
    require_no_degraded: bool = True,
    adjudicate: bool = False,
    judge_harness: str | None = None,
    judge_model: str | None = None,
    judge_effort: str | None = None,
    allow_default_model: bool = False,
    judge_harness_instance: ReviewHarness | None = None,
    harness_instances: Mapping[str, ReviewHarness] | None = None,
    review_runner: DiffReviewRunner | None = None,
    include_language_hints: bool = True,
) -> dict[str, Any]:
    """Run all candidates against the same git diff and produce a structured comparison."""
    reject_host_harness(
        judge_harness,
        getattr(judge_harness_instance, "name", None),
        exc_type=CompareConfigError,
    )
    specs, baseline_name = _validate_candidate_list(candidates, baseline=baseline)
    repo_path = Path(repo).resolve()
    if not repo_path.exists():
        raise CompareConfigError(f"Repository path not found: {repo_path}")

    diff_ctx = collect_diff_context(repo_path, base_ref, head_ref)
    resolved_judge_name: str | None = None
    resolved_judge_model: str | None = judge_model
    resolved_judge_effort: str | None = judge_effort
    active_judge_harness = judge_harness_instance

    if adjudicate:
        if judge_harness_instance is not None and not judge_harness:
            judge_harness = getattr(judge_harness_instance, "name", None)
        resolved_judge_name, resolved_judge_model, resolved_judge_effort = (
            _validate_diff_adjudication_judge(
                specs,
                judge_harness=judge_harness,
                judge_model=judge_model,
                judge_effort=judge_effort,
                allow_default_model=allow_default_model,
            )
        )
        if active_judge_harness is None:
            active_judge_harness = get_harness(resolved_judge_name)

    uses_mock = review_runner is not None or any(
        s.harness == "mock" for s in specs
    ) or bool(
        harness_instances
        and any(getattr(h, "name", "") == "mock" for h in harness_instances.values())
    )
    status = "mock" if uses_mock else "measured"

    resolved_out = Path(out_dir).resolve() if out_dir is not None else None
    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if resolved_out is None:
        temp_ctx = tempfile.TemporaryDirectory(prefix="anvil-compare-diff-")
        work_root = Path(temp_ctx.name)
    else:
        resolved_out.mkdir(parents=True, exist_ok=True)
        work_root = resolved_out

    candidate_rows: list[dict[str, Any]] = []
    candidate_findings: dict[str, list[dict[str, Any]]] = {}
    wall_times: dict[str, float] = {}
    try:
        runner = review_runner or run_review_pipeline
        for spec in specs:
            cand_out = work_root / "candidates" / spec.name
            cand_out.mkdir(parents=True, exist_ok=True)
            relpath = (
                f"candidates/{spec.name}" if resolved_out is not None else None
            )
            started = time.monotonic()
            res = runner(
                repo=repo_path,
                base_ref=base_ref,
                head_ref=head_ref,
                out_dir=cand_out,
                harness_name=spec.harness,
                stage_harnesses=dict(spec.stage_harnesses),
                model=spec.model,
                effort=spec.effort,
                harness_models=dict(spec.harness_models),
                stage_models=dict(spec.stage_models),
                stage_efforts=dict(spec.stage_efforts),
                allow_default_model=spec.allow_default_model,
                title=title or f"Compare: {spec.name}",
                timeout_s=spec.timeout_s,
                max_workers=spec.max_workers,
                specialists=spec.stages,
                run_explorer=spec.run_explorer,
                harness_instances=(
                    dict(harness_instances) if harness_instances else None
                ),
                tier=spec.tier,
                sandbox_backend=spec.sandbox_backend,
                diff_ctx=diff_ctx,
                include_language_hints=include_language_hints,
            )
            elapsed = time.monotonic() - started
            row, findings = _summarize_diff_candidate(
                spec,
                res,
                wall_time_s=elapsed,
                case_relpath=relpath,
            )
            candidate_rows.append(row)
            candidate_findings[spec.name] = findings
            wall_times[spec.name] = row["wall_time_s"]
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()

    overlap = build_finding_overlap_matrix(
        candidate_findings,
        baseline=baseline_name,
        candidate_wall_times=wall_times,
        line_tolerance=line_tolerance,
    )
    adjudication_errors: list[str] = []
    adjudicated_model_used: str | None = None
    if adjudicate and active_judge_harness is not None:
        adjudicated_model_used, adjudication_errors = _adjudicate_diff_clusters(
            repo_path=repo_path,
            base_ref=base_ref,
            head_ref=head_ref,
            title=title,
            clusters=overlap["clusters"],
            judge_harness=active_judge_harness,
            judge_model=resolved_judge_model,
            judge_effort=resolved_judge_effort,
            timeout_s=max(spec.timeout_s for spec in specs),
        )
        for row in candidate_rows:
            name = row["name"]
            matched_clusters = [
                c for c in overlap["clusters"] if name in c["candidates"]
            ]
            valid_cnt = sum(
                1
                for c in matched_clusters
                if c.get("adjudication", {}).get("verdict") == "valid_unannotated_defect"
            )
            fp_cnt = len(matched_clusters) - valid_cnt
            row["adjudication"] = {
                "confirmed_defects": valid_cnt,
                "confirmed_fp": fp_cnt,
                "estimated_precision_pct": (
                    _round_pct(valid_cnt, len(matched_clusters))
                    if matched_clusters
                    else 100
                ),
            }

    for row in candidate_rows:
        row["pairwise_vs_baseline"] = overlap["pairwise_vs_baseline"][row["name"]]

    clean_candidates = [r["name"] for r in candidate_rows if not r["degraded"]]
    degraded_candidates = [r["name"] for r in candidate_rows if r["degraded"]]
    failed_candidates = [
        r["name"] for r in candidate_rows if r["round_status"] == "failed"
    ]
    if failed_candidates or adjudication_errors:
        gate_passed = False
    elif require_no_degraded and degraded_candidates:
        gate_passed = False
    else:
        gate_passed = True

    decision_status = "completed" if not degraded_candidates else "degraded_candidates"
    if failed_candidates:
        decision_status = "failed_candidates"

    notes: list[str] = []
    warnings: list[str] = []
    for row in candidate_rows:
        for warn in row.get("warnings") or ():
            warnings.append(str(warn))
        if row["timed_out_stages"]:
            notes.append(
                f"{row['name']}: timed out in {', '.join(row['timed_out_stages'])}"
            )
        elif row["failed_stages"]:
            notes.append(
                f"{row['name']}: failed in {', '.join(row['failed_stages'])}"
            )

    receipt: dict[str, Any] = {
        "schema_version": COMPARE_SCHEMA_VERSION,
        "kind": "diff_comparison",
        "created_at": utc_now_iso(),
        "status": status,
        "title": title or f"Diff comparison ({base_ref}..{head_ref})",
        "target": {
            "repo_name": repo_path.name,
            "base_ref": base_ref,
            "head_ref": head_ref,
            "base_sha": diff_ctx.base_sha,
            "head_sha": diff_ctx.head_sha,
            "merge_base_sha": diff_ctx.merge_base_sha,
            "changed_files": len(diff_ctx.file_diffs),
        },
        "baseline": baseline_name,
        "adjudication": {
            "enabled": bool(adjudicate),
            "judge_harness": resolved_judge_name,
            "judge_model": resolved_judge_model,
            "resolved_judge_model": adjudicated_model_used,
            "errors": adjudication_errors,
        },
        "candidates": candidate_rows,
        "finding_overlap": overlap,
        "warnings": warnings,
        "decision": {
            "status": decision_status,
            "baseline": baseline_name,
            "clean_candidates": clean_candidates,
            "degraded_candidates": degraded_candidates,
            "failed_candidates": failed_candidates,
            "gate_passed": gate_passed,
            "notes": notes,
        },
    }
    return redact_data(receipt)


def _evaluate_candidate_gates(
    summary: Mapping[str, Any],
    thresholds: ComparisonThresholds,
) -> tuple[bool, list[str]]:
    failures: list[str] = []
    prec = int(summary.get("precision_pct", 0))
    rec = int(summary.get("recall_pct", 0))
    fpr = int(summary.get("clean_pr_fpr_pct", 100))
    p50 = int(summary.get("p50_latency_s", 1_000_000))
    failed_cases = int(summary.get("failed_cases", 0))
    if prec < thresholds.min_precision_pct:
        failures.append(f"precision_pct={prec} < {thresholds.min_precision_pct}")
    if rec < thresholds.min_recall_pct:
        failures.append(f"recall_pct={rec} < {thresholds.min_recall_pct}")
    if fpr > thresholds.max_clean_fpr_pct:
        failures.append(f"clean_pr_fpr_pct={fpr} > {thresholds.max_clean_fpr_pct}")
    if p50 > thresholds.max_p50_latency_s:
        failures.append(f"p50_latency_s={p50} > {thresholds.max_p50_latency_s}")
    if failed_cases > thresholds.max_failed_cases:
        failures.append(f"failed_cases={failed_cases} > {thresholds.max_failed_cases}")
    if thresholds.require_no_degraded and int(summary.get("degraded_cases", 0)) > 0:
        failures.append(f"degraded_cases={summary['degraded_cases']} > 0")
    if int(summary.get("adjudication_errors", 0)) > 0:
        failures.append(f"adjudication_errors={summary['adjudication_errors']} > 0")
    return not failures, failures


def select_comparison_winner(
    rows: Sequence[Mapping[str, Any]],
    *,
    baseline: str,
    thresholds: ComparisonThresholds,
) -> dict[str, Any]:
    """Deterministically rank evaluated candidates against baseline and thresholds."""
    passing = [r for r in rows if r.get("gate_passed")]
    if not passing:
        return {
            "status": "no_passing_candidate",
            "recommended_candidate": None,
            "baseline": baseline,
            "gate_passed": False,
            "reasons": ["No candidate met all comparison gates."],
        }

    def rank_key(row: Mapping[str, Any]) -> tuple[int, int, int, int, int]:
        return (
            int(row.get("f1_pct", 0)),
            int(row.get("precision_pct", 0)),
            -int(row.get("clean_pr_fpr_pct", 100)),
            int(row.get("recall_pct", 0)),
            -int(row.get("p50_latency_s", 1_000_000)),
        )

    ordered = sorted(
        passing,
        key=lambda r: (
            -int(r.get("f1_pct", 0)),
            -int(r.get("precision_pct", 0)),
            int(r.get("clean_pr_fpr_pct", 100)),
            -int(r.get("recall_pct", 0)),
            int(r.get("p50_latency_s", 1_000_000)),
            0 if r.get("name") == baseline else 1,
            str(r.get("name") or ""),
        ),
    )
    top = ordered[0]
    top_key = rank_key(top)
    tied = [r["name"] for r in ordered if rank_key(r) == top_key]

    if len(tied) > 1 and baseline in tied:
        return {
            "status": "tie",
            "recommended_candidate": baseline,
            "baseline": baseline,
            "gate_passed": True,
            "tied_candidates": tied,
            "reasons": [
                f"Tie on quality and p50 latency among {', '.join(tied)}; retaining baseline {baseline!r}."
            ],
        }
    if len(tied) > 1:
        return {
            "status": "tie",
            "recommended_candidate": top["name"],
            "baseline": baseline,
            "gate_passed": True,
            "tied_candidates": tied,
            "reasons": [
                f"Tie on quality and p50 latency among {', '.join(tied)}; selected {top['name']!r}."
            ],
        }

    if top["name"] == baseline:
        return {
            "status": "baseline_retains",
            "recommended_candidate": baseline,
            "baseline": baseline,
            "gate_passed": True,
            "reasons": [
                (
                    f"Baseline {baseline!r} leads with f1={top['f1_pct']}%, "
                    f"precision={top['precision_pct']}%, recall={top['recall_pct']}%, "
                    f"fpr={top['clean_pr_fpr_pct']}%, p50={top['p50_latency_s']}s."
                )
            ],
        }

    base_row = next((r for r in rows if r["name"] == baseline), None)
    reason = (
        f"Challenger {top['name']!r} outperformed baseline {baseline!r} "
        f"(f1={top['f1_pct']}%, precision={top['precision_pct']}%, "
        f"recall={top['recall_pct']}%, fpr={top['clean_pr_fpr_pct']}%, p50={top['p50_latency_s']}s"
    )
    if base_row is not None:
        reason += f" vs baseline f1={base_row['f1_pct']}%, p50={base_row['p50_latency_s']}s"
    reason += ")."
    return {
        "status": "challenger_wins",
        "recommended_candidate": top["name"],
        "baseline": baseline,
        "gate_passed": True,
        "reasons": [reason],
    }


def run_corpus_comparison(
    manifest: str | Path,
    *,
    candidates: Sequence[CandidateSpec],
    baseline: str | None = None,
    baseline_receipt: str | Path | None = None,
    baseline_profile: str | None = None,
    title: str = "",
    thresholds: ComparisonThresholds | None = None,
    judge_harness: str | None = None,
    judge_model: str | None = None,
    judge_effort: str | None = None,
    adjudicate_unmatched: bool = False,
    judge_harness_instance: ReviewHarness | None = None,
    independent_judge: bool = True,
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
    review_runner: Any = None,
    harness_factory: Any = None,
    harness_instances: Mapping[str, ReviewHarness] | None = None,
    out_dir: str | Path | None = None,
    probe_versions: bool | None = None,
    harness_versions: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate all candidate models across a frozen corpus manifest and compare."""
    reject_host_harness(
        judge_harness,
        getattr(judge_harness_instance, "name", None),
        exc_type=CompareConfigError,
    )
    resolved_manifest = (
        load_corpus_manifest(manifest)
        if not hasattr(manifest, "corpus_digest")
        else manifest
    )
    active_thresholds = thresholds or ComparisonThresholds()

    candidate_rows: list[dict[str, Any]] = []
    candidate_receipts: dict[str, dict[str, Any]] = {}
    statuses: set[str] = set()
    versions: dict[str, Any] = dict(harness_versions or {})
    baseline_receipt_meta: dict[str, Any] | None = None

    if baseline_receipt is not None:
        specs = list(candidates)
        if not specs:
            raise CompareConfigError(
                "Corpus comparison with --baseline-receipt requires at least 1 challenger candidate"
            )
        seen_names: set[str] = set()
        for spec in specs:
            if spec.name in seen_names:
                raise CompareConfigError(f"Duplicate candidate name {spec.name!r}")
            seen_names.add(spec.name)
        base_row, base_detail, base_status, base_versions = load_baseline_receipt_row(
            baseline_receipt,
            manifest=resolved_manifest,
            thresholds=active_thresholds,
            baseline_name=baseline,
            baseline_profile=baseline_profile,
        )
        baseline_name = str(base_row["name"])
        if baseline_name in seen_names:
            raise CompareConfigError(
                f"Challenger candidate name {baseline_name!r} collides with frozen baseline"
            )
        candidate_rows.append(base_row)
        candidate_receipts[baseline_name] = base_detail
        statuses.add(base_status)
        for k, v in base_versions.items():
            versions.setdefault(k, v)
        baseline_receipt_meta = {
            "path": Path(baseline_receipt).name,
            "profile": base_row["profile"],
            "corpus_digest": resolved_manifest.corpus_digest,
        }
    else:
        specs, baseline_name = _validate_candidate_list(candidates, baseline=baseline)

    resolved_out = Path(out_dir).resolve() if out_dir is not None else None
    if resolved_out is not None:
        resolved_out.mkdir(parents=True, exist_ok=True)

    for spec in specs:
        cand_dir = (resolved_out / "candidates" / spec.name) if resolved_out is not None else None
        eval_res = run_evaluation(
            resolved_manifest,
            profile=spec.profile,
            review_harness=spec.harness,
            review_model=spec.model,
            effort=spec.effort,
            harness_models=dict(spec.harness_models),
            stage_harnesses=dict(spec.stage_harnesses),
            stage_models=dict(spec.stage_models),
            stage_efforts=dict(spec.stage_efforts),
            allow_default_model=spec.allow_default_model,
            judge_harness=judge_harness,
            judge_model=judge_model,
            judge_effort=judge_effort,
            adjudicate_unmatched=adjudicate_unmatched,
            judge_harness_instance=judge_harness_instance,
            independent_judge=independent_judge,
            line_tolerance=line_tolerance,
            review_runner=review_runner,
            harness_factory=harness_factory,
            harness_instances=harness_instances,
            out_dir=cand_dir,
            sandbox_backend=spec.sandbox_backend,
            timeout_s=spec.timeout_s,
            max_workers=spec.max_workers,
            probe_versions=probe_versions,
            harness_versions=harness_versions,
        )
        statuses.add(str(eval_res.get("status") or "measured"))
        for k, v in (eval_res.get("harness_versions") or {}).items():
            versions.setdefault(k, v)
        if cand_dir is not None:
            _atomic_write_text(
                cand_dir / "eval-receipt.json",
                json.dumps(redact_data(eval_res), indent=2) + "\n",
            )
        summary = dict(eval_res["selected_profile"])
        cases = list(eval_res.get("cases") or [])
        degraded_cases = sum(
            1 for c in cases if str(c.get("status") or "") not in {"completed", "skipped"}
        )
        adj_errs = summary.get("adjudication_errors") or []
        adj_err_count = len(adj_errs) if isinstance(adj_errs, list) else int(adj_errs or 0)
        summary_for_gate = dict(summary)
        summary_for_gate["degraded_cases"] = degraded_cases
        summary_for_gate["adjudication_errors"] = adj_err_count
        gate_passed, gate_failures = _evaluate_candidate_gates(
            summary_for_gate, active_thresholds
        )
        row = {
            "name": spec.name,
            "source": "live",
            "harness": spec.harness,
            "model": spec.model,
            "effort": spec.effort,
            "profile": spec.profile,
            "max_workers": spec.max_workers,
            "concurrency_preset": spec.concurrency_preset,
            "timeout_s": spec.timeout_s,
            "warnings": list(spec.warnings),
            "precision_pct": int(summary["precision_pct"]),
            "strict_precision_pct": int(summary["strict_precision_pct"]),
            "recall_pct": int(summary["recall_pct"]),
            "f1_pct": int(summary["f1_pct"]),
            "clean_pr_fpr_pct": int(summary["clean_pr_fpr_pct"]),
            "p50_latency_s": int(summary["p50_latency_s"]),
            "p95_latency_s": int(summary["p95_latency_s"]),
            "tp": int(summary["tp"]),
            "adjudicated_valid_extra": int(summary["adjudicated_valid_extra"]),
            "fp": int(summary["fp"]),
            "raw_fp": int(summary["raw_fp"]),
            "fn": int(summary["fn"]),
            "failed_cases": int(summary["failed_cases"]),
            "degraded_cases": degraded_cases,
            "adjudication_errors": adj_err_count,
            "stage_call_count": int(summary["stage_call_count"]),
            "gate_passed": gate_passed,
            "gate_failures": gate_failures,
            "receipt_relpath": (
                f"candidates/{spec.name}/eval-receipt.json"
                if resolved_out is not None
                else None
            ),
        }
        candidate_rows.append(row)
        candidate_receipts[spec.name] = {
            "status": eval_res["status"],
            "selected_profile": summary,
            "cases": cases,
        }

    base_row = next(r for r in candidate_rows if r["name"] == baseline_name)
    for row in candidate_rows:
        row["deltas_vs_baseline"] = {
            "precision_pct": row["precision_pct"] - base_row["precision_pct"],
            "strict_precision_pct": row["strict_precision_pct"] - base_row["strict_precision_pct"],
            "recall_pct": row["recall_pct"] - base_row["recall_pct"],
            "f1_pct": row["f1_pct"] - base_row["f1_pct"],
            "clean_pr_fpr_pct": row["clean_pr_fpr_pct"] - base_row["clean_pr_fpr_pct"],
            "p50_latency_s": row["p50_latency_s"] - base_row["p50_latency_s"],
            "p95_latency_s": row["p95_latency_s"] - base_row["p95_latency_s"],
        }

    decision = select_comparison_winner(
        candidate_rows,
        baseline=baseline_name,
        thresholds=active_thresholds,
    )
    if "mock" in statuses:
        overall_status = "mock"
    elif "failed" in statuses:
        overall_status = "failed"
    else:
        overall_status = "measured"

    warnings = [
        str(w)
        for row in candidate_rows
        for w in (row.get("warnings") or ())
    ]
    receipt: dict[str, Any] = {
        "schema_version": COMPARE_SCHEMA_VERSION,
        "kind": "corpus_comparison",
        "created_at": utc_now_iso(),
        "status": overall_status,
        "title": title or f"Corpus comparison ({resolved_manifest.corpus_id})",
        "independent_judge": independent_judge,
        "harness_versions": versions,
        "corpus": resolved_manifest.summary_dict(),
        "thresholds": active_thresholds.to_dict(),
        "baseline": baseline_name,
        "candidates": candidate_rows,
        "warnings": warnings,
        "decision": decision,
        "candidate_details": candidate_receipts,
    }
    if baseline_receipt_meta is not None:
        receipt["baseline_receipt"] = baseline_receipt_meta
    return redact_data(receipt)


def _signed_delta(val: int, suffix: str = "") -> str:
    if val == 0:
        return f"0{suffix}"
    sign = "+" if val > 0 else ""
    return f"{sign}{val}{suffix}"


def _render_diff_markdown(receipt: Mapping[str, Any]) -> str:
    target = receipt.get("target") or {}
    decision = receipt.get("decision") or {}
    lines = [
        f"# {receipt.get('title') or 'Model Diff Comparison'}",
        "",
        f"- **Kind:** `diff_comparison` · **Status:** `{receipt.get('status')}` · **Decision:** `{decision.get('status')}`",
        f"- **Diff:** `{target.get('repo_name', '')}` (`{target.get('base_ref', '')}` `{str(target.get('base_sha', ''))[:12]}` .. `{target.get('head_ref', '')}` `{str(target.get('head_sha', ''))[:12]}`)",
        f"- **Baseline:** `{receipt.get('baseline')}` · **Gate Passed:** `{decision.get('gate_passed')}`",
        "",
        "## Candidate Summary",
        "",
        "| Candidate | Harness / Model | Effort | Status | Verdict | B / SF / Sub / Nits | Dropped | Wall (s) | Overlap vs Base |",
        "| --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |",
    ]
    for row in receipt.get("candidates") or []:
        c = row.get("counts") or {}
        pw = row.get("pairwise_vs_baseline") or {}
        model_label = row.get("model") or "(default)"
        counts_str = f"{c.get('blockers', 0)} / {c.get('should_fix', 0)} / {c.get('subtract', 0)} / {c.get('nits', 0)}"
        ov_str = f"{pw.get('overlap_count', 0)} ({pw.get('jaccard_pct', 0)}%)"
        lines.append(
            f"| `{row.get('name')}` | `{row.get('harness')}` / `{model_label}` | `{row.get('effort') or '-'}` "
            f"| `{row.get('round_status')}` | `{row.get('recommendation')}` | {counts_str} "
            f"| {c.get('dropped', 0)} | {row.get('wall_time_s', 0.0):.2f} | {ov_str} |"
        )

    lines.extend(["", "## Per-Stage Latency (s) & Exit Codes", ""])
    lines.append("| Candidate | Stage | Exit | Duration (s) | Model | Effort |")
    lines.append("| --- | --- | ---: | ---: | --- | --- |")
    for row in receipt.get("candidates") or []:
        for st_name, st_info in (row.get("stages") or {}).items():
            lines.append(
                f"| `{row.get('name')}` | `{st_name}` | {st_info.get('exit_code', 0)} "
                f"| {float(st_info.get('duration_s', 0.0)):.2f} | `{st_info.get('model') or '-'}` "
                f"| `{st_info.get('effort') or '-'}` |"
            )

    overlap = receipt.get("finding_overlap") or {}
    clusters = overlap.get("clusters") or []
    lines.extend(["", "## Finding Overlap Matrix", ""])
    if not clusters:
        lines.append("No verified findings emitted by any candidate.")
    else:
        lines.append("| Cluster | Max Severity | Location | Detected By | Title |")
        lines.append("| --- | --- | --- | --- | --- |")
        for cl in clusters:
            loc = f"`{cl.get('path')}:{cl.get('line_start')}-{cl.get('line_end')}`"
            detected = ", ".join(f"`{name}`" for name in (cl.get("detected_by") or []))
            lines.append(
                f"| `{cl.get('cluster_id')}` | `{cl.get('max_severity')}` | {loc} | {detected} | {cl.get('representative_title', '')} |"
            )
    return "\n".join(lines) + "\n"


def _render_corpus_markdown(receipt: Mapping[str, Any]) -> str:
    corpus = receipt.get("corpus") or {}
    decision = receipt.get("decision") or {}
    base_rec = receipt.get("baseline_receipt")
    lines = [
        f"# {receipt.get('title') or 'Model Corpus Comparison'}",
        "",
        f"- **Kind:** `corpus_comparison` · **Status:** `{receipt.get('status')}` · **Decision:** `{decision.get('status')}`",
        f"- **Corpus:** `{corpus.get('corpus_id')}` v`{corpus.get('version')}` (`{corpus.get('defect_pr_count')}` defect / `{corpus.get('clean_control_count')}` clean)",
        f"- **Baseline:** `{receipt.get('baseline')}` · **Recommended:** `{decision.get('recommended_candidate')}` · **Gate Passed:** `{decision.get('gate_passed')}`",
    ]
    if isinstance(base_rec, Mapping):
        lines.append(
            f"- **Baseline Receipt:** `{base_rec.get('path')}` (`profile={base_rec.get('profile')}`)"
        )
    lines.extend([
        "",
        "## Metrics Comparison",
        "",
        "| Candidate | Harness / Model | Effort | Prec (%) | Strict (%) | Recall (%) | F1 (%) | Clean FPR (%) | p50 (s) | p95 (s) | Delta F1 | Delta p50 | Gate |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ])
    for row in receipt.get("candidates") or []:
        deltas = row.get("deltas_vs_baseline") or {}
        gate_str = "PASS" if row.get("gate_passed") else "FAIL"
        lines.append(
            f"| `{row.get('name')}` | `{row.get('harness')}` / `{row.get('model') or '(default)'}` | `{row.get('effort') or '-'}` "
            f"| {row.get('precision_pct', 0)} | {row.get('strict_precision_pct', 0)} | {row.get('recall_pct', 0)} "
            f"| {row.get('f1_pct', 0)} | {row.get('clean_pr_fpr_pct', 0)} | {row.get('p50_latency_s', 0)} "
            f"| {row.get('p95_latency_s', 0)} | {_signed_delta(int(deltas.get('f1_pct', 0)), '%')} "
            f"| {_signed_delta(int(deltas.get('p50_latency_s', 0)), 's')} | `{gate_str}` |"
        )
    if decision.get("reasons"):
        lines.extend(["", "## Decision Rationale", ""])
        for reason in decision["reasons"]:
            lines.append(f"- {reason}")
    return "\n".join(lines) + "\n"


def render_comparison_markdown(receipt: Mapping[str, Any]) -> str:
    """Render a diff or corpus comparison receipt as Markdown."""
    kind = receipt.get("kind")
    if kind == "diff_comparison":
        text = _render_diff_markdown(receipt)
    elif kind == "corpus_comparison":
        text = _render_corpus_markdown(receipt)
    else:
        raise CompareConfigError(f"Unsupported comparison receipt kind: {kind!r}")
    return redact_text(text)


def render_comparison_html(receipt: Mapping[str, Any]) -> str:
    """Render a standalone, secret-redacted HTML report for a comparison receipt."""
    redacted = redact_data(dict(receipt))
    kind = str(redacted.get("kind") or "")
    title = html.escape(str(redacted.get("title") or "Anvil Review Model Comparison"))
    decision = redacted.get("decision") or {}
    decision_status = html.escape(str(decision.get("status") or ""))
    baseline = html.escape(str(redacted.get("baseline") or ""))
    status = html.escape(str(redacted.get("status") or ""))
    gate_badge = "PASS" if decision.get("gate_passed") else "FAIL"
    gate_cls = "ok" if decision.get("gate_passed") else "bad"

    rows_html: list[str] = []
    if kind == "diff_comparison":
        headers = "<tr><th>Candidate</th><th>Harness / Model</th><th>Status</th><th>Verdict</th><th>Findings (B/SF/Sub/Nit)</th><th>Wall (s)</th><th>Overlap</th></tr>"
        for row in redacted.get("candidates") or []:
            c = row.get("counts") or {}
            pw = row.get("pairwise_vs_baseline") or {}
            rows_html.append(
                "<tr>"
                f"<td><code>{html.escape(str(row.get('name')))}</code></td>"
                f"<td><code>{html.escape(str(row.get('harness')))}</code> / <code>{html.escape(str(row.get('model') or '(default)'))}</code></td>"
                f"<td><code>{html.escape(str(row.get('round_status')))}</code></td>"
                f"<td><code>{html.escape(str(row.get('recommendation')))}</code></td>"
                f"<td>{int(c.get('blockers', 0))}/{int(c.get('should_fix', 0))}/{int(c.get('subtract', 0))}/{int(c.get('nits', 0))}</td>"
                f"<td>{float(row.get('wall_time_s', 0.0)):.2f}</td>"
                f"<td>{int(pw.get('overlap_count', 0))} ({int(pw.get('jaccard_pct', 0))}%)</td>"
                "</tr>"
            )
    else:
        headers = "<tr><th>Candidate</th><th>Harness / Model</th><th>Precision</th><th>Recall</th><th>F1</th><th>Clean FPR</th><th>p50 (s)</th><th>Gate</th></tr>"
        for row in redacted.get("candidates") or []:
            c_cls = "ok" if row.get("gate_passed") else "bad"
            c_lbl = "PASS" if row.get("gate_passed") else "FAIL"
            rows_html.append(
                "<tr>"
                f"<td><code>{html.escape(str(row.get('name')))}</code></td>"
                f"<td><code>{html.escape(str(row.get('harness')))}</code> / <code>{html.escape(str(row.get('model') or '(default)'))}</code></td>"
                f"<td>{int(row.get('precision_pct', 0))}%</td>"
                f"<td>{int(row.get('recall_pct', 0))}%</td>"
                f"<td>{int(row.get('f1_pct', 0))}%</td>"
                f"<td>{int(row.get('clean_pr_fpr_pct', 0))}%</td>"
                f"<td>{int(row.get('p50_latency_s', 0))}s</td>"
                f"<td><span class='badge {c_cls}'>{c_lbl}</span></td>"
                "</tr>"
            )

    base_rec = redacted.get("baseline_receipt")
    base_rec_html = ""
    if isinstance(base_rec, Mapping):
        base_rec_html = (
            f" &middot; <strong>Baseline Receipt:</strong> <code>{html.escape(str(base_rec.get('path') or ''))}</code> "
            f"(<code>{html.escape(str(base_rec.get('profile') or ''))}</code>)"
        )

    md_preview = html.escape(render_comparison_markdown(redacted))
    return (
        "<!doctype html>\n<html lang='en'>\n<head>\n"
        "<meta charset='utf-8'>\n"
        f"<title>{title}</title>\n"
        f"<style>\n{_CSS}\n.badge {{ padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 0.85em; }}\n"
        ".ok { background: color-mix(in srgb, var(--ok) 20%, transparent); color: var(--ok); }\n"
        ".bad { background: color-mix(in srgb, var(--bad) 20%, transparent); color: var(--bad); }\n"
        "table { width: 100%; border-collapse: collapse; margin: 1rem 0; }\n"
        "th, td { border: 1px solid var(--border); padding: 0.5rem 0.65rem; text-align: left; }\n"
        "</style>\n</head>\n<body>\n"
        f"<h1>{title}</h1>\n"
        f"<p><strong>Kind:</strong> <code>{html.escape(kind)}</code> &middot; "
        f"<strong>Status:</strong> <code>{status}</code> &middot; "
        f"<strong>Decision:</strong> <code>{decision_status}</code> &middot; "
        f"<strong>Baseline:</strong> <code>{baseline}</code>{base_rec_html} &middot; "
        f"<span class='badge {gate_cls}'>Gate: {gate_badge}</span></p>\n"
        f"<table><thead>{headers}</thead><tbody>{''.join(rows_html)}</tbody></table>\n"
        "<h2>Markdown Report</h2>\n"
        f"<pre>{md_preview}</pre>\n"
        "</body>\n</html>\n"
    )


def write_comparison_bundle(
    receipt: Mapping[str, Any],
    *,
    out_dir: str | Path | None = None,
    json_path: str | Path | None = None,
    markdown_path: str | Path | None = None,
    html_path: str | Path | None = None,
) -> dict[str, str]:
    """Atomically persist redacted comparison JSON, Markdown, and HTML outputs."""
    redacted = redact_data(dict(receipt))
    json_text = json.dumps(redacted, indent=2) + "\n"
    md_text = render_comparison_markdown(redacted)
    html_text = render_comparison_html(redacted)
    written: dict[str, str] = {}

    if out_dir is not None:
        root = Path(out_dir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        j_p = root / "comparison.json"
        m_p = root / "comparison.md"
        h_p = root / "comparison.html"
        _atomic_write_text(j_p, json_text)
        _atomic_write_text(m_p, md_text)
        _atomic_write_text(h_p, html_text)
        written["json"] = str(j_p)
        written["markdown"] = str(m_p)
        written["html"] = str(h_p)

    if json_path is not None:
        target = Path(json_path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(target, json_text)
        written["json_out"] = str(target)
    if markdown_path is not None:
        target = Path(markdown_path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(target, md_text)
        written["markdown_out"] = str(target)
    if html_path is not None:
        target = Path(html_path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(target, html_text)
        written["html_out"] = str(target)

    return written
