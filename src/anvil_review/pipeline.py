"""Tiered multi-stage adversarial review pipeline orchestrator."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field, replace
import json
import math
from pathlib import Path, PurePosixPath
import re
import subprocess
import threading
import time
from typing import Any

from .case_store import (
    load_or_create_case,
    save_case,
    save_round_artifact,
    save_round_record,
    utc_now_iso,
)
from .context_pack import ContextPack, build_context_pack
from .git_context import (
    DiffContext,
    FileDiff,
    _collect_delta_detail,
    collect_diff_context,
    parse_unified_diff,
)
from .harnesses import (
    CodexHarness,
    CommandExecutor,
    HarnessError,
    MockHarness,
    ReviewHarness,
    get_harness,
    validate_effort_name,
    validate_model_name,
    validate_stage_value_map,
)
from .host_harness import (
    HostHarness,
    HostPendingTask,
    HostProtocolError,
    HostSession,
    HostSessionBinding,
    compute_stage_prompt_sha256,
    resolve_host_dir,
)
from .models import (
    CONCURRENCY_PRESETS,
    CaseRecord,
    HarnessResult,
    REVIEW_TIERS,
    ReviewSummary,
    RoundRecord,
    SCHEMA_VERSION,
    STAGE_ORDER,
    StageArtifact,
    StageTelemetry,
)
from .policy import (
    RepoPolicy,
    _normalize_relpath,
    classify_labels,
    load_repo_policy,
    resolve_contract_docs,
)
from .pricing import estimate_stage_cost, format_cost_usd, summarize_round_cost
from .prompts import (
    CHARTER_GATE_SCHEMA,
    EVIDENCE_PROVENANCE_SCHEMA,
    JUDGE_VERDICT_SCHEMA,
    TIER_SPECIALISTS,
    VERIFICATION_PLAN_SCHEMA,
    build_stage_prompt,
    infer_language_hints,
    serialize_json_schema,
)
from .redact import redact_text
from .render import render_case_bundle
from .repo_index import (
    RepoIndex,
    build_repo_activity_summary,
    sanitize_and_bound_repo_activity,
)
from .sandbox import (
    LocalExecutor,
    OpenShellExecutor,
    SandboxConfig,
    SandboxError,
    SandboxExecutor,
    SandboxReceipt,
    create_executor,
)
from .verify import (
    DroppedFinding,
    Finding,
    JudgeParseError,
    PROVENANCE_STAGE_NAME,
    PreFilterResult,
    PriorRoundContext,
    VerificationReport,
    VerifiedProvenance,
    _inspect_worktree_file,
    _ls_tree_entry,
    _normalize_contract_ref_path,
    append_verified_provenance,
    build_prior_round_context,
    parse_evidence_provenance_output,
    parse_judge_verdict,
    prefilter_candidate_claims,
    verify_judge_verdict,
    verify_provenance_findings,
)


_SUMMARY_RE = re.compile(
    r"ANVIL_REVIEW_SUMMARY:\s*recommendation=(Approve|Changes Requested|Comment)\s+"
    r"blockers=(\d+)\s+should_fix=(\d+)\s+subtract=(\d+)\s+nits=(\d+)\s+dropped=(\d+)",
    re.IGNORECASE,
)

_AUTO_SKIP_LOCKFILE_BASENAMES: frozenset[str] = frozenset(
    {
        "uv.lock",
        "poetry.lock",
        "pipfile.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lockb",
        "bun.lock",
        "cargo.lock",
        "gemfile.lock",
        "composer.lock",
        "go.sum",
        "flake.lock",
        "pubspec.lock",
        "packages.lock.json",
        ".terraform.lock.hcl",
        "npm-shrinkwrap.json",
        "pdm.lock",
    }
)

_HIGH_RISK_PATH_TOKENS: frozenset[str] = frozenset(
    {
        "auth",
        "authn",
        "authz",
        "oauth",
        "jwt",
        "security",
        "crypto",
        "rbac",
        "permission",
        "permissions",
        "secret",
        "secrets",
        "credential",
        "credentials",
        "iam",
    }
)
_DOC_SUFFIXES: frozenset[str] = frozenset({".md", ".rst", ".txt", ".adoc"})

_ERROR_DOSSIER_PREFIXES: tuple[str, ...] = (
    "> Stage 1 explorer",
    "> Stage exited with code",
    "> Stage returned empty",
    "> Stage cancelled",
)


def parse_judge_summary(markdown_text: str) -> ReviewSummary:
    """Extract structured verdict counts from legacy Markdown judge output."""
    match = _SUMMARY_RE.search(markdown_text)
    if match:
        raw_rec = match.group(1)
        norm_rec = (
            "Approve"
            if raw_rec.lower() == "approve"
            else ("Changes Requested" if "changes" in raw_rec.lower() else "Comment")
        )
        return ReviewSummary(
            recommendation=norm_rec,
            blockers=int(match.group(2)),
            should_fix=int(match.group(3)),
            subtract=int(match.group(4)),
            nits=int(match.group(5)),
            dropped=int(match.group(6)),
        )

    rec = "Comment"
    rec_m = re.search(
        r"###\s*Recommendation:\s*(Approve|Changes Requested|Comment)",
        markdown_text,
        re.IGNORECASE,
    )
    if rec_m:
        rec = rec_m.group(1).title()
        if rec.lower() == "changes requested":
            rec = "Changes Requested"

    def section_items(heading: str) -> int:
        pat = rf"##\s*{re.escape(heading)}\s*\n(.*?)(?=\n##\s|\nANVIL_REVIEW_SUMMARY|\Z)"
        sec = re.search(pat, markdown_text, re.DOTALL | re.IGNORECASE)
        if not sec:
            return 0
        body = sec.group(1).strip()
        if not body or body.lower() in {"none", "none."}:
            return 0
        items = re.findall(r"(?m)^(?:[-*]|\d+\.)\s+", body)
        return len(items)

    return ReviewSummary(
        recommendation=rec,
        blockers=section_items("Blockers"),
        should_fix=section_items("Should Fix"),
        subtract=section_items("Subtract / Simplify"),
        nits=section_items("Nits"),
        dropped=section_items("Dropped on verification"),
    )


def _is_cancelled(cancel_event: Any) -> bool:
    if cancel_event is None:
        return False
    is_set = getattr(cancel_event, "is_set", None)
    if callable(is_set):
        return bool(is_set())
    if callable(cancel_event):
        return bool(cancel_event())
    return bool(getattr(cancel_event, "cancelled", False))


def _is_non_executable_lockfile(relpath: str) -> bool:
    """Return True strictly for non-executable dependency lockfile basenames."""
    name = PurePosixPath(_normalize_relpath(relpath)).name.lower()
    return name in _AUTO_SKIP_LOCKFILE_BASENAMES


def _is_high_risk_path(relpath: str) -> bool:
    norm = _normalize_relpath(relpath).lower()
    if norm.startswith(".github/workflows/") or norm.startswith(".github/actions/"):
        return True
    posix = PurePosixPath(norm)
    if posix.suffix in _DOC_SUFFIXES:
        return False
    tokens = {tok for part in posix.parts for tok in re.split(r"[-_.]+", part) if tok}
    return bool(tokens & _HIGH_RISK_PATH_TOKENS)


def _distinct_top_level_subsystems(paths: Sequence[str]) -> list[str]:
    """Return sorted distinct top-level directories across repository paths (root files excluded)."""
    seen: set[str] = set()
    for raw in paths:
        norm = _normalize_relpath(str(raw))
        if not norm:
            continue
        parts = [p for p in norm.split("/") if p]
        if len(parts) > 1:
            seen.add(parts[0])
    return sorted(seen)


def _strict_int_or_zero(value: Any) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return 0


def classify_round_risk(
    diff_summary: Mapping[str, Any],
    *,
    prefilter_blockers: int = 0,
) -> tuple[str, list[str]]:
    """Deterministically classify round risk as ``'medium_high'`` or ``'low'``."""
    reasons: list[str] = []

    high_risk = diff_summary.get("high_risk_files")
    if isinstance(high_risk, Sequence) and not isinstance(high_risk, (str, bytes)) and high_risk:
        reasons.append(f"high_risk_files ({len(high_risk)})")

    total_lines = _strict_int_or_zero(diff_summary.get("total_changed_lines"))
    if total_lines >= 400:
        reasons.append(f"total_lines={total_lines} (>= 400)")

    raw_active_files = diff_summary.get("active_files")
    active_files_list = (
        [str(p) for p in raw_active_files if str(p)]
        if isinstance(raw_active_files, Sequence)
        and not isinstance(raw_active_files, (str, bytes))
        else None
    )
    if "active_files_count" in diff_summary:
        active_file_count = _strict_int_or_zero(diff_summary.get("active_files_count"))
    elif active_files_list is not None:
        active_file_count = len(active_files_list)
    else:
        active_file_count = 0
    if active_file_count >= 10:
        reasons.append(f"active_files={active_file_count} (>= 10)")

    raw_subsystems = diff_summary.get("subsystems")
    if isinstance(raw_subsystems, Sequence) and not isinstance(raw_subsystems, (str, bytes)):
        subsystem_count = len({str(s) for s in raw_subsystems if str(s)})
    elif active_files_list is not None:
        subsystem_count = len(_distinct_top_level_subsystems(active_files_list))
    else:
        subsystem_count = 0
    if subsystem_count >= 3:
        reasons.append(f"subsystems={subsystem_count} (>= 3)")

    if isinstance(prefilter_blockers, int) and not isinstance(prefilter_blockers, bool) and prefilter_blockers > 0:
        reasons.append(f"prefilter_blockers={prefilter_blockers} (> 0)")

    if reasons:
        return "medium_high", reasons
    return "low", []


def _resolve_tier_and_diff_summary(
    requested_tier: str,
    diff_ctx: DiffContext,
    repo_policy: RepoPolicy,
) -> tuple[str, str, dict[str, Any], list[str]]:
    file_diffs: list[FileDiff] = list(diff_ctx.file_diffs)
    if not file_diffs and diff_ctx.diff_text:
        file_diffs = parse_unified_diff(diff_ctx.diff_text)

    changed_files = list(diff_ctx.changed_files)
    if not changed_files and file_diffs:
        changed_files = [fd.path for fd in file_diffs]

    by_path: dict[str, FileDiff] = {
        _normalize_relpath(fd.path): fd for fd in file_diffs
    }

    ignored_files: list[str] = []
    lockfiles_skipped: list[str] = []
    active_files: list[str] = []
    high_risk_files: list[str] = []
    added_lines = 0
    deleted_lines = 0

    for raw_path in changed_files:
        norm = _normalize_relpath(raw_path)
        fd = by_path.get(norm)
        old_norm = (
            _normalize_relpath(fd.old_path)
            if fd is not None and fd.old_path
            else None
        )
        is_high_risk = _is_high_risk_path(norm) or (
            old_norm is not None and _is_high_risk_path(old_norm)
        )

        # Trusted-base ignore_paths applies only when neither new nor old path is high-risk.
        if not is_high_risk and repo_policy.is_ignored(norm):
            ignored_files.append(raw_path)
            continue

        # Evaluate high-risk BEFORE lockfile auto-skip so security/workflow paths never skip.
        if is_high_risk:
            high_risk_files.append(raw_path)
            active_files.append(raw_path)
            if fd is not None:
                added_lines += fd.added_lines
                deleted_lines += fd.deleted_lines
            continue

        if _is_non_executable_lockfile(norm):
            lockfiles_skipped.append(raw_path)
            continue

        active_files.append(raw_path)
        if fd is not None:
            added_lines += fd.added_lines
            deleted_lines += fd.deleted_lines

    total_changed_lines = added_lines + deleted_lines
    subsystems = _distinct_top_level_subsystems(active_files)
    diff_summary = {
        "changed_files_count": len(changed_files),
        "active_files_count": len(active_files),
        "active_files": list(active_files),
        "subsystems": subsystems,
        "ignored_files": ignored_files,
        "generated_or_lockfiles": lockfiles_skipped,
        "added_lines": added_lines,
        "deleted_lines": deleted_lines,
        "total_changed_lines": total_changed_lines,
        "omitted_files": list(diff_ctx.omitted_files),
        "truncated_files": list(diff_ctx.truncated_files),
        "high_risk_files": high_risk_files,
    }

    if requested_tier == "skip":
        return "skip", "explicit_skip", diff_summary, active_files
    if requested_tier != "auto":
        return requested_tier, "", diff_summary, active_files

    if not changed_files:
        return "skip", "empty_diff", diff_summary, active_files
    if len(ignored_files) == len(changed_files):
        return "skip", "all_changed_files_ignored", diff_summary, active_files
    if not active_files:
        return "skip", "lockfile_or_generated_only", diff_summary, active_files

    thresholds = repo_policy.tier_thresholds
    if (
        high_risk_files
        or total_changed_lines >= thresholds.deep_min_lines
        or len(active_files) >= thresholds.deep_min_files
    ):
        return "deep", "", diff_summary, active_files

    if (
        total_changed_lines <= thresholds.light_max_lines
        and len(active_files) <= thresholds.light_max_files
    ):
        return "light", "", diff_summary, active_files

    return "standard", "", diff_summary, active_files


def _resolve_prior_round_context(
    case_path: Path,
    case: CaseRecord,
    *,
    prior_head_sha: str | None,
    prior_findings: Sequence[Finding | Mapping[str, Any]] | None,
    prior_dropped_findings: Sequence[DroppedFinding | Mapping[str, Any]] | None = None,
) -> tuple[
    str | None,
    str | None,
    Sequence[Finding | Mapping[str, Any]] | None,
    PriorRoundContext,
]:
    """Resolve prior head SHA, explorer dossier, verified findings, and convergence state."""
    last_completed: RoundRecord | None = None
    for rnd in reversed(case.rounds):
        if rnd.status in {"completed", "degraded"} and rnd.status_reason != "charter_gate_stopped":
            last_completed = rnd
            break

    effective_prior_head = (
        prior_head_sha
        if prior_head_sha is not None
        else (last_completed.head_sha if last_completed is not None else None)
    )

    prior_explorer: str | None = None
    if last_completed is not None:
        exp_art = last_completed.stages.get("explorer")
        if exp_art is not None and exp_art.exit_code == 0 and exp_art.report_relpath:
            exp_path = (case_path / exp_art.report_relpath).resolve()
            if exp_path.is_relative_to(case_path) and exp_path.is_file():
                candidate = exp_path.read_text(encoding="utf-8")
                stripped = candidate.lstrip()
                if stripped and not stripped.startswith(_ERROR_DOSSIER_PREFIXES):
                    prior_explorer = candidate

    prior_reports = [
        rnd.verification_report
        for rnd in case.rounds
        if (
            rnd.status in {"completed", "degraded"}
            and rnd.status_reason != "charter_gate_stopped"
            and rnd.verification_report is not None
        )
    ]
    prior_round_ctx = build_prior_round_context(
        prior_reports,
        latest_findings=prior_findings,
        extra_dropped=prior_dropped_findings,
    )
    effective_prior_findings: Sequence[Finding | Mapping[str, Any]] | None
    if prior_findings is not None:
        effective_prior_findings = prior_findings
    elif prior_reports:
        effective_prior_findings = prior_round_ctx.prior_findings
    else:
        effective_prior_findings = None

    return effective_prior_head, prior_explorer, effective_prior_findings, prior_round_ctx


def _resolve_stage_harness(
    stage: str,
    default_harness: str,
    overrides: dict[str, str],
    instances: dict[str, ReviewHarness],
    *,
    no_tools: bool,
) -> ReviewHarness:
    name = overrides.get(stage, default_harness)
    if name not in instances:
        instances[name] = get_harness(name, no_tools=no_tools)
    return instances[name]


def _is_mock_stage_harness(
    harness_name: str,
    instances: Mapping[str, ReviewHarness] | None = None,
) -> bool:
    if harness_name == "mock":
        return True
    if instances is not None:
        inst = instances.get(harness_name)
        if isinstance(inst, MockHarness) or getattr(inst, "name", None) == "mock":
            return True
    return False


def resolve_stage_model(
    stage: str,
    resolved_harness: str,
    *,
    default_harness: str,
    model: str | None,
    harness_models: Mapping[str, str | None] | None,
    stage_models: Mapping[str, str | None] | None,
) -> str | None:
    """Resolve the model ID for one stage with no cross-harness ``--model`` leakage."""
    if stage_models and stage in stage_models:
        explicit_stage = validate_model_name(
            stage_models[stage], field_name=f"stage_models[{stage!r}]"
        )
        if explicit_stage is not None:
            return explicit_stage
    if harness_models and resolved_harness in harness_models:
        explicit_harness = validate_model_name(
            harness_models[resolved_harness],
            field_name=f"harness_models[{resolved_harness!r}]",
        )
        if explicit_harness is not None:
            return explicit_harness
    if resolved_harness == default_harness:
        return validate_model_name(model)
    return None


def resolve_stage_effort(
    stage: str,
    *,
    effort: str | None,
    stage_efforts: Mapping[str, str | None] | None,
) -> str | None:
    """Resolve reasoning/effort override for one stage."""
    if stage_efforts and stage in stage_efforts:
        explicit = validate_effort_name(
            stage_efforts[stage], field_name=f"stage_efforts[{stage!r}]"
        )
        if explicit is not None:
            return explicit
    return validate_effort_name(effort)


_LOCAL_MODEL_PREFIXES: tuple[str, ...] = (
    "anvil/",
    "local/",
    "ollama/",
    "vllm/",
    "sglang/",
    "llamacpp/",
    "llama.cpp/",
    "lmstudio/",
    "mlx/",
)
_LOCAL_MODEL_URL_MARKERS: tuple[str, ...] = (
    "127.0.0.1",
    "[::1]",
    "::1",
)


def is_local_endpoint_model(model: str | None) -> bool:
    """Return True when ``model`` targets a local inference endpoint or alias."""
    if not model or not isinstance(model, str):
        return False
    lowered = model.strip().lower()
    if not lowered:
        return False
    if lowered.startswith(_LOCAL_MODEL_PREFIXES):
        return True
    return any(marker in lowered for marker in _LOCAL_MODEL_URL_MARKERS)


def detect_local_endpoint_targets(
    stages: Sequence[str],
    *,
    default_harness: str,
    stage_harnesses: Mapping[str, str] | None = None,
    model: str | None = None,
    harness_models: Mapping[str, str | None] | None = None,
    stage_models: Mapping[str, str | None] | None = None,
) -> list[str]:
    """Return sorted unique local-endpoint model names resolved for ``stages``."""
    overrides = stage_harnesses or {}
    found: list[str] = []
    seen: set[str] = set()
    for stage in stages:
        h_name = overrides.get(stage, default_harness)
        resolved = resolve_stage_model(
            stage,
            h_name,
            default_harness=default_harness,
            model=model,
            harness_models=harness_models,
            stage_models=stage_models,
        )
        if resolved and is_local_endpoint_model(resolved) and resolved not in seen:
            seen.add(resolved)
            found.append(resolved)
    return sorted(found)


def normalize_concurrency_preset(preset: str | None) -> str:
    """Validate and normalize a Stage 2 concurrency preset token."""
    if preset is None:
        return "auto"
    if not isinstance(preset, str) or not preset.strip():
        raise ValueError("concurrency_preset must be a non-empty string")
    norm = preset.strip().lower()
    if norm == "serialized":
        norm = "local-serialized"
    if norm not in CONCURRENCY_PRESETS:
        valid = ", ".join(CONCURRENCY_PRESETS)
        raise ValueError(
            f"Unsupported concurrency_preset {preset!r}; expected one of: {valid}"
        )
    return norm


def format_local_concurrency_warning(
    local_models: Sequence[str],
    *,
    max_workers: int,
    context_label: str = "Stage 2 specialists",
) -> str:
    """Build an operator warning when local endpoints run with ``max_workers > 2``."""
    joined = ", ".join(local_models)
    return (
        f"{context_label} target local endpoint(s) [{joined}] with max_workers={max_workers} (> 2); "
        "parallel requests may saturate single-GPU KV cache and cause timeouts. "
        "Use concurrency_preset='local-serialized' or max_workers=1."
    )


def resolve_concurrency_settings(
    *,
    max_workers: int | None,
    concurrency_preset: str | None = None,
    stages: Sequence[str] = (),
    default_harness: str = "claude",
    stage_harnesses: Mapping[str, str] | None = None,
    model: str | None = None,
    harness_models: Mapping[str, str | None] | None = None,
    stage_models: Mapping[str, str | None] | None = None,
    explicit_max_workers: bool = False,
    default_max_workers: int = 4,
    auto_serialize_local: bool = False,
    context_label: str = "Stage 2 specialists",
) -> tuple[int, str, str | None]:
    """Resolve effective ``max_workers``, preset name, and optional local-GPU warning."""
    norm_preset = normalize_concurrency_preset(concurrency_preset)
    if max_workers is not None:
        if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers <= 0:
            raise ValueError(f"max_workers must be a positive integer, got {max_workers!r}")

    local_targets = detect_local_endpoint_targets(
        stages,
        default_harness=default_harness,
        stage_harnesses=stage_harnesses,
        model=model,
        harness_models=harness_models,
        stage_models=stage_models,
    )

    if norm_preset == "local-serialized":
        if explicit_max_workers and max_workers is not None and max_workers > 1:
            raise ValueError(
                "concurrency_preset='local-serialized' cannot be combined with max_workers > 1"
            )
        return 1, norm_preset, None

    if norm_preset == "parallel":
        if explicit_max_workers and max_workers is not None and max_workers == 1:
            raise ValueError(
                "concurrency_preset='parallel' cannot be combined with max_workers=1"
            )
        effective = max_workers if max_workers is not None else default_max_workers
    else:
        if max_workers is not None and (explicit_max_workers or not auto_serialize_local):
            effective = max_workers
        elif auto_serialize_local and local_targets:
            effective = 1
        else:
            effective = max_workers if max_workers is not None else default_max_workers

    warning: str | None = None
    if effective > 2 and local_targets:
        warning = format_local_concurrency_warning(
            local_targets,
            max_workers=effective,
            context_label=context_label,
        )
    return effective, norm_preset, warning


def validate_explicit_stage_models(
    stages: Sequence[str],
    *,
    default_harness: str,
    stage_harnesses: Mapping[str, str] | None,
    model: str | None,
    harness_models: Mapping[str, str | None] | None,
    stage_models: Mapping[str, str | None] | None,
    allow_default_model: bool,
    instances: Mapping[str, ReviewHarness] | None = None,
) -> dict[str, str | None]:
    """Resolve per-stage models and fail closed if any non-mock stage has no explicit model."""
    resolved: dict[str, str | None] = {}
    overrides = stage_harnesses or {}
    missing: list[tuple[str, str]] = []
    for stage in stages:
        h_name = overrides.get(stage, default_harness)
        stage_model = resolve_stage_model(
            stage,
            h_name,
            default_harness=default_harness,
            model=model,
            harness_models=harness_models,
            stage_models=stage_models,
        )
        resolved[stage] = stage_model
        if not allow_default_model and not _is_mock_stage_harness(h_name, instances):
            if stage_model is None:
                missing.append((stage, h_name))

    if missing:
        first_stage, first_harness = missing[0]
        detail = ", ".join(f"{s} (harness={h})" for s, h in missing)
        raise ValueError(
            f"Explicit model selection is required for non-mock stages [{detail}]; "
            f"pass --model MODEL (when using the default harness), "
            f"--harness-model {first_harness}=MODEL, "
            f"--stage-model {first_stage}=MODEL, or --allow-default-model to opt into CLI defaults."
        )
    return resolved


_MAX_SANDBOX_RECEIPT_STREAM_CHARS = 8192


def _bound_receipt_stream(text: Any) -> str:
    if not isinstance(text, str):
        return ""
    if len(text) <= _MAX_SANDBOX_RECEIPT_STREAM_CHARS:
        return text
    omitted = len(text) - _MAX_SANDBOX_RECEIPT_STREAM_CHARS
    return text[:_MAX_SANDBOX_RECEIPT_STREAM_CHARS] + f"\n... [truncated {omitted} chars]"


def _make_stage_command_executor(
    stage: str,
    sandbox_executor: SandboxExecutor,
    *,
    head_sha: str,
    cancel_event: Any,
    receipts_out: dict[str, dict[str, Any]],
    receipts_lock: threading.Lock,
) -> CommandExecutor:
    is_openshell = isinstance(sandbox_executor, OpenShellExecutor)
    backend_name = getattr(
        getattr(sandbox_executor, "config", None),
        "backend",
        "openshell" if is_openshell else "local",
    )

    def _exec(
        cmd: list[str],
        stdin_text: str | None,
        cwd_path: Path,
        timeout_s: int,
        env: dict[str, str],
    ) -> tuple[int, str, str]:
        exec_env: dict[str, str] | None = env
        if is_openshell:
            exec_env = {
                k: v
                for k, v in env.items()
                if k in {"LANG", "LC_ALL", "LC_CTYPE", "PI_OFFLINE"}
            } or None
        try:
            receipt = sandbox_executor.execute(
                cmd,
                cwd=cwd_path,
                stdin_text=stdin_text,
                env=exec_env,
                timeout_s=timeout_s,
                head_sha=head_sha,
                cancel_token=cancel_event,
            )
        except SandboxError as exc:
            with receipts_lock:
                receipts_out[stage] = {
                    "backend": backend_name,
                    "sandbox_name": None,
                    "exit_code": 1,
                    "stdout": "",
                    "stderr": str(exc),
                    "duration_s": 0.0,
                    "cancelled": _is_cancelled(cancel_event),
                    "custody_verified": False,
                    "teardown_status": "failed",
                    "staged_archive_sha256": None,
                    "sandbox_setup_s": getattr(exc, "sandbox_setup_s", None),
                    "sandbox_teardown_s": getattr(exc, "sandbox_teardown_s", None),
                    "error": str(exc),
                }
            raise
        with receipts_lock:
            rec = receipt.to_dict()
            rec["stdout"] = _bound_receipt_stream(rec.get("stdout", ""))
            rec["stderr"] = _bound_receipt_stream(rec.get("stderr", ""))
            receipts_out[stage] = rec
        return receipt.exit_code, receipt.stdout, receipt.stderr

    return _exec


def _should_pass_sandbox_executor(
    harness: ReviewHarness,
    *,
    explicit_executor_given: bool,
    sandbox_backend: str,
) -> bool:
    if isinstance(harness, HostHarness) or getattr(harness, "name", None) == "host":
        return False
    if not isinstance(harness, MockHarness):
        return True
    return (
        harness._responder is None
        and harness._executor is None
        and (explicit_executor_given or sandbox_backend == "openshell")
    )


def _maybe_stage_executor(
    stage: str,
    harness: ReviewHarness,
    sandbox_executor: SandboxExecutor,
    *,
    explicit_executor_given: bool,
    sandbox_backend: str,
    head_sha: str,
    cancel_event: Any,
    receipts_out: dict[str, dict[str, Any]],
    receipts_lock: threading.Lock,
) -> CommandExecutor | None:
    if not _should_pass_sandbox_executor(
        harness,
        explicit_executor_given=explicit_executor_given,
        sandbox_backend=sandbox_backend,
    ):
        return None
    return _make_stage_command_executor(
        stage,
        sandbox_executor,
        head_sha=head_sha,
        cancel_event=cancel_event,
        receipts_out=receipts_out,
        receipts_lock=receipts_lock,
    )


def _stage_failure_reason(
    label: str,
    artifact: StageArtifact,
    err: str | None,
) -> str:
    if err is not None:
        return err
    if artifact.exit_code == 0:
        return f"{label} returned empty output."
    return f"{label} failed with exit code {artifact.exit_code}."


def _save_stage(
    case_path: Path,
    round_number: int,
    stage: str,
    artifact: StageArtifact,
    body: str,
    stage_artifacts: dict[str, StageArtifact],
) -> None:
    rel, _ = save_round_artifact(case_path, round_number, stage, body)
    artifact.report_relpath = rel
    stage_artifacts[stage] = artifact


def _summary_from_verification_report(report: VerificationReport) -> ReviewSummary:
    counts = report.counts
    return ReviewSummary(
        recommendation=report.recommendation,
        blockers=int(counts.get("blockers", 0)),
        should_fix=int(counts.get("should_fix", 0)),
        subtract=int(counts.get("subtract", 0)),
        nits=int(counts.get("nits", 0)),
        dropped=int(counts.get("dropped", 0)),
        verified=int(counts.get("verified", len(report.verified_findings))),
        suppressed=int(counts.get("suppressed", len(report.suppressed_findings))),
        resolved=int(counts.get("resolved", len(report.resolved_findings))),
        inline_selected=int(counts.get("inline_selected", len(report.inline_findings))),
        dropped_deterministic=int(
            counts.get("dropped_deterministic", len(report.dropped_deterministic))
        ),
        dropped_judge=int(counts.get("dropped_judge", report.dropped_judge_count)),
    )


def _append_schema_instructions(user_prompt: str, schema: dict[str, Any]) -> str:
    schema_str = serialize_json_schema(schema)
    return (
        f"{user_prompt}\n\n"
        "Return ONLY a single ```json fenced code block whose JSON object conforms "
        f"to this JSON Schema:\n```json\n{schema_str}\n```"
    )


def _run_stage(
    stage: str,
    harness: ReviewHarness,
    sys_prompt: str,
    user_prompt: str,
    repo: Path,
    timeout_s: int,
    model: str | None,
    effort: str | None,
    *,
    json_schema: dict[str, Any] | str | None = None,
    cmd_executor: CommandExecutor | None = None,
    cancel_event: Any = None,
    sandbox_backend: str = "local",
    sandbox_workspace_dir: str = "/sandbox/workspace",
) -> tuple[str, StageArtifact, str, str, str | None]:
    stage_prompt_chars = len(user_prompt) + len(sys_prompt)
    prompt_sha256 = compute_stage_prompt_sha256(
        system_prompt=sys_prompt,
        user_prompt=user_prompt,
        json_schema=json_schema,
    )
    if _is_cancelled(cancel_event):
        err_text = f"Stage {stage} cancelled before start."
        artifact = StageArtifact(
            stage=stage,
            harness=harness.name,
            model=model,
            exit_code=130,
            duration_s=0.0,
            report_relpath="",
            stderr=err_text,
            resolved_model=model,
            effort=effort,
            telemetry=StageTelemetry(prompt_chars=stage_prompt_chars, output_chars=0),
            prompt_sha256=prompt_sha256,
        )
        return stage, artifact, "", f"> Stage cancelled before start.\n", err_text

    try:
        run_kwargs: dict[str, Any] = {}
        if sandbox_backend == "openshell" and isinstance(harness, CodexHarness):
            run_kwargs["container_cwd"] = sandbox_workspace_dir
            run_kwargs["skip_git_repo_check"] = True
        if isinstance(harness, HostHarness):
            run_kwargs["stage"] = stage
        res = harness.run(
            prompt=user_prompt,
            system_prompt=sys_prompt,
            cwd=repo,
            timeout_s=timeout_s,
            model=model,
            effort=effort,
            json_schema=json_schema,
            executor=cmd_executor,
            **run_kwargs,
        )
    except (SandboxError, HostProtocolError):
        raise
    except (HarnessError, OSError, RuntimeError, ValueError) as exc:
        err_text = str(exc) or type(exc).__name__
        body = f"> Stage {stage} raised {type(exc).__name__}: {err_text}\n"
        artifact = StageArtifact(
            stage=stage,
            harness=harness.name,
            model=model,
            exit_code=1,
            duration_s=0.0,
            report_relpath="",
            stderr=err_text,
            resolved_model=model,
            effort=effort,
            telemetry=StageTelemetry(prompt_chars=stage_prompt_chars, output_chars=0),
            prompt_sha256=prompt_sha256,
        )
        return stage, artifact, "", body, err_text

    raw_stdout = res.stdout or ""
    error_msg: str | None = None
    if res.exit_code != 0:
        detail = res.stderr.strip() or f"exit code {res.exit_code}"
        error_msg = f"Stage {stage} exited with code {res.exit_code}: {detail}"
        if res.stderr:
            body = (
                f"> Stage exited with code {res.exit_code}.\n\n"
                f"```\n{res.stderr}\n```\n\n{raw_stdout}"
            )
        else:
            body = f"> Stage exited with code {res.exit_code}.\n\n{raw_stdout}"
    elif not raw_stdout.strip():
        body = "> Stage returned empty output.\n"
    else:
        body = raw_stdout

    telemetry = res.telemetry
    if telemetry is None:
        telemetry = StageTelemetry(
            prompt_chars=stage_prompt_chars,
            output_chars=len(raw_stdout.strip()),
        )
    elif not raw_stdout.strip():
        telemetry = replace(telemetry, output_chars=0)
    artifact = StageArtifact(
        stage=stage,
        harness=res.harness,
        model=res.model,
        exit_code=res.exit_code,
        duration_s=res.duration_s,
        report_relpath="",
        stderr=res.stderr,
        resolved_model=res.resolved_model,
        effort=effort,
        telemetry=telemetry,
        prompt_sha256=prompt_sha256,
    )
    return stage, artifact, raw_stdout, body, error_msg


@dataclass(slots=True)
class StageSpec:
    """Resolved execution specification for a single pipeline stage."""

    stage: str
    harness: ReviewHarness
    system_prompt: str
    user_prompt: str
    model: str | None
    effort: str | None
    json_schema: dict[str, Any] | str | None = None
    cmd_executor: CommandExecutor | None = None
    fallback_harness: ReviewHarness | None = None
    fallback_model: str | None = None
    fallback_effort: str | None = None
    fallback_cmd_executor: CommandExecutor | None = None


@dataclass(slots=True)
class StageGroupResult:
    """Aggregated result from executing a barriered stage group."""

    outputs: dict[str, str] = field(default_factory=dict)
    raw_outputs: dict[str, str] = field(default_factory=dict)
    bodies: dict[str, str] = field(default_factory=dict)
    artifacts: dict[str, StageArtifact] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    failed_stages: list[str] = field(default_factory=list)
    cancelled: bool = False


_ADJUDICATOR_STAGES: frozenset[str] = frozenset({"verifier_judge", "thread_reply"})


def run_stage_group(
    stages: Sequence[StageSpec],
    *,
    repo_path: Path,
    case_path: Path,
    round_number: int,
    timeout_s: int,
    max_workers: int,
    cancel_event: Any,
    on_cancel: Callable[[], None] | None,
    sandbox_backend: str,
    sandbox_workspace_dir: str,
    stage_artifacts: dict[str, StageArtifact],
    notes: list[str],
    save_outputs: bool = True,
    stage_label_prefix: str = "Stage",
    fallback_state: dict[str, Any] | None = None,
    cost_state: dict[str, Any] | None = None,
) -> StageGroupResult:
    """Execute one or more stages behind a barrier with cooperative cancellation."""
    result = StageGroupResult()
    if not stages:
        return result

    def _notify_cancel() -> None:
        if on_cancel is not None:
            on_cancel()

    if _is_cancelled(cancel_event):
        _notify_cancel()
        result.cancelled = True
        return result

    def _format_harness_label(harness_name: str, model_name: str | None) -> str:
        return f"{harness_name} ({model_name})" if model_name else harness_name

    def _run_fallback(
        spec: StageSpec,
    ) -> tuple[str, StageArtifact, str, str, str | None]:
        assert spec.fallback_harness is not None
        if (
            sandbox_backend == "openshell"
            and spec.fallback_harness.name != "mock"
            and spec.fallback_cmd_executor is None
        ):
            raise SandboxError(
                f"OpenShell executor required for non-mock fallback harness "
                f"{spec.fallback_harness.name!r} on stage {spec.stage!r}."
            )
        fb_user_prompt = spec.user_prompt
        fb_schema = spec.json_schema
        # CodexHarness writes --output-schema to a host /tmp file unreachable inside OpenShell.
        if (
            isinstance(fb_schema, dict)
            and spec.fallback_harness.name == "codex"
            and sandbox_backend == "openshell"
        ):
            fb_schema = None
            fb_user_prompt = _append_schema_instructions(fb_user_prompt, spec.json_schema)
        return _run_stage(
            spec.stage,
            spec.fallback_harness,
            spec.system_prompt,
            fb_user_prompt,
            repo_path,
            timeout_s,
            spec.fallback_model,
            spec.fallback_effort,
            json_schema=fb_schema,
            cmd_executor=spec.fallback_cmd_executor,
            cancel_event=cancel_event,
            sandbox_backend=sandbox_backend,
            sandbox_workspace_dir=sandbox_workspace_dir,
        )

    def _mark_fallback_stage(
        stage_name: str,
        *,
        primary_harness: str | None = None,
        fallback_harness_name: str | None = None,
        fallback_model_name: str | None = None,
        reason: str | None = None,
    ) -> None:
        if fallback_state is None:
            return
        with fallback_state["lock"]:
            fallback_state["activated"] = True
            if primary_harness:
                fallback_state.setdefault("activated_harnesses", set()).add(primary_harness)
            if fallback_harness_name:
                fallback_state.setdefault("by_stage", {})[stage_name] = {
                    "harness": fallback_harness_name,
                    "model": fallback_model_name,
                }
            if reason and not fallback_state["reason"]:
                fallback_state["reason"] = reason
            if stage_name not in fallback_state["stages"]:
                fallback_state["stages"].append(stage_name)

    def _record_cost(
        art: StageArtifact, *, discarded_primary: bool = False
    ) -> tuple[float, str] | None:
        if cost_state is None:
            return None
        tel = art.telemetry
        c_usd = tel.cost_usd if tel is not None else None
        c_src = tel.cost_source if tel is not None else None
        if c_usd is None:
            c_usd, c_src = estimate_stage_cost(
                tel,
                model=art.resolved_model or art.model,
                harness=art.harness,
            )
            if tel is not None and c_usd is not None:
                tel.cost_usd = c_usd
                tel.cost_source = c_src
        if c_usd is None or not math.isfinite(c_usd) or c_usd < 0.0:
            return None
        rounded = round(float(c_usd), 6)
        src_label = c_src or "estimated"
        with cost_state["lock"]:
            cost_state["spent_usd"] = round(float(cost_state["spent_usd"]) + rounded, 6)
            if discarded_primary:
                cost_state["extra_attempts"].append((art.stage, rounded, src_label))
        return rounded, src_label

    def _cost_cap_status() -> tuple[bool, float, float | None]:
        if cost_state is None:
            return False, 0.0, None
        max_cap = cost_state.get("max_cost_usd")
        if max_cap is None:
            return False, 0.0, None
        with cost_state["lock"]:
            spent = round(float(cost_state["spent_usd"]), 6)
        return round(spent, 6) > round(float(max_cap), 6), spent, float(max_cap)

    def _execute_spec(
        spec: StageSpec,
    ) -> tuple[str, StageArtifact, str, str, str | None, str | None]:
        cap_hit, spent_usd, max_cap = _cost_cap_status()
        if cap_hit and max_cap is not None:
            assert cost_state is not None
            with cost_state["lock"]:
                cost_state["cap_exceeded"] = True
                if spec.stage not in cost_state["skipped_stages"]:
                    cost_state["skipped_stages"].append(spec.stage)
            reason = (
                f"Cost cap exceeded before {stage_label_prefix} {spec.stage!r}: "
                f"{format_cost_usd(spent_usd)} > {format_cost_usd(max_cap)} limit."
            )
            skipped_art = StageArtifact(
                stage=spec.stage,
                harness=spec.harness.name,
                model=spec.model,
                exit_code=1,
                duration_s=0.0,
                report_relpath=f"stages/{spec.stage}.md",
                stderr=reason,
                effort=spec.effort,
            )
            return spec.stage, skipped_art, "", f"> {reason}\n", reason, reason

        already_activated = False
        if spec.fallback_harness is not None and fallback_state is not None:
            with fallback_state["lock"]:
                activated_harnesses = fallback_state.get("activated_harnesses")
                if isinstance(activated_harnesses, set):
                    already_activated = spec.harness.name in activated_harnesses
                else:
                    already_activated = bool(fallback_state["activated"])

        if already_activated and spec.fallback_harness is not None:
            st_name, art, raw, body, err = _run_fallback(spec)
            _record_cost(art)
            fb_note: str | None = None
            if not _is_cancelled(cancel_event):
                _mark_fallback_stage(
                    spec.stage,
                    primary_harness=spec.harness.name,
                    fallback_harness_name=spec.fallback_harness.name,
                    fallback_model_name=spec.fallback_model,
                )
                fb_label = _format_harness_label(
                    spec.fallback_harness.name, spec.fallback_model
                )
                fb_note = (
                    f"{stage_label_prefix} {spec.stage!r} routed directly to fallback "
                    f"{fb_label} (fallback active for {spec.harness.name} in round)."
                )
            return st_name, art, raw, body, err, fb_note

        st_name, art, raw, body, err = _run_stage(
            spec.stage,
            spec.harness,
            spec.system_prompt,
            spec.user_prompt,
            repo_path,
            timeout_s,
            spec.model,
            spec.effort,
            json_schema=spec.json_schema,
            cmd_executor=spec.cmd_executor,
            cancel_event=cancel_event,
            sandbox_backend=sandbox_backend,
            sandbox_workspace_dir=sandbox_workspace_dir,
        )
        if (
            spec.fallback_harness is not None
            and not _is_cancelled(cancel_event)
            and (err is not None or art.exit_code != 0 or not raw.strip())
        ):
            primary_recorded = _record_cost(art, discarded_primary=False)
            cap_hit_after, spent_after, max_cap_after = _cost_cap_status()
            if cap_hit_after and max_cap_after is not None:
                assert cost_state is not None
                with cost_state["lock"]:
                    cost_state["cap_exceeded"] = True
                cap_note = (
                    f"Cost cap exceeded before fallback for {stage_label_prefix} {spec.stage!r}: "
                    f"{format_cost_usd(spent_after)} > {format_cost_usd(max_cap_after)} limit."
                )
                return st_name, art, raw, body, cap_note, cap_note
            if primary_recorded is not None and cost_state is not None:
                with cost_state["lock"]:
                    cost_state["extra_attempts"].append(
                        (art.stage, primary_recorded[0], primary_recorded[1])
                    )
            primary_reason = _stage_failure_reason(
                f"{stage_label_prefix} {spec.stage!r}", art, err
            )
            _mark_fallback_stage(
                spec.stage,
                primary_harness=spec.harness.name,
                fallback_harness_name=spec.fallback_harness.name,
                fallback_model_name=spec.fallback_model,
                reason=primary_reason,
            )
            fb_name, fb_art, fb_raw, fb_body, fb_err = _run_fallback(spec)
            _record_cost(fb_art)
            src_label = _format_harness_label(spec.harness.name, spec.model)
            fb_label = _format_harness_label(
                spec.fallback_harness.name, spec.fallback_model
            )
            fb_note = (
                f"{stage_label_prefix} {spec.stage!r} fell back from {src_label} "
                f"to {fb_label} after failure: {primary_reason}"
            )
            return fb_name, fb_art, fb_raw, fb_body, fb_err, fb_note
        _record_cost(art)
        return st_name, art, raw, body, err, None

    def _record_outcome(
        stage_name: str,
        art: StageArtifact,
        raw: str,
        body: str,
        err: str | None,
        fb_note: str | None = None,
    ) -> None:
        if fb_note:
            notes.append(fb_note)
        result.artifacts[stage_name] = art
        result.raw_outputs[stage_name] = raw
        result.bodies[stage_name] = body
        if save_outputs:
            _save_stage(
                case_path,
                round_number,
                stage_name,
                art,
                body,
                stage_artifacts,
            )
        if err is not None or art.exit_code != 0 or not raw.strip():
            reason = _stage_failure_reason(f"{stage_label_prefix} {stage_name!r}", art, err)
            result.failed_stages.append(stage_name)
            result.errors[stage_name] = reason
            if save_outputs:
                notes.append(reason)
        else:
            result.outputs[stage_name] = body

    if len(stages) == 1:
        spec = stages[0]
        _, art, raw, body, err, fb_note = _execute_spec(spec)
        if _is_cancelled(cancel_event):
            _notify_cancel()
            result.cancelled = True
        _record_outcome(spec.stage, art, raw, body, err, fb_note)
        return result

    workers = max(1, min(max_workers, len(stages)))
    pool = ThreadPoolExecutor(max_workers=workers)
    pending: dict[
        Future[tuple[str, StageArtifact, str, str, str | None, str | None]], str
    ] = {}
    try:
        for spec in stages:
            if _is_cancelled(cancel_event):
                _notify_cancel()
                result.cancelled = True
                break
            fut = pool.submit(_execute_spec, spec)
            pending[fut] = spec.stage

        while pending:
            if _is_cancelled(cancel_event):
                _notify_cancel()
                result.cancelled = True
                for rem_fut in list(pending):
                    rem_fut.cancel()
            done, _ = wait(
                list(pending.keys()),
                timeout=0.05,
                return_when=FIRST_COMPLETED,
            )
            if not done:
                continue
            for fut in done:
                queued_stage = pending.pop(fut)
                if fut.cancelled():
                    result.failed_stages.append(queued_stage)
                    msg = f"{stage_label_prefix} {queued_stage!r} cancelled."
                    result.errors[queued_stage] = msg
                    if save_outputs:
                        notes.append(msg)
                    continue
                st_name, st_art, st_raw, st_body, st_err, st_fb_note = fut.result()
                _record_outcome(st_name, st_art, st_raw, st_body, st_err, st_fb_note)
    except BaseException:
        _notify_cancel()
        for rem_fut in list(pending):
            rem_fut.cancel()
        raise
    finally:
        pool.shutdown(wait=True, cancel_futures=True)

    if _is_cancelled(cancel_event):
        _notify_cancel()
        result.cancelled = True
    return result


_CHARTER_GATE_FENCE_OPEN_RE = re.compile(
    r"^\s*(?:```|~~~)\s*([A-Za-z0-9_-]*)\s*$",
    re.MULTILINE,
)
_CHARTER_GATE_FENCE_CLOSE_RE = re.compile(r"^\s*(?:```|~~~)\s*$")
_MAX_CHARTER_GATE_OUTPUT_CHARS = 512_000
_UNTRUSTED_DELIMITER_RE = re.compile(r"<\s*/?\s*untrusted_[a-z0-9_]*\b", re.IGNORECASE)
_ESCAPED_UNTRUSTED_DELIMITER_RE = re.compile(
    r"&lt;\s*/?\s*untrusted_[a-z0-9_]*\b", re.IGNORECASE
)
_UNSAFE_AUDIT_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_OUTER_UNTRUSTED_ACTIVITY_RE = re.compile(
    r"^\s*<untrusted_repo_activity\b[^>]*>\r?\n?(.*?)\r?\n?</untrusted_repo_activity>\s*$",
    re.DOTALL | re.IGNORECASE,
)
_OUTER_UNTRUSTED_POLICY_RE = re.compile(
    r"^\s*<untrusted_repo_policy\b[^>]*>\r?\n?(.*?)\r?\n?</untrusted_repo_policy>\s*$",
    re.DOTALL | re.IGNORECASE,
)


def _count_raw_untrusted_markers(text: str) -> int:
    if not text:
        return 0
    return len(_UNTRUSTED_DELIMITER_RE.findall(text)) + len(
        _UNSAFE_AUDIT_CTRL_RE.findall(text)
    )


def _is_base_sha_policy_isolated(repo_policy: RepoPolicy, base_sha: str) -> bool:
    """Verify repository policy metadata and outer delimiter anchor strictly to ``base_sha``."""
    if not repo_policy.base_sha or repo_policy.base_sha != base_sha:
        return False
    wrapped = repo_policy.wrapped_policy_block
    if not wrapped:
        return True
    if _OUTER_UNTRUSTED_POLICY_RE.match(wrapped) is None:
        return False
    header_line = wrapped.splitlines()[0]
    return 'source="base_sha"' in header_line and (
        'sha="' not in header_line or f'sha="{base_sha}"' in header_line
    )


def _count_neutralized_untrusted_markers(
    repo_policy: RepoPolicy,
    *,
    pr_body: str | None,
    include_evidence_provenance: bool,
    raw_repo_activity: str | None,
    effective_repo_activity: str | None,
) -> int:
    """Count untrusted delimiter lookalikes and control chars neutralized across active Stage 0 inputs."""
    count = 0
    for excerpt in repo_policy.policy_excerpts.values():
        count += _count_raw_untrusted_markers(excerpt)
    for excerpt in repo_policy.contract_excerpts.values():
        count += _count_raw_untrusted_markers(excerpt)
    charter_path = repo_policy.policy_docs.charter_doc
    if repo_policy.charter_excerpt and not (
        charter_path
        and (
            charter_path in repo_policy.policy_excerpts
            or charter_path in repo_policy.contract_excerpts
        )
    ):
        count += _count_raw_untrusted_markers(repo_policy.charter_excerpt)
    if (
        not repo_policy.policy_excerpts
        and not repo_policy.contract_excerpts
        and repo_policy.wrapped_policy_block
    ):
        match = _OUTER_UNTRUSTED_POLICY_RE.match(repo_policy.wrapped_policy_block)
        inner_pol = match.group(1) if match else repo_policy.wrapped_policy_block
        count += _count_raw_untrusted_markers(inner_pol)
    if include_evidence_provenance and pr_body:
        count += _count_raw_untrusted_markers(pr_body)
    if raw_repo_activity is not None:
        match = _OUTER_UNTRUSTED_ACTIVITY_RE.match(raw_repo_activity)
        inner_act = match.group(1) if match else raw_repo_activity
        count += _count_raw_untrusted_markers(inner_act)
    elif effective_repo_activity:
        match = _OUTER_UNTRUSTED_ACTIVITY_RE.match(effective_repo_activity)
        inner_eff = match.group(1) if match else effective_repo_activity
        count += len(_ESCAPED_UNTRUSTED_DELIMITER_RE.findall(inner_eff))
    return count


def _extract_stage_json_object(
    raw_output: str,
    *,
    label: str,
    hint_key: str,
) -> dict[str, Any]:
    """Extract a JSON object from raw or Markdown-fenced structured stage output."""
    if not isinstance(raw_output, str) or not raw_output.strip():
        raise ValueError(f"{label} output is empty")
    if len(raw_output) > _MAX_CHARTER_GATE_OUTPUT_CHARS:
        raise ValueError(
            f"{label} output exceeds maximum size ({len(raw_output)} > {_MAX_CHARTER_GATE_OUTPUT_CHARS})"
        )

    stripped = raw_output.strip()
    try:
        direct = json.loads(stripped)
    except json.JSONDecodeError:
        pass
    else:
        if isinstance(direct, dict):
            return direct
        raise ValueError(
            f"{label} JSON root must be an object, got {type(direct).__name__}"
        )

    decoder = json.JSONDecoder()
    candidates: list[tuple[tuple[int, int], int, dict[str, Any]]] = []
    order = 0
    decode_failures = 0

    for match in _CHARTER_GATE_FENCE_OPEN_RE.finditer(raw_output):
        if len(candidates) >= 16 or decode_failures >= 32:
            break
        lang = match.group(1).strip().lower()
        priority = 0 if lang == "json" else (1 if lang == "" else 2)
        body_start = match.end()
        brace_idx = raw_output.find("{", body_start)
        if brace_idx == -1 or raw_output[body_start:brace_idx].strip():
            continue
        try:
            parsed, end_idx = decoder.raw_decode(raw_output, brace_idx)
        except json.JSONDecodeError:
            decode_failures += 1
            continue
        rest_line = raw_output[end_idx:].lstrip(" \t")
        if rest_line.startswith("\r\n"):
            rest_line = rest_line[2:]
        elif rest_line.startswith("\n"):
            rest_line = rest_line[1:]
        first_close_line = rest_line.splitlines()[0] if rest_line else ""
        has_close = bool(_CHARTER_GATE_FENCE_CLOSE_RE.match(first_close_line))
        if isinstance(parsed, dict) and has_close:
            has_hint = 0 if hint_key in parsed else 1
            candidates.append(((has_hint, priority), order, parsed))
            order += 1

    if candidates:
        best_fenced = min(candidates, key=lambda item: (item[0], item[1]))
        if best_fenced[0][0] == 0:
            return best_fenced[2]

    idx = 0
    length = len(raw_output)
    while idx < length and len(candidates) < 16 and decode_failures < 32:
        brace_idx = raw_output.find("{", idx)
        if brace_idx == -1:
            break
        try:
            parsed, end_idx = decoder.raw_decode(raw_output, brace_idx)
        except json.JSONDecodeError as exc:
            decode_failures += 1
            if exc.pos >= length - 1:
                break
            idx = brace_idx + 1
            continue
        if isinstance(parsed, dict):
            has_hint = 0 if hint_key in parsed else 1
            candidates.append(((has_hint, 3), order, parsed))
            order += 1
        idx = max(end_idx, brace_idx + 1)

    if candidates:
        best = min(candidates, key=lambda item: (item[0], item[1]))
        if best[0][0] == 0 or len(candidates) == 1:
            return best[2]

    raise ValueError(f"Could not parse {label} JSON payload")


def _extract_charter_gate_json(raw_output: str) -> dict[str, Any]:
    """Extract a JSON object from raw or Markdown-fenced Stage 0.5 output."""
    return _extract_stage_json_object(raw_output, label="Charter Gate", hint_key="action")


def _parse_charter_gate_output(raw_output: str) -> dict[str, Any]:
    """Parse and validate Stage 0.5 Charter Gate JSON output."""
    payload = _extract_charter_gate_json(raw_output)
    required_keys = {
        "schema_version",
        "action",
        "scope_aligned",
        "bundled_unrelated_work",
        "subsystems_touched",
        "summary_markdown",
        "split_recommendations",
        "contract_refs",
    }
    missing = sorted(required_keys - set(payload.keys()))
    if missing:
        raise ValueError(f"Charter Gate JSON missing required keys: {', '.join(missing)}")

    schema_version = payload.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise ValueError(f"Unsupported Charter Gate schema_version: {schema_version!r}")

    action = payload.get("action")
    if action not in {"proceed", "stop"}:
        raise ValueError(f"Invalid Charter Gate action {action!r}; expected 'proceed' or 'stop'")

    scope_aligned = payload.get("scope_aligned")
    bundled_unrelated_work = payload.get("bundled_unrelated_work")
    if not isinstance(scope_aligned, bool) or not isinstance(bundled_unrelated_work, bool):
        raise ValueError("Charter Gate scope_aligned and bundled_unrelated_work must be booleans")

    summary_markdown = payload.get("summary_markdown")
    if not isinstance(summary_markdown, str):
        raise ValueError("Charter Gate summary_markdown must be a string")

    parsed_lists: dict[str, list[str]] = {}
    for list_field in ("subsystems_touched", "split_recommendations", "contract_refs"):
        raw_val = payload.get(list_field)
        if not isinstance(raw_val, list) or not all(isinstance(x, str) for x in raw_val):
            raise ValueError(f"Charter Gate {list_field} must be a list of strings")
        parsed_lists[list_field] = [x.strip() for x in raw_val if x.strip()]

    return {
        "schema_version": SCHEMA_VERSION,
        "action": action,
        "scope_aligned": scope_aligned,
        "bundled_unrelated_work": bundled_unrelated_work,
        "subsystems_touched": parsed_lists["subsystems_touched"],
        "summary_markdown": summary_markdown,
        "split_recommendations": parsed_lists["split_recommendations"],
        "contract_refs": parsed_lists["contract_refs"],
    }


def _verify_charter_contract_refs(
    repo: Path,
    base_sha: str,
    raw_refs: Sequence[str],
) -> tuple[list[str], list[str]]:
    """Verify Charter Gate ``contract_refs`` strictly as regular blobs at ``base_sha``."""
    verified: list[str] = []
    seen: set[str] = set()
    ref_notes: list[str] = []
    if not raw_refs:
        return verified, ref_notes

    if not base_sha or base_sha.startswith("-"):
        for raw_ref in raw_refs:
            ref_notes.append(
                f"Stage 0.5 charter_gate stripped contract_ref {raw_ref!r} "
                "(invalid base_sha for verification)."
            )
        return verified, ref_notes

    for raw_ref in raw_refs:
        relpath = _normalize_contract_ref_path(raw_ref)
        if relpath is None:
            ref_notes.append(
                f"Stage 0.5 charter_gate stripped invalid contract_ref {raw_ref!r}."
            )
            continue
        if relpath in seen:
            continue
        try:
            exists, is_regular, _ = _ls_tree_entry(repo, base_sha, relpath)
        except (RuntimeError, subprocess.SubprocessError, OSError) as exc:
            ref_notes.append(
                f"Stage 0.5 charter_gate failed to verify contract_ref {raw_ref!r} ({exc}); "
                "stripping unverified ref."
            )
            continue
        if not exists:
            ref_notes.append(
                f"Stage 0.5 charter_gate stripped unverified contract_ref {raw_ref!r} "
                f"(not found at base_sha {base_sha[:12]})."
            )
            continue
        if not is_regular:
            ref_notes.append(
                f"Stage 0.5 charter_gate stripped non-regular contract_ref {raw_ref!r} "
                f"(at base_sha {base_sha[:12]})."
            )
            continue
        seen.add(relpath)
        verified.append(relpath)

    return verified, ref_notes


def _format_charter_gate_markdown(
    parsed: Mapping[str, Any],
    verified_refs: Sequence[str],
    ref_notes: Sequence[str],
) -> str:
    """Format parsed Stage 0.5 Charter Gate output into a readable stage Markdown artifact."""
    lines = [
        "### Stage 0.5 Charter & Scope Gate",
        "",
        f"- **Action:** `{parsed['action']}`",
        f"- **Scope aligned:** `{parsed['scope_aligned']}`",
        f"- **Bundled unrelated work:** `{parsed['bundled_unrelated_work']}`",
    ]
    subsystems = parsed.get("subsystems_touched") or []
    if subsystems:
        lines.append(
            "- **Subsystems touched:** " + ", ".join(f"`{s}`" for s in subsystems)
        )
    lines.append("")
    summary_md = str(parsed.get("summary_markdown") or "").strip()
    if summary_md:
        lines.extend(["## Summary", summary_md, ""])
    splits = parsed.get("split_recommendations") or []
    if splits:
        lines.append("## Split Recommendations")
        for item in splits:
            lines.append(f"- {item}")
        lines.append("")
    if verified_refs:
        lines.append("## Verified Base-SHA Contract Refs")
        for ref in verified_refs:
            lines.append(f"- `{ref}`")
        lines.append("")
    if ref_notes:
        lines.append("## Reference Verification Notes")
        for note in ref_notes:
            lines.append(f"- {note}")
        lines.append("")
    return "\n".join(lines)


def _parse_verification_plan_output(raw_output: str) -> dict[str, Any]:
    """Parse and validate Stage 3.5 Post-Approve Verification Plan JSON output."""
    payload = _extract_stage_json_object(
        raw_output,
        label="Verification Plan",
        hint_key="stop_criteria",
    )
    required_keys = {
        "schema_version",
        "summary",
        "ab_configurations",
        "repo_commands",
        "observability_metrics",
        "referenced_files",
        "stop_criteria",
    }
    missing = sorted(required_keys - set(payload.keys()))
    if missing:
        raise ValueError(
            f"Verification Plan JSON missing required keys: {', '.join(missing)}"
        )
    extra = sorted(set(payload.keys()) - required_keys)
    if extra:
        raise ValueError(
            f"Verification Plan JSON contains unexpected keys: {', '.join(extra)}"
        )

    schema_version = payload.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported Verification Plan schema_version: {schema_version!r}"
        )

    summary = payload.get("summary")
    if not isinstance(summary, str):
        raise ValueError("Verification Plan summary must be a string")

    parsed_lists: dict[str, list[str]] = {}
    for list_field in (
        "ab_configurations",
        "repo_commands",
        "observability_metrics",
        "referenced_files",
        "stop_criteria",
    ):
        raw_val = payload.get(list_field)
        if not isinstance(raw_val, list) or not all(isinstance(x, str) for x in raw_val):
            raise ValueError(
                f"Verification Plan {list_field} must be a list of strings"
            )
        parsed_lists[list_field] = [x.strip() for x in raw_val if x.strip()]

    return {
        "schema_version": SCHEMA_VERSION,
        "summary": summary.strip(),
        "ab_configurations": parsed_lists["ab_configurations"],
        "repo_commands": parsed_lists["repo_commands"],
        "observability_metrics": parsed_lists["observability_metrics"],
        "referenced_files": parsed_lists["referenced_files"],
        "stop_criteria": parsed_lists["stop_criteria"],
    }


def _verify_verification_plan_files(
    repo: Path,
    head_sha: str,
    raw_files: Sequence[str],
) -> tuple[list[str], list[str]]:
    """Verify ``referenced_files`` against regular blobs at ``head_sha`` (or WORKTREE)."""
    verified: list[str] = []
    seen: set[str] = set()
    file_notes: list[str] = []
    if not raw_files:
        return verified, file_notes

    if not head_sha or (head_sha != "WORKTREE" and head_sha.startswith("-")):
        for raw_path in raw_files:
            file_notes.append(
                f"Stage 3.5 verification_plan stripped referenced_file {raw_path!r} "
                "(invalid head_sha for verification)."
            )
        return verified, file_notes

    for raw_path in raw_files:
        relpath = _normalize_contract_ref_path(raw_path)
        if relpath is None:
            file_notes.append(
                f"Stage 3.5 verification_plan stripped invalid referenced_file {raw_path!r}."
            )
            continue
        if relpath in seen:
            continue
        if head_sha == "WORKTREE":
            info = _inspect_worktree_file(repo, relpath)
            if not info.exists:
                file_notes.append(
                    f"Stage 3.5 verification_plan stripped unverified referenced_file {raw_path!r} "
                    "(not found in WORKTREE)."
                )
                continue
            if not info.is_regular:
                file_notes.append(
                    f"Stage 3.5 verification_plan stripped non-regular referenced_file {raw_path!r} "
                    "(in WORKTREE)."
                )
                continue
        else:
            try:
                exists, is_regular, _ = _ls_tree_entry(repo, head_sha, relpath)
            except (RuntimeError, subprocess.SubprocessError, OSError) as exc:
                file_notes.append(
                    f"Stage 3.5 verification_plan failed to verify referenced_file {raw_path!r} ({exc}); "
                    "stripping unverified path."
                )
                continue
            if not exists:
                file_notes.append(
                    f"Stage 3.5 verification_plan stripped unverified referenced_file {raw_path!r} "
                    f"(not found at head_sha {head_sha[:12]})."
                )
                continue
            if not is_regular:
                file_notes.append(
                    f"Stage 3.5 verification_plan stripped non-regular referenced_file {raw_path!r} "
                    f"(at head_sha {head_sha[:12]})."
                )
                continue
        seen.add(relpath)
        verified.append(relpath)

    return verified, file_notes


def _format_verification_plan_markdown(
    parsed: Mapping[str, Any],
    verified_files: Sequence[str],
    file_notes: Sequence[str],
) -> str:
    """Format parsed Stage 3.5 Post-Approve Verification Plan into Markdown."""
    lines = ["### Stage 3.5 Post-Approve Verification Plan", ""]
    summary_txt = str(parsed.get("summary") or "").strip()
    if summary_txt:
        lines.extend(["## Summary", summary_txt, ""])
    sections = (
        ("ab_configurations", "## A/B Configurations"),
        ("repo_commands", "## Repository Commands"),
        ("observability_metrics", "## Observability Metrics"),
        ("stop_criteria", "## Stop / Do-Not-Run Criteria"),
    )
    for key, heading in sections:
        items = parsed.get(key) or []
        if items:
            lines.append(heading)
            for item in items:
                lines.append(f"- {item}")
            lines.append("")
    if verified_files:
        lines.append("## Verified Referenced Files")
        for path in verified_files:
            lines.append(f"- `{path}`")
        lines.append("")
    if file_notes:
        lines.append("## Verification Plan Notes")
        for note in file_notes:
            lines.append(f"- {note}")
        lines.append("")
    return "\n".join(lines)


def _partition_prior_findings_by_provenance(
    prior_findings: Sequence[Finding | Mapping[str, Any]] | None,
) -> tuple[list[Finding | Mapping[str, Any]] | None, list[Finding | Mapping[str, Any]] | None]:
    """Separate blind code findings from isolated ``evidence_provenance`` findings."""
    if not prior_findings:
        return None, None
    code_items: list[Finding | Mapping[str, Any]] = []
    prov_items: list[Finding | Mapping[str, Any]] = []
    for item in prior_findings:
        raw_stages = (
            item.get("source_stages", ())
            if isinstance(item, Mapping)
            else getattr(item, "source_stages", ())
        )
        stages = [str(s) for s in (raw_stages or ())]
        if stages == [PROVENANCE_STAGE_NAME]:
            prov_items.append(item)
        else:
            code_items.append(item)
    return (code_items or None), (prov_items or None)


def _format_evidence_provenance_markdown(provenance: VerifiedProvenance) -> str:
    """Format grounded Stage 2 Evidence & Claim Provenance output as Markdown."""
    lines = [
        "### Stage 2 Evidence & Claim Provenance",
        "",
    ]
    summary_md = provenance.summary_markdown.strip()
    if summary_md:
        lines.extend(["## Summary", summary_md, ""])
    lines.append("## Verified Provenance Findings")
    if not provenance.active_findings:
        lines.append("None.")
    else:
        for item in provenance.active_findings:
            span = (
                f"{item.line_start}"
                if item.line_start == item.line_end
                else f"{item.line_start}-{item.line_end}"
            )
            contract_note = f" (contract: `{item.contract_ref}`)" if item.contract_ref else ""
            lines.append(
                f"- **[{item.severity} / {item.category}] `{item.path}:{span}` ({item.side})** "
                f"{item.title}{contract_note} — {item.why_it_matters}"
            )
    lines.append("")
    if provenance.suppressed_findings:
        lines.append("## Suppressed Provenance Findings")
        for item in provenance.suppressed_findings:
            rule = item.suppression_rule or "policy_suppression"
            lines.append(f"- `{item.path}:{item.line_start}` {item.title} ({rule})")
        lines.append("")
    if provenance.dropped_deterministic:
        lines.append("## Dropped on Verification")
        for drop in provenance.dropped_deterministic:
            loc = (
                f"{drop.path}:{drop.line_start}"
                if drop.path and drop.line_start
                else (drop.path or "(unlocated)")
            )
            lines.append(f"- `{loc}` {drop.title or '(untitled)'} — {drop.reason}")
        lines.append("")
    if provenance.notes:
        lines.append("## Provenance Verification Notes")
        for note in provenance.notes:
            lines.append(f"- {note}")
        lines.append("")
    return "\n".join(lines)


def _format_verification_markdown(report: VerificationReport) -> str:
    """Format a deterministic Stage 4 VerificationReport as Markdown."""
    counts = report.counts
    lines: list[str] = [
        f"### Recommendation: {report.recommendation}",
        "",
    ]
    if report.summary_markdown.strip():
        lines.append(report.summary_markdown.strip())
        lines.append("")

    severity_sections = (
        ("blocker", "Blockers"),
        ("should_fix", "Should Fix"),
        ("subtract", "Subtract / Simplify"),
        ("nit", "Nits"),
    )
    for sev_key, heading in severity_sections:
        lines.append(f"## {heading}")
        items = [f for f in report.verified_findings if f.severity == sev_key]
        if not items:
            lines.append("None.")
        else:
            for item in items:
                span = (
                    f"{item.line_start}"
                    if item.line_start == item.line_end
                    else f"{item.line_start}-{item.line_end}"
                )
                inline_tag = " inline" if item.inline_selected else ""
                lines.append(
                    f"- **[{item.status}{inline_tag}] `{item.path}:{span}` ({item.side})** "
                    f"{item.title} — {item.why_it_matters}"
                )
        lines.append("")

    if report.suppressed_findings:
        lines.append("## Suppressed")
        for item in report.suppressed_findings:
            rule = item.suppression_rule or "policy_suppression"
            lines.append(f"- `{item.path}:{item.line_start}` {item.title} ({rule})")
        lines.append("")

    if report.resolved_findings:
        lines.append("## Resolved Since Prior Round")
        for item in report.resolved_findings:
            lines.append(f"- `{item.path}:{item.line_start}` {item.title}")
        lines.append("")

    lines.append("## Dropped on verification")
    all_dropped = [*report.dropped_judge, *report.dropped_deterministic]
    if not all_dropped:
        lines.append("None.")
    else:
        for item in all_dropped:
            loc = (
                f"{item.path}:{item.line_start}"
                if item.path and item.line_start
                else (item.path or "(unlocated)")
            )
            lines.append(f"- `{loc}` {item.title or '(untitled)'} — {item.reason}")
    lines.append("")

    if report.notes:
        lines.append("## Verification Notes")
        for note in report.notes:
            lines.append(f"- {note}")
        lines.append("")

    lines.append(
        "ANVIL_REVIEW_SUMMARY: "
        f"recommendation={report.recommendation} "
        f"blockers={int(counts.get('blockers', 0))} "
        f"should_fix={int(counts.get('should_fix', 0))} "
        f"subtract={int(counts.get('subtract', 0))} "
        f"nits={int(counts.get('nits', 0))} "
        f"dropped={int(counts.get('dropped', 0))}"
    )
    return "\n".join(lines) + "\n"


def _aggregate_teardown_status(
    receipt_list: Sequence[dict[str, Any]],
    *,
    error: str | None,
    cleanup_failed: bool,
) -> str:
    statuses = {
        str(r.get("teardown_status", ""))
        for r in receipt_list
        if r.get("teardown_status")
    }
    if error or cleanup_failed or (statuses & {"failed", "teardown_failed"}):
        return "failed"
    if statuses & {"timed_out", "timeout"}:
        return "timed_out"
    if statuses & {"cancelled", "cancelled_before_create"}:
        return "cancelled"
    if not receipt_list:
        return "not_applicable"
    if statuses <= {"deleted"}:
        return "deleted"
    if statuses <= {"deleted", "stopped"}:
        return "stopped"
    if statuses <= {"completed", "deleted", "stopped"}:
        return "completed"
    return sorted(statuses)[0] if statuses else "not_applicable"


_STAGE_ORDER_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(STAGE_ORDER)}


def _reconcile_shared_sandbox_receipts(
    stage_receipts: dict[str, dict[str, Any]],
    cleanup_receipt: SandboxReceipt,
    *,
    receipts_lock: threading.Lock,
) -> None:
    """Propagate shared round teardown custody and timing onto stage receipts."""
    shared_name = cleanup_receipt.sandbox_name
    if not shared_name:
        return
    with receipts_lock:
        matching = [
            name
            for name, rec in stage_receipts.items()
            if rec.get("sandbox_name") == shared_name
        ]
        if not matching:
            return
        matching.sort(
            key=lambda name: (_STAGE_ORDER_INDEX.get(name, len(_STAGE_ORDER_INDEX)), name)
        )
        for name in matching:
            rec = stage_receipts[name]
            rec["custody_verified"] = cleanup_receipt.custody_verified
            if (
                rec.get("teardown_status")
                in {"shared_active", "pending_teardown", "not_applicable", None, ""}
                or not cleanup_receipt.custody_verified
            ):
                rec["teardown_status"] = cleanup_receipt.teardown_status
            if rec.get("sandbox_teardown_s") is None:
                rec["sandbox_teardown_s"] = 0.0
        if cleanup_receipt.sandbox_teardown_s is not None:
            stage_receipts[matching[-1]]["sandbox_teardown_s"] = (
                cleanup_receipt.sandbox_teardown_s
            )


def _build_sandbox_receipt_summary(
    backend: str,
    stage_receipts: dict[str, dict[str, Any]],
    *,
    error: str | None = None,
    cleanup_failed: bool = False,
    session_receipt: SandboxReceipt | None = None,
    execution_mode: str = "cli",
    host_attested_stages: Sequence[str] = (),
) -> tuple[dict[str, Any], bool]:
    ordered_stages = {k: stage_receipts[k] for k in sorted(stage_receipts)}
    receipt_list = list(ordered_stages.values())
    all_custody = (
        all(bool(r.get("custody_verified", False)) for r in receipt_list)
        if receipt_list
        else True
    )
    if session_receipt is not None and (
        session_receipt.sandbox_name is not None or not session_receipt.custody_verified
    ):
        all_custody = all_custody and bool(session_receipt.custody_verified)
    if cleanup_failed:
        all_custody = False
    cli_custody_ok = all_custody and error is None

    host_stages_sorted = sorted(host_attested_stages)
    if execution_mode == "host":
        teardown_status = "failed" if (error or cleanup_failed) else "host_attested"
        custody_verified = False
    elif execution_mode == "mixed":
        if receipt_list:
            teardown_status = _aggregate_teardown_status(
                receipt_list, error=error, cleanup_failed=cleanup_failed
            )
        else:
            teardown_status = "failed" if (error or cleanup_failed) else "host_attested"
        custody_verified = False
    else:
        teardown_status = _aggregate_teardown_status(
            receipt_list, error=error, cleanup_failed=cleanup_failed
        )
        if (
            not receipt_list
            and session_receipt is not None
            and not error
            and not cleanup_failed
            and session_receipt.teardown_status
        ):
            teardown_status = session_receipt.teardown_status
        custody_verified = cli_custody_ok

    sandboxes = list(
        dict.fromkeys(r["sandbox_name"] for r in receipt_list if r.get("sandbox_name"))
    )
    if session_receipt is not None and session_receipt.sandbox_name:
        if session_receipt.sandbox_name not in sandboxes:
            sandboxes.append(session_receipt.sandbox_name)

    summary: dict[str, Any] = {
        "backend": backend,
        "custody_verified": custody_verified,
        "teardown_status": teardown_status,
        "sandboxes": sandboxes,
        "stages": ordered_stages,
    }
    if host_stages_sorted:
        summary["host_attested_stages"] = host_stages_sorted
    if session_receipt is not None and session_receipt.sandbox_name is not None:
        summary["shared_sandbox"] = True
        summary["sandbox_setup_s"] = session_receipt.sandbox_setup_s
        summary["sandbox_teardown_s"] = session_receipt.sandbox_teardown_s
        if session_receipt.staged_archive_sha256:
            summary["staged_archive_sha256"] = session_receipt.staged_archive_sha256
    if error:
        summary["error"] = error
    return summary, cli_custody_ok


def _artifact_from_harness_result(
    stage: str,
    res: HarnessResult,
    *,
    effort: str | None,
    prompt_chars: int,
    prompt_sha256: str,
) -> StageArtifact:
    telemetry = res.telemetry
    if telemetry is None:
        telemetry = StageTelemetry(
            prompt_chars=prompt_chars,
            output_chars=len((res.stdout or "").strip()),
        )
    elif not (res.stdout or "").strip():
        telemetry = replace(telemetry, output_chars=0)
    return StageArtifact(
        stage=stage,
        harness=res.harness,
        model=res.model,
        exit_code=res.exit_code,
        duration_s=res.duration_s,
        report_relpath="",
        stderr=res.stderr,
        resolved_model=res.resolved_model,
        effort=effort,
        telemetry=telemetry,
        prompt_sha256=prompt_sha256,
    )


def _execute_stage_group_with_host(
    stages: Sequence[StageSpec],
    *,
    host_session: HostSession | None,
    receipts_out: dict[str, dict[str, Any]],
    receipts_lock: threading.Lock,
    repo_path: Path,
    case_path: Path,
    round_number: int,
    timeout_s: int,
    max_workers: int,
    cancel_event: Any,
    on_cancel: Callable[[], None] | None,
    sandbox_backend: str,
    sandbox_workspace_dir: str,
    stage_artifacts: dict[str, StageArtifact],
    notes: list[str],
    save_outputs: bool,
    stage_label_prefix: str,
    fallback_state: dict[str, Any] | None = None,
    cost_state: dict[str, Any] | None = None,
) -> tuple[StageGroupResult, list[HostPendingTask], list[str], bool]:
    """Execute a stage group, checking host cache/answers and pausing if host tasks are pending."""
    if host_session is None:
        group = run_stage_group(
            stages,
            repo_path=repo_path,
            case_path=case_path,
            round_number=round_number,
            timeout_s=timeout_s,
            max_workers=max_workers,
            cancel_event=cancel_event,
            on_cancel=on_cancel,
            sandbox_backend=sandbox_backend,
            sandbox_workspace_dir=sandbox_workspace_dir,
            stage_artifacts=stage_artifacts,
            notes=notes,
            save_outputs=save_outputs,
            stage_label_prefix=stage_label_prefix,
            fallback_state=fallback_state,
            cost_state=cost_state,
        )
        return group, [], [], False

    tree_ok, _, _ = host_session.check_tree_unchanged()
    if not tree_ok:
        return StageGroupResult(), [], [], True

    combined = StageGroupResult()
    pending_tasks: list[HostPendingTask] = []
    stale_stages: list[str] = []
    uncached_cli: list[tuple[StageSpec, Any]] = []

    for spec in stages:
        resolution = host_session.resolve_stage(
            stage=spec.stage,
            harness_name=spec.harness.name,
            model=spec.model,
            effort=spec.effort,
            system_prompt=spec.system_prompt,
            user_prompt=spec.user_prompt,
            json_schema=spec.json_schema,
        )
        if resolution.status in {"cached", "ready"} and resolution.result is not None:
            if resolution.sandbox_receipt is not None:
                with receipts_lock:
                    receipts_out[spec.stage] = dict(resolution.sandbox_receipt)
            art = _artifact_from_harness_result(
                spec.stage,
                resolution.result,
                effort=spec.effort,
                prompt_chars=len(spec.user_prompt) + len(spec.system_prompt),
                prompt_sha256=resolution.key.prompt_sha256,
            )
            body = resolution.result.stdout
            combined.artifacts[spec.stage] = art
            combined.raw_outputs[spec.stage] = body
            combined.bodies[spec.stage] = body
            combined.outputs[spec.stage] = body
        elif spec.harness.name == "host" and resolution.pending_task is not None:
            pending_tasks.append(resolution.pending_task)
            if resolution.status == "stale":
                stale_stages.append(spec.stage)
        else:
            uncached_cli.append((spec, resolution.key))

    if uncached_cli:
        cli_group = run_stage_group(
            [spec for spec, _ in uncached_cli],
            repo_path=repo_path,
            case_path=case_path,
            round_number=round_number,
            timeout_s=timeout_s,
            max_workers=max_workers,
            cancel_event=cancel_event,
            on_cancel=on_cancel,
            sandbox_backend=sandbox_backend,
            sandbox_workspace_dir=sandbox_workspace_dir,
            stage_artifacts=stage_artifacts,
            notes=notes,
            save_outputs=False,
            stage_label_prefix=stage_label_prefix,
            fallback_state=fallback_state,
            cost_state=cost_state,
        )
        combined.cancelled = cli_group.cancelled
        combined.artifacts.update(cli_group.artifacts)
        combined.raw_outputs.update(cli_group.raw_outputs)
        combined.bodies.update(cli_group.bodies)
        combined.outputs.update(cli_group.outputs)
        combined.errors.update(cli_group.errors)
        combined.failed_stages.extend(cli_group.failed_stages)

        for spec, key in uncached_cli:
            art = cli_group.artifacts.get(spec.stage)
            raw = cli_group.raw_outputs.get(spec.stage, "")
            err = cli_group.errors.get(spec.stage)
            if art is not None and err is None and art.exit_code == 0 and raw.strip():
                with receipts_lock:
                    stage_rec = (
                        dict(receipts_out[spec.stage])
                        if spec.stage in receipts_out
                        else None
                    )
                host_session.save_cached_result(
                    key,
                    HarnessResult(
                        harness=art.harness,
                        model=art.model,
                        command=[art.harness],
                        exit_code=art.exit_code,
                        stdout=raw,
                        stderr=art.stderr,
                        duration_s=art.duration_s,
                        resolved_model=art.resolved_model,
                        telemetry=art.telemetry,
                    ),
                    sandbox_receipt=stage_rec,
                )

    return combined, pending_tasks, stale_stages, False


def run_review_pipeline(
    *,
    repo: str | Path,
    base_ref: str,
    head_ref: str = "HEAD",
    out_dir: str | Path,
    harness_name: str = "claude",
    stage_harnesses: dict[str, str] | None = None,
    model: str | None = None,
    effort: str | None = None,
    harness_models: Mapping[str, str] | None = None,
    stage_models: Mapping[str, str] | None = None,
    stage_efforts: Mapping[str, str] | None = None,
    allow_default_model: bool = False,
    title: str = "",
    timeout_s: int = 300,
    max_workers: int = 4,
    concurrency_preset: str = "auto",
    specialists: tuple[str, ...] | None = None,
    run_explorer: bool | None = None,
    harness_instances: dict[str, ReviewHarness] | None = None,
    tier: str = "auto",
    sandbox_backend: str = "local",
    sandbox_config: SandboxConfig | None = None,
    executor: SandboxExecutor | None = None,
    diff_ctx: DiffContext | None = None,
    repo_policy: RepoPolicy | None = None,
    prior_head_sha: str | None = None,
    prior_findings: Sequence[Finding | Mapping[str, Any]] | None = None,
    prior_dropped_findings: Sequence[DroppedFinding | Mapping[str, Any]] | None = None,
    cancel_event: Any = None,
    include_language_hints: bool = True,
    pr_body: str | None = None,
    run_evidence_provenance: bool = False,
    strict_specialists: bool = False,
    host_dir: str | Path | None = None,
    trust: str = "trusted",
    repo_activity: str | None = None,
    include_repo_activity: bool = False,
    repo_index: RepoIndex | None = None,
    repo_full_name: str | None = None,
    pr_number: int | None = None,
    pr_state: str = "open",
    escalation_stage_model: str | None = None,
    generate_verification_plan: bool = False,
    fallback_harness: str | None = None,
    fallback_model: str | None = None,
    fallback_effort: str | None = None,
    adjudicator_fallback_harness: str | None = None,
    adjudicator_fallback_model: str | None = None,
    adjudicator_fallback_effort: str | None = None,
    max_cost_usd: float | None = None,
    no_tools: bool = False,
) -> dict[str, object]:
    """Run one tiered adversarial review round and render its Case File."""
    normalized_tier = tier.strip().lower()
    if normalized_tier not in REVIEW_TIERS:
        valid = ", ".join(REVIEW_TIERS)
        raise ValueError(f"Unsupported review tier {tier!r}; expected one of: {valid}")

    normalized_trust = trust.strip().lower()
    if normalized_trust not in {"trusted", "untrusted"}:
        raise ValueError(
            f"Unsupported trust level {trust!r}; expected 'trusted' or 'untrusted'"
        )

    repo_path = Path(repo).resolve()
    case_path = Path(out_dir).resolve()
    raw_harness = harness_name.strip()
    norm_harness = "host" if raw_harness.lower() == "host" else raw_harness
    overrides = {
        k: ("host" if v.strip().lower() == "host" else v)
        for k, v in (stage_harnesses or {}).items()
    }
    instances = dict(harness_instances or {})
    validated_model = validate_model_name(model)
    validated_effort = validate_effort_name(effort)
    validated_escalation_model = validate_model_name(
        escalation_stage_model,
        field_name="escalation_stage_model",
    )
    clean_harness_models = validate_stage_value_map(
        harness_models, field_name="harness_models", validator=validate_model_name
    )
    clean_stage_models = validate_stage_value_map(
        stage_models, field_name="stage_models", validator=validate_model_name
    )
    clean_stage_efforts = validate_stage_value_map(
        stage_efforts, field_name="stage_efforts", validator=validate_effort_name
    )
    norm_fallback_harness: str | None = None
    if fallback_harness is not None:
        raw_fb_harness = fallback_harness.strip()
        if not raw_fb_harness:
            raise ValueError("fallback_harness must be a non-empty string.")
        if raw_fb_harness.lower() == "host":
            raise ValueError("fallback_harness cannot be 'host'.")
        norm_fallback_harness = raw_fb_harness
    validated_fallback_model = validate_model_name(
        fallback_model, field_name="fallback_model"
    )
    validated_fallback_effort = validate_effort_name(
        fallback_effort, field_name="fallback_effort"
    )
    if norm_fallback_harness is None and (
        validated_fallback_model is not None or validated_fallback_effort is not None
    ):
        raise ValueError(
            "fallback_model and fallback_effort require fallback_harness to be set."
        )
    effective_fallback_model = (
        validated_fallback_model
        or (
            clean_harness_models.get(norm_fallback_harness)
            if norm_fallback_harness is not None
            else None
        )
    )
    norm_adj_fallback_harness: str | None = None
    if adjudicator_fallback_harness is not None:
        raw_adj_fb = adjudicator_fallback_harness.strip()
        if not raw_adj_fb:
            raise ValueError("adjudicator_fallback_harness must be a non-empty string.")
        if raw_adj_fb.lower() == "host":
            raise ValueError("adjudicator_fallback_harness cannot be 'host'.")
        norm_adj_fallback_harness = raw_adj_fb
    validated_adj_fallback_model = validate_model_name(
        adjudicator_fallback_model, field_name="adjudicator_fallback_model"
    )
    validated_adj_fallback_effort = validate_effort_name(
        adjudicator_fallback_effort, field_name="adjudicator_fallback_effort"
    )
    if norm_adj_fallback_harness is None and (
        validated_adj_fallback_model is not None or validated_adj_fallback_effort is not None
    ):
        raise ValueError(
            "adjudicator_fallback_model and adjudicator_fallback_effort require "
            "adjudicator_fallback_harness to be set."
        )
    effective_adj_fallback_model = (
        validated_adj_fallback_model
        or (
            clean_harness_models.get(norm_adj_fallback_harness)
            if norm_adj_fallback_harness is not None
            else None
        )
    )
    validated_max_cost_usd: float | None = None
    if max_cost_usd is not None:
        if (
            isinstance(max_cost_usd, bool)
            or not isinstance(max_cost_usd, (int, float))
            or not math.isfinite(float(max_cost_usd))
            or float(max_cost_usd) < 0.0
        ):
            raise ValueError("max_cost_usd must be a finite number >= 0.")
        validated_max_cost_usd = round(float(max_cost_usd), 6)
    resolved_preset = normalize_concurrency_preset(concurrency_preset)

    if executor is not None:
        active_executor = executor
        effective_sandbox_backend = getattr(
            getattr(executor, "config", None), "backend", sandbox_backend
        )
    else:
        cfg = sandbox_config or SandboxConfig(backend=sandbox_backend)
        effective_sandbox_backend = cfg.backend
        active_executor = create_executor(cfg)

    has_host_harness = (norm_harness == "host") or any(
        v == "host" for v in overrides.values()
    )
    validated_host_dir: Path | None = None
    if has_host_harness:
        if normalized_trust != "trusted":
            raise ValueError(
                "Host-delegated reviews require trusted inputs and cannot run with --trust untrusted"
            )
        if effective_sandbox_backend == "openshell":
            raise ValueError(
                "Host-delegated reviews cannot be combined with --sandbox-backend openshell"
            )
        if norm_fallback_harness is not None:
            raise ValueError(
                "Host-delegated reviews cannot be combined with fallback_harness"
            )
        if norm_adj_fallback_harness is not None:
            raise ValueError(
                "Host-delegated reviews cannot be combined with adjudicator_fallback_harness"
            )
        validated_host_dir = resolve_host_dir(
            repo=repo_path,
            out_dir=case_path,
            host_dir=host_dir,
        )

    case_exists_on_disk = (case_path / "case.json").is_file()
    case: CaseRecord = load_or_create_case(
        case_path, repo=str(repo_path), base_ref=base_ref, title=title
    )
    round_number = len(case.rounds) + 1
    effective_prior_head, prior_explorer, effective_prior_findings, prior_round_ctx = (
        _resolve_prior_round_context(
            case_path,
            case,
            prior_head_sha=prior_head_sha,
            prior_findings=prior_findings,
            prior_dropped_findings=prior_dropped_findings,
        )
    )
    prior_code_findings, prior_provenance_findings = _partition_prior_findings_by_provenance(
        effective_prior_findings
    )
    prior_code_round_findings, _ = _partition_prior_findings_by_provenance(
        prior_round_ctx.prior_findings
    )
    prior_code_resolved, _ = _partition_prior_findings_by_provenance(
        prior_round_ctx.prior_resolved
    )
    prior_code_suppressed, _ = _partition_prior_findings_by_provenance(
        prior_round_ctx.prior_suppressed
    )

    # Stage 0: Git merge-base diff context, trusted-base policy, and tier routing.
    t_diff = time.monotonic()
    if diff_ctx is None:
        diff_ctx = collect_diff_context(
            repo_path, base_ref, head_ref, prev_head=effective_prior_head
        )
    else:
        if not diff_ctx.file_diffs and diff_ctx.diff_text:
            diff_ctx.file_diffs = parse_unified_diff(diff_ctx.diff_text)
        if (
            effective_prior_head is not None
            and effective_prior_head != diff_ctx.head_sha
            and diff_ctx.delta_diff is None
        ):
            delta_stat, delta_diff, delta_mode = _collect_delta_detail(
                repo_path, effective_prior_head, diff_ctx.head_sha
            )
            diff_ctx.delta_stat = delta_stat
            diff_ctx.delta_diff = delta_diff
            diff_ctx.delta_mode = delta_mode
    diff_collect_s = round(time.monotonic() - t_diff, 3)

    if repo_policy is None:
        t_policy = time.monotonic()
        repo_policy = load_repo_policy(repo_path, diff_ctx.base_sha)
        policy_load_s: float | None = round(time.monotonic() - t_policy, 3)
    else:
        policy_load_s = None
    context_pack_s: float | None = None
    verify_s: float | None = None
    policy_warnings = list(repo_policy.warnings)

    resolved_tier, skip_reason, diff_summary, active_files = _resolve_tier_and_diff_summary(
        normalized_tier, diff_ctx, repo_policy
    )
    has_contract_config = bool(
        repo_policy.policy_docs.always_include
        or repo_policy.contract_docs
        or (repo_policy.policy_docs.charter_doc and not repo_policy.charter_excerpt)
    )
    if (
        resolved_tier != "skip"
        and not _is_cancelled(cancel_event)
        and has_contract_config
        and not repo_policy.contract_excerpts
    ):
        t_contract_docs = time.monotonic()
        try:
            repo_policy = resolve_contract_docs(repo_path, repo_policy, active_files)
            policy_warnings = list(repo_policy.warnings)
        except (subprocess.CalledProcessError, OSError, ValueError) as exc:
            policy_warnings.append(
                f"policy_contract_docs_failed: unable to resolve contract docs from "
                f"base_sha ({type(exc).__name__})"
            )
        if policy_load_s is not None:
            policy_load_s = round(policy_load_s + (time.monotonic() - t_contract_docs), 3)
    hint_paths = active_files if active_files else diff_ctx.changed_files
    language_hints = infer_language_hints(hint_paths) if include_language_hints else []
    prompt_diff_ctx = (
        replace(diff_ctx, changed_files=hint_paths)
        if hint_paths != diff_ctx.changed_files
        else diff_ctx
    )

    context_pack: ContextPack | None = None
    context_pack_md: str | None = None
    notes: list[str] = []
    if resolved_tier != "skip" and not _is_cancelled(cancel_event):
        t_ctx = time.monotonic()
        try:
            context_pack = build_context_pack(
                repo_path,
                prompt_diff_ctx,
                active_files=active_files,
                repo_policy=repo_policy,
                high_risk_files=diff_summary["high_risk_files"],
            )
            context_pack_md = context_pack.to_markdown() or None
            notes.extend(context_pack.warnings)
        except Exception as exc:
            notes.append(f"Stage 0 context pack failed; degraded to empty ({type(exc).__name__})")
        finally:
            context_pack_s = round(time.monotonic() - t_ctx, 3)

    if repo_index is not None and repo_full_name and pr_number is not None and not _is_cancelled(cancel_event):
        try:
            repo_index.upsert_pr(
                repo_full_name,
                pr_number,
                state=pr_state,
                title=case.title,
                head_sha=diff_ctx.head_sha,
                files=active_files,
                preserve_existing_state=True,
            )
        except Exception as exc:
            notes.append(
                f"Stage 0 repo index PR upsert failed; degraded ({type(exc).__name__})"
            )

    effective_repo_activity: str | None = None
    if resolved_tier != "skip" and not _is_cancelled(cancel_event):
        if repo_activity is not None:
            normalized_activity = sanitize_and_bound_repo_activity(repo_activity)
            effective_repo_activity = redact_text(normalized_activity) if normalized_activity else None
        elif include_repo_activity:
            try:
                computed_activity = build_repo_activity_summary(
                    repo_index=repo_index,
                    repo_full_name=repo_full_name,
                    active_files=active_files,
                    repo_path=repo_path,
                    base_sha=diff_ctx.base_sha,
                    exclude_pr_number=pr_number,
                )
            except Exception as exc:
                notes.append(
                    f"Stage 0 repo activity collection failed; degraded to empty ({type(exc).__name__})"
                )
                computed_activity = ""
            effective_repo_activity = redact_text(computed_activity) if computed_activity else None
    if effective_repo_activity:
        diff_summary["repo_activity"] = effective_repo_activity

    matched_labels = classify_labels(repo_policy, active_files)
    diff_summary["labels"] = matched_labels

    neutralized_markers_count = _count_neutralized_untrusted_markers(
        repo_policy,
        pr_body=pr_body,
        include_evidence_provenance=bool(run_evidence_provenance),
        raw_repo_activity=repo_activity,
        effective_repo_activity=effective_repo_activity,
    )
    diff_summary["security_audit"] = {
        "base_sha_policy_isolated": _is_base_sha_policy_isolated(
            repo_policy, diff_ctx.base_sha
        ),
        "pr_body_blind_code_isolated": True,
        "repo_activity_fenced": bool(effective_repo_activity),
        "neutralized_markers_count": neutralized_markers_count,
    }
    init_risk_level, init_risk_reasons = classify_round_risk(diff_summary)
    diff_summary["risk_level"] = init_risk_level
    diff_summary["risk_reasons"] = init_risk_reasons
    diff_summary["stage3_escalated"] = False
    diff_summary["stage3_model"] = None
    local_worktree_staged = False

    stage_artifacts: dict[str, StageArtifact] = {}
    used_harnesses: dict[str, str] = {}
    stage_receipts: dict[str, dict[str, Any]] = {}
    receipts_lock = threading.Lock()
    fallback_state: dict[str, Any] = {
        "lock": threading.Lock(),
        "activated": False,
        "activated_harnesses": set(),
        "by_stage": {},
        "reason": None,
        "stages": [],
    }
    cost_state: dict[str, Any] = {
        "lock": threading.Lock(),
        "max_cost_usd": validated_max_cost_usd,
        "spent_usd": 0.0,
        "extra_attempts": [],
        "cap_exceeded": False,
        "skipped_stages": [],
    }
    fallback_harness_inst: ReviewHarness | None = None
    adj_fallback_harness_inst: ReviewHarness | None = None
    verification_report: VerificationReport | None = None
    verification_report_dict: dict[str, Any] | None = None
    prefilter_report: PreFilterResult | None = None
    prefilter_report_dict: dict[str, Any] | None = None
    clean_pr_fast_path = False
    summary = ReviewSummary(recommendation="Comment")
    status = "completed"
    status_reason = ""
    sandbox_error: str | None = None
    cleanup_failed = False
    execution_mode = "cli"
    host_session: HostSession | None = None
    deferred_stage_bodies: dict[str, str] = {}

    if resolved_tier == "skip":
        status = "skipped"
        status_reason = skip_reason
        summary = ReviewSummary(recommendation="Comment")
        sandbox_receipt_summary, _ = _build_sandbox_receipt_summary(
            effective_sandbox_backend,
            stage_receipts,
            execution_mode="cli",
        )
    else:
        effective_run_explorer = (
            (resolved_tier == "deep") if run_explorer is None else bool(run_explorer)
        )
        run_charter_gate = (
            repo_policy.charter_gate.enabled
            and resolved_tier in repo_policy.charter_gate.tiers
        )
        active_specialists = (
            tuple(specialists)
            if specialists is not None
            else TIER_SPECIALISTS[resolved_tier]
        )
        planned_stages = (
            (["charter_gate"] if run_charter_gate else [])
            + (["explorer"] if effective_run_explorer else [])
            + list(active_specialists)
            + (["evidence_provenance"] if run_evidence_provenance else [])
            + ["verifier_judge"]
            + (["verification_plan"] if generate_verification_plan else [])
        )
        planned_stage_harnesses = {
            st: overrides.get(st, norm_harness) for st in planned_stages
        }
        round_uses_host = any(h == "host" for h in planned_stage_harnesses.values())

        validate_explicit_stage_models(
            planned_stages,
            default_harness=norm_harness,
            stage_harnesses=overrides,
            model=validated_model,
            harness_models=clean_harness_models,
            stage_models=clean_stage_models,
            allow_default_model=allow_default_model,
            instances=instances,
        )
        if norm_fallback_harness is not None:
            if (
                norm_fallback_harness != "mock"
                and not allow_default_model
                and effective_fallback_model is None
            ):
                raise ValueError(
                    f"Explicit model selection is required for fallback_harness={norm_fallback_harness!r}; "
                    f"pass fallback_model, harness_models[{norm_fallback_harness!r}], or allow_default_model=True."
                )
            fallback_harness_inst = instances.get(norm_fallback_harness) or get_harness(
                norm_fallback_harness, no_tools=no_tools
            )
        if norm_adj_fallback_harness is not None:
            if (
                norm_adj_fallback_harness != "mock"
                and not allow_default_model
                and effective_adj_fallback_model is None
            ):
                raise ValueError(
                    f"Explicit model selection is required for adjudicator_fallback_harness={norm_adj_fallback_harness!r}; "
                    f"pass adjudicator_fallback_model, harness_models[{norm_adj_fallback_harness!r}], or allow_default_model=True."
                )
            adj_fallback_harness_inst = instances.get(norm_adj_fallback_harness) or get_harness(
                norm_adj_fallback_harness, no_tools=no_tools
            )
        effective_max_workers, _, concurrency_warning = resolve_concurrency_settings(
            max_workers=max_workers,
            concurrency_preset=resolved_preset,
            stages=active_specialists,
            default_harness=norm_harness,
            stage_harnesses=overrides,
            model=validated_model,
            harness_models=clean_harness_models,
            stage_models=clean_stage_models,
            explicit_max_workers=False,
        )
        if concurrency_warning and len(active_specialists) > 2:
            notes.append(concurrency_warning)

        if round_uses_host:
            assert validated_host_dir is not None
            planned_stage_models = {
                st: resolve_stage_model(
                    st,
                    planned_stage_harnesses[st],
                    default_harness=norm_harness,
                    model=validated_model,
                    harness_models=clean_harness_models,
                    stage_models=clean_stage_models,
                )
                for st in planned_stages
            }
            planned_stage_efforts = {
                st: resolve_stage_effort(
                    st,
                    effort=validated_effort,
                    stage_efforts=clean_stage_efforts,
                )
                for st in planned_stages
            }
            host_binding = HostSessionBinding(
                repo=str(repo_path),
                out_dir=str(case_path),
                base_ref=base_ref,
                head_ref=head_ref,
                base_sha=diff_ctx.base_sha,
                head_sha=diff_ctx.head_sha,
                round_number=round_number,
                tier=resolved_tier,
                planned_stages=tuple(planned_stages),
                stage_harnesses=planned_stage_harnesses,
                stage_models=planned_stage_models,
                stage_efforts=planned_stage_efforts,
                merge_base_sha=diff_ctx.merge_base_sha,
                prior_head_sha=effective_prior_head,
                case_id=case.case_id if case_exists_on_disk else None,
            )
            host_session = HostSession(
                host_dir=validated_host_dir,
                repo=repo_path,
                out_dir=case_path,
                binding=host_binding,
            )
            host_session.initialize()
            existing_host = instances.get("host")
            if existing_host is None:
                instances["host"] = HostHarness(session=host_session)
            elif isinstance(existing_host, HostHarness) and existing_host.session is None:
                existing_host.session = host_session

        explicit_exec = executor is not None
        sandbox_workspace_dir = (
            getattr(getattr(active_executor, "config", None), "workspace_dir", None)
            or "/sandbox/workspace"
        )
        aborted = False
        failed_specialists: list[str] = []
        unexpected_exc = False
        cancel_forwarded = False
        cancel_lock = threading.Lock()
        session_cleanup_receipt: SandboxReceipt | None = None

        def _record_or_defer_stage(stage: str, art: StageArtifact, body: str) -> None:
            if host_session is None:
                _save_stage(case_path, round_number, stage, art, body, stage_artifacts)
            else:
                stage_artifacts[stage] = art
                deferred_stage_bodies[stage] = body

        def _make_awaiting_host_payload(
            *,
            stage_group: str,
            pending_tasks: Sequence[HostPendingTask],
            stale_stages: Sequence[str],
            completed_stages: Sequence[str],
        ) -> dict[str, object]:
            assert host_session is not None
            return {
                "ok": False,
                "status": "awaiting_host",
                "round_status": "awaiting_host",
                "exit_code": 3,
                "case_id": case.case_id,
                "round_number": round_number,
                "repo": str(repo_path),
                "out_dir": str(case_path),
                "host_dir": str(host_session.host_dir),
                "head_sha": diff_ctx.head_sha,
                "base_sha": diff_ctx.base_sha,
                "merge_base_sha": diff_ctx.merge_base_sha,
                "tier": resolved_tier,
                "resolved_tier": resolved_tier,
                "review_tier": normalized_tier,
                "stage_group": stage_group,
                "pending_stages": [t.stage for t in pending_tasks],
                "stale_stages": list(stale_stages),
                "pending_tasks": [t.to_dict() for t in pending_tasks],
                "completed_stages": sorted(completed_stages),
                "tree_snapshot": host_session.expected_tree_snapshot,
            }

        def _trigger_executor_cancel(*, mark_cleanup_failed: bool = True) -> None:
            nonlocal cancel_forwarded, cleanup_failed
            with cancel_lock:
                if cancel_forwarded:
                    return
                cancel_forwarded = True
            try:
                active_executor.cancel()
            except Exception as cancel_exc:  # pragma: no cover - defensive cleanup
                if mark_cleanup_failed:
                    cleanup_failed = True
                notes.append(f"Sandbox cancel failed during cleanup: {cancel_exc}")

        def _build_stage_spec(
            stage: str,
            *,
            prior_explorer_text: str | None = None,
            explorer_dossier_text: str | None = None,
            specialist_reports: Mapping[str, str] | None = None,
            schema: dict[str, Any] | None = None,
            prefilter_summary: PreFilterResult | str | None = None,
            clean_pr_fast_path: bool = False,
            model_override: str | None = None,
        ) -> StageSpec:
            h = _resolve_stage_harness(
                stage, norm_harness, overrides, instances, no_tools=no_tools
            )
            used_harnesses[stage] = h.name
            prompt_kwargs: dict[str, Any] = {
                "round_number": round_number,
                "prior_explorer": prior_explorer_text,
                "explorer_dossier": explorer_dossier_text,
                "specialist_reports": specialist_reports,
                "title": case.title,
                "repo_policy": repo_policy,
                "include_language_hints": include_language_hints,
                "context_pack": context_pack_md,
                "prior_head_sha": effective_prior_head,
                "prior_findings": prior_code_round_findings or (),
                "prior_resolved": prior_code_resolved or (),
                "prior_suppressed": prior_code_suppressed or (),
                "prior_dropped": (
                    prior_round_ctx.prior_dropped if stage == "verifier_judge" else None
                ),
                "prefilter_summary": prefilter_summary,
                "clean_pr_fast_path": clean_pr_fast_path,
                "repo_activity": (
                    effective_repo_activity
                    if stage == "explorer"
                    else None
                ),
            }
            sys_prompt, user_prompt = build_stage_prompt(
                stage,
                prompt_diff_ctx,
                pr_body=pr_body,
                **prompt_kwargs,
            )
            if stage != "evidence_provenance" and pr_body:
                no_body_sys, no_body_user = build_stage_prompt(
                    stage,
                    prompt_diff_ctx,
                    pr_body=None,
                    **prompt_kwargs,
                )
                if (sys_prompt, user_prompt) != (no_body_sys, no_body_user):
                    diff_summary["security_audit"]["pr_body_blind_code_isolated"] = False
                    leak_note = f"Security audit failed: pr_body leaked into blind stage {stage!r}."
                    if leak_note not in notes:
                        notes.append(leak_note)
            eff_schema: dict[str, Any] | None = schema
            # CodexHarness writes --output-schema to a host /tmp file unreachable inside OpenShell.
            if (
                schema is not None
                and h.name == "codex"
                and effective_sandbox_backend == "openshell"
            ):
                eff_schema = None
                user_prompt = _append_schema_instructions(user_prompt, schema)

            cmd_exec = _maybe_stage_executor(
                stage,
                h,
                active_executor,
                explicit_executor_given=explicit_exec,
                sandbox_backend=effective_sandbox_backend,
                head_sha=diff_ctx.head_sha,
                cancel_event=cancel_event,
                receipts_out=stage_receipts,
                receipts_lock=receipts_lock,
            )
            st_model = (
                model_override
                if model_override is not None
                else resolve_stage_model(
                    stage,
                    h.name,
                    default_harness=norm_harness,
                    model=validated_model,
                    harness_models=clean_harness_models,
                    stage_models=clean_stage_models,
                )
            )
            st_effort = resolve_stage_effort(
                stage,
                effort=validated_effort,
                stage_efforts=clean_stage_efforts,
            )
            if stage in _ADJUDICATOR_STAGES and adj_fallback_harness_inst is not None:
                cand_fb_harness: ReviewHarness | None = adj_fallback_harness_inst
                cand_fb_model = effective_adj_fallback_model
                cand_fb_effort = validated_adj_fallback_effort
                attach_fb = (
                    h.name != "host"
                    and (cand_fb_harness.name, cand_fb_model) != (h.name, st_model)
                )
            else:
                cand_fb_harness = fallback_harness_inst
                cand_fb_model = effective_fallback_model
                cand_fb_effort = validated_fallback_effort
                attach_fb = (
                    cand_fb_harness is not None
                    and norm_harness != "host"
                    and h.name == norm_harness
                    and (cand_fb_harness.name, cand_fb_model) != (h.name, st_model)
                )
            fb_cmd_exec = (
                _maybe_stage_executor(
                    stage,
                    cand_fb_harness,
                    active_executor,
                    explicit_executor_given=explicit_exec,
                    sandbox_backend=effective_sandbox_backend,
                    head_sha=diff_ctx.head_sha,
                    cancel_event=cancel_event,
                    receipts_out=stage_receipts,
                    receipts_lock=receipts_lock,
                )
                if attach_fb and cand_fb_harness is not None
                else None
            )
            return StageSpec(
                stage=stage,
                harness=h,
                system_prompt=sys_prompt,
                user_prompt=user_prompt,
                model=st_model,
                effort=st_effort,
                json_schema=eff_schema,
                cmd_executor=cmd_exec,
                fallback_harness=cand_fb_harness if attach_fb else None,
                fallback_model=cand_fb_model if attach_fb else None,
                fallback_effort=cand_fb_effort if attach_fb else None,
                fallback_cmd_executor=fb_cmd_exec,
            )

        def _check_cost_cap_exceeded(stage_label: str, skipped: Sequence[str] = ()) -> str | None:
            if validated_max_cost_usd is None:
                return None
            with cost_state["lock"]:
                spent_now = round(float(cost_state["spent_usd"]), 6)
            if round(spent_now, 6) <= round(validated_max_cost_usd, 6):
                return None
            with cost_state["lock"]:
                cost_state["cap_exceeded"] = True
                for st_name in skipped:
                    if st_name not in cost_state["skipped_stages"]:
                        cost_state["skipped_stages"].append(st_name)
            return (
                f"Cost cap exceeded before {stage_label}: "
                f"{format_cost_usd(spent_now)} > {format_cost_usd(validated_max_cost_usd)} limit."
            )

        executor_prepared = False
        stage_repo_path = repo_path
        try:
            if _is_cancelled(cancel_event):
                _trigger_executor_cancel()
                status = "failed"
                status_reason = "Review run cancelled before start."
                notes.append(status_reason)
                summary = ReviewSummary(recommendation="Error")
                aborted = True
            else:
                if isinstance(active_executor, OpenShellExecutor):
                    uses_active_executor = any(
                        _should_pass_sandbox_executor(
                            _resolve_stage_harness(
                                st, norm_harness, overrides, instances, no_tools=no_tools
                            ),
                            explicit_executor_given=explicit_exec,
                            sandbox_backend=effective_sandbox_backend,
                        )
                        for st in planned_stages
                    ) or (
                        fallback_harness_inst is not None
                        and norm_harness != "host"
                        and _should_pass_sandbox_executor(
                            fallback_harness_inst,
                            explicit_executor_given=explicit_exec,
                            sandbox_backend=effective_sandbox_backend,
                        )
                    ) or (
                        adj_fallback_harness_inst is not None
                        and not round_uses_host
                        and _should_pass_sandbox_executor(
                            adj_fallback_harness_inst,
                            explicit_executor_given=explicit_exec,
                            sandbox_backend=effective_sandbox_backend,
                        )
                    )
                    executor_prepared = True
                    if uses_active_executor:
                        prep_receipt = active_executor.prepare(
                            cwd=repo_path,
                            head_sha=diff_ctx.head_sha,
                            cancel_token=cancel_event,
                        )
                    else:
                        prep_receipt = active_executor.prepare()
                    if prep_receipt is not None and (
                        prep_receipt.cancelled or prep_receipt.exit_code != 0
                    ):
                        status = "failed"
                        status_reason = (
                            "Review run cancelled during OpenShell sandbox setup."
                            if prep_receipt.cancelled
                            else (
                                prep_receipt.stderr
                                or f"OpenShell sandbox setup failed with exit code {prep_receipt.exit_code}."
                            )
                        )
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                        aborted = True
                elif isinstance(active_executor, LocalExecutor) and host_session is None:
                    uses_active_executor = any(
                        _should_pass_sandbox_executor(
                            _resolve_stage_harness(
                                st, norm_harness, overrides, instances, no_tools=no_tools
                            ),
                            explicit_executor_given=explicit_exec,
                            sandbox_backend=effective_sandbox_backend,
                        )
                        for st in planned_stages
                    ) or (
                        fallback_harness_inst is not None
                        and norm_harness != "host"
                        and _should_pass_sandbox_executor(
                            fallback_harness_inst,
                            explicit_executor_given=explicit_exec,
                            sandbox_backend=effective_sandbox_backend,
                        )
                    ) or (
                        adj_fallback_harness_inst is not None
                        and not round_uses_host
                        and _should_pass_sandbox_executor(
                            adj_fallback_harness_inst,
                            explicit_executor_given=explicit_exec,
                            sandbox_backend=effective_sandbox_backend,
                        )
                    )
                    if uses_active_executor:
                        executor_prepared = True
                        prep_receipt = active_executor.prepare(
                            cwd=repo_path,
                            head_sha=diff_ctx.head_sha,
                            cancel_token=cancel_event,
                        )
                        if prep_receipt is not None and (
                            prep_receipt.cancelled or prep_receipt.exit_code != 0
                        ):
                            status = "failed"
                            status_reason = (
                                "Review run cancelled during local worktree setup."
                                if prep_receipt.cancelled
                                else (
                                    prep_receipt.stderr
                                    or f"Local worktree setup failed with exit code {prep_receipt.exit_code}."
                                )
                            )
                            notes.append(status_reason)
                            summary = ReviewSummary(recommendation="Error")
                            aborted = True
                        elif active_executor.staged_worktree_path is not None:
                            stage_repo_path = active_executor.staged_worktree_path
                            local_worktree_staged = True
                else:
                    prepare_fn = getattr(active_executor, "prepare", None)
                    if callable(prepare_fn):
                        executor_prepared = True
                        prepare_fn()

            # Stage 0.5: Optional Charter & Scope Early-Stop Gate
            if not aborted and run_charter_gate:
                cg_spec = _build_stage_spec("charter_gate", schema=CHARTER_GATE_SCHEMA)
                cg_group, cg_pending, cg_stale, cg_tree_changed = (
                    _execute_stage_group_with_host(
                        [cg_spec],
                        host_session=host_session,
                        receipts_out=stage_receipts,
                        receipts_lock=receipts_lock,
                        repo_path=stage_repo_path,
                        case_path=case_path,
                        round_number=round_number,
                        timeout_s=timeout_s,
                        max_workers=1,
                        cancel_event=cancel_event,
                        on_cancel=_trigger_executor_cancel,
                        sandbox_backend=effective_sandbox_backend,
                        sandbox_workspace_dir=sandbox_workspace_dir,
                        stage_artifacts=stage_artifacts,
                        notes=notes,
                        save_outputs=False,
                        stage_label_prefix="Stage 0.5",
                        fallback_state=fallback_state,
                        cost_state=cost_state,
                    )
                )
                if cg_tree_changed:
                    status = "failed"
                    status_reason = "working tree changed during host-delegated review"
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                    aborted = True
                elif cg_group.cancelled or _is_cancelled(cancel_event):
                    _trigger_executor_cancel()
                    cg_art = cg_group.artifacts.get("charter_gate")
                    if cg_art is not None:
                        _record_or_defer_stage(
                            "charter_gate",
                            cg_art,
                            "> Stage 0.5 charter_gate cancelled.\n",
                        )
                    status = "failed"
                    status_reason = (
                        "Review run cancelled before Stage 0.5 charter_gate."
                        if cg_art is None
                        else "Review run cancelled during Stage 0.5 charter_gate."
                    )
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                    aborted = True
                elif cg_pending:
                    return _make_awaiting_host_payload(
                        stage_group="stage_0_5_charter_gate",
                        pending_tasks=cg_pending,
                        stale_stages=cg_stale,
                        completed_stages=list(stage_artifacts.keys()),
                    )
                elif "charter_gate" in cg_group.errors:
                    cg_art = cg_group.artifacts.get("charter_gate")
                    cg_body = cg_group.bodies.get("charter_gate", "")
                    if cg_art is not None:
                        _record_or_defer_stage("charter_gate", cg_art, cg_body)
                    notes.append(
                        f"Stage 0.5 charter_gate failed ({cg_group.errors['charter_gate']}); "
                        "failing open to Stage 1/2/3."
                    )
                else:
                    cg_art = cg_group.artifacts["charter_gate"]
                    cg_raw = cg_group.raw_outputs["charter_gate"]
                    post_tree_ok = True
                    if host_session is not None:
                        post_tree_ok, _, _ = host_session.check_tree_unchanged()
                    if not post_tree_ok:
                        _record_or_defer_stage("charter_gate", cg_art, cg_raw)
                        status = "failed"
                        status_reason = "working tree changed during host-delegated review"
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                        aborted = True
                    else:
                        try:
                            parsed_cg = _parse_charter_gate_output(cg_raw)
                        except (ValueError, TypeError) as exc:
                            fail_body = (
                                f"> Stage 0.5 charter_gate output failed JSON parsing ({exc}); "
                                "failing open to Stage 1/2/3.\n\n"
                                f"```\n{cg_raw}\n```\n"
                            )
                            _record_or_defer_stage("charter_gate", cg_art, fail_body)
                            notes.append(
                                f"Stage 0.5 charter_gate output failed JSON parsing ({exc}); "
                                "failing open to Stage 1/2/3."
                            )
                        else:
                            verified_refs, ref_notes = _verify_charter_contract_refs(
                                repo_path,
                                diff_ctx.base_sha,
                                parsed_cg["contract_refs"],
                            )
                            notes.extend(ref_notes)
                            cg_md = _format_charter_gate_markdown(
                                parsed_cg,
                                verified_refs,
                                ref_notes,
                            )
                            _record_or_defer_stage("charter_gate", cg_art, cg_md)
                            if parsed_cg["action"] == "stop":
                                aborted = True
                                status = "completed"
                                status_reason = "charter_gate_stopped"
                                summary = ReviewSummary(recommendation="Comment")
                                stop_note = (
                                    "Stage 0.5 charter_gate stopped review before Stage 1/2/3."
                                )
                                notes.append(stop_note)
                                charter_notes = [stop_note, *ref_notes]
                                charter_summary = parsed_cg["summary_markdown"].strip() or (
                                    "Stopped by Stage 0.5 Charter & Scope Gate."
                                )
                                verification_report_dict = VerificationReport(
                                    recommendation="Comment",
                                    summary_markdown=charter_summary,
                                    notes=charter_notes,
                                    parse_mode="charter_gate",
                                    counts={
                                        "blockers": 0,
                                        "should_fix": 0,
                                        "subtract": 0,
                                        "nits": 0,
                                        "verified": 0,
                                        "suppressed": 0,
                                        "resolved": 0,
                                        "inline_selected": 0,
                                        "dropped_deterministic": 0,
                                        "dropped_judge": 0,
                                        "dropped": 0,
                                    },
                                ).to_dict()
                                verification_report_dict["charter_gate"] = {
                                    "schema_version": SCHEMA_VERSION,
                                    "action": parsed_cg["action"],
                                    "scope_aligned": parsed_cg["scope_aligned"],
                                    "bundled_unrelated_work": parsed_cg["bundled_unrelated_work"],
                                    "subsystems_touched": list(parsed_cg["subsystems_touched"]),
                                    "summary_markdown": charter_summary,
                                    "split_recommendations": list(
                                        parsed_cg["split_recommendations"]
                                    ),
                                    "contract_refs": list(verified_refs),
                                }

            # Stage 1: Explorer / Incremental Amendment
            exp_text: str | None = None
            if not aborted and effective_run_explorer:
                cap_msg = _check_cost_cap_exceeded("Stage 1 explorer", ("explorer",))
                if cap_msg is not None:
                    status = "failed"
                    status_reason = cap_msg
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                    aborted = True
            if not aborted and effective_run_explorer:
                exp_spec = _build_stage_spec(
                    "explorer",
                    prior_explorer_text=prior_explorer,
                )
                exp_group, exp_pending, exp_stale, exp_tree_changed = (
                    _execute_stage_group_with_host(
                        [exp_spec],
                        host_session=host_session,
                        receipts_out=stage_receipts,
                        receipts_lock=receipts_lock,
                        repo_path=stage_repo_path,
                        case_path=case_path,
                        round_number=round_number,
                        timeout_s=timeout_s,
                        max_workers=1,
                        cancel_event=cancel_event,
                        on_cancel=_trigger_executor_cancel,
                        sandbox_backend=effective_sandbox_backend,
                        sandbox_workspace_dir=sandbox_workspace_dir,
                        stage_artifacts=stage_artifacts,
                        notes=notes,
                        save_outputs=False,
                        stage_label_prefix="Stage 1",
                        fallback_state=fallback_state,
                        cost_state=cost_state,
                    )
                )
                if exp_tree_changed:
                    status = "failed"
                    status_reason = "working tree changed during host-delegated review"
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                    aborted = True
                elif exp_group.cancelled:
                    exp_art = exp_group.artifacts.get("explorer")
                    if exp_art is not None:
                        _record_or_defer_stage(
                            "explorer",
                            exp_art,
                            "> Stage 1 explorer cancelled.\n",
                        )
                    status = "failed"
                    status_reason = (
                        "Review run cancelled before Stage 1 explorer."
                        if exp_art is None
                        else "Review run cancelled during Stage 1 explorer."
                    )
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                    aborted = True
                elif "explorer" in exp_group.errors:
                    exp_art = exp_group.artifacts["explorer"]
                    status = "failed"
                    status_reason = exp_group.errors["explorer"]
                    _record_or_defer_stage("explorer", exp_art, f"> {status_reason}\n")
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                    exp_text = None
                    aborted = True
                elif exp_pending:
                    return _make_awaiting_host_payload(
                        stage_group="stage_1_explorer",
                        pending_tasks=exp_pending,
                        stale_stages=exp_stale,
                        completed_stages=list(stage_artifacts.keys()),
                    )
                else:
                    exp_art = exp_group.artifacts["explorer"]
                    exp_body = exp_group.bodies["explorer"]
                    _record_or_defer_stage("explorer", exp_art, exp_body)
                    exp_text = exp_body

            # Stage 2: Parallel Blind Specialists
            spec_outputs: dict[str, str] = {}
            if not aborted and active_specialists:
                cap_msg = _check_cost_cap_exceeded(
                    "Stage 2 specialists", active_specialists
                )
                if cap_msg is not None:
                    status = "failed"
                    status_reason = cap_msg
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                    aborted = True
            if not aborted and active_specialists:
                if _is_cancelled(cancel_event):
                    _trigger_executor_cancel()
                    status = "failed"
                    status_reason = "Review run cancelled before Stage 2 specialists."
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                    aborted = True
                else:
                    spec_specs = [
                        _build_stage_spec(spec, explorer_dossier_text=exp_text)
                        for spec in active_specialists
                    ]
                    spec_group, spec_pending, spec_stale, spec_tree_changed = (
                        _execute_stage_group_with_host(
                            spec_specs,
                            host_session=host_session,
                            receipts_out=stage_receipts,
                            receipts_lock=receipts_lock,
                            repo_path=stage_repo_path,
                            case_path=case_path,
                            round_number=round_number,
                            timeout_s=timeout_s,
                            max_workers=effective_max_workers,
                            cancel_event=cancel_event,
                            on_cancel=_trigger_executor_cancel,
                            sandbox_backend=effective_sandbox_backend,
                            sandbox_workspace_dir=sandbox_workspace_dir,
                            stage_artifacts=stage_artifacts,
                            notes=notes,
                            save_outputs=(host_session is None),
                            stage_label_prefix="Stage 2 specialist",
                            fallback_state=fallback_state,
                            cost_state=cost_state,
                        )
                    )
                    failed_specialists = list(spec_group.failed_stages)
                    spec_outputs = dict(spec_group.outputs)
                    if spec_tree_changed:
                        status = "failed"
                        status_reason = "working tree changed during host-delegated review"
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                        aborted = True
                    elif spec_group.cancelled or _is_cancelled(cancel_event):
                        _trigger_executor_cancel()
                        if host_session is not None:
                            for st_name, st_art in spec_group.artifacts.items():
                                _record_or_defer_stage(
                                    st_name, st_art, spec_group.bodies.get(st_name, "")
                                )
                        status = "failed"
                        status_reason = "Review run cancelled during Stage 2 specialists."
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                        aborted = True
                    elif len(failed_specialists) == len(active_specialists):
                        if host_session is not None:
                            for st_name, st_art in spec_group.artifacts.items():
                                _record_or_defer_stage(
                                    st_name, st_art, spec_group.bodies.get(st_name, "")
                                )
                            for st_err in spec_group.errors.values():
                                notes.append(st_err)
                        status = "failed"
                        status_reason = (
                            f"All Stage 2 specialists failed: {', '.join(failed_specialists)}"
                        )
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                        aborted = True
                    elif failed_specialists and strict_specialists:
                        if host_session is not None:
                            for st_name, st_art in spec_group.artifacts.items():
                                _record_or_defer_stage(
                                    st_name, st_art, spec_group.bodies.get(st_name, "")
                                )
                            for st_err in spec_group.errors.values():
                                notes.append(st_err)
                        status = "failed"
                        status_reason = (
                            "Stage 2 specialist failure in strict mode: "
                            f"{', '.join(failed_specialists)}"
                        )
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                        aborted = True
                    elif spec_pending:
                        completed_in_round = sorted(
                            set(stage_artifacts.keys()) | set(spec_outputs.keys())
                        )
                        return _make_awaiting_host_payload(
                            stage_group="stage_2_specialists",
                            pending_tasks=spec_pending,
                            stale_stages=spec_stale,
                            completed_stages=completed_in_round,
                        )
                    elif host_session is not None:
                        for st_name, st_art in spec_group.artifacts.items():
                            _record_or_defer_stage(
                                st_name, st_art, spec_group.bodies.get(st_name, "")
                            )
                        for st_err in spec_group.errors.values():
                            notes.append(st_err)

            # Stage 2 Provenance (Opt-in Isolated Claim-vs-Evidence Lane)
            verified_provenance: VerifiedProvenance | None = None
            if not aborted and run_evidence_provenance:
                prov_cap_msg = _check_cost_cap_exceeded(
                    "Stage 2 evidence_provenance", ("evidence_provenance",)
                )
                if prov_cap_msg is not None:
                    notes.append(prov_cap_msg)
                elif _is_cancelled(cancel_event):
                    _trigger_executor_cancel()
                    status = "failed"
                    status_reason = "Review run cancelled before Stage 2 evidence_provenance."
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                    aborted = True
                else:
                    prov_spec = _build_stage_spec(
                        "evidence_provenance",
                        schema=EVIDENCE_PROVENANCE_SCHEMA,
                    )
                    prov_group, prov_pending, prov_stale, prov_tree_changed = (
                        _execute_stage_group_with_host(
                            [prov_spec],
                            host_session=host_session,
                            receipts_out=stage_receipts,
                            receipts_lock=receipts_lock,
                            repo_path=stage_repo_path,
                            case_path=case_path,
                            round_number=round_number,
                            timeout_s=timeout_s,
                            max_workers=1,
                            cancel_event=cancel_event,
                            on_cancel=_trigger_executor_cancel,
                            sandbox_backend=effective_sandbox_backend,
                            sandbox_workspace_dir=sandbox_workspace_dir,
                            stage_artifacts=stage_artifacts,
                            notes=notes,
                            save_outputs=False,
                            stage_label_prefix="Stage 2 provenance",
                            fallback_state=fallback_state,
                            cost_state=cost_state,
                        )
                    )
                    if prov_tree_changed:
                        status = "failed"
                        status_reason = "working tree changed during host-delegated review"
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                        aborted = True
                    elif prov_group.cancelled or _is_cancelled(cancel_event):
                        _trigger_executor_cancel()
                        prov_art = prov_group.artifacts.get("evidence_provenance")
                        if prov_art is not None:
                            _record_or_defer_stage(
                                "evidence_provenance",
                                prov_art,
                                "> Stage 2 evidence_provenance cancelled.\n",
                            )
                        status = "failed"
                        status_reason = (
                            "Review run cancelled before Stage 2 evidence_provenance."
                            if prov_art is None
                            else "Review run cancelled during Stage 2 evidence_provenance."
                        )
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                        aborted = True
                    elif prov_pending:
                        return _make_awaiting_host_payload(
                            stage_group="stage_2_provenance",
                            pending_tasks=prov_pending,
                            stale_stages=prov_stale,
                            completed_stages=list(stage_artifacts.keys()),
                        )
                    elif "evidence_provenance" in prov_group.errors:
                        prov_art = prov_group.artifacts.get("evidence_provenance")
                        prov_body = prov_group.bodies.get("evidence_provenance", "")
                        if prov_art is not None:
                            _record_or_defer_stage("evidence_provenance", prov_art, prov_body)
                        notes.append(
                            f"Stage 2 evidence_provenance failed ({prov_group.errors['evidence_provenance']}); "
                            "failing open without dropping code findings."
                        )
                    else:
                        prov_art = prov_group.artifacts["evidence_provenance"]
                        prov_raw = prov_group.raw_outputs["evidence_provenance"]
                        post_tree_ok = True
                        if host_session is not None:
                            post_tree_ok, _, _ = host_session.check_tree_unchanged()
                        if not post_tree_ok:
                            _record_or_defer_stage("evidence_provenance", prov_art, prov_raw)
                            status = "failed"
                            status_reason = "working tree changed during host-delegated review"
                            notes.append(status_reason)
                            summary = ReviewSummary(recommendation="Error")
                            aborted = True
                        else:
                            try:
                                parsed_prov = parse_evidence_provenance_output(prov_raw)
                            except (ValueError, TypeError) as exc:
                                verified_provenance = None
                                fail_body = (
                                    f"> Stage 2 evidence_provenance output failed JSON parsing ({exc}); "
                                    "failing open without dropping code findings.\n\n"
                                    f"```\n{prov_raw}\n```\n"
                                )
                                _record_or_defer_stage("evidence_provenance", prov_art, fail_body)
                                notes.append(
                                    f"Stage 2 evidence_provenance output failed JSON parsing ({exc}); "
                                    "failing open without dropping code findings."
                                )
                            else:
                                try:
                                    verified_provenance = verify_provenance_findings(
                                        parsed_prov,
                                        repo=repo_path,
                                        diff_ctx=diff_ctx,
                                        repo_policy=repo_policy,
                                        prior_findings=prior_provenance_findings,
                                    )
                                except (
                                    ValueError,
                                    TypeError,
                                    RuntimeError,
                                    OSError,
                                    subprocess.SubprocessError,
                                ) as exc:
                                    verified_provenance = None
                                    fail_body = (
                                        f"> Stage 2 evidence_provenance deterministic verification failed ({exc}); "
                                        "failing open without dropping code findings.\n\n"
                                        f"```\n{prov_raw}\n```\n"
                                    )
                                    _record_or_defer_stage("evidence_provenance", prov_art, fail_body)
                                    notes.append(
                                        f"Stage 2 evidence_provenance deterministic verification failed ({exc}); "
                                        "failing open without dropping code findings."
                                    )
                                else:
                                    prov_md = _format_evidence_provenance_markdown(verified_provenance)
                                    _record_or_defer_stage("evidence_provenance", prov_art, prov_md)

            # Stage 3: Skeptical Verification Judge + Stage 4 Deterministic Verification
            if not aborted:
                judge_cap_msg = _check_cost_cap_exceeded(
                    "Stage 3 verifier_judge", ("verifier_judge",)
                )
                if judge_cap_msg is not None:
                    status = "failed"
                    status_reason = judge_cap_msg
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                    aborted = True
            if not aborted:
                if _is_cancelled(cancel_event):
                    _trigger_executor_cancel()
                    status = "failed"
                    status_reason = "Review run cancelled before Stage 3 verifier_judge."
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                else:
                    stage3_prefilter_summary: PreFilterResult | None = None
                    if active_specialists and spec_outputs:
                        try:
                            prefilter_report = prefilter_candidate_claims(
                                spec_outputs,
                                repo=repo_path,
                                diff_ctx=diff_ctx,
                                repo_policy=repo_policy,
                                expected_specialists=active_specialists,
                            )
                        except Exception as exc:
                            notes.append(
                                "Stage 2.5 pre-filter failed; falling back to full Markdown "
                                f"({type(exc).__name__})"
                            )
                            prefilter_report = None
                        else:
                            prefilter_report_dict = prefilter_report.to_dict()
                            if prefilter_report.has_any_structured:
                                stage3_prefilter_summary = prefilter_report
                            has_dropped_actionable = any(
                                d.severity in {"blocker", "should_fix"}
                                and not d.reason.startswith("near_duplicate")
                                for d in prefilter_report.dropped_claims
                            )
                            clean_pr_fast_path = (
                                not failed_specialists
                                and len(spec_outputs) == len(active_specialists)
                                and prefilter_report.all_structured_valid
                                and prefilter_report.actionable_count == 0
                                and not has_dropped_actionable
                                and not prior_code_round_findings
                            )

                    prefilter_blockers = (
                        int(prefilter_report.counts.get("blockers", 0))
                        if prefilter_report is not None
                        else 0
                    )
                    risk_level, risk_reasons = classify_round_risk(
                        diff_summary,
                        prefilter_blockers=prefilter_blockers,
                    )
                    diff_summary["risk_level"] = risk_level
                    diff_summary["risk_reasons"] = risk_reasons

                    judge_harness_obj = _resolve_stage_harness(
                        "verifier_judge", norm_harness, overrides, instances, no_tools=no_tools
                    )
                    has_explicit_judge_model = bool(
                        clean_stage_models and "verifier_judge" in clean_stage_models
                    )
                    judge_model_override: str | None = None
                    if (
                        risk_level == "medium_high"
                        and validated_escalation_model is not None
                    ):
                        if has_explicit_judge_model:
                            notes.append(
                                "Stage 3 escalation skipped: explicit stage_models['verifier_judge'] override is set."
                            )
                        elif judge_harness_obj.name == "host":
                            notes.append(
                                "Stage 3 escalation skipped: host harness binds stage models at session initialization."
                            )
                        elif judge_harness_obj.name != norm_harness:
                            notes.append(
                                f"Stage 3 escalation skipped: verifier_judge harness "
                                f"{judge_harness_obj.name!r} differs from default harness {norm_harness!r}."
                            )
                        else:
                            judge_model_override = validated_escalation_model

                    judge_spec = _build_stage_spec(
                        "verifier_judge",
                        explorer_dossier_text=exp_text,
                        specialist_reports=spec_outputs,
                        schema=JUDGE_VERDICT_SCHEMA,
                        prefilter_summary=stage3_prefilter_summary,
                        clean_pr_fast_path=clean_pr_fast_path,
                        model_override=judge_model_override,
                    )
                    diff_summary["stage3_escalated"] = judge_model_override is not None
                    diff_summary["stage3_model"] = judge_spec.model
                    if judge_model_override is not None:
                        notes.append(
                            f"Stage 3 verifier_judge escalated to {judge_model_override!r} "
                            f"(risk={risk_level}; reasons: {', '.join(risk_reasons)})."
                        )
                    judge_group, judge_pending, judge_stale, judge_tree_changed = (
                        _execute_stage_group_with_host(
                            [judge_spec],
                            host_session=host_session,
                            receipts_out=stage_receipts,
                            receipts_lock=receipts_lock,
                            repo_path=stage_repo_path,
                            case_path=case_path,
                            round_number=round_number,
                            timeout_s=timeout_s,
                            max_workers=1,
                            cancel_event=cancel_event,
                            on_cancel=_trigger_executor_cancel,
                            sandbox_backend=effective_sandbox_backend,
                            sandbox_workspace_dir=sandbox_workspace_dir,
                            stage_artifacts=stage_artifacts,
                            notes=notes,
                            save_outputs=False,
                            stage_label_prefix="Stage 3",
                            fallback_state=fallback_state,
                            cost_state=cost_state,
                        )
                    )
                    if judge_tree_changed:
                        status = "failed"
                        status_reason = "working tree changed during host-delegated review"
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                    elif judge_group.cancelled or _is_cancelled(cancel_event):
                        _trigger_executor_cancel()
                        j_art = judge_group.artifacts.get("verifier_judge")
                        if j_art is not None:
                            _record_or_defer_stage(
                                "verifier_judge",
                                j_art,
                                "> Stage 3 verifier_judge cancelled.\n",
                            )
                        status = "failed"
                        status_reason = (
                            "Review run cancelled before Stage 3 verifier_judge."
                            if j_art is None
                            else "Review run cancelled during Stage 3 verifier_judge."
                        )
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                    elif "verifier_judge" in judge_group.errors:
                        j_art = judge_group.artifacts["verifier_judge"]
                        j_body = judge_group.bodies["verifier_judge"]
                        _record_or_defer_stage("verifier_judge", j_art, j_body)
                        status = "failed"
                        status_reason = judge_group.errors["verifier_judge"]
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                    elif judge_pending:
                        return _make_awaiting_host_payload(
                            stage_group="stage_3_verifier_judge",
                            pending_tasks=judge_pending,
                            stale_stages=judge_stale,
                            completed_stages=list(stage_artifacts.keys()),
                        )
                    else:
                        j_art = judge_group.artifacts["verifier_judge"]
                        j_raw = judge_group.raw_outputs["verifier_judge"]
                        post_tree_ok = True
                        if host_session is not None:
                            post_tree_ok, _, _ = host_session.check_tree_unchanged()
                        if not post_tree_ok:
                            _record_or_defer_stage("verifier_judge", j_art, j_raw)
                            status = "failed"
                            status_reason = "working tree changed during host-delegated review"
                            notes.append(status_reason)
                            summary = ReviewSummary(recommendation="Error")
                        else:
                            t_verify = time.monotonic()
                            try:
                                judge_verdict = parse_judge_verdict(j_raw)
                                verification_report = verify_judge_verdict(
                                    judge_verdict,
                                    repo=repo_path,
                                    diff_ctx=diff_ctx,
                                    repo_policy=repo_policy,
                                    prior_findings=prior_code_findings,
                                    prior_dropped_findings=prior_round_ctx.prior_dropped,
                                )
                            except JudgeParseError as exc:
                                verify_s = round(time.monotonic() - t_verify, 3)
                                fail_body = (
                                    f"> Stage 3 verifier_judge output failed JSON schema parsing: {exc}\n\n"
                                    f"```\n{j_raw}\n```\n"
                                )
                                _record_or_defer_stage("verifier_judge", j_art, fail_body)
                                status = "failed"
                                status_reason = (
                                    f"Stage 3 verifier_judge output failed JSON parsing: {exc}"
                                )
                                notes.append(status_reason)
                                summary = ReviewSummary(recommendation="Error")
                            else:
                                verify_s = round(time.monotonic() - t_verify, 3)
                                if failed_specialists:
                                    status = "degraded"
                                    status_reason = (
                                        f"Completed with partial Stage 2 specialist failure(s): "
                                        f"{', '.join(failed_specialists)}"
                                    )
                                    if verification_report.recommendation == "Approve":
                                        downgrade_note = (
                                            "Recommendation downgraded from 'Approve' to 'Comment' "
                                            "because the review round completed in degraded state."
                                        )
                                        verification_report.recommendation = "Comment"
                                        verification_report.notes.append(downgrade_note)
                                else:
                                    status = "completed"
                                    status_reason = ""

                                if verified_provenance is not None:
                                    append_verified_provenance(
                                        verification_report,
                                        verified_provenance,
                                        repo_policy=repo_policy,
                                    )

                                formatted_md = _format_verification_markdown(verification_report)
                                _record_or_defer_stage("verifier_judge", j_art, formatted_md)
                                verification_report_dict = verification_report.to_dict()
                                summary = _summary_from_verification_report(verification_report)
                                notes.extend(verification_report.notes)

                                # Stage 3.5: Opt-in Post-Approve Verification Plan Generator
                                if (
                                    generate_verification_plan
                                    and status == "completed"
                                    and summary.recommendation == "Approve"
                                    and summary.blockers == 0
                                ):
                                    vp_cap_msg = _check_cost_cap_exceeded(
                                        "Stage 3.5 verification_plan",
                                        ("verification_plan",),
                                    )
                                    if vp_cap_msg is not None:
                                        notes.append(vp_cap_msg)
                                    elif _is_cancelled(cancel_event):
                                        _trigger_executor_cancel()
                                        status = "failed"
                                        status_reason = (
                                            "Review run cancelled before Stage 3.5 verification_plan."
                                        )
                                        notes.append(status_reason)
                                        summary = ReviewSummary(recommendation="Error")
                                    else:
                                        vp_spec = _build_stage_spec(
                                            "verification_plan",
                                            schema=VERIFICATION_PLAN_SCHEMA,
                                        )
                                        (
                                            vp_group,
                                            vp_pending,
                                            vp_stale,
                                            vp_tree_changed,
                                        ) = _execute_stage_group_with_host(
                                            [vp_spec],
                                            host_session=host_session,
                                            receipts_out=stage_receipts,
                                            receipts_lock=receipts_lock,
                                            repo_path=stage_repo_path,
                                            case_path=case_path,
                                            round_number=round_number,
                                            timeout_s=timeout_s,
                                            max_workers=1,
                                            cancel_event=cancel_event,
                                            on_cancel=_trigger_executor_cancel,
                                            sandbox_backend=effective_sandbox_backend,
                                            sandbox_workspace_dir=sandbox_workspace_dir,
                                            stage_artifacts=stage_artifacts,
                                            notes=notes,
                                            save_outputs=False,
                                            stage_label_prefix="Stage 3.5",
                                            fallback_state=fallback_state,
                                            cost_state=cost_state,
                                        )
                                        if vp_tree_changed:
                                            status = "failed"
                                            status_reason = (
                                                "working tree changed during host-delegated review"
                                            )
                                            notes.append(status_reason)
                                            summary = ReviewSummary(recommendation="Error")
                                        elif vp_group.cancelled or _is_cancelled(cancel_event):
                                            _trigger_executor_cancel()
                                            vp_art = vp_group.artifacts.get("verification_plan")
                                            if vp_art is not None:
                                                _record_or_defer_stage(
                                                    "verification_plan",
                                                    vp_art,
                                                    "> Stage 3.5 verification_plan cancelled.\n",
                                                )
                                            status = "failed"
                                            status_reason = (
                                                "Review run cancelled before Stage 3.5 verification_plan."
                                                if vp_art is None
                                                else "Review run cancelled during Stage 3.5 verification_plan."
                                            )
                                            notes.append(status_reason)
                                            summary = ReviewSummary(recommendation="Error")
                                        elif vp_pending:
                                            return _make_awaiting_host_payload(
                                                stage_group="stage_3_5_verification_plan",
                                                pending_tasks=vp_pending,
                                                stale_stages=vp_stale,
                                                completed_stages=list(stage_artifacts.keys()),
                                            )
                                        elif "verification_plan" in vp_group.errors:
                                            vp_art = vp_group.artifacts.get("verification_plan")
                                            vp_body = vp_group.bodies.get("verification_plan", "")
                                            if vp_art is not None:
                                                _record_or_defer_stage(
                                                    "verification_plan", vp_art, vp_body
                                                )
                                            notes.append(
                                                "Stage 3.5 verification_plan failed "
                                                f"({vp_group.errors['verification_plan']}); "
                                                "failing open without downgrading Approve."
                                            )
                                        else:
                                            vp_art = vp_group.artifacts["verification_plan"]
                                            vp_raw = vp_group.raw_outputs["verification_plan"]
                                            post_tree_ok = True
                                            if host_session is not None:
                                                post_tree_ok, _, _ = host_session.check_tree_unchanged()
                                            if not post_tree_ok:
                                                _record_or_defer_stage(
                                                    "verification_plan", vp_art, vp_raw
                                                )
                                                status = "failed"
                                                status_reason = (
                                                    "working tree changed during host-delegated review"
                                                )
                                                notes.append(status_reason)
                                                summary = ReviewSummary(recommendation="Error")
                                            else:
                                                try:
                                                    parsed_vp = _parse_verification_plan_output(
                                                        vp_raw
                                                    )
                                                except (ValueError, TypeError) as exc:
                                                    fail_body = (
                                                        "> Stage 3.5 verification_plan output "
                                                        f"failed JSON parsing ({exc}); "
                                                        "failing open without downgrading Approve.\n\n"
                                                        f"```\n{vp_raw}\n```\n"
                                                    )
                                                    _record_or_defer_stage(
                                                        "verification_plan", vp_art, fail_body
                                                    )
                                                    notes.append(
                                                        "Stage 3.5 verification_plan output "
                                                        f"failed JSON parsing ({exc}); "
                                                        "failing open without downgrading Approve."
                                                    )
                                                else:
                                                    verified_files, vp_notes = (
                                                        _verify_verification_plan_files(
                                                            repo_path,
                                                            diff_ctx.head_sha,
                                                            parsed_vp["referenced_files"],
                                                        )
                                                    )
                                                    notes.extend(vp_notes)
                                                    vp_md = _format_verification_plan_markdown(
                                                        parsed_vp,
                                                        verified_files,
                                                        vp_notes,
                                                    )
                                                    _record_or_defer_stage(
                                                        "verification_plan", vp_art, vp_md
                                                    )
                                                    verification_report_dict[
                                                        "verification_plan"
                                                    ] = {
                                                        "schema_version": SCHEMA_VERSION,
                                                        "summary": parsed_vp["summary"],
                                                        "ab_configurations": list(
                                                            parsed_vp["ab_configurations"]
                                                        ),
                                                        "repo_commands": list(
                                                            parsed_vp["repo_commands"]
                                                        ),
                                                        "observability_metrics": list(
                                                            parsed_vp["observability_metrics"]
                                                        ),
                                                        "referenced_files": list(
                                                            verified_files
                                                        ),
                                                        "stop_criteria": list(
                                                            parsed_vp["stop_criteria"]
                                                        ),
                                                        "notes": list(vp_notes),
                                                    }
                if (
                    verified_provenance is not None
                    and verification_report is None
                    and (
                        verified_provenance.active_findings
                        or verified_provenance.suppressed_findings
                        or verified_provenance.resolved_findings
                    )
                ):
                    notes.append(
                        "Stage 2 evidence_provenance findings were not merged into the Case File summary "
                        "because Stage 3 verifier_judge did not produce a verified report."
                    )
        except SandboxError as exc:
            _trigger_executor_cancel()
            sandbox_error = str(exc) or "Sandbox execution failed."
            status = "failed"
            status_reason = sandbox_error
            notes.append(sandbox_error)
            summary = ReviewSummary(recommendation="Error")
        except HarnessError as exc:
            status = "failed"
            status_reason = str(exc) or "Harness execution failed."
            notes.append(status_reason)
            summary = ReviewSummary(recommendation="Error")
        except BaseException:
            unexpected_exc = True
            _trigger_executor_cancel()
            raise
        finally:
            if _is_cancelled(cancel_event) or unexpected_exc:
                _trigger_executor_cancel()
            cleanup_fn = getattr(active_executor, "cleanup", None)
            if not callable(cleanup_fn):
                cleanup_fn = getattr(active_executor, "teardown", None)
            if callable(cleanup_fn):
                try:
                    cleanup_res = cleanup_fn()
                    if executor_prepared and isinstance(cleanup_res, SandboxReceipt):
                        session_cleanup_receipt = cleanup_res
                        _reconcile_shared_sandbox_receipts(
                            stage_receipts,
                            cleanup_res,
                            receipts_lock=receipts_lock,
                        )
                except Exception as clean_exc:
                    cleanup_failed = True
                    notes.append(f"Sandbox cleanup failed: {clean_exc}")
            if status == "failed" and not (_is_cancelled(cancel_event) or unexpected_exc):
                _trigger_executor_cancel(mark_cleanup_failed=cleanup_failed)

        host_attested_list = sorted(
            st for st, art in stage_artifacts.items() if art.harness == "host"
        )
        cli_stage_list = [
            st for st, art in stage_artifacts.items() if art.harness != "host"
        ]
        if host_attested_list and cli_stage_list:
            execution_mode = "mixed"
        elif host_attested_list:
            execution_mode = "host"
        elif round_uses_host and status == "failed":
            planned_host_count = sum(
                1 for h in planned_stage_harnesses.values() if h == "host"
            )
            execution_mode = (
                "host" if planned_host_count == len(planned_stages) else "mixed"
            )
        else:
            execution_mode = "cli"

        sandbox_receipt_summary, cli_custody_ok = _build_sandbox_receipt_summary(
            effective_sandbox_backend,
            stage_receipts,
            error=sandbox_error,
            cleanup_failed=cleanup_failed,
            session_receipt=session_cleanup_receipt,
            execution_mode=execution_mode,
            host_attested_stages=host_attested_list,
        )
        if not cli_custody_ok:
            notes.append("Sandbox custody verification failed or incomplete.")
            if status == "completed":
                status = "degraded"
                status_reason = status_reason or "Sandbox custody verification failed."
                if summary.recommendation == "Approve":
                    downgrade_note = (
                        "Recommendation downgraded from 'Approve' to 'Comment' "
                        "because sandbox custody verification failed."
                    )
                    summary.recommendation = "Comment"
                    notes.append(downgrade_note)
                    if verification_report is not None:
                        verification_report.recommendation = "Comment"
                        verification_report.notes.append(downgrade_note)
                        verification_report_dict = verification_report.to_dict()
                        if "verifier_judge" in stage_artifacts:
                            _record_or_defer_stage(
                                "verifier_judge",
                                stage_artifacts["verifier_judge"],
                                _format_verification_markdown(verification_report),
                            )
                    elif verification_report_dict is not None:
                        verification_report_dict["recommendation"] = "Comment"
                        verification_report_dict.pop("verification_plan", None)

        if host_session is not None:
            for st_name in list(stage_artifacts):
                art = stage_artifacts[st_name]
                if not art.report_relpath and st_name in deferred_stage_bodies:
                    _save_stage(
                        case_path,
                        round_number,
                        st_name,
                        art,
                        deferred_stage_bodies[st_name],
                        stage_artifacts,
                    )

    used_models: dict[str, str] = {}
    used_efforts: dict[str, str] = {}
    for st_name, art in stage_artifacts.items():
        used_harnesses[st_name] = art.harness
        eff_model = art.resolved_model or art.model
        if eff_model:
            used_models[st_name] = eff_model
        if art.effort:
            used_efforts[st_name] = art.effort
        stage_rec = stage_receipts.get(st_name)
        if isinstance(stage_rec, Mapping):
            s_setup = stage_rec.get("sandbox_setup_s")
            s_teardown = stage_rec.get("sandbox_teardown_s")
            if art.telemetry is not None and (s_setup is not None or s_teardown is not None):
                if s_setup is not None:
                    art.telemetry.sandbox_setup_s = s_setup
                if s_teardown is not None:
                    art.telemetry.sandbox_teardown_s = s_teardown

    judge_art = stage_artifacts.get("verifier_judge")
    specialist_stages_ran = [
        name
        for name in stage_artifacts
        if name
        not in {
            "charter_gate",
            "explorer",
            "evidence_provenance",
            "verifier_judge",
            "verification_plan",
        }
    ]
    adjudicator_independent = False
    if judge_art is not None and specialist_stages_ran:
        judge_model_id = judge_art.resolved_model or judge_art.model
        same_as_specialist = False
        for sp_name in specialist_stages_ran:
            sp_art = stage_artifacts[sp_name]
            if sp_art.harness != judge_art.harness:
                continue
            sp_model_id = sp_art.resolved_model or sp_art.model
            if (judge_model_id is None and sp_model_id is None) or (
                judge_model_id is not None
                and sp_model_id is not None
                and judge_model_id == sp_model_id
            ):
                same_as_specialist = True
                break
        adjudicator_independent = not same_as_specialist

    convergence_guard_active = bool(
        round_number > 1
        and (
            prior_code_round_findings
            or prior_code_resolved
            or prior_code_suppressed
            or prior_round_ctx.prior_dropped
        )
    )
    diff_summary["adjudicator_independent"] = adjudicator_independent
    diff_summary["convergence_guard_active"] = convergence_guard_active
    diff_summary["local_worktree_staged"] = local_worktree_staged
    fallback_activated = bool(fallback_state["activated"])
    diff_summary["fallback_activated"] = fallback_activated
    if fallback_activated:
        diff_summary["fallback_harness"] = norm_fallback_harness
        diff_summary["fallback_model"] = effective_fallback_model
        if norm_adj_fallback_harness is not None:
            diff_summary["adjudicator_fallback_harness"] = norm_adj_fallback_harness
            diff_summary["adjudicator_fallback_model"] = effective_adj_fallback_model
        diff_summary["fallback_stages"] = list(fallback_state["stages"])
        if fallback_state.get("by_stage"):
            diff_summary["fallback_by_stage"] = dict(fallback_state["by_stage"])
        if fallback_state["reason"]:
            diff_summary["fallback_reason"] = fallback_state["reason"]

    with cost_state["lock"]:
        extra_attempts = tuple(cost_state["extra_attempts"])
        cap_exceeded_flag = bool(cost_state["cap_exceeded"])
        cap_skipped = tuple(cost_state["skipped_stages"])
    cost_summary = summarize_round_cost(
        stage_artifacts,
        extra_attempt_costs=extra_attempts,
        max_cost_usd=validated_max_cost_usd,
        cap_exceeded=cap_exceeded_flag,
        cap_skipped_stages=cap_skipped,
    )
    round_cost_usd = cost_summary["total_cost_usd"]
    diff_summary["cost_usd"] = round_cost_usd
    diff_summary["max_cost_usd"] = cost_summary["max_cost_usd"]
    diff_summary["cost_cap_exceeded"] = bool(cost_summary["cap_exceeded"])

    round_record = RoundRecord(
        round_number=round_number,
        created_at=utc_now_iso(),
        base_sha=diff_ctx.base_sha,
        head_sha=diff_ctx.head_sha,
        prior_head_sha=effective_prior_head,
        harness=norm_harness,
        stage_harnesses=used_harnesses,
        stage_models=used_models,
        stage_efforts=used_efforts,
        stages=stage_artifacts,
        summary=summary,
        schema_version=SCHEMA_VERSION,
        status=status,
        tier=resolved_tier,
        review_tier=normalized_tier,
        sandbox_backend=effective_sandbox_backend,
        status_reason=status_reason,
        sandbox_receipt=sandbox_receipt_summary,
        policy_warnings=policy_warnings,
        verification_report=verification_report_dict,
        diff_summary=diff_summary,
        delta_mode=diff_ctx.delta_mode,
        merge_base_sha=diff_ctx.merge_base_sha,
        language_hints=language_hints,
        notes=notes,
        diff_collect_s=diff_collect_s,
        policy_load_s=policy_load_s,
        context_pack_s=context_pack_s,
        verify_s=verify_s,
        render_s=None,
        execution_mode=execution_mode,
        cost_usd=round_cost_usd,
        cost_summary=cost_summary,
    )
    case.rounds.append(round_record)
    if host_session is None:
        save_round_record(case_path, round_record)
        save_case(case_path, case)
        t_render = time.monotonic()
        rendered = render_case_bundle(case_path, case)
        round_record.render_s = round(time.monotonic() - t_render, 3)
        save_round_record(case_path, round_record)
        save_case(case_path, case)
    else:
        t_render = time.monotonic()
        rendered = render_case_bundle(case_path, case)
        round_record.render_s = round(time.monotonic() - t_render, 3)
        save_round_record(case_path, round_record)
        save_case(case_path, case)
        try:
            host_session.cleanup()
        except (HostProtocolError, OSError) as host_clean_exc:
            notes.append(
                f"Host session cleanup failed (delete {host_session.host_dir} manually if retrying): "
                f"{host_clean_exc}"
            )
            t_rerender = time.monotonic()
            rendered = render_case_bundle(case_path, case)
            round_record.render_s = round(round_record.render_s + (time.monotonic() - t_rerender), 3)
            save_round_record(case_path, round_record)
            save_case(case_path, case)
    round_dict = round_record.to_dict()

    return {
        "ok": status != "failed",
        "case_id": case.case_id,
        "round_number": round_number,
        "head_sha": diff_ctx.head_sha,
        "base_sha": diff_ctx.base_sha,
        "merge_base_sha": diff_ctx.merge_base_sha,
        "delta_mode": diff_ctx.delta_mode,
        "status": status,
        "round_status": status,
        "status_reason": status_reason,
        "execution_mode": execution_mode,
        "tier": resolved_tier,
        "resolved_tier": resolved_tier,
        "review_tier": normalized_tier,
        "sandbox_backend": effective_sandbox_backend,
        "sandbox_receipt": sandbox_receipt_summary,
        "policy_warnings": policy_warnings,
        "language_hints": language_hints,
        "labels": matched_labels,
        "diff_summary": diff_summary,
        "timings": {
            "diff_collect_s": round_record.diff_collect_s,
            "policy_load_s": round_record.policy_load_s,
            "context_pack_s": round_record.context_pack_s,
            "verify_s": round_record.verify_s,
            "render_s": round_record.render_s,
        },
        "notes": notes,
        "adjudicator_independent": adjudicator_independent,
        "convergence_guard_active": convergence_guard_active,
        "fallback_activated": fallback_activated,
        "cost_usd": round_cost_usd,
        "cost_summary": cost_summary,
        "stage_harnesses": used_harnesses,
        "stage_models": used_models,
        "stage_efforts": used_efforts,
        "summary": round_dict["summary"],
        "prefilter_report": prefilter_report_dict,
        "clean_pr_fast_path": clean_pr_fast_path,
        "verification_report": verification_report_dict,
        "stages": {k: v.exit_code for k, v in stage_artifacts.items()},
        "outputs": rendered,
    }
