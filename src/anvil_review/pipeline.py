"""Tiered multi-stage adversarial review pipeline orchestrator."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field, replace
import json
from pathlib import Path, PurePosixPath
import re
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
from .models import (
    CaseRecord,
    REVIEW_TIERS,
    ReviewSummary,
    RoundRecord,
    SCHEMA_VERSION,
    STAGE_ORDER,
    StageArtifact,
    StageTelemetry,
)
from .policy import RepoPolicy, load_repo_policy
from .prompts import (
    JUDGE_VERDICT_SCHEMA,
    TIER_SPECIALISTS,
    build_stage_prompt,
    infer_language_hints,
    serialize_json_schema,
)
from .render import render_case_bundle
from .sandbox import (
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
    PreFilterResult,
    PriorRoundContext,
    VerificationReport,
    build_prior_round_context,
    parse_judge_verdict,
    prefilter_candidate_claims,
    verify_judge_verdict,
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


def _normalize_relpath(relpath: str) -> str:
    norm = relpath.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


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
    diff_summary = {
        "changed_files_count": len(changed_files),
        "active_files_count": len(active_files),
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
        if rnd.status in {"completed", "degraded"}:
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
        if rnd.status in {"completed", "degraded"} and rnd.verification_report is not None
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
) -> ReviewHarness:
    name = overrides.get(stage, default_harness)
    if name not in instances:
        instances[name] = get_harness(name)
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


CONCURRENCY_PRESETS: tuple[str, ...] = ("auto", "local-serialized", "parallel")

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
            receipts_out[stage] = receipt.to_dict()
        return receipt.exit_code, receipt.stdout, receipt.stderr

    return _exec


def _should_pass_sandbox_executor(
    harness: ReviewHarness,
    *,
    explicit_executor_given: bool,
    sandbox_backend: str,
) -> bool:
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
        )
        return stage, artifact, "", f"> Stage cancelled before start.\n", err_text

    try:
        run_kwargs: dict[str, Any] = {}
        if sandbox_backend == "openshell" and isinstance(harness, CodexHarness):
            run_kwargs["container_cwd"] = sandbox_workspace_dir
            run_kwargs["skip_git_repo_check"] = True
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
    except SandboxError:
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

    def _record_outcome(
        stage_name: str,
        art: StageArtifact,
        raw: str,
        body: str,
        err: str | None,
    ) -> None:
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
        _, art, raw, body, err = _run_stage(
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
        if _is_cancelled(cancel_event):
            _notify_cancel()
            result.cancelled = True
        _record_outcome(spec.stage, art, raw, body, err)
        return result

    workers = max(1, min(max_workers, len(stages)))
    pool = ThreadPoolExecutor(max_workers=workers)
    pending: dict[Future[tuple[str, StageArtifact, str, str, str | None]], str] = {}
    try:
        for spec in stages:
            if _is_cancelled(cancel_event):
                _notify_cancel()
                result.cancelled = True
                break
            fut = pool.submit(
                _run_stage,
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
                st_name, st_art, st_raw, st_body, st_err = fut.result()
                _record_outcome(st_name, st_art, st_raw, st_body, st_err)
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
) -> dict[str, Any]:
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

    sandboxes = list(
        dict.fromkeys(r["sandbox_name"] for r in receipt_list if r.get("sandbox_name"))
    )
    if session_receipt is not None and session_receipt.sandbox_name:
        if session_receipt.sandbox_name not in sandboxes:
            sandboxes.append(session_receipt.sandbox_name)

    summary: dict[str, Any] = {
        "backend": backend,
        "custody_verified": all_custody and error is None,
        "teardown_status": teardown_status,
        "sandboxes": sandboxes,
        "stages": ordered_stages,
    }
    if session_receipt is not None and session_receipt.sandbox_name is not None:
        summary["shared_sandbox"] = True
        summary["sandbox_setup_s"] = session_receipt.sandbox_setup_s
        summary["sandbox_teardown_s"] = session_receipt.sandbox_teardown_s
        if session_receipt.staged_archive_sha256:
            summary["staged_archive_sha256"] = session_receipt.staged_archive_sha256
    if error:
        summary["error"] = error
    return summary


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
    strict_specialists: bool = False,
) -> dict[str, object]:
    """Run one tiered adversarial review round and render its Case File."""
    normalized_tier = tier.strip().lower()
    if normalized_tier not in REVIEW_TIERS:
        valid = ", ".join(REVIEW_TIERS)
        raise ValueError(f"Unsupported review tier {tier!r}; expected one of: {valid}")

    repo_path = Path(repo).resolve()
    case_path = Path(out_dir).resolve()
    overrides = dict(stage_harnesses or {})
    instances = dict(harness_instances or {})
    validated_model = validate_model_name(model)
    validated_effort = validate_effort_name(effort)
    clean_harness_models = validate_stage_value_map(
        harness_models, field_name="harness_models", validator=validate_model_name
    )
    clean_stage_models = validate_stage_value_map(
        stage_models, field_name="stage_models", validator=validate_model_name
    )
    clean_stage_efforts = validate_stage_value_map(
        stage_efforts, field_name="stage_efforts", validator=validate_effort_name
    )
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

    stage_artifacts: dict[str, StageArtifact] = {}
    used_harnesses: dict[str, str] = {}
    stage_receipts: dict[str, dict[str, Any]] = {}
    receipts_lock = threading.Lock()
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

    if resolved_tier == "skip":
        status = "skipped"
        status_reason = skip_reason
        summary = ReviewSummary(recommendation="Comment")
        sandbox_receipt_summary = _build_sandbox_receipt_summary(
            effective_sandbox_backend, stage_receipts
        )
    else:
        effective_run_explorer = (
            (resolved_tier == "deep") if run_explorer is None else bool(run_explorer)
        )
        active_specialists = (
            tuple(specialists)
            if specialists is not None
            else TIER_SPECIALISTS[resolved_tier]
        )
        planned_stages = (
            (["explorer"] if effective_run_explorer else [])
            + list(active_specialists)
            + ["verifier_judge"]
        )
        validate_explicit_stage_models(
            planned_stages,
            default_harness=harness_name,
            stage_harnesses=overrides,
            model=validated_model,
            harness_models=clean_harness_models,
            stage_models=clean_stage_models,
            allow_default_model=allow_default_model,
            instances=instances,
        )
        effective_max_workers, _, concurrency_warning = resolve_concurrency_settings(
            max_workers=max_workers,
            concurrency_preset=resolved_preset,
            stages=active_specialists,
            default_harness=harness_name,
            stage_harnesses=overrides,
            model=validated_model,
            harness_models=clean_harness_models,
            stage_models=clean_stage_models,
            explicit_max_workers=False,
        )
        if concurrency_warning and len(active_specialists) > 2:
            notes.append(concurrency_warning)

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
        ) -> StageSpec:
            h = _resolve_stage_harness(stage, harness_name, overrides, instances)
            used_harnesses[stage] = h.name
            sys_prompt, user_prompt = build_stage_prompt(
                stage,
                prompt_diff_ctx,
                round_number=round_number,
                prior_explorer=prior_explorer_text,
                explorer_dossier=explorer_dossier_text,
                specialist_reports=specialist_reports,
                title=case.title,
                repo_policy=repo_policy,
                include_language_hints=include_language_hints,
                context_pack=context_pack_md,
                pr_body=pr_body,
                prior_head_sha=effective_prior_head,
                prior_findings=prior_round_ctx.prior_findings,
                prior_resolved=prior_round_ctx.prior_resolved,
                prior_suppressed=prior_round_ctx.prior_suppressed,
                prior_dropped=(
                    prior_round_ctx.prior_dropped if stage == "verifier_judge" else None
                ),
                prefilter_summary=prefilter_summary,
                clean_pr_fast_path=clean_pr_fast_path,
            )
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
            st_model = resolve_stage_model(
                stage,
                h.name,
                default_harness=harness_name,
                model=validated_model,
                harness_models=clean_harness_models,
                stage_models=clean_stage_models,
            )
            st_effort = resolve_stage_effort(
                stage,
                effort=validated_effort,
                stage_efforts=clean_stage_efforts,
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
            )

        executor_prepared = False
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
                            _resolve_stage_harness(st, harness_name, overrides, instances),
                            explicit_executor_given=explicit_exec,
                            sandbox_backend=effective_sandbox_backend,
                        )
                        for st in planned_stages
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
                else:
                    prepare_fn = getattr(active_executor, "prepare", None)
                    if callable(prepare_fn):
                        executor_prepared = True
                        prepare_fn()

            # Stage 1: Explorer / Incremental Amendment
            exp_text: str | None = None
            if not aborted and effective_run_explorer:
                exp_spec = _build_stage_spec(
                    "explorer",
                    prior_explorer_text=prior_explorer,
                )
                exp_group = run_stage_group(
                    [exp_spec],
                    repo_path=repo_path,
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
                )
                if exp_group.cancelled:
                    exp_art = exp_group.artifacts.get("explorer")
                    if exp_art is not None:
                        _save_stage(
                            case_path,
                            round_number,
                            "explorer",
                            exp_art,
                            "> Stage 1 explorer cancelled.\n",
                            stage_artifacts,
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
                    _save_stage(
                        case_path,
                        round_number,
                        "explorer",
                        exp_art,
                        f"> {status_reason}\n",
                        stage_artifacts,
                    )
                    notes.append(status_reason)
                    summary = ReviewSummary(recommendation="Error")
                    exp_text = None
                    aborted = True
                else:
                    exp_art = exp_group.artifacts["explorer"]
                    exp_body = exp_group.bodies["explorer"]
                    _save_stage(
                        case_path,
                        round_number,
                        "explorer",
                        exp_art,
                        exp_body,
                        stage_artifacts,
                    )
                    exp_text = exp_body

            # Stage 2: Parallel Blind Specialists
            spec_outputs: dict[str, str] = {}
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
                    spec_group = run_stage_group(
                        spec_specs,
                        repo_path=repo_path,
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
                        save_outputs=True,
                        stage_label_prefix="Stage 2 specialist",
                    )
                    failed_specialists = list(spec_group.failed_stages)
                    spec_outputs = dict(spec_group.outputs)
                    if spec_group.cancelled or _is_cancelled(cancel_event):
                        _trigger_executor_cancel()
                        status = "failed"
                        status_reason = "Review run cancelled during Stage 2 specialists."
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                        aborted = True
                    elif len(failed_specialists) == len(active_specialists):
                        status = "failed"
                        status_reason = (
                            f"All Stage 2 specialists failed: {', '.join(failed_specialists)}"
                        )
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                        aborted = True
                    elif failed_specialists and strict_specialists:
                        status = "failed"
                        status_reason = (
                            "Stage 2 specialist failure in strict mode: "
                            f"{', '.join(failed_specialists)}"
                        )
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                        aborted = True

            # Stage 3: Skeptical Verification Judge + Stage 4 Deterministic Verification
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
                                and not prior_round_ctx.prior_findings
                            )

                    judge_spec = _build_stage_spec(
                        "verifier_judge",
                        explorer_dossier_text=exp_text,
                        specialist_reports=spec_outputs,
                        schema=JUDGE_VERDICT_SCHEMA,
                        prefilter_summary=stage3_prefilter_summary,
                        clean_pr_fast_path=clean_pr_fast_path,
                    )
                    judge_group = run_stage_group(
                        [judge_spec],
                        repo_path=repo_path,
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
                    )
                    if judge_group.cancelled or _is_cancelled(cancel_event):
                        _trigger_executor_cancel()
                        j_art = judge_group.artifacts.get("verifier_judge")
                        if j_art is not None:
                            _save_stage(
                                case_path,
                                round_number,
                                "verifier_judge",
                                j_art,
                                "> Stage 3 verifier_judge cancelled.\n",
                                stage_artifacts,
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
                        _save_stage(
                            case_path,
                            round_number,
                            "verifier_judge",
                            j_art,
                            j_body,
                            stage_artifacts,
                        )
                        status = "failed"
                        status_reason = judge_group.errors["verifier_judge"]
                        notes.append(status_reason)
                        summary = ReviewSummary(recommendation="Error")
                    else:
                        j_art = judge_group.artifacts["verifier_judge"]
                        j_raw = judge_group.raw_outputs["verifier_judge"]
                        t_verify = time.monotonic()
                        try:
                            judge_verdict = parse_judge_verdict(j_raw)
                            verification_report = verify_judge_verdict(
                                judge_verdict,
                                repo=repo_path,
                                diff_ctx=diff_ctx,
                                repo_policy=repo_policy,
                                prior_findings=effective_prior_findings,
                                prior_dropped_findings=prior_round_ctx.prior_dropped,
                            )
                        except JudgeParseError as exc:
                            verify_s = round(time.monotonic() - t_verify, 3)
                            fail_body = (
                                f"> Stage 3 verifier_judge output failed JSON schema parsing: {exc}\n\n"
                                f"```\n{j_raw}\n```\n"
                            )
                            _save_stage(
                                case_path,
                                round_number,
                                "verifier_judge",
                                j_art,
                                fail_body,
                                stage_artifacts,
                            )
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

                            formatted_md = _format_verification_markdown(verification_report)
                            _save_stage(
                                case_path,
                                round_number,
                                "verifier_judge",
                                j_art,
                                formatted_md,
                                stage_artifacts,
                            )
                            verification_report_dict = verification_report.to_dict()
                            summary = _summary_from_verification_report(verification_report)
                            notes.extend(verification_report.notes)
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

        sandbox_receipt_summary = _build_sandbox_receipt_summary(
            effective_sandbox_backend,
            stage_receipts,
            error=sandbox_error,
            cleanup_failed=cleanup_failed,
            session_receipt=session_cleanup_receipt,
        )
        if not sandbox_receipt_summary["custody_verified"]:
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
                            _save_stage(
                                case_path,
                                round_number,
                                "verifier_judge",
                                stage_artifacts["verifier_judge"],
                                _format_verification_markdown(verification_report),
                                stage_artifacts,
                            )
                    elif verification_report_dict is not None:
                        verification_report_dict["recommendation"] = "Comment"

    used_models: dict[str, str] = {}
    used_efforts: dict[str, str] = {}
    for st_name, art in stage_artifacts.items():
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

    round_record = RoundRecord(
        round_number=round_number,
        created_at=utc_now_iso(),
        base_sha=diff_ctx.base_sha,
        head_sha=diff_ctx.head_sha,
        prior_head_sha=effective_prior_head,
        harness=harness_name,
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
    )
    case.rounds.append(round_record)
    save_round_record(case_path, round_record)
    save_case(case_path, case)
    t_render = time.monotonic()
    rendered = render_case_bundle(case_path, case)
    round_record.render_s = round(time.monotonic() - t_render, 3)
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
        "tier": resolved_tier,
        "resolved_tier": resolved_tier,
        "review_tier": normalized_tier,
        "sandbox_backend": effective_sandbox_backend,
        "sandbox_receipt": sandbox_receipt_summary,
        "policy_warnings": policy_warnings,
        "language_hints": language_hints,
        "diff_summary": diff_summary,
        "timings": {
            "diff_collect_s": round_record.diff_collect_s,
            "policy_load_s": round_record.policy_load_s,
            "context_pack_s": round_record.context_pack_s,
            "verify_s": round_record.verify_s,
            "render_s": round_record.render_s,
        },
        "notes": notes,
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
