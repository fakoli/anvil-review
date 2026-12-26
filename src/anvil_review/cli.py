"""Thin CLI interface for Anvil Review."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
from typing import Any, Callable, Sequence

from .case_upload import upload_case, validate_case_remote
from .case_store import load_or_create_case
from .compare import (
    CompareConfigError,
    ComparisonThresholds,
    load_candidate_matrix,
    parse_candidate_spec,
    render_comparison_markdown,
    run_corpus_comparison,
    run_diff_comparison,
    write_comparison_bundle,
)
from .coordinator import (
    CoordinatorConfig,
    CoordinatorError,
    NoOpPublisher,
    ReviewCoordinator,
    ReviewPublisher,
)
from .eval_harness import (
    DEFAULT_ABLATION_PROFILES,
    EVAL_PROFILES,
    format_ablation_markdown,
    run_ablation,
    run_evaluation,
    write_eval_receipt,
)
from .github_app import (
    AppServers,
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    GitHubAppConfig,
    _validate_public_base_url,
    create_app_servers,
    route_github_event,
    verify_webhook_signature,
)
from .github_client import (
    GitHubAPIError,
    GitHubAppClient,
    GitHubAuthError,
    load_private_key_pem,
)
from .github_publisher import GitHubReviewPublisher
from .git_context import collect_diff_context
from .harnesses import (
    HarnessError,
    get_harness,
    probe_harnesses,
    reject_host_harness,
    validate_effort_name,
    validate_model_name,
    validate_stage_value_map,
)
from .host_harness import HostProtocolError
from .doctor import format_doctor_text, run_harness_doctor
from .init_wizard import (
    ContractDocSpec,
    InitConfig,
    InitResult,
    apply_init_plan,
    build_init_plan,
    detect_git_root,
    detect_repo_candidates,
    format_init_result_text,
    parse_contract_doc_arg,
    parse_harnesses_arg,
    parse_label_arg,
    run_interactive_init,
)
from .models import REVIEW_TIERS, SCHEMA_VERSION
from .pipeline import (
    CONCURRENCY_PRESETS,
    _resolve_tier_and_diff_summary,
    resolve_concurrency_settings,
    run_review_pipeline,
)
from .policy import RepoPolicy, load_repo_policy
from .pricing import format_cost_usd
from .profile import format_profile_text, profile_case_dir, profile_eval_receipt
from .prompts import TIER_SPECIALISTS
from .queue_store import QueueStore
from .redact import redact_data, redact_text
from .render import render_case_bundle
from .sandbox import SandboxConfig, SandboxError
from .user_config import (
    UserReviewDefaults,
    load_user_review_defaults,
    reject_disabled_harnesses,
    resolve_defaults_for_tier,
    resolve_merged_defaults_for_tier,
    resolve_no_repo_config,
    resolve_user_config_path,
)
from .validate import (
    combine_validation_reports,
    validate_case_dir,
    validate_comparison_receipt,
    validate_corpus_manifest,
    validate_eval_receipt,
)
from .verify import DEFAULT_MAX_INLINE_COMMENTS


@dataclass(slots=True)
class ServeRuntime:
    """Resolved runtime components for ``anvil-review serve``."""

    app_config: GitHubAppConfig
    coordinator_config: CoordinatorConfig
    store: QueueStore
    publisher: ReviewPublisher
    coordinator: ReviewCoordinator
    client: GitHubAppClient | None
    cases_dir: Path
    github_configured: bool


_HARNESS_MODEL_ENV_VARS: tuple[tuple[str, str], ...] = (
    ("claude", "ANVIL_REVIEW_MODEL_CLAUDE"),
    ("codex", "ANVIL_REVIEW_MODEL_CODEX"),
    ("agy", "ANVIL_REVIEW_MODEL_AGY"),
    ("pi", "ANVIL_REVIEW_MODEL_PI"),
)


def _parse_kv_overrides(
    items: Sequence[str],
    *,
    flag_name: str,
    spec_label: str,
) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"Expected {spec_label} for {flag_name}, got {item!r}")
        key_raw, val_raw = item.split("=", 1)
        key = key_raw.strip()
        val = val_raw.strip()
        if not key or not val:
            raise ValueError(
                f"Expected non-empty {spec_label} for {flag_name}, got {item!r}"
            )
        out[key] = val
    return out


def _parse_stage_overrides(items: Sequence[str]) -> dict[str, str]:
    return _parse_kv_overrides(
        items, flag_name="--stage-harness", spec_label="STAGE=HARNESS"
    )


def _parse_stage_overrides_for_args(args: argparse.Namespace) -> dict[str, str]:
    overrides = _parse_stage_overrides(getattr(args, "stage_harness", ()))
    adj_harness = getattr(args, "adjudicator_harness", None)
    if adj_harness is not None:
        norm_adj = str(adj_harness).strip()
        if not norm_adj:
            raise ValueError("--adjudicator-harness must not be empty")
        existing = overrides.get("verifier_judge")
        if existing is not None and existing != norm_adj:
            raise ValueError(
                "Conflicting Stage 3 verifier_judge harness from "
                "--adjudicator-harness and --stage-harness verifier_judge=..."
            )
        overrides["verifier_judge"] = norm_adj
    return overrides


def _resolve_cli_model_config(
    args: argparse.Namespace,
) -> tuple[str | None, str | None, dict[str, str], dict[str, str], dict[str, str], bool]:
    raw_model = args.model
    if raw_model is None:
        env_model = os.environ.get("ANVIL_REVIEW_MODEL")
        if env_model is not None and env_model != "":
            raw_model = env_model
    model = validate_model_name(raw_model, field_name="model")
    effort = validate_effort_name(args.effort, field_name="effort")

    raw_harness_models: dict[str, str] = {}
    for harness_key, env_var in _HARNESS_MODEL_ENV_VARS:
        env_val = os.environ.get(env_var)
        if env_val is not None and env_val != "":
            raw_harness_models[harness_key] = env_val
    cli_harness_models = _parse_kv_overrides(
        getattr(args, "harness_model", ()),
        flag_name="--harness-model",
        spec_label="HARNESS=MODEL",
    )
    raw_harness_models.update(cli_harness_models)
    harness_models = validate_stage_value_map(
        raw_harness_models,
        field_name="harness_models",
        validator=validate_model_name,
    )

    stage_models = validate_stage_value_map(
        _parse_kv_overrides(
            getattr(args, "stage_model", ()),
            flag_name="--stage-model",
            spec_label="STAGE=MODEL",
        ),
        field_name="stage_models",
        validator=validate_model_name,
    )
    stage_efforts = validate_stage_value_map(
        _parse_kv_overrides(
            getattr(args, "stage_effort", ()),
            flag_name="--stage-effort",
            spec_label="STAGE=EFFORT",
        ),
        field_name="stage_efforts",
        validator=validate_effort_name,
    )
    adj_model = validate_model_name(
        getattr(args, "adjudicator_model", None),
        field_name="adjudicator_model",
    )
    if adj_model is not None:
        existing_m = stage_models.get("verifier_judge")
        if existing_m is not None and existing_m != adj_model:
            raise ValueError(
                "Conflicting Stage 3 verifier_judge model from "
                "--adjudicator-model and --stage-model verifier_judge=..."
            )
        stage_models["verifier_judge"] = adj_model

    adj_effort = validate_effort_name(
        getattr(args, "adjudicator_effort", None),
        field_name="adjudicator_effort",
    )
    if adj_effort is not None:
        existing_e = stage_efforts.get("verifier_judge")
        if existing_e is not None and existing_e != adj_effort:
            raise ValueError(
                "Conflicting Stage 3 verifier_judge effort from "
                "--adjudicator-effort and --stage-effort verifier_judge=..."
            )
        stage_efforts["verifier_judge"] = adj_effort

    allow_default_model = bool(getattr(args, "allow_default_model", False))
    return (
        model,
        effort,
        harness_models,
        stage_models,
        stage_efforts,
        allow_default_model,
    )


def _add_model_selection_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--harness-model",
        action="append",
        default=[],
        help="Pin model for a specific harness (HARNESS=MODEL; repeatable)",
    )
    parser.add_argument(
        "--stage-model",
        action="append",
        default=[],
        help="Pin model for a specific pipeline stage (STAGE=MODEL; repeatable)",
    )
    parser.add_argument(
        "--stage-effort",
        action="append",
        default=[],
        help="Override reasoning/effort for a specific stage (STAGE=EFFORT; repeatable)",
    )
    parser.add_argument(
        "--adjudicator-harness",
        default=None,
        action=_TrackExplicitAction,
        help="Independent Stage 3 frontier adjudicator harness (shorthand for --stage-harness verifier_judge=HARNESS)",
    )
    parser.add_argument(
        "--adjudicator-model",
        default=None,
        action=_TrackExplicitAction,
        help="Stage 3 adjudicator model (shorthand for --stage-model verifier_judge=MODEL)",
    )
    parser.add_argument(
        "--adjudicator-effort",
        default=None,
        action=_TrackExplicitAction,
        help="Stage 3 adjudicator reasoning/effort (shorthand for --stage-effort verifier_judge=EFFORT)",
    )
    parser.add_argument(
        "--allow-default-model",
        action="store_true",
        default=False,
        help="Allow non-mock harnesses to fall back to CLI default models when unpinned",
    )


def _resolve_default_out_dir(repo: str, base_ref: str, head_ref: str) -> Path:
    """Return a persistent outside-repo Case File directory keyed by repo, base, and branch."""
    repo_path = Path(repo).resolve()
    ref_key = head_ref
    if head_ref == "HEAD":
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_path), "rev-parse", "--abbrev-ref", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            branch = proc.stdout.strip()
            if proc.returncode == 0 and branch and branch != "HEAD":
                ref_key = branch
        except (OSError, subprocess.SubprocessError):
            pass

    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", repo_path.name or "repo").strip("-") or "repo"
    digest = hashlib.sha256(
        f"{repo_path}\0{base_ref}\0{ref_key}".encode("utf-8")
    ).hexdigest()[:12]
    return Path(tempfile.gettempdir()) / "anvil-review-cases" / f"{slug}-{digest}"


def _reset_case_dir_for_fresh_run(out_path: Path) -> None:
    """Clear an existing Case File directory when `--fresh` is requested."""
    if not out_path.exists():
        return
    if not out_path.is_dir():
        raise ValueError(f"--out path is not a directory: {out_path}")
    has_entries = any(out_path.iterdir())
    if has_entries and not (out_path / "case.json").is_file():
        raise ValueError(
            f"--fresh refused: {out_path} is non-empty and does not contain case.json"
        )
    for rel_dir in ("rounds", "reports", "assets", ".host"):
        target_dir = out_path / rel_dir
        if target_dir.is_dir() and not target_dir.is_symlink():
            shutil.rmtree(target_dir)
    for rel_file in ("case.json", "case.html", "case.md", "pr-comment.md", ".case.lock"):
        target_file = out_path / rel_file
        if target_file.exists() or target_file.is_symlink():
            target_file.unlink()


def _add_openshell_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--sandbox-backend",
        choices=("local", "openshell"),
        default="local",
        action=_TrackExplicitAction,
        help="Execution isolation backend",
    )
    parser.add_argument(
        "--openshell-binary",
        default="openshell",
        help="OpenShell CLI binary name or path",
    )
    parser.add_argument(
        "--openshell-gateway",
        default=None,
        help="Optional OpenShell gateway name",
    )
    parser.add_argument(
        "--openshell-template",
        default=None,
        help="Optional OpenShell sandbox template",
    )
    parser.add_argument(
        "--openshell-from",
        default=None,
        help="Optional OpenShell sandbox image reference or rootfs archive (.tar/.tar.gz/.tgz)",
    )
    parser.add_argument(
        "--openshell-policy",
        default=None,
        help="Optional OpenShell policy YAML/JSON file path",
    )
    parser.add_argument(
        "--openshell-provider",
        action="append",
        default=[],
        help="OpenShell provider attachment (repeatable)",
    )
    parser.add_argument(
        "--openshell-cpu",
        default=None,
        help="Optional OpenShell CPU allocation",
    )
    parser.add_argument(
        "--openshell-memory",
        default=None,
        help="Optional OpenShell memory allocation",
    )


def _build_sandbox_config(args: argparse.Namespace) -> SandboxConfig:
    try:
        return SandboxConfig(
            backend=args.sandbox_backend,
            openshell_binary=args.openshell_binary,
            gateway=args.openshell_gateway,
            template=args.openshell_template,
            from_image=args.openshell_from,
            policy_path=args.openshell_policy,
            providers=tuple(args.openshell_provider),
            cpu=args.openshell_cpu,
            memory=args.openshell_memory,
        )
    except SandboxError as exc:
        raise ValueError(str(exc)) from exc


class _TrackExplicitAction(argparse.Action):
    """Store value while recording whether the flag was explicitly supplied."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        del parser, option_string
        setattr(namespace, self.dest, values)
        setattr(namespace, f"_{self.dest}_explicit", True)


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for ``anvil-review``."""
    parser = argparse.ArgumentParser(
        prog="anvil-review",
        description="Cleanroom multi-harness adversarial code-review pipeline",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_h = sub.add_parser("harnesses", help="Inspect available local CLI harnesses")
    p_h.add_argument(
        "--doctor",
        action="store_true",
        default=False,
        help="Run zero-LLM headless MCP preflight, launcher lint, and config/pricing checks",
    )
    p_h.add_argument(
        "--repo",
        default=None,
        help="Optional git repository path to audit base_sha:.anvil-review.toml (--doctor only)",
    )
    p_h.add_argument(
        "--base",
        default="HEAD",
        action=_TrackExplicitAction,
        help="Base git ref/SHA when --repo is passed with --doctor (default: HEAD)",
    )
    p_h.add_argument(
        "--no-repo-config",
        action="store_true",
        default=False,
        help="Ignore repository [defaults] when --repo is passed with --doctor",
    )
    p_h.add_argument(
        "--home-dir",
        default=None,
        help="Override user home directory for config and MCP discovery (--doctor only)",
    )
    p_h.add_argument(
        "--mcp-timeout",
        type=float,
        default=3.0,
        action=_TrackExplicitAction,
        help="Per-server headless MCP handshake timeout in seconds (default: 3.0, --doctor only)",
    )
    p_h.add_argument(
        "--skip-mcp-probe",
        action="store_true",
        default=False,
        help="Skip spawning stdio MCP server handshake probes (--doctor only)",
    )
    p_h.add_argument(
        "--canary",
        action="store_true",
        default=False,
        help="Run opt-in live 1-turn latency canary across configured harnesses (--doctor only)",
    )
    p_h.add_argument(
        "--canary-timeout",
        type=int,
        default=45,
        action=_TrackExplicitAction,
        help="Per-role timeout in seconds for --canary (default: 45)",
    )
    p_h.add_argument(
        "--strict",
        action="store_true",
        default=False,
        help="Treat doctor warnings as failures (--doctor only)",
    )
    p_h.add_argument(
        "--no-user-config",
        action="store_true",
        default=False,
        help="Ignore operator defaults from ~/.config/anvil-review/config.toml",
    )
    p_h.add_argument("--json", action="store_true", help="Emit JSON output")

    p_init = sub.add_parser(
        "init",
        help="Interactive setup wizard for harness skills, agents, and .anvil-review.toml",
    )
    p_init.add_argument("--repo", default=".", help="Target repository directory (default: .)")
    p_init.add_argument(
        "--scope",
        choices=("both", "repo", "global"),
        default=None,
        help="Deployment scope (both, repo, or global)",
    )
    p_init.add_argument(
        "--harnesses",
        default=None,
        help="Comma-separated harnesses (claude,codex,agy,pi,hermes), 'all', or 'none'",
    )
    p_init.add_argument(
        "--always-include",
        action="append",
        default=None,
        help="Always-included repo policy/contract doc path (repeatable, or 'none')",
    )
    p_init.add_argument(
        "--charter-doc",
        default=None,
        help="Charter doc path read from base_sha (or 'none')",
    )
    p_init.add_argument(
        "--contract-doc",
        action="append",
        default=None,
        help="Scoped contract doc mapping GLOB1,GLOB2=DOC[:MAX_BYTES] (repeatable, or 'none')",
    )
    p_init.add_argument(
        "--ignore-path",
        action="append",
        default=None,
        help="Glob pattern to exclude from review (repeatable, or 'none')",
    )
    p_init.add_argument(
        "--label",
        action="append",
        default=None,
        help="PR label rule LABEL=GLOB1,GLOB2 (repeatable, or 'none')",
    )
    p_init.add_argument(
        "--max-inline-comments",
        type=int,
        default=DEFAULT_MAX_INLINE_COMMENTS,
        help="Maximum inline PR comments per round",
    )
    p_init.add_argument(
        "--enable-charter-gate",
        action="store_true",
        default=False,
        help="Enable opt-in Stage 0.5 Charter & Scope early-stop gate",
    )
    p_init.add_argument(
        "--charter-max-subsystems",
        type=int,
        default=None,
        help="Optional max_subsystems threshold for Stage 0.5 Charter Gate",
    )
    p_init.add_argument(
        "--home-dir",
        default=None,
        help="Override home directory for global harness skill installation",
    )
    p_init.add_argument(
        "--hermes-home",
        default=None,
        help="Override Hermes home directory (default: $HERMES_HOME or ~/.hermes)",
    )
    p_init.add_argument(
        "--no-comparison-skill",
        action="store_true",
        default=False,
        help="Skip installing anvil-review-model-comparison in global scope",
    )
    p_init.add_argument(
        "--no-hermes-profiles",
        action="store_true",
        default=False,
        help="Skip installing into detected Hermes profile subdirectories",
    )
    p_init.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Preview planned file writes and .anvil-review.toml without modifying disk",
    )
    p_init.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=False,
        help="Run non-interactively using flags and detected repository defaults",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="Overwrite differing existing files cleanly (atomic replace)",
    )
    p_init.add_argument("--json", action="store_true", help="Emit JSON output")

    p_run = sub.add_parser("run", help="Run adversarial review and render Case File")
    p_run.add_argument("--repo", required=True, help="Target git repository path")
    p_run.add_argument("--base", required=True, help="Base git ref/SHA to diff against")
    p_run.add_argument("--head", default="HEAD", help="Head git ref/SHA or WORKTREE")
    p_run.add_argument(
        "--out",
        default=None,
        help="Output Case File directory (defaults to persistent per-branch dir for Round 2+ delta convergence)",
    )
    p_run.add_argument(
        "--fresh",
        action="store_true",
        default=False,
        help="Clear an existing Case File directory and start fresh at Round 1",
    )
    p_run.add_argument("--harness", default="claude", action=_TrackExplicitAction, help="Default CLI harness")
    p_run.add_argument(
        "--stage-harness",
        action="append",
        default=[],
        help="Override harness for one stage (STAGE=HARNESS)",
    )
    p_run.add_argument("--model", default=None, action=_TrackExplicitAction, help="Explicit model for default harness")
    p_run.add_argument("--effort", default=None, action=_TrackExplicitAction, help="Optional reasoning/effort override")
    p_run.add_argument(
        "--fallback-harness",
        default=None,
        action=_TrackExplicitAction,
        help="Fallback CLI harness used when the primary default harness fails",
    )
    p_run.add_argument(
        "--fallback-model",
        default=None,
        action=_TrackExplicitAction,
        help="Explicit model for --fallback-harness",
    )
    p_run.add_argument(
        "--fallback-effort",
        default=None,
        action=_TrackExplicitAction,
        help="Optional reasoning/effort override for --fallback-harness",
    )
    p_run.add_argument(
        "--adjudicator-fallback-harness",
        default=None,
        action=_TrackExplicitAction,
        help="Fallback CLI harness used specifically when the adjudicator (verifier_judge) fails",
    )
    p_run.add_argument(
        "--adjudicator-fallback-model",
        default=None,
        action=_TrackExplicitAction,
        help="Explicit model for --adjudicator-fallback-harness",
    )
    p_run.add_argument(
        "--adjudicator-fallback-effort",
        default=None,
        action=_TrackExplicitAction,
        help="Optional reasoning/effort override for --adjudicator-fallback-harness",
    )
    p_run.add_argument(
        "--max-cost-usd",
        type=float,
        default=None,
        action=_TrackExplicitAction,
        help="Optional per-round USD spend cap (stops launching new stages when exceeded)",
    )
    _add_model_selection_flags(p_run)
    p_run.add_argument("--title", default="", help="Optional Case File title")
    p_run.add_argument("--timeout", type=int, default=300, action=_TrackExplicitAction, help="Per-stage timeout seconds")
    p_run.add_argument(
        "--max-workers",
        type=int,
        default=4,
        action=_TrackExplicitAction,
        help="Max parallel specialists",
    )
    p_run.add_argument(
        "--concurrency-preset",
        choices=CONCURRENCY_PRESETS,
        default="auto",
        action=_TrackExplicitAction,
        help="Stage 2 concurrency preset (auto, local-serialized, parallel)",
    )
    p_run.add_argument(
        "--tier",
        choices=REVIEW_TIERS,
        default="auto",
        action=_TrackExplicitAction,
        help="Review depth tier (auto, skip, light, standard, deep)",
    )
    p_run.add_argument(
        "--stages",
        default=None,
        help="Comma-separated specialist stages to run in Stage 2 (overrides tier specialists)",
    )
    _add_openshell_flags(p_run)
    p_run.add_argument(
        "--public-base-url",
        default=None,
        help="Optional public HTTP/HTTPS base URL for Case File links",
    )
    p_run.add_argument(
        "--no-language-hints",
        action="store_true",
        help="Disable language-specific review hint overlays",
    )
    p_run.add_argument(
        "--no-tools",
        action="store_true",
        default=False,
        help="Disable interactive harness tools for Pi (single-shot review from diff and Stage 0 Context Pack)",
    )
    p_run.add_argument(
        "--strict-specialists",
        action="store_true",
        help="Fail the review round if any Stage 2 specialist fails",
    )
    p_run.add_argument(
        "--evidence-provenance",
        action="store_true",
        default=False,
        help="Run opt-in isolated Stage 2 claim-vs-evidence provenance lane",
    )
    p_run.add_argument(
        "--escalation-stage-model",
        default=None,
        action=_TrackExplicitAction,
        help="Optional escalated model for Stage 3 verifier_judge on medium_high risk rounds",
    )
    p_run.add_argument(
        "--verification-plan",
        action="store_true",
        default=False,
        help="Generate a blind post-Approve live/hardware verification plan when blockers == 0",
    )
    p_run.add_argument(
        "--host-dir",
        default=None,
        help="Work-order directory for host-delegated stages (default: <out>/.host)",
    )
    p_run.add_argument(
        "--trust",
        choices=("trusted", "untrusted"),
        default="trusted",
        help="Input trust classification (default: trusted; 'untrusted' rejects host harness)",
    )
    p_run.add_argument(
        "--no-user-config",
        action="store_true",
        default=False,
        help="Ignore operator defaults from ~/.config/anvil-review/config.toml",
    )
    p_run.add_argument(
        "--no-repo-config",
        action="store_true",
        default=False,
        help="Ignore [defaults] execution settings from repository base_sha:.anvil-review.toml",
    )
    p_run.add_argument("--json", action="store_true", help="Emit JSON summary")

    p_ren = sub.add_parser("render", help="Re-render static HTML/Markdown from an existing Case File")
    p_ren.add_argument("--case-dir", required=True, help="Existing Case File directory")
    p_ren.add_argument(
        "--public-base-url",
        default=None,
        help="Optional public HTTP/HTTPS base URL for Case File links",
    )
    p_ren.add_argument("--case-remote", help="Publish this case to a named rclone remote:bucket[/prefix]")
    p_ren.add_argument("--json", action="store_true", help="Emit JSON output")

    p_wh = sub.add_parser("webhook-check", help="Dry-run GitHub webhook signature & routing")
    p_wh.add_argument("--event", required=True, help="GitHub event header (e.g. pull_request)")
    p_wh.add_argument("--payload", required=True, help="Path to JSON payload file")
    p_wh.add_argument("--signature", default=None, help="Optional X-Hub-Signature-256 value")
    p_wh.add_argument("--secret-env", default=None, help="Env var holding webhook secret")
    p_wh.add_argument(
        "--bot-mention",
        default="@anvil-review",
        help="Bot mention trigger (also determines trusted `<slug>[bot]` author for parent finding markers)",
    )
    p_wh.add_argument(
        "--opt-out-tag",
        default="#anvil-review:ignore",
        help="Opt-out marker tag",
    )
    p_wh.add_argument("--json", action="store_true", help="Emit JSON output")

    p_srv = sub.add_parser("serve", help="Run loopback webhook listener, Case File server, and queue coordinator")
    p_srv.add_argument("--case-remote", help="Publish each review to a named rclone remote:bucket[/prefix]")
    p_srv.add_argument("--bind-host", default="127.0.0.1", help="Loopback bind IP (default 127.0.0.1)")
    p_srv.add_argument("--bind-port", type=int, default=8787, help="Webhook HTTP bind port")
    p_srv.add_argument(
        "--cases-bind-port",
        type=int,
        default=None,
        help="Optional separate port for read-only static Case File serving",
    )
    p_srv.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Allow binding to a non-loopback address",
    )
    p_srv.add_argument(
        "--public-base-url",
        default=None,
        help="Optional public HTTP/HTTPS base URL for Case File links",
    )
    p_srv.add_argument(
        "--cases-dir",
        default=".anvil-review/cases",
        help="Root directory for rendered Case Files",
    )
    p_srv.add_argument(
        "--db-path",
        default=".anvil-review/queue.sqlite3",
        help="SQLite queue database path",
    )
    p_srv.add_argument(
        "--debounce-seconds",
        type=float,
        default=15.0,
        help="Per-PR webhook debounce window in seconds",
    )
    p_srv.add_argument(
        "--max-webhook-body-bytes",
        type=int,
        default=DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        help="Maximum allowed webhook request body size in bytes",
    )
    p_srv.add_argument(
        "--max-workers",
        type=int,
        default=2,
        help="Maximum concurrent PR review jobs",
    )
    p_srv.add_argument("--harness", default="claude", help="Default CLI harness")
    p_srv.add_argument(
        "--stage-harness",
        action="append",
        default=[],
        help="Override harness for one stage (STAGE=HARNESS)",
    )
    p_srv.add_argument(
        "--tier",
        choices=REVIEW_TIERS,
        default="auto",
        help="Default review depth tier",
    )
    p_srv.add_argument("--model", default=None, help="Explicit model for default harness")
    p_srv.add_argument("--effort", default=None, help="Optional reasoning/effort override")
    p_srv.add_argument(
        "--fallback-harness",
        default=None,
        help="Fallback CLI harness used when the primary default harness fails",
    )
    p_srv.add_argument(
        "--fallback-model",
        default=None,
        help="Explicit model for --fallback-harness",
    )
    p_srv.add_argument(
        "--fallback-effort",
        default=None,
        help="Optional reasoning/effort override for --fallback-harness",
    )
    p_srv.add_argument(
        "--adjudicator-fallback-harness",
        default=None,
        help="Fallback CLI harness used specifically when the adjudicator (verifier_judge) fails",
    )
    p_srv.add_argument(
        "--adjudicator-fallback-model",
        default=None,
        help="Explicit model for --adjudicator-fallback-harness",
    )
    p_srv.add_argument(
        "--adjudicator-fallback-effort",
        default=None,
        help="Optional reasoning/effort override for --adjudicator-fallback-harness",
    )
    p_srv.add_argument(
        "--max-cost-usd",
        type=float,
        default=None,
        help="Optional per-round USD spend cap (stops launching new stages when exceeded)",
    )
    p_srv.add_argument(
        "--escalation-stage-model",
        default=None,
        help="Optional escalated model for Stage 3 verifier_judge on medium_high risk rounds",
    )
    _add_model_selection_flags(p_srv)
    p_srv.add_argument("--timeout", type=int, default=300, help="Per-stage timeout seconds")
    _add_openshell_flags(p_srv)
    p_srv.add_argument(
        "--allow-unsandboxed-reviews",
        action="store_true",
        default=False,
        help="Allow running non-mock serve PR reviews without OpenShell isolation (all-mock configs are exempt)",
    )
    p_srv.add_argument("--repos-dir", default=None, help="Optional local bare/mirror repos root")
    p_srv.add_argument(
        "--repo-url-template",
        default=None,
        help="Optional git clone URL template ({repo_full_name}, {owner}, {repo})",
    )
    p_srv.add_argument(
        "--bot-mention",
        default="@anvil-review",
        help="Bot mention trigger (also determines trusted `<slug>[bot]` author for parent finding markers)",
    )
    p_srv.add_argument(
        "--opt-out-tag",
        default="#anvil-review:ignore",
        help="Opt-out marker tag",
    )
    p_srv.add_argument("--app-id", default=None, help="Optional GitHub App ID")
    p_srv.add_argument(
        "--app-id-env",
        default="ANVIL_REVIEW_APP_ID",
        help="Env var holding GitHub App ID",
    )
    p_srv.add_argument(
        "--webhook-secret-env",
        default="ANVIL_REVIEW_WEBHOOK_SECRET",
        help="Env var holding GitHub webhook secret",
    )
    p_srv.add_argument(
        "--private-key-path",
        default=None,
        help="Path to GitHub App PEM private key file (or ANVIL_REVIEW_PRIVATE_KEY_PATH env)",
    )
    p_srv.add_argument(
        "--private-key-env",
        default="ANVIL_REVIEW_PRIVATE_KEY_PEM",
        help="Env var holding GitHub App PEM private key",
    )
    p_srv.add_argument(
        "--api-base-url",
        default="https://api.github.com",
        help="GitHub REST API base URL",
    )
    p_srv.add_argument("--check-name", default="Anvil Review", help="GitHub Check Run name")
    p_srv.add_argument(
        "--max-inline-comments",
        type=int,
        default=DEFAULT_MAX_INLINE_COMMENTS,
        help="Maximum inline review comments per round",
    )
    p_srv.add_argument(
        "--no-repo-activity",
        action="store_true",
        help="Disable bounded Stage 0 repo activity / overlap surfacing in explorer prompts",
    )
    p_srv.add_argument(
        "--no-tools",
        action="store_true",
        default=False,
        help="Disable interactive harness tools for Pi (single-shot review from diff and Stage 0 Context Pack)",
    )
    p_srv.add_argument(
        "--check-config",
        action="store_true",
        help="Validate configuration and exit without binding ports",
    )
    p_srv.add_argument(
        "--no-user-config",
        action="store_true",
        default=False,
        help="Ignore operator defaults from ~/.config/anvil-review/config.toml",
    )
    p_srv.add_argument(
        "--no-repo-config",
        action="store_true",
        default=False,
        help="Ignore [defaults] execution settings from repository base_sha:.anvil-review.toml",
    )
    p_srv.add_argument("--json", action="store_true", help="Emit JSON output")

    p_eval = sub.add_parser("eval", help="Run empirical corpus evaluation or stage ablation")
    p_eval.add_argument("--manifest", required=True, help="Path to corpus manifest JSON")
    p_eval.add_argument("--out", default=None, help="Optional output JSON receipt path")
    p_eval.add_argument(
        "--markdown-out",
        default=None,
        help="Optional output Markdown ablation table path",
    )
    p_eval.add_argument(
        "--ablation",
        action="store_true",
        help="Run multi-profile stage-count ablation",
    )
    p_eval.add_argument(
        "--profile",
        default="standard_3spec",
        choices=tuple(EVAL_PROFILES.keys()),
        help="Single evaluation profile name",
    )
    p_eval.add_argument(
        "--profiles",
        default=None,
        help="Comma-separated list of ablation profile names",
    )
    p_eval.add_argument(
        "--select-profile",
        default=None,
        help="Explicitly select a winning ablation profile",
    )
    p_eval.add_argument("--harness", default="claude", help="Default review CLI harness")
    p_eval.add_argument("--model", default=None, help="Explicit review model for default harness")
    p_eval.add_argument("--effort", default=None, help="Optional reasoning/effort override")
    _add_model_selection_flags(p_eval)
    p_eval.add_argument(
        "--stage-harness",
        action="append",
        default=[],
        help="Override harness for one stage (STAGE=HARNESS)",
    )
    p_eval.add_argument("--judge-harness", default=None, help="Optional evaluation judge harness")
    p_eval.add_argument("--judge-model", default=None, help="Optional evaluation judge model")
    p_eval.add_argument("--judge-effort", default=None, help="Optional evaluation judge reasoning/effort level")
    p_eval.add_argument(
        "--adjudicate-unmatched",
        action="store_true",
        help="Use an independent cross-family judge harness to adjudicate unmatched defect-PR findings",
    )
    p_eval.add_argument(
        "--no-independent-judge",
        action="store_true",
        help="Disable independent-judge enforcement",
    )
    p_eval.add_argument(
        "--sandbox-backend",
        choices=("local", "openshell"),
        default="local",
        help="Execution isolation backend",
    )
    p_eval.add_argument("--timeout", type=int, default=300, help="Per-stage timeout seconds")
    p_eval.add_argument(
        "--max-workers",
        type=int,
        default=4,
        action=_TrackExplicitAction,
        help="Max parallel specialists",
    )
    p_eval.add_argument(
        "--concurrency-preset",
        choices=CONCURRENCY_PRESETS,
        default="auto",
        help="Stage 2 concurrency preset (auto, local-serialized, parallel)",
    )
    p_eval.add_argument("--out-dir", default=None, help="Optional evaluation Case Files output dir")
    p_eval.add_argument(
        "--no-user-config",
        action="store_true",
        default=False,
        help="Ignore operator defaults from ~/.config/anvil-review/config.toml",
    )
    p_eval.add_argument("--json", action="store_true", help="Emit JSON output")

    p_cmp = sub.add_parser(
        "compare",
        help="Compare multiple models/harnesses side-by-side on one diff or frozen corpus",
    )
    p_cmp.add_argument("--repo", default=None, help="Target git repo path for single-diff comparison")
    p_cmp.add_argument("--base", default=None, help="Base git ref/SHA (required with --repo)")
    p_cmp.add_argument("--head", default="HEAD", help="Head git ref/SHA or WORKTREE (for --repo)")
    p_cmp.add_argument("--manifest", default=None, help="Frozen corpus manifest JSON for corpus comparison")
    p_cmp.add_argument("--matrix", default=None, help="Path to TOML/JSON candidate matrix config")
    p_cmp.add_argument(
        "--candidate",
        action="append",
        default=[],
        help="Candidate key=value spec (e.g. name=base,harness=claude,model=claude-opus-5-5,effort=medium)",
    )
    p_cmp.add_argument("--baseline", default=None, help="Baseline candidate name")
    p_cmp.add_argument(
        "--baseline-receipt",
        default=None,
        help="Optional measured eval receipt JSON to load as frozen baseline (--manifest mode only)",
    )
    p_cmp.add_argument(
        "--baseline-profile",
        default=None,
        help="Optional profile name inside --baseline-receipt",
    )
    p_cmp.add_argument("--title", default="", help="Comparison report title")
    p_cmp.add_argument("--out-dir", default=None, help="Output directory for candidate Case Files & comparison.{json,md,html}")
    p_cmp.add_argument("--out", default=None, help="Optional output comparison receipt JSON path")
    p_cmp.add_argument("--markdown-out", default=None, help="Optional output Markdown report path")
    p_cmp.add_argument("--html-out", default=None, help="Optional output HTML report path")
    p_cmp.add_argument("--line-tolerance", type=int, default=None, help="Line tolerance for matching findings")
    p_cmp.add_argument("--adjudicate", "--adjudicate-unmatched", dest="adjudicate", action="store_true", help="Run cross-family judge adjudication")
    p_cmp.add_argument("--judge-harness", default=None, help="Cross-family judge CLI harness")
    p_cmp.add_argument("--judge-model", default=None, help="Cross-family judge model")
    p_cmp.add_argument("--judge-effort", default=None, help="Cross-family judge reasoning/effort")
    p_cmp.add_argument("--allow-default-model", action="store_true", help="Allow default unpinned models")
    p_cmp.add_argument("--no-independent-judge", action="store_true", help="Disable independent-judge enforcement")
    p_cmp.add_argument("--no-language-hints", action="store_true", help="Disable language hint overlays in diff mode")
    p_cmp.add_argument("--min-precision", type=int, default=None, help="Corpus gate: min precision %% (default 75)")
    p_cmp.add_argument("--min-recall", type=int, default=None, help="Corpus gate: min recall %% (default 50)")
    p_cmp.add_argument("--max-clean-fpr", type=int, default=None, help="Corpus gate: max clean PR FPR %% (default 10)")
    p_cmp.add_argument("--max-p50-latency", type=int, default=None, help="Corpus gate: max p50 latency (s) (default 360)")
    p_cmp.add_argument("--max-failed-cases", type=int, default=None, help="Corpus gate: max failed cases (default 0)")
    p_cmp.add_argument("--allow-degraded", action="store_true", help="Do not fail comparison gate on degraded runs")
    p_cmp.add_argument("--strict", action="store_true", help="Exit non-zero if comparison gate does not pass")
    p_cmp.add_argument(
        "--no-user-config",
        action="store_true",
        default=False,
        help="Ignore operator defaults from ~/.config/anvil-review/config.toml",
    )
    p_cmp.add_argument("--json", action="store_true", help="Emit JSON output")

    p_val = sub.add_parser(
        "validate",
        help="Run zero-LLM deterministic validation gates on corpora, receipts, comparisons, or Case Files",
    )
    p_val.add_argument("--manifest", default=None, help="Corpus manifest JSON to validate")
    p_val.add_argument("--eval-receipt", default=None, help="Evaluation/ablation receipt JSON to validate")
    p_val.add_argument("--comparison-receipt", default=None, help="Model comparison receipt JSON to validate")
    p_val.add_argument("--case-dir", default=None, help="Rendered Case File directory to validate")
    p_val.add_argument("--check-repos", action="store_true", help="Verify local corpus refs and zero fix_sha leakage")
    p_val.add_argument("--profile", default=None, help="Specific ablation profile to validate in eval receipt")
    p_val.add_argument("--candidate", default=None, help="Specific candidate to validate in comparison receipt")
    p_val.add_argument("--min-defect-prs", type=int, default=15, help="Min defect PRs in corpus manifest")
    p_val.add_argument("--min-clean-prs", type=int, default=5, help="Min clean control PRs in corpus manifest")
    p_val.add_argument("--min-precision", type=int, default=75, help="Min precision %% gate")
    p_val.add_argument("--min-recall", type=int, default=50, help="Min recall %% gate")
    p_val.add_argument("--max-clean-fpr", type=int, default=10, help="Max clean PR FPR %% gate")
    p_val.add_argument("--max-p50-latency", type=int, default=360, help="Max p50 latency (s) gate")
    p_val.add_argument("--max-failed-cases", type=int, default=0, help="Max failed cases in eval receipt")
    p_val.add_argument("--max-adjudication-errors", type=int, default=0, help="Max adjudication errors in eval receipt")
    p_val.add_argument("--allow-simulated", action="store_true", help="Allow mock/simulated eval receipts")
    p_val.add_argument("--allow-non-independent", action="store_true", help="Allow non-independent judge flags")
    p_val.add_argument("--allow-degraded", action="store_true", help="Allow degraded rounds in Case Files/comparisons")
    p_val.add_argument("--allow-host-delegated", action="store_true", help="Allow host-delegated or mixed rounds in Case Files")
    p_val.add_argument("--require-winner", action="store_true", help="Require a selected winner in corpus comparison")
    p_val.add_argument("--skip-redaction-check", action="store_true", help="Skip secret-redaction scan on Case Files")
    p_val.add_argument("--out", default=None, help="Optional output validation JSON report path")
    p_val.add_argument("--json", action="store_true", help="Emit JSON output")

    p_prof = sub.add_parser(
        "profile",
        help="Summarize zero-LLM execution waterfall, token/cache stats, and judge drop ratio from Case Files or eval receipts",
    )
    p_prof.add_argument("--case-dir", default=None, help="Rendered Case File directory to profile")
    p_prof.add_argument("--round", type=int, default=None, help="Specific round number in --case-dir (default: latest)")
    p_prof.add_argument("--eval-receipt", default=None, help="Evaluation/ablation receipt JSON to profile")
    p_prof.add_argument("--profile", default=None, help="Specific ablation profile name inside --eval-receipt")
    p_prof.add_argument("--top", type=int, default=5, help="Number of slowest cases to list per eval profile")
    p_prof.add_argument(
        "--check-regressions",
        action="store_true",
        default=False,
        help="Exit 1 if any pre-turn stall, timeout/fallback, cold-cache stampede, or eval regression is detected",
    )
    p_prof.add_argument("--out", default=None, help="Optional output profile JSON report path")
    p_prof.add_argument("--json", action="store_true", help="Emit JSON output")

    return parser


def _format_harness_summary_line(name: str, info: dict[str, Any]) -> str:
    available = bool(info.get("available"))
    path_val = info.get("path") if available else "missing"
    version_val = info.get("version") or "-"
    parts = [
        f"{name:8s}",
        f"available={str(available):5s}",
        f"version={version_val}",
        f"path={path_val}",
    ]
    for key in (
        "read_only_mode",
        "confinement_mode",
        "sandbox_compatible",
        "supports_json_schema",
        "supports_effort",
        "supports_model",
        "auth_status",
        "disabled",
    ):
        if key in info and info[key] is not None:
            parts.append(f"{key}={info[key]}")
    return " ".join(parts)


def build_serve_runtime(args: argparse.Namespace) -> ServeRuntime:
    """Validate flags/env and build the non-blocking ``serve`` runtime bundle."""
    overrides = _parse_stage_overrides_for_args(args)
    cli_harness_models = _parse_kv_overrides(
        getattr(args, "harness_model", ()),
        flag_name="--harness-model",
        spec_label="HARNESS=MODEL",
    )
    reject_host_harness(
        args.harness,
        getattr(args, "fallback_harness", None),
        getattr(args, "adjudicator_fallback_harness", None),
        stage_harnesses=overrides,
        harness_models=cli_harness_models,
    )
    disabled_harnesses, cfg_path = _load_disabled_harnesses(args)
    reject_disabled_harnesses(
        disabled_harnesses,
        args.harness,
        getattr(args, "fallback_harness", None),
        getattr(args, "adjudicator_fallback_harness", None),
        stage_harnesses=overrides,
        config_path=cfg_path,
    )

    webhook_secret = os.environ.get(args.webhook_secret_env, "")
    if not webhook_secret:
        raise ValueError(
            f"Missing webhook secret in environment variable {args.webhook_secret_env!r}"
        )

    if isinstance(args.max_inline_comments, bool) or args.max_inline_comments < 0:
        raise ValueError("max_inline_comments must be a non-negative integer")

    app_id = (
        args.app_id.strip()
        if isinstance(args.app_id, str)
        else os.environ.get(args.app_id_env, "").strip()
    )
    key_path = args.private_key_path or os.environ.get("ANVIL_REVIEW_PRIVATE_KEY_PATH", "").strip()
    private_key_pem: str | None = None
    if key_path:
        private_key_pem = load_private_key_pem(key_path)
    else:
        env_pem = os.environ.get(args.private_key_env, "")
        if env_pem.strip():
            private_key_pem = env_pem

    if bool(app_id) != bool(private_key_pem):
        raise ValueError(
            "Both GitHub App ID and private key must be configured together "
            "for GitHub publishing"
        )

    cases_dir = Path(args.cases_dir).resolve()
    raw_db_path = str(args.db_path)
    db_path: Path | str = ":memory:" if raw_db_path == ":memory:" else Path(raw_db_path).resolve()

    (
        model,
        effort,
        harness_models,
        stage_models,
        stage_efforts,
        allow_default_model,
    ) = _resolve_cli_model_config(args)
    sandbox_cfg = _build_sandbox_config(args)

    app_config = GitHubAppConfig(
        app_id=app_id,
        webhook_secret=webhook_secret,
        bot_mention=args.bot_mention,
        opt_out_tag=args.opt_out_tag,
        bind_host=args.bind_host,
        bind_port=args.bind_port,
        cases_bind_port=args.cases_bind_port,
        public_base_url=args.public_base_url,
        cases_dir=cases_dir,
        debounce_seconds=args.debounce_seconds,
        max_webhook_body_bytes=args.max_webhook_body_bytes,
        private_key_pem=None,
        harness=args.harness,
        allow_non_loopback=args.allow_non_loopback,
    )

    coordinator_config = CoordinatorConfig(
        cases_dir=cases_dir,
        sandbox_backend=args.sandbox_backend,
        sandbox_config=sandbox_cfg,
        allow_unsandboxed_reviews=args.allow_unsandboxed_reviews,
        max_workers=args.max_workers,
        debounce_seconds=args.debounce_seconds,
        harness_name=args.harness,
        stage_harnesses=overrides or None,
        model=model,
        effort=effort,
        fallback_harness=getattr(args, "fallback_harness", None),
        fallback_model=getattr(args, "fallback_model", None),
        fallback_effort=getattr(args, "fallback_effort", None),
        adjudicator_fallback_harness=getattr(args, "adjudicator_fallback_harness", None),
        adjudicator_fallback_model=getattr(args, "adjudicator_fallback_model", None),
        adjudicator_fallback_effort=getattr(args, "adjudicator_fallback_effort", None),
        max_cost_usd=getattr(args, "max_cost_usd", None),
        harness_models=harness_models or None,
        stage_models=stage_models or None,
        stage_efforts=stage_efforts or None,
        allow_default_model=allow_default_model,
        tier=args.tier,
        timeout_s=args.timeout,
        public_base_url=app_config.public_base_url,
        case_remote=args.case_remote,
        repos_dir=args.repos_dir,
        repo_url_template=args.repo_url_template,
        include_repo_activity=not args.no_repo_activity,
        bot_mention=app_config.bot_mention,
        escalation_stage_model=getattr(args, "escalation_stage_model", None),
        no_tools=bool(getattr(args, "no_tools", False)),
        disabled_harnesses=disabled_harnesses,
        use_repo_defaults=not (
            bool(getattr(args, "no_repo_config", False)) or resolve_no_repo_config()
        ),
    )

    client: GitHubAppClient | None = None
    github_configured = bool(app_id and private_key_pem)
    if github_configured:
        assert private_key_pem is not None
        client = GitHubAppClient(
            app_id,
            private_key_pem,
            api_base_url=args.api_base_url,
        )

    store = QueueStore(db_path)
    try:
        publisher: ReviewPublisher
        if client is not None:
            publisher = GitHubReviewPublisher(
                client,
                store,
                cases_root=cases_dir,
                public_base_url=app_config.public_base_url,
                defer_case_links=bool(args.case_remote),
                check_name=args.check_name,
                bot_mention=app_config.bot_mention,
                max_inline_comments=args.max_inline_comments,
            )
        else:
            publisher = NoOpPublisher()

        coordinator = ReviewCoordinator(
            store,
            coordinator_config,
            publisher=publisher,
        )
    except BaseException:
        store.close()
        raise

    return ServeRuntime(
        app_config=app_config,
        coordinator_config=coordinator_config,
        store=store,
        publisher=publisher,
        coordinator=coordinator,
        client=client,
        cases_dir=cases_dir,
        github_configured=github_configured,
    )


def _serve_config_summary(runtime: ServeRuntime) -> dict[str, Any]:
    return {
        "ok": True,
        "mode": "split" if runtime.app_config.cases_bind_port is not None else "combined",
        "bind_host": runtime.app_config.bind_host,
        "bind_port": runtime.app_config.bind_port,
        "cases_bind_port": runtime.app_config.cases_bind_port,
        "public_base_url": runtime.app_config.public_base_url,
        "case_remote": runtime.coordinator_config.case_remote,
        "cases_dir": str(runtime.cases_dir),
        "db_path": str(runtime.store.db_path),
        "sandbox_backend": runtime.coordinator_config.sandbox_backend,
        "allow_unsandboxed_reviews": runtime.coordinator_config.allow_unsandboxed_reviews,
        "tier": runtime.coordinator_config.tier,
        "harness": runtime.coordinator_config.harness_name,
        "model": runtime.coordinator_config.model,
        "effort": runtime.coordinator_config.effort,
        "fallback_harness": runtime.coordinator_config.fallback_harness,
        "fallback_model": runtime.coordinator_config.fallback_model,
        "fallback_effort": runtime.coordinator_config.fallback_effort,
        "adjudicator_fallback_harness": runtime.coordinator_config.adjudicator_fallback_harness,
        "adjudicator_fallback_model": runtime.coordinator_config.adjudicator_fallback_model,
        "adjudicator_fallback_effort": runtime.coordinator_config.adjudicator_fallback_effort,
        "max_cost_usd": runtime.coordinator_config.max_cost_usd,
        "harness_models": runtime.coordinator_config.harness_models or {},
        "stage_harnesses": runtime.coordinator_config.stage_harnesses or {},
        "stage_models": runtime.coordinator_config.stage_models or {},
        "stage_efforts": runtime.coordinator_config.stage_efforts or {},
        "allow_default_model": runtime.coordinator_config.allow_default_model,
        "escalation_stage_model": runtime.coordinator_config.escalation_stage_model,
        "no_tools": runtime.coordinator_config.no_tools,
        "use_repo_defaults": runtime.coordinator_config.use_repo_defaults,
        "github_configured": runtime.github_configured,
        "app_id": runtime.app_config.app_id or None,
        "api_base_url": runtime.client.api_base_url if runtime.client is not None else None,
    }


def run_serve_loop(
    runtime: ServeRuntime,
    *,
    stop_event: threading.Event | None = None,
    on_ready: Callable[[AppServers], None] | None = None,
    emit_json: bool = False,
) -> int:
    """Start coordinator and HTTP servers and block until ``stop_event`` or signal."""
    active_stop = stop_event or threading.Event()
    servers: AppServers | None = None
    wh_thread: threading.Thread | None = None
    cases_thread: threading.Thread | None = None
    wh_started = False
    cases_started = False
    sigterm_received = False
    prev_sigterm: Any = None
    installed_sigterm = False

    try:
        if threading.current_thread() is threading.main_thread():
            def _handle_signal(signum: int, frame: Any) -> None:
                nonlocal sigterm_received
                del signum, frame
                sigterm_received = True

            prev_sigterm = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGTERM, _handle_signal)
            installed_sigterm = True

        runtime.cases_dir.mkdir(parents=True, exist_ok=True)
        runtime.coordinator.recover_interrupted(
            should_stop=lambda: sigterm_received,
        )
        if sigterm_received:
            active_stop.set()
            return 0
        servers = create_app_servers(
            runtime.app_config,
            queue_store=runtime.store,
            on_job_enqueued=lambda job: runtime.coordinator.supersede_in_flight(
                job.repo_full_name, job.pr_number, active_job_id=job.job_id
            ),
            cases_dir=runtime.cases_dir,
        )
        runtime.coordinator.start()

        wh_thread = threading.Thread(
            target=servers.webhook_server.serve_forever,
            name="anvil-review-webhook-http",
            daemon=True,
        )
        wh_thread.start()
        wh_started = True

        if servers.cases_server is not None:
            cases_thread = threading.Thread(
                target=servers.cases_server.serve_forever,
                name="anvil-review-cases-http",
                daemon=True,
            )
            cases_thread.start()
            cases_started = True

        webhook_port = int(servers.webhook_server.server_address[1])
        cases_port = (
            int(servers.cases_server.server_address[1])
            if servers.cases_server is not None
            else None
        )
        ready_info = {
            "ok": True,
            "status": "listening",
            "bind_host": runtime.app_config.bind_host,
            "webhook_port": webhook_port,
            "cases_port": cases_port,
            "github_configured": runtime.github_configured,
        }
        if emit_json:
            print(json.dumps(ready_info), flush=True)
        else:
            cases_note = (
                f" cases_port={cases_port}" if cases_port is not None else " mode=combined"
            )
            print(
                f"Listening on {runtime.app_config.bind_host}:{webhook_port}"
                f"{cases_note} github_configured={runtime.github_configured}",
                flush=True,
            )

        try:
            if on_ready is not None:
                on_ready(servers)
            while not sigterm_received and not active_stop.wait(timeout=0.25):
                pass
            if sigterm_received:
                active_stop.set()
        except KeyboardInterrupt:
            active_stop.set()
        return 0
    finally:
        if servers is not None:
            try:
                try:
                    if wh_started:
                        servers.webhook_server.shutdown()
                finally:
                    try:
                        servers.webhook_server.server_close()
                    finally:
                        if servers.cases_server is not None:
                            try:
                                if cases_started:
                                    servers.cases_server.shutdown()
                            finally:
                                servers.cases_server.server_close()
            finally:
                if wh_started and wh_thread is not None:
                    wh_thread.join(timeout=2.0)
                if cases_started and cases_thread is not None:
                    cases_thread.join(timeout=2.0)
        try:
            runtime.coordinator.stop(cancel_in_flight=True)
        finally:
            try:
                runtime.store.close()
            finally:
                if installed_sigterm:
                    signal.signal(signal.SIGTERM, prev_sigterm)


def _load_disabled_harnesses(
    args: argparse.Namespace | None = None,
) -> tuple[tuple[str, ...], Path | None]:
    if args is not None and getattr(args, "no_user_config", False):
        return (), None
    cfg_path = resolve_user_config_path()
    if cfg_path is None or not cfg_path.exists():
        return (), None
    user_cfg = load_user_review_defaults(cfg_path)
    return user_cfg.disabled_harnesses, cfg_path


def _handle_harnesses(args: argparse.Namespace) -> int:
    if not getattr(args, "doctor", False):
        doctor_only_used = any(
            (
                getattr(args, "repo", None) is not None,
                bool(getattr(args, "_base_explicit", False))
                or getattr(args, "base", "HEAD") != "HEAD",
                getattr(args, "no_repo_config", False),
                getattr(args, "home_dir", None) is not None,
                bool(getattr(args, "_mcp_timeout_explicit", False))
                or getattr(args, "mcp_timeout", 3.0) != 3.0,
                getattr(args, "skip_mcp_probe", False),
                getattr(args, "canary", False),
                bool(getattr(args, "_canary_timeout_explicit", False))
                or getattr(args, "canary_timeout", 45) != 45,
                getattr(args, "strict", False),
            )
        )
        if doctor_only_used:
            raise ValueError(
                "Doctor flags (--repo, --base, --no-repo-config, --home-dir, --mcp-timeout, "
                "--skip-mcp-probe, --canary, --canary-timeout, --strict) require --doctor"
            )
        raw_data = probe_harnesses()
        disabled_harnesses, _ = _load_disabled_harnesses(args)
        disabled_set = {name.lower() for name in disabled_harnesses}
        if disabled_set:
            data = {
                name: (
                    {**info, "disabled": True}
                    if name.lower() in disabled_set
                    else dict(info)
                )
                for name, info in raw_data.items()
            }
        else:
            data = raw_data
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            for name, info in data.items():
                print(_format_harness_summary_line(name, info))
        return 0

    if not getattr(args, "canary", False) and (
        bool(getattr(args, "_canary_timeout_explicit", False))
        or getattr(args, "canary_timeout", 45) != 45
    ):
        raise ValueError("--canary-timeout requires --canary")

    no_user = bool(getattr(args, "no_user_config", False)) or (
        getattr(args, "home_dir", None) is None and resolve_user_config_path() is None
    )
    no_repo = bool(getattr(args, "no_repo_config", False)) or resolve_no_repo_config()
    report = run_harness_doctor(
        home_dir=getattr(args, "home_dir", None),
        repo_dir=getattr(args, "repo", None),
        base_ref=getattr(args, "base", "HEAD"),
        no_user_config=no_user,
        no_repo_config=no_repo,
        mcp_timeout_s=getattr(args, "mcp_timeout", 3.0),
        probe_mcp=not bool(getattr(args, "skip_mcp_probe", False)),
        canary=bool(getattr(args, "canary", False)),
        canary_timeout_s=getattr(args, "canary_timeout", 45),
        strict=bool(getattr(args, "strict", False)),
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_doctor_text(report))
    return 0 if report.get("ok") else 1


def _resolve_optional_list_flag(
    raw_items: Sequence[str] | None,
    default_items: Sequence[str],
) -> list[str]:
    if raw_items is None:
        return list(default_items)
    items = [item.strip() for item in raw_items if item.strip()]
    if len(items) == 1 and items[0].lower() == "none":
        return []
    return items


def _handle_init(args: argparse.Namespace) -> int:
    if args.max_inline_comments < 0:
        raise ValueError(
            f"max_inline_comments must be a non-negative integer, got {args.max_inline_comments!r}"
        )

    home_dir = Path(args.home_dir).expanduser() if args.home_dir else None
    hermes_home = Path(args.hermes_home).expanduser() if args.hermes_home else None
    parsed_harnesses = (
        parse_harnesses_arg(args.harnesses) if args.harnesses is not None else None
    )

    has_explicit_policy_flags = any(
        (
            args.always_include is not None,
            args.charter_doc is not None,
            args.contract_doc is not None,
            args.ignore_path is not None,
            args.label is not None,
            args.enable_charter_gate,
            args.charter_max_subsystems is not None,
        )
    )
    non_interactive = bool(
        args.yes or args.json or has_explicit_policy_flags or not sys.stdin.isatty()
    )

    if not non_interactive:
        try:
            result = run_interactive_init(
                repo=args.repo,
                default_scope=args.scope,
                default_harnesses=parsed_harnesses,
                default_max_inline_comments=args.max_inline_comments,
                default_include_comparison_skill=not args.no_comparison_skill,
                default_include_hermes_profiles=not args.no_hermes_profiles,
                home_dir=home_dir,
                hermes_home=hermes_home,
                dry_run=args.dry_run,
                force=args.force,
            )
            return 0 if result.ok else 1
        except (KeyboardInterrupt, EOFError):
            print("\nSetup cancelled.", file=sys.stderr)
            return 130

    scope = args.scope or "both"
    harnesses = parsed_harnesses if parsed_harnesses is not None else parse_harnesses_arg(None)

    repo_root: Path | None = None
    candidates: dict[str, Any] = {}
    if scope in {"repo", "both"}:
        start_repo = Path(args.repo).expanduser()
        if not start_repo.exists() or not start_repo.is_dir():
            raise ValueError(f"Target --repo directory does not exist: {args.repo}")
        repo_root = detect_git_root(start_repo) or start_repo.resolve()
        candidates = detect_repo_candidates(repo_root)

    always_include = _resolve_optional_list_flag(
        args.always_include,
        candidates.get("default_always_include", ()),
    )

    if args.charter_doc is None:
        charter_doc = candidates.get("default_charter_doc")
    elif args.charter_doc.strip().lower() in {"", "none"}:
        charter_doc = None
    else:
        charter_doc = args.charter_doc.strip()

    contract_docs: list[ContractDocSpec]
    if args.contract_doc is None:
        contract_docs = list(candidates.get("contract_candidates", ()))
    else:
        raw_contracts = [c.strip() for c in args.contract_doc if c.strip()]
        if len(raw_contracts) == 1 and raw_contracts[0].lower() == "none":
            contract_docs = []
        else:
            contract_docs = [parse_contract_doc_arg(item) for item in raw_contracts]

    ignore_paths = _resolve_optional_list_flag(
        args.ignore_path,
        candidates.get("default_ignore_paths", ()),
    )

    labels: dict[str, list[str]]
    if args.label is None:
        labels = dict(candidates.get("suggested_labels", {}))
    else:
        raw_labels = [item.strip() for item in args.label if item.strip()]
        if len(raw_labels) == 1 and raw_labels[0].lower() == "none":
            labels = {}
        else:
            labels = {}
            for item in raw_labels:
                lbl, globs = parse_label_arg(item)
                labels[lbl] = globs

    config = InitConfig(
        repo_root=repo_root,
        scope=scope,
        harnesses=harnesses,
        always_include=always_include,
        charter_doc=charter_doc,
        contract_docs=contract_docs,
        ignore_paths=ignore_paths,
        max_inline_comments=args.max_inline_comments,
        charter_gate_enabled=bool(args.enable_charter_gate),
        charter_gate_tiers=["deep"],
        charter_gate_max_subsystems=args.charter_max_subsystems,
        labels=labels,
        include_comparison_skill=not args.no_comparison_skill,
        include_hermes_profiles=not args.no_hermes_profiles,
    )
    plan = build_init_plan(config, home_dir=home_dir, hermes_home=hermes_home)
    result: InitResult = apply_init_plan(
        plan,
        config=config,
        dry_run=args.dry_run,
        force=args.force,
    )
    if args.json:
        print(json.dumps(redact_data(result.to_dict()), indent=2))
    else:
        print(format_init_result_text(result))
    return 0 if result.ok else 1


def _load_repo_policy_for_run_defaults(args: argparse.Namespace) -> RepoPolicy | None:
    if bool(getattr(args, "no_repo_config", False)) or resolve_no_repo_config():
        return None
    repo = getattr(args, "repo", None)
    base_ref = getattr(args, "base", None)
    if not repo or not base_ref:
        return None
    try:
        return load_repo_policy(repo, str(base_ref))
    except Exception:
        return None


def _resolve_tier_for_user_defaults(
    args: argparse.Namespace,
    has_tier_overrides: bool,
    base_tier: str,
    repo_policy: RepoPolicy | None = None,
) -> str:
    if base_tier != "auto" or not has_tier_overrides:
        return base_tier
    repo = getattr(args, "repo", None)
    base_ref = getattr(args, "base", None)
    head_ref = getattr(args, "head", "HEAD")
    if not repo or not base_ref:
        return base_tier
    try:
        diff_ctx = collect_diff_context(repo, str(base_ref), str(head_ref))
        policy = (
            repo_policy
            if repo_policy is not None
            else load_repo_policy(repo, diff_ctx.base_sha or str(base_ref))
        )
        resolved_tier, _, _, _ = _resolve_tier_and_diff_summary("auto", diff_ctx, policy)
        return resolved_tier
    except Exception:
        return base_tier


def _apply_user_defaults_to_run_args(args: argparse.Namespace) -> None:
    if (
        getattr(args, "_harness_explicit", False)
        and str(args.harness).strip().lower() in {"mock", "host"}
    ):
        return

    user_cfg = (
        UserReviewDefaults()
        if getattr(args, "no_user_config", False)
        else load_user_review_defaults()
    )
    repo_policy = _load_repo_policy_for_run_defaults(args)
    repo_cfg = repo_policy.defaults if repo_policy is not None else UserReviewDefaults()
    if user_cfg.is_empty() and repo_cfg.is_empty():
        return

    effective_tier = (
        args.tier
        if getattr(args, "_tier_explicit", False)
        else (repo_cfg.tier or user_cfg.tier or args.tier)
    )
    has_tier_overrides = bool(user_cfg.tier_overrides or repo_cfg.tier_overrides)
    resolved_tier = _resolve_tier_for_user_defaults(
        args,
        has_tier_overrides,
        str(effective_tier),
        repo_policy=repo_policy,
    )
    eff = resolve_merged_defaults_for_tier(user_cfg, repo_cfg, resolved_tier)
    if not eff:
        return

    if not getattr(args, "_tier_explicit", False) and "tier" in eff:
        args.tier = eff["tier"]
    if not getattr(args, "_timeout_explicit", False) and "timeout" in eff:
        args.timeout = eff["timeout"]
    if (
        not getattr(args, "_concurrency_preset_explicit", False)
        and not getattr(args, "_max_workers_explicit", False)
        and "concurrency_preset" in eff
    ):
        args.concurrency_preset = eff["concurrency_preset"]
    if not getattr(args, "_sandbox_backend_explicit", False) and "sandbox_backend" in eff:
        args.sandbox_backend = eff["sandbox_backend"]
    if not getattr(args, "evidence_provenance", False) and eff.get("evidence_provenance") is True:
        args.evidence_provenance = True
    if not getattr(args, "verification_plan", False) and eff.get("verification_plan") is True:
        args.verification_plan = True
    if not getattr(args, "strict_specialists", False) and eff.get("strict_specialists") is True:
        args.strict_specialists = True
    if not getattr(args, "no_language_hints", False) and eff.get("include_language_hints") is False:
        args.no_language_hints = True
    if not getattr(args, "no_tools", False) and eff.get("no_tools") is True:
        args.no_tools = True
    if not getattr(args, "_max_cost_usd_explicit", False) and "max_cost_usd" in eff:
        args.max_cost_usd = eff["max_cost_usd"]

    cli_stage_harnesses = _parse_stage_overrides(getattr(args, "stage_harness", ()))
    cli_hm = _parse_kv_overrides(
        getattr(args, "harness_model", ()),
        flag_name="--harness-model",
        spec_label="HARNESS=MODEL",
    )
    env_var_map = dict(_HARNESS_MODEL_ENV_VARS)

    harness_explicit = bool(getattr(args, "_harness_explicit", False))
    cfg_harness = eff.get("harness")
    if not harness_explicit and cfg_harness:
        args.harness = cfg_harness
    expected_cfg_harness = cfg_harness or "claude"
    harness_matches_cfg = args.harness == expected_cfg_harness

    adj_harness_explicit = bool(
        getattr(args, "_adjudicator_harness_explicit", False)
        or "verifier_judge" in cli_stage_harnesses
    )
    cfg_adj_harness = eff.get("adjudicator_harness")
    if not adj_harness_explicit and cfg_adj_harness:
        args.adjudicator_harness = cfg_adj_harness
    expected_cfg_adj_harness = cfg_adj_harness or expected_cfg_harness
    actual_adj_harness = (
        cli_stage_harnesses.get("verifier_judge")
        or args.adjudicator_harness
        or args.harness
    )
    has_host_stage = (
        str(getattr(args, "harness", "") or "").strip().lower() == "host"
        or any(v.strip().lower() == "host" for v in cli_stage_harnesses.values())
        or str(actual_adj_harness or "").strip().lower() == "host"
    )

    if harness_matches_cfg:
        if (
            not getattr(args, "_model_explicit", False)
            and not os.environ.get("ANVIL_REVIEW_MODEL")
            and "model" in eff
        ):
            args.model = eff["model"]
        if not getattr(args, "_effort_explicit", False) and "effort" in eff:
            args.effort = eff["effort"]
        if (
            not getattr(args, "_escalation_stage_model_explicit", False)
            and "escalation_stage_model" in eff
        ):
            args.escalation_stage_model = eff["escalation_stage_model"]
        if not has_host_stage:
            if (
                not getattr(args, "_fallback_harness_explicit", False)
                and "fallback_harness" in eff
            ):
                args.fallback_harness = eff["fallback_harness"]
            cfg_fb_harness = eff.get("fallback_harness")
            if cfg_fb_harness and getattr(args, "fallback_harness", None) == cfg_fb_harness:
                fb_env_key = env_var_map.get(cfg_fb_harness)
                has_explicit_fb_harness_model = bool(
                    cfg_fb_harness in cli_hm
                    or (fb_env_key and os.environ.get(fb_env_key))
                )
                if (
                    not getattr(args, "_fallback_model_explicit", False)
                    and not has_explicit_fb_harness_model
                    and "fallback_model" in eff
                ):
                    args.fallback_model = eff["fallback_model"]
                if (
                    not getattr(args, "_fallback_effort_explicit", False)
                    and "fallback_effort" in eff
                ):
                    args.fallback_effort = eff["fallback_effort"]

    cli_stage_models = _parse_kv_overrides(
        getattr(args, "stage_model", ()),
        flag_name="--stage-model",
        spec_label="STAGE=MODEL",
    )
    cli_stage_efforts = _parse_kv_overrides(
        getattr(args, "stage_effort", ()),
        flag_name="--stage-effort",
        spec_label="STAGE=EFFORT",
    )

    adj_harness_matches_cfg = actual_adj_harness == expected_cfg_adj_harness
    if adj_harness_matches_cfg:
        adj_env_key = env_var_map.get(actual_adj_harness)
        has_explicit_adj_harness_model = bool(
            actual_adj_harness in cli_hm
            or (adj_env_key and os.environ.get(adj_env_key))
        )
        if (
            not getattr(args, "_adjudicator_model_explicit", False)
            and "verifier_judge" not in cli_stage_models
            and not has_explicit_adj_harness_model
            and "adjudicator_model" in eff
        ):
            args.adjudicator_model = eff["adjudicator_model"]
        if (
            not getattr(args, "_adjudicator_effort_explicit", False)
            and "verifier_judge" not in cli_stage_efforts
            and "adjudicator_effort" in eff
        ):
            args.adjudicator_effort = eff["adjudicator_effort"]
        if not has_host_stage:
            if (
                not getattr(args, "_adjudicator_fallback_harness_explicit", False)
                and "adjudicator_fallback_harness" in eff
            ):
                args.adjudicator_fallback_harness = eff["adjudicator_fallback_harness"]
            cfg_adj_fb_harness = eff.get("adjudicator_fallback_harness")
            if (
                cfg_adj_fb_harness
                and getattr(args, "adjudicator_fallback_harness", None) == cfg_adj_fb_harness
            ):
                adj_fb_env_key = env_var_map.get(cfg_adj_fb_harness)
                has_explicit_adj_fb_harness_model = bool(
                    cfg_adj_fb_harness in cli_hm
                    or (adj_fb_env_key and os.environ.get(adj_fb_env_key))
                )
                if (
                    not getattr(args, "_adjudicator_fallback_model_explicit", False)
                    and not has_explicit_adj_fb_harness_model
                    and "adjudicator_fallback_model" in eff
                ):
                    args.adjudicator_fallback_model = eff["adjudicator_fallback_model"]
                if (
                    not getattr(args, "_adjudicator_fallback_effort_explicit", False)
                    and "adjudicator_fallback_effort" in eff
                ):
                    args.adjudicator_fallback_effort = eff["adjudicator_fallback_effort"]


def _handle_run(args: argparse.Namespace) -> int:
    _apply_user_defaults_to_run_args(args)
    specialists: tuple[str, ...] | None = None
    if args.stages is not None:
        parsed_stages = tuple(s.strip() for s in args.stages.split(",") if s.strip())
        if not parsed_stages:
            raise ValueError("--stages must specify at least one specialist stage")
        specialists = parsed_stages

    overrides = _parse_stage_overrides_for_args(args)
    disabled_harnesses, cfg_path = _load_disabled_harnesses(args)
    reject_disabled_harnesses(
        disabled_harnesses,
        args.harness,
        getattr(args, "fallback_harness", None),
        getattr(args, "adjudicator_fallback_harness", None),
        stage_harnesses=overrides,
        config_path=cfg_path,
    )
    (
        model,
        effort,
        harness_models,
        stage_models,
        stage_efforts,
        allow_default_model,
    ) = _resolve_cli_model_config(args)
    raw_fb_h = getattr(args, "fallback_harness", None)
    norm_fb_h: str | None = None
    if raw_fb_h is not None:
        stripped_fb_h = str(raw_fb_h).strip()
        if not stripped_fb_h:
            raise ValueError("fallback_harness must be a non-empty string.")
        if stripped_fb_h.lower() == "host":
            raise ValueError("fallback_harness cannot be 'host'.")
        norm_fb_h = stripped_fb_h
    fb_model = validate_model_name(
        getattr(args, "fallback_model", None), field_name="fallback_model"
    )
    fb_effort = validate_effort_name(
        getattr(args, "fallback_effort", None), field_name="fallback_effort"
    )
    if norm_fb_h is None and (fb_model is not None or fb_effort is not None):
        raise ValueError(
            "fallback_model and fallback_effort require fallback_harness to be set."
        )
    if norm_fb_h is not None:
        if str(args.harness).strip().lower() == "host" or any(
            v.strip().lower() == "host" for v in overrides.values()
        ):
            raise ValueError(
                "Host-delegated reviews cannot be combined with --fallback-harness"
            )
        effective_fb_model = fb_model or harness_models.get(norm_fb_h)
        if (
            norm_fb_h != "mock"
            and not allow_default_model
            and effective_fb_model is None
        ):
            raise ValueError(
                f"Explicit model selection is required for fallback_harness={norm_fb_h!r}; "
                f"pass --fallback-model, --harness-model {norm_fb_h}=MODEL, or --allow-default-model."
            )
        get_harness(norm_fb_h)
    raw_adj_fb_h = getattr(args, "adjudicator_fallback_harness", None)
    norm_adj_fb_h: str | None = None
    if raw_adj_fb_h is not None:
        stripped_adj_fb_h = str(raw_adj_fb_h).strip()
        if not stripped_adj_fb_h:
            raise ValueError("adjudicator_fallback_harness must be a non-empty string.")
        if stripped_adj_fb_h.lower() == "host":
            raise ValueError("adjudicator_fallback_harness cannot be 'host'.")
        norm_adj_fb_h = stripped_adj_fb_h
    adj_fb_model = validate_model_name(
        getattr(args, "adjudicator_fallback_model", None),
        field_name="adjudicator_fallback_model",
    )
    adj_fb_effort = validate_effort_name(
        getattr(args, "adjudicator_fallback_effort", None),
        field_name="adjudicator_fallback_effort",
    )
    if norm_adj_fb_h is None and (adj_fb_model is not None or adj_fb_effort is not None):
        raise ValueError(
            "adjudicator_fallback_model and adjudicator_fallback_effort require "
            "adjudicator_fallback_harness to be set."
        )
    if norm_adj_fb_h is not None:
        if str(args.harness).strip().lower() == "host" or any(
            v.strip().lower() == "host" for v in overrides.values()
        ):
            raise ValueError(
                "Host-delegated reviews cannot be combined with --adjudicator-fallback-harness"
            )
        effective_adj_fb_model = adj_fb_model or harness_models.get(norm_adj_fb_h)
        if (
            norm_adj_fb_h != "mock"
            and not allow_default_model
            and effective_adj_fb_model is None
        ):
            raise ValueError(
                f"Explicit model selection is required for adjudicator_fallback_harness={norm_adj_fb_h!r}; "
                f"pass --adjudicator-fallback-model, --harness-model {norm_adj_fb_h}=MODEL, or --allow-default-model."
            )
        get_harness(norm_adj_fb_h)
    raw_max_cost = getattr(args, "max_cost_usd", None)
    validated_max_cost: float | None = None
    if raw_max_cost is not None:
        if (
            isinstance(raw_max_cost, bool)
            or not isinstance(raw_max_cost, (int, float))
            or not math.isfinite(float(raw_max_cost))
            or float(raw_max_cost) < 0.0
        ):
            raise ValueError("--max-cost-usd must be a finite number >= 0.")
        validated_max_cost = round(float(raw_max_cost), 6)
    resolved_out_dir = (
        Path(args.out).resolve()
        if args.out is not None
        else _resolve_default_out_dir(str(args.repo), str(args.base), str(args.head))
    )
    if getattr(args, "fresh", False):
        _reset_case_dir_for_fresh_run(resolved_out_dir)
    sandbox_cfg = _build_sandbox_config(args)
    public_base_url = _validate_public_base_url(args.public_base_url)

    if specialists is not None:
        concurrency_stages: tuple[str, ...] = specialists
    elif args.tier == "auto":
        concurrency_stages = TIER_SPECIALISTS["standard"]
    else:
        concurrency_stages = TIER_SPECIALISTS.get(args.tier, ())

    effective_max_workers, resolved_preset, concurrency_warning = (
        resolve_concurrency_settings(
            max_workers=args.max_workers,
            concurrency_preset=getattr(args, "concurrency_preset", "auto"),
            stages=concurrency_stages,
            default_harness=args.harness,
            stage_harnesses=overrides,
            model=model,
            harness_models=harness_models or None,
            stage_models=stage_models or None,
            explicit_max_workers=bool(getattr(args, "_max_workers_explicit", False)),
        )
    )
    if concurrency_warning and len(concurrency_stages) > 2:
        print(f"Warning: {redact_text(concurrency_warning)}", file=sys.stderr)

    cancel_event = threading.Event()
    prev_sigint: Any = None
    prev_sigterm: Any = None
    installed_sigint = False
    installed_sigterm = False
    try:
        if threading.current_thread() is threading.main_thread():
            handling_signal = False

            def _handle_run_signal(signum: int, frame: Any) -> None:
                nonlocal handling_signal
                del frame
                if signum == signal.SIGINT:
                    signal.signal(
                        signal.SIGINT,
                        prev_sigint if prev_sigint is not None else signal.SIG_DFL,
                    )
                elif hasattr(signal, "SIGTERM") and signum == signal.SIGTERM:
                    signal.signal(
                        signal.SIGTERM,
                        prev_sigterm if prev_sigterm is not None else signal.SIG_DFL,
                    )
                # Event.set() acquires a non-reentrant Lock; guard nested SIGINT/SIGTERM re-entry.
                if handling_signal:
                    return
                handling_signal = True
                try:
                    cancel_event.set()
                finally:
                    handling_signal = False

            prev_sigint = signal.getsignal(signal.SIGINT)
            if prev_sigint != signal.SIG_IGN:
                signal.signal(signal.SIGINT, _handle_run_signal)
                installed_sigint = True
            if hasattr(signal, "SIGTERM"):
                prev_sigterm = signal.getsignal(signal.SIGTERM)
                if prev_sigterm != signal.SIG_IGN:
                    signal.signal(signal.SIGTERM, _handle_run_signal)
                    installed_sigterm = True

        result = run_review_pipeline(
            repo=args.repo,
            base_ref=args.base,
            head_ref=args.head,
            out_dir=str(resolved_out_dir),
            harness_name=args.harness,
            stage_harnesses=overrides,
            model=model,
            effort=effort,
            fallback_harness=norm_fb_h,
            fallback_model=fb_model,
            fallback_effort=fb_effort,
            adjudicator_fallback_harness=norm_adj_fb_h,
            adjudicator_fallback_model=adj_fb_model,
            adjudicator_fallback_effort=adj_fb_effort,
            max_cost_usd=validated_max_cost,
            harness_models=harness_models or None,
            stage_models=stage_models or None,
            stage_efforts=stage_efforts or None,
            allow_default_model=allow_default_model,
            title=args.title,
            timeout_s=args.timeout,
            max_workers=effective_max_workers,
            concurrency_preset=resolved_preset,
            specialists=specialists,
            tier=args.tier,
            sandbox_backend=args.sandbox_backend,
            sandbox_config=sandbox_cfg,
            cancel_event=cancel_event,
            include_language_hints=not args.no_language_hints,
            run_evidence_provenance=bool(getattr(args, "evidence_provenance", False)),
            strict_specialists=args.strict_specialists,
            host_dir=args.host_dir,
            trust=args.trust,
            escalation_stage_model=getattr(args, "escalation_stage_model", None),
            generate_verification_plan=bool(getattr(args, "verification_plan", False)),
            no_tools=bool(getattr(args, "no_tools", False)),
        )
    finally:
        try:
            if installed_sigint:
                signal.signal(
                    signal.SIGINT,
                    prev_sigint if prev_sigint is not None else signal.SIG_DFL,
                )
        finally:
            if installed_sigterm:
                signal.signal(
                    signal.SIGTERM,
                    prev_sigterm if prev_sigterm is not None else signal.SIG_DFL,
                )

    if result.get("status") == "awaiting_host":
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            pending_list = [str(x) for x in (result.get("pending_stages") or [])]
            stale_list = [str(x) for x in (result.get("stale_stages") or [])]
            stale_note = f", stale={','.join(stale_list)}" if stale_list else ""
            print(
                f"Round {result['round_number']} awaiting_host "
                f"(pending={','.join(pending_list) or 'none'}{stale_note}): "
                f"host_dir={result.get('host_dir')}"
            )
        return 3

    if public_base_url is not None:
        case = load_or_create_case(
            resolved_out_dir,
            repo=str(args.repo),
            base_ref=str(args.base),
            title=str(args.title),
        )
        result["outputs"] = render_case_bundle(
            resolved_out_dir,
            case,
            public_base_url=public_base_url,
        )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        s: Any = result["summary"]
        outs: Any = result["outputs"]
        adj_label = "independent" if result.get("adjudicator_independent") else "same-model"
        cg_label = "active" if result.get("convergence_guard_active") else "inactive"
        cost_summary: Any = result.get("cost_summary") or {}
        cost_val = result.get("cost_usd")
        cost_cap = cost_summary.get("max_cost_usd") if isinstance(cost_summary, Mapping) else None
        cost_part = ""
        if cost_val is not None or cost_cap is not None:
            cap_suffix = (
                f"/{format_cost_usd(cost_cap)}"
                f"{' EXCEEDED' if cost_summary.get('cap_exceeded') else ''}"
                if cost_cap is not None
                else ""
            )
            cost_part = f", cost={format_cost_usd(cost_val)}{cap_suffix}"
        print(
            f"Round {result['round_number']} {result.get('status', 'completed')} "
            f"({str(result['head_sha'])[:12]}, tier={result.get('tier', 'auto')}, "
            f"adjudicator={adj_label}, convergence_guard={cg_label}{cost_part}): "
            f"{s['recommendation']} "
            f"[blockers={s['blockers']} should_fix={s['should_fix']} "
            f"subtract={s['subtract']} nits={s['nits']} dropped={s['dropped']}]"
        )
        print(f"Case HTML: {outs['case_html']}")
        print(f"PR Comment: {outs['pr_comment_md']}")

    return 0 if result.get("ok") else 1


def _handle_render(args: argparse.Namespace) -> int:
    case_dir = Path(args.case_dir).resolve()
    public_base_url = _validate_public_base_url(args.public_base_url)
    if args.case_remote is not None:
        validate_case_remote(args.case_remote, public_base_url)
        if not (case_dir / "case.json").is_file():
            raise FileNotFoundError("Publishing requires an existing case.json.")
    case = load_or_create_case(case_dir, repo=str(case_dir), base_ref="HEAD")
    outs = render_case_bundle(case_dir, case, public_base_url=public_base_url)
    if args.case_remote is not None:
        assert public_base_url is not None
        outs["published_url"] = upload_case(case_dir, args.case_remote, public_base_url)
    print(json.dumps(outs, indent=2))
    return 0


def _handle_webhook_check(args: argparse.Namespace) -> int:
    raw = Path(args.payload).read_bytes()
    sig_ok: bool | None = None
    if args.secret_env:
        secret = os.environ.get(args.secret_env, "")
        sig_ok = verify_webhook_signature(secret, raw, args.signature)
    payload_obj = json.loads(raw.decode("utf-8"))
    decision = route_github_event(
        args.event,
        payload_obj,
        bot_mention=args.bot_mention,
        opt_out_tag=args.opt_out_tag,
    )
    out = {"signature_valid": sig_ok, **decision.to_dict()}
    print(json.dumps(out, indent=2))
    return 0


def _handle_serve(args: argparse.Namespace) -> int:
    runtime = build_serve_runtime(args)
    if args.check_config:
        try:
            print(json.dumps(_serve_config_summary(runtime), indent=2))
        finally:
            runtime.store.close()
        return 0
    return run_serve_loop(runtime, emit_json=args.json)


def _handle_eval(args: argparse.Namespace) -> int:
    overrides = _parse_stage_overrides(args.stage_harness)
    cli_harness_models = _parse_kv_overrides(
        getattr(args, "harness_model", ()),
        flag_name="--harness-model",
        spec_label="HARNESS=MODEL",
    )
    reject_host_harness(
        args.harness,
        args.judge_harness,
        stage_harnesses=overrides,
        harness_models=cli_harness_models,
    )
    disabled_harnesses, cfg_path = _load_disabled_harnesses(args)
    reject_disabled_harnesses(
        disabled_harnesses,
        args.harness,
        args.judge_harness,
        stage_harnesses=overrides,
        config_path=cfg_path,
    )
    (
        model,
        effort,
        harness_models,
        stage_models,
        stage_efforts,
        allow_default_model,
    ) = _resolve_cli_model_config(args)
    is_ablation = bool(args.ablation or args.profiles is not None)
    if args.markdown_out and not is_ablation:
        raise ValueError("--markdown-out requires --ablation or --profiles")
    if args.select_profile is not None and not is_ablation:
        raise ValueError("--select-profile requires --ablation or --profiles")

    eval_profiles_selected = (
        tuple(p.strip() for p in args.profiles.split(",") if p.strip())
        if (is_ablation and args.profiles is not None)
        else (DEFAULT_ABLATION_PROFILES if is_ablation else (args.profile,))
    )
    eval_stage_names: list[str] = []
    max_eval_specs = 0
    for prof_name in eval_profiles_selected:
        prof_cfg = EVAL_PROFILES.get(prof_name)
        if prof_cfg is not None:
            specs_tuple = getattr(prof_cfg, "specialists", ()) or ()
            max_eval_specs = max(max_eval_specs, len(specs_tuple))
            for st in specs_tuple:
                if st not in eval_stage_names:
                    eval_stage_names.append(st)

    effective_max_workers, _resolved_preset, concurrency_warning = (
        resolve_concurrency_settings(
            max_workers=args.max_workers,
            concurrency_preset=getattr(args, "concurrency_preset", "auto"),
            stages=eval_stage_names,
            default_harness=args.harness,
            stage_harnesses=overrides,
            model=model,
            harness_models=harness_models or None,
            stage_models=stage_models or None,
            explicit_max_workers=bool(getattr(args, "_max_workers_explicit", False)),
        )
    )
    if concurrency_warning and max_eval_specs > 2:
        print(f"Warning: {redact_text(concurrency_warning)}", file=sys.stderr)

    common_kwargs: dict[str, Any] = {
        "review_harness": args.harness,
        "review_model": model,
        "effort": effort,
        "harness_models": harness_models or None,
        "stage_harnesses": overrides or None,
        "stage_models": stage_models or None,
        "stage_efforts": stage_efforts or None,
        "allow_default_model": allow_default_model,
        "judge_harness": args.judge_harness,
        "judge_model": args.judge_model,
        "judge_effort": args.judge_effort,
        "adjudicate_unmatched": args.adjudicate_unmatched,
        "independent_judge": not args.no_independent_judge,
        "out_dir": args.out_dir,
        "sandbox_backend": args.sandbox_backend,
        "timeout_s": args.timeout,
        "max_workers": effective_max_workers,
    }

    if is_ablation:
        profiles = (
            tuple(p.strip() for p in args.profiles.split(",") if p.strip())
            if args.profiles is not None
            else DEFAULT_ABLATION_PROFILES
        )
        receipt = run_ablation(
            args.manifest,
            profiles=profiles,
            select_profile=args.select_profile,
            **common_kwargs,
        )
    else:
        receipt = run_evaluation(
            args.manifest,
            profile=args.profile,
            **common_kwargs,
        )

    if args.out:
        write_eval_receipt(args.out, receipt)

    if args.markdown_out:
        md_text = format_ablation_markdown(receipt["comparison"])
        md_path = Path(args.markdown_out).resolve()
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(md_text, encoding="utf-8")

    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        sel = receipt["selected_profile"]
        print(
            f"Eval ({receipt['status']}): profile={sel['profile']} "
            f"precision={sel['precision_pct']}% recall={sel['recall_pct']}% "
            f"f1={sel['f1_pct']}% clean_fpr={sel['clean_pr_fpr_pct']}% "
            f"p50={sel['p50_latency_s']}s p95={sel['p95_latency_s']}s"
        )
        if args.out:
            print(f"Receipt: {Path(args.out).resolve()}")
        if args.markdown_out:
            print(f"Markdown: {Path(args.markdown_out).resolve()}")

    return 0 if receipt.get("status") != "failed" else 1


def _handle_compare(args: argparse.Namespace) -> int:
    has_repo = bool(args.repo)
    has_manifest = bool(args.manifest)
    if has_repo == has_manifest:
        raise ValueError("compare requires exactly one of --repo or --manifest")
    if has_repo and not args.base:
        raise ValueError("compare with --repo requires --base")
    reject_host_harness(args.judge_harness, exc_type=CompareConfigError)

    candidates = []
    baseline = args.baseline
    baseline_receipt = args.baseline_receipt
    baseline_profile = args.baseline_profile
    matrix_meta: dict[str, Any] = {}
    if args.matrix:
        candidates, matrix_baseline, matrix_meta = load_candidate_matrix(args.matrix)
        if baseline is None:
            baseline = matrix_baseline
        if baseline_receipt is None:
            baseline_receipt = matrix_meta.get("baseline_receipt")
        if baseline_profile is None:
            baseline_profile = matrix_meta.get("baseline_profile")
    for raw_spec in args.candidate:
        candidates.append(parse_candidate_spec(raw_spec))

    if not candidates:
        min_msg = (
            "compare with --baseline-receipt requires at least 1 challenger candidate"
            if baseline_receipt
            else "compare requires at least 2 candidates via --matrix or --candidate"
        )
        raise ValueError(min_msg)
    if has_repo and (baseline_receipt or baseline_profile):
        raise ValueError(
            "--baseline-receipt and --baseline-profile are only supported in --manifest corpus mode"
        )

    for cand in candidates:
        for warn in getattr(cand, "warnings", ()):
            print(f"Warning: {redact_text(str(warn))}", file=sys.stderr)

    title = args.title or str(matrix_meta.get("title") or "")
    judge_cfg = matrix_meta.get("judge") or {}
    judge_harness = args.judge_harness or judge_cfg.get("harness")
    judge_model = args.judge_model or judge_cfg.get("model")
    judge_effort = args.judge_effort or judge_cfg.get("effort")
    adjudicate = bool(args.adjudicate or judge_cfg.get("adjudicate"))
    disabled_harnesses, cfg_path = _load_disabled_harnesses(args)
    if disabled_harnesses:
        reject_disabled_harnesses(
            disabled_harnesses,
            judge_harness if adjudicate else None,
            config_path=cfg_path,
            exc_type=CompareConfigError,
        )
        for cand in candidates:
            reject_disabled_harnesses(
                disabled_harnesses,
                cand.harness,
                stage_harnesses=cand.stage_harnesses,
                config_path=cfg_path,
                exc_type=CompareConfigError,
            )

    if has_repo:
        tol = 5 if args.line_tolerance is None else int(args.line_tolerance)
        receipt = run_diff_comparison(
            repo=args.repo,
            base_ref=args.base,
            head_ref=args.head,
            candidates=candidates,
            baseline=baseline,
            title=title,
            out_dir=args.out_dir,
            line_tolerance=tol,
            require_no_degraded=not args.allow_degraded,
            adjudicate=adjudicate,
            judge_harness=judge_harness,
            judge_model=judge_model,
            judge_effort=judge_effort,
            allow_default_model=args.allow_default_model,
            include_language_hints=not args.no_language_hints,
        )
    else:
        tol = 3 if args.line_tolerance is None else int(args.line_tolerance)
        base_thresh: ComparisonThresholds = matrix_meta.get("thresholds") or ComparisonThresholds()
        thresholds = ComparisonThresholds(
            min_precision_pct=(
                args.min_precision if args.min_precision is not None else base_thresh.min_precision_pct
            ),
            min_recall_pct=(
                args.min_recall if args.min_recall is not None else base_thresh.min_recall_pct
            ),
            max_clean_fpr_pct=(
                args.max_clean_fpr if args.max_clean_fpr is not None else base_thresh.max_clean_fpr_pct
            ),
            max_p50_latency_s=(
                args.max_p50_latency if args.max_p50_latency is not None else base_thresh.max_p50_latency_s
            ),
            max_failed_cases=(
                args.max_failed_cases if args.max_failed_cases is not None else base_thresh.max_failed_cases
            ),
            require_no_degraded=(False if args.allow_degraded else base_thresh.require_no_degraded),
        )
        receipt = run_corpus_comparison(
            args.manifest,
            candidates=candidates,
            baseline=baseline,
            baseline_receipt=baseline_receipt,
            baseline_profile=baseline_profile,
            title=title,
            thresholds=thresholds,
            judge_harness=judge_harness,
            judge_model=judge_model,
            judge_effort=judge_effort,
            adjudicate_unmatched=adjudicate,
            independent_judge=not args.no_independent_judge,
            line_tolerance=tol,
            out_dir=args.out_dir,
        )

    written = write_comparison_bundle(
        receipt,
        out_dir=args.out_dir,
        json_path=args.out,
        markdown_path=args.markdown_out,
        html_path=args.html_out,
    )
    if written:
        receipt["outputs"] = written

    if args.json:
        print(json.dumps(receipt, indent=2))
    else:
        print(render_comparison_markdown(receipt))
        if written:
            print(f"Outputs: {json.dumps(written)}")

    decision = receipt.get("decision") or {}
    if receipt.get("status") == "failed":
        return 1
    if args.strict and not decision.get("gate_passed"):
        return 1
    return 0


def _handle_validate(args: argparse.Namespace) -> int:
    reports: list[dict[str, Any]] = []
    if args.manifest:
        reports.append(
            validate_corpus_manifest(
                args.manifest,
                min_defect_prs=args.min_defect_prs,
                min_clean_prs=args.min_clean_prs,
                check_repos=args.check_repos,
            )
        )
    if args.eval_receipt:
        reports.append(
            validate_eval_receipt(
                args.eval_receipt,
                manifest_path=args.manifest,
                profile=args.profile,
                min_precision_pct=args.min_precision,
                min_recall_pct=args.min_recall,
                max_clean_fpr_pct=args.max_clean_fpr,
                max_p50_latency_s=args.max_p50_latency,
                allow_simulated=args.allow_simulated,
                allow_non_independent=args.allow_non_independent,
                max_failed_cases=args.max_failed_cases,
                max_adjudication_errors=args.max_adjudication_errors,
            )
        )
    if args.comparison_receipt:
        reports.append(
            validate_comparison_receipt(
                args.comparison_receipt,
                candidate=args.candidate,
                min_precision_pct=args.min_precision,
                min_recall_pct=args.min_recall,
                max_clean_fpr_pct=args.max_clean_fpr,
                max_p50_latency_s=args.max_p50_latency,
                require_no_degraded=not args.allow_degraded,
                require_winner=args.require_winner,
            )
        )
    if args.case_dir:
        reports.append(
            validate_case_dir(
                args.case_dir,
                require_completed=not args.allow_degraded,
                check_redaction=not args.skip_redaction_check,
                allow_host_delegated=args.allow_host_delegated,
            )
        )
    if not reports:
        raise ValueError(
            "validate requires at least one of --manifest, --eval-receipt, --comparison-receipt, or --case-dir"
        )

    bundle = reports[0] if len(reports) == 1 else combine_validation_reports(reports)
    if args.out:
        target = Path(args.out).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(bundle, indent=2))
    else:
        ok_lbl = "PASS" if bundle["ok"] else "FAIL"
        print(
            f"Validation {ok_lbl}: {bundle['passed_count']} passed, "
            f"{bundle['failed_count']} failed"
        )
        rep_items = bundle["reports"] if "reports" in bundle else [bundle]
        for rep in rep_items:
            for chk in rep["checks"]:
                mark = "PASS" if chk["passed"] else "FAIL"
                print(f"  [{mark}] {rep['target_kind']}.{chk['id']}: {chk['detail']}")

    return 0 if bundle["ok"] else 1


def _handle_profile(args: argparse.Namespace) -> int:
    if not args.case_dir and not args.eval_receipt:
        raise ValueError("profile requires at least one of --case-dir or --eval-receipt")
    if args.top < 1:
        raise ValueError(f"--top must be >= 1, got {args.top}")
    if args.round is not None and args.round < 1:
        raise ValueError(f"--round must be >= 1, got {args.round}")

    reports: list[dict[str, Any]] = []
    if args.case_dir:
        reports.append(profile_case_dir(args.case_dir, round_number=args.round))
    if args.eval_receipt:
        reports.append(
            profile_eval_receipt(
                args.eval_receipt,
                profile_name=args.profile,
                top_n=args.top,
            )
        )

    check_reg = bool(getattr(args, "check_regressions", False))
    if check_reg:
        for rep in reports:
            reg = rep.get("regressions")
            if isinstance(reg, Mapping) and not bool(reg.get("ok", True)):
                rep["ok"] = False

    bundle: dict[str, Any] = (
        reports[0]
        if len(reports) == 1
        else {
            "schema_version": SCHEMA_VERSION,
            "ok": all(bool(r.get("ok", True)) for r in reports),
            "reports": reports,
        }
    )
    redacted_bundle = redact_data(bundle)
    if args.out:
        target = Path(args.out).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(redacted_bundle, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(redacted_bundle, indent=2))
    else:
        print(format_profile_text(redacted_bundle))
    return 0 if redacted_bundle.get("ok", True) else 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    handlers: dict[str, Callable[[argparse.Namespace], int]] = {
        "harnesses": _handle_harnesses,
        "init": _handle_init,
        "run": _handle_run,
        "render": _handle_render,
        "webhook-check": _handle_webhook_check,
        "serve": _handle_serve,
        "eval": _handle_eval,
        "compare": _handle_compare,
        "validate": _handle_validate,
        "profile": _handle_profile,
    }
    handler = handlers.get(args.command)
    if handler is None:
        return 2

    try:
        return handler(args)
    except (ValueError, CompareConfigError, json.JSONDecodeError, HostProtocolError) as exc:
        print(json.dumps({"ok": False, "error": redact_text(str(exc))}), file=sys.stderr)
        return 2
    except (
        FileNotFoundError,
        OSError,
        subprocess.SubprocessError,
        sqlite3.Error,
        HarnessError,
        GitHubAuthError,
        GitHubAPIError,
        SandboxError,
        CoordinatorError,
    ) as exc:
        print(json.dumps({"ok": False, "error": redact_text(str(exc))}), file=sys.stderr)
        return 1
