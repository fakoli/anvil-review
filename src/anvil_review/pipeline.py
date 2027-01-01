from __future__ import annotations

import math
import re
import subprocess
import threading
import time
from collections.abc import Callable, Sequence, Mapping
from concurrent.futures import wait, FIRST_COMPLETED, ThreadPoolExecutor
from dataclasses import replace, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from ._review_outputs import FENCE, optional_markdown, parse_optional, verdict_markdown, summarize
from .models import (ReviewSummary, RoundRecord, StageArtifact, StageTelemetry, HarnessResult,
                     CONCURRENCY_PRESETS, STAGE_ORDER, REVIEW_TIERS)
from .case_store import save_round_record, save_case, save_round_artifact, load_or_create_case, utc_now_iso
from .pricing import artifact_cost, summarize_round_cost, format_cost_usd, LOCAL_PREFIXES
from .redact import redact_text
from .context_pack import build_context_pack
from .git_context import DiffContext, parse_unified_diff, collect_diff_context, _collect_delta_detail
from .harnesses import (ReviewHarness, CommandExecutor, HarnessError, MockHarness, PiHarness,
                        CodexHarness, validate_stage_value_map, validate_model_name, validate_effort_name, get_harness)
from .host_harness import (HostHarness, HostSessionBinding, HostProtocolError, HostSession,
                           compute_stage_prompt_sha256, resolve_host_dir)
from .policy import RepoPolicy, load_repo_policy, classify_labels, resolve_contract_docs, _normalize_relpath
from .prompts import (TIER_SPECIALISTS, build_stage_prompt, infer_language_hints, serialize_json_schema,
                      JUDGE_VERDICT_SCHEMA, VERIFICATION_PLAN_SCHEMA, CHARTER_GATE_SCHEMA, EVIDENCE_PROVENANCE_SCHEMA)
from .render import render_case_bundle
from .repo_index import RepoIndex, sanitize_and_bound_repo_activity, build_repo_activity_summary
from .sandbox import (SandboxExecutor, SandboxError, SandboxConfig, OpenShellExecutor, LocalExecutor,
                      SandboxReceipt, create_executor)
from .verify import (Finding, DroppedFinding, JudgeParseError, PROVENANCE_STAGE_NAME,
                     _normalize_contract_ref_path, _ls_tree_entry, _inspect_worktree_file,
                     append_verified_provenance, build_prior_round_context, parse_evidence_provenance_output,
                     parse_judge_verdict, prefilter_candidate_claims, verify_judge_verdict,
                     verify_provenance_findings, VerificationReport)


def parse_judge_summary(markdown_text: str) -> ReviewSummary:
    choices = r'(Changes Requested|Approve|Comment)'
    pattern = r'ANVIL_REVIEW_SUMMARY:\s*recommendation=' + choices
    pattern += ''.join(rf'\s+{key}=(\d+)' for key in ('blockers','should_fix','subtract','nits','dropped'))
    found = re.search(pattern, markdown_text, re.I)
    if found:
        return ReviewSummary(found[1].title(), *map(int, found.groups()[1:]))
    heading = re.search(r'###\s*Recommendation:\s*' + choices, markdown_text, re.I)

    def items(title):
        section = re.search(r'##\s*' + re.escape(title) + r'\s*\n(.*?)(?=\n##\s|\nANVIL_REVIEW_SUMMARY|\Z)',
                            markdown_text, re.I | re.S)
        return len(re.findall(r'^(?:[*-]|\d+\.)\s+', section[1].strip(), re.M)) if section else 0

    return ReviewSummary(heading[1].title() if heading else 'Comment',
                         *map(items, ('Blockers','Should Fix','Subtract / Simplify','Nits','Dropped on verification')))


def _cancelled(event):
    check = getattr(event, 'is_set', None)
    if not callable(check):
        check = event
    return bool(check() if callable(check) else getattr(event, 'cancelled', False))


_lockfiles = set(('uv.lock poetry.lock pipfile.lock package-lock.json pnpm-lock.yaml yarn.lock bun.lockb '
                  'bun.lock cargo.lock gemfile.lock composer.lock go.sum flake.lock pubspec.lock packages.lock.json '
                  '.terraform.lock.hcl npm-shrinkwrap.json pdm.lock').split())
_sensitive_paths = set(('auth authn authz oauth jwt security crypto rbac permission permissions secret secrets '
                        'credential credentials iam').split())


def _sensitive(path):
    path = _normalize_relpath(path).lower()
    return path.startswith(('.github/workflows/', '.github/actions/')) or (
        PurePosixPath(path).suffix not in ('.md','.txt','.adoc','.rst')
        and bool(_sensitive_paths.intersection(re.split(r'[/_.-]+', path))))


def _subsystems(paths):
    parts = (list(filter(None, _normalize_relpath(str(path)).split('/'))) for path in paths)
    return sorted({pieces[0] for pieces in parts if len(pieces) > 1})


def classify_round_risk(diff_summary: Mapping[str, Any], *, prefilter_blockers: int = 0) -> tuple[str, list[str]]:
    def sequence(key):
        value = diff_summary.get(key)
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            return value

    dangerous = sequence('high_risk_files')
    reasons = [f'high_risk_files ({len(dangerous)})'] if dangerous else []
    files = list(filter(None, map(str, sequence('active_files') or [])))
    systems = sequence('subsystems')
    count = len(_subsystems(files)) if systems is None else len(set(filter(None, map(str, systems))))
    for name, value, limit in [('total_lines', diff_summary.get('total_changed_lines'), 400),
                               ('active_files', diff_summary.get('active_files_count', len(files)), 10),
                               ('subsystems', count, 3)]:
        if isinstance(value, int) and value >= limit:
            reasons.append(f'{name}={value} (>= {limit})')
    if isinstance(prefilter_blockers, int) and not isinstance(prefilter_blockers, bool) and prefilter_blockers > 0:
        reasons.append(f'prefilter_blockers={prefilter_blockers} (> 0)')
    return ('medium_high' if reasons else 'low'), reasons


def _resolve_tier_and_diff_summary(requested_tier: str, diff_ctx: DiffContext, repo_policy: RepoPolicy):
    changes = diff_ctx.file_diffs or (parse_unified_diff(diff_ctx.diff_text) if diff_ctx.diff_text else [])
    paths = diff_ctx.changed_files or [change.path for change in changes]
    index = {_normalize_relpath(change.path): change for change in changes}
    active, ignored, generated, risk = [], [], [], []
    added = removed = 0
    for path in paths:
        normalized = _normalize_relpath(path)
        change = index.get(normalized)
        if _sensitive(normalized) or (change and change.old_path and _sensitive(change.old_path)):
            risk.append(path)
        elif repo_policy.is_ignored(normalized):
            ignored.append(path)
            continue
        elif PurePosixPath(normalized).name.lower() in _lockfiles:
            generated.append(path)
            continue
        active.append(path)
        if change:
            added += change.added_lines
            removed += change.deleted_lines
    total = added + removed
    metrics = dict(changed_files_count=len(paths), active_files_count=len(active), active_files=active.copy(),
                   subsystems=_subsystems(active), ignored_files=ignored, generated_or_lockfiles=generated,
                   added_lines=added, deleted_lines=removed, total_changed_lines=total,
                   omitted_files=list(diff_ctx.omitted_files), truncated_files=list(diff_ctx.truncated_files),
                   high_risk_files=risk)
    reason = 'explicit_skip' if requested_tier == 'skip' else ''
    tier = requested_tier
    if tier == 'auto':
        if not active:
            tier = 'skip'
            reason = ('empty_diff' if not paths else 'all_changed_files_ignored'
                      if len(ignored) == len(paths) else 'lockfile_or_generated_only')
        else:
            limits = repo_policy.tier_thresholds
            tier = 'standard'
            if risk or len(active) >= limits.deep_min_files or total >= limits.deep_min_lines:
                tier = 'deep'
            elif len(active) <= limits.light_max_files and total <= limits.light_max_lines:
                tier = 'light'
    return tier, reason, metrics, active


def _history(case_path, case, head, findings, dropped):
    usable = [r for r in case.rounds if r.status in ('degraded','completed') and r.status_reason != 'charter_gate_stopped']
    reports = [r.verification_report for r in usable if r.verification_report is not None]
    dossier = None
    if usable:
        latest = usable[-1]
        if head is None:
            head = latest.head_sha
        artifact = latest.stages.get('explorer')
        if artifact and not artifact.exit_code and artifact.report_relpath:
            path = (case_path / artifact.report_relpath).resolve()
            if path.is_relative_to(case_path) and path.is_file():
                body = path.read_text('utf-8')
                if body.strip() and not body.lstrip().startswith(('> Stage 1 explorer','> Stage exited with code',
                                                                 '> Stage returned empty','> Stage cancelled')):
                    dossier = body
    history = build_prior_round_context(reports, latest_findings=findings, extra_dropped=dropped)
    return head, dossier, history.prior_findings if findings is None and reports else findings, history


def _mock(name, instances):
    instance = (instances or {}).get(name)
    return name == 'mock' or isinstance(instance, MockHarness) or getattr(instance, 'name', None) == 'mock'


def resolve_stage_model(stage: str, resolved_harness: str, *, default_harness: str, model: str | None,
                        harness_models: Mapping[str, str | None] | None, stage_models: Mapping[str, str | None] | None) -> str | None:
    for group, choices, key in [('stage_models', stage_models, stage), ('harness_models', harness_models, resolved_harness)]:
        if choices and key in choices:
            choice = validate_model_name(choices[key], field_name=f'{group}[{key!r}]')
            if choice is not None:
                return choice
    if default_harness == resolved_harness:
        return validate_model_name(model)


def resolve_stage_effort(stage, *, effort, stage_efforts):
    if stage_efforts and stage in stage_efforts:
        value = validate_effort_name(stage_efforts[stage], field_name=f'stage_efforts[{stage!r}]')
        if value is not None:
            return value
    return validate_effort_name(effort)


def validate_explicit_stage_models(stages: Sequence[str], *, default_harness: str,
        stage_harnesses: Mapping[str, str] | None, model: str | None,
        harness_models: Mapping[str, str | None] | None, stage_models: Mapping[str, str | None] | None,
        allow_default_model: bool, instances: Mapping[str, ReviewHarness] | None = None) -> dict[str, str | None]:
    result, missing = {}, []
    for name in stages:
        provider = (stage_harnesses or {}).get(name, default_harness)
        value = resolve_stage_model(name, provider, default_harness=default_harness, model=model,
                                    stage_models=stage_models, harness_models=harness_models)
        result[name] = value
        if value is None and not allow_default_model and not _mock(provider, instances):
            missing.append((name, provider))
    if missing:
        labels = ', '.join(f'{name} (harness={provider})' for name, provider in missing)
        first, provider = missing[0]
        raise ValueError(f'Explicit model selection is required for non-mock stages [{labels}]; '
                         'pass --model MODEL (when using the default harness), '
                         f'--harness-model {provider}=MODEL, --stage-model {first}=MODEL, '
                         'or --allow-default-model to opt into CLI defaults.')
    return result


def normalize_concurrency_preset(preset: str | None) -> str:
    if preset is None:
        return 'auto'
    if not (isinstance(preset, str) and preset.strip()):
        raise ValueError('concurrency_preset must be a non-empty string')
    key = preset.lower().strip()
    if key == 'serialized':
        return 'local-serialized'
    if key in CONCURRENCY_PRESETS:
        return key
    raise ValueError(f"Unsupported concurrency_preset {preset!r}; expected one of: {', '.join(CONCURRENCY_PRESETS)}")


def is_local_endpoint_model(model):
    name = model.lower().strip() if isinstance(model, str) else ''
    return name.startswith((*LOCAL_PREFIXES, 'sglang/', 'mlx/')) or '127.0.0.1' in name or '::1' in name


def resolve_concurrency_settings(*, max_workers: int | None, concurrency_preset: str | None = None,
        stages: Sequence[str] = (), default_harness: str = 'claude', stage_harnesses: Mapping[str, str] | None = None,
        model: str | None = None, harness_models: Mapping[str, str | None] | None = None,
        stage_models: Mapping[str, str | None] | None = None, explicit_max_workers: bool = False,
        default_max_workers: int = 4, auto_serialize_local: bool = False,
        context_label: str = 'Stage 2 specialists') -> tuple[int, str, str | None]:
    preset = normalize_concurrency_preset(concurrency_preset)
    if max_workers is not None and (not isinstance(max_workers, int) or isinstance(max_workers, bool) or max_workers < 1):
        raise ValueError(f'max_workers must be a positive integer, got {max_workers!r}')
    values = validate_explicit_stage_models(stages, default_harness=default_harness, model=model,
                stage_harnesses=stage_harnesses, stage_models=stage_models, harness_models=harness_models,
                allow_default_model=True)
    local = sorted(set(filter(is_local_endpoint_model, values.values())))
    explicit = explicit_max_workers and max_workers is not None
    workers = max_workers or default_max_workers
    if preset == 'local-serialized':
        if explicit and workers > 1:
            raise ValueError("concurrency_preset='local-serialized' cannot be combined with max_workers > 1")
        workers = 1
    elif preset == 'parallel':
        if explicit and workers == 1:
            raise ValueError("concurrency_preset='parallel' cannot be combined with max_workers=1")
    elif local and auto_serialize_local and not explicit:
        workers = 1
    warning = None
    if local and workers > 2:
        warning = (f"{context_label} target local endpoint(s) [{', '.join(local)}] with max_workers={workers} (> 2); "
                   "parallel requests may saturate single-GPU KV cache and cause timeouts. "
                   "Use concurrency_preset='local-serialized' or max_workers=1.")
    return workers, preset, warning


class _InternalFailure(HarnessError):
    pass


def internal_failure_message(operation: str, exc: Exception) -> str:
    frame = exc.__traceback__
    detail = type(exc).__name__
    if frame:
        while frame.tb_next:
            frame = frame.tb_next
        source = frame.tb_frame.f_code
        detail += f' at {Path(source.co_filename).name}:{frame.tb_lineno} in {source.co_name}'
    return f'Anvil Review internal failure during {operation} ({detail}).'


def _make_stage_command_executor(stage: str, sandbox_executor: SandboxExecutor, *, head_sha: str,
        cancel_event: Any, receipts_out: dict[str, dict[str, Any]], receipts_lock: threading.Lock) -> CommandExecutor:
    remote = isinstance(sandbox_executor, OpenShellExecutor)
    backend = getattr(getattr(sandbox_executor, 'config', None), 'backend', 'openshell' if remote else 'local')

    def bounded(value):
        if not isinstance(value, str):
            return ''
        size = 8192
        return value if len(value) <= size else f'{value[:size]}\n... [truncated {len(value)-size} chars]'

    def invoke(cmd, stdin_text, cwd_path, timeout_s, env):
        if remote:
            env = {key: env[key] for key in ('LANG','LC_ALL','LC_CTYPE','PI_OFFLINE') if key in env} or None
        try:
            response = sandbox_executor.execute(cmd, env=env, cwd=cwd_path, timeout_s=timeout_s,
                        stdin_text=stdin_text, cancel_token=cancel_event, head_sha=head_sha)
        except SandboxError as error:
            with receipts_lock:
                receipts_out[stage] = dict(backend=backend, sandbox_name=None, exit_code=1,
                    stdout='', stderr=str(error), duration_s=0., cancelled=_cancelled(cancel_event),
                    custody_verified=False, teardown_status='failed', staged_archive_sha256=None,
                    sandbox_setup_s=getattr(error, 'sandbox_setup_s', None),
                    sandbox_teardown_s=getattr(error, 'sandbox_teardown_s', None), error=str(error))
            raise
        data = response.to_dict()
        data.update(stdout='' if cmd[0] == 'pi' else bounded(data.get('stdout')), stderr=bounded(data.get('stderr')))
        with receipts_lock:
            receipts_out[stage] = data
        return response.exit_code, response.stdout, response.stderr
    return invoke


def _should_pass_sandbox_executor(harness: ReviewHarness, *, explicit_executor_given: bool, sandbox_backend: str) -> bool:
    if isinstance(harness, HostHarness) or getattr(harness, 'name', None) == 'host':
        return False
    return not isinstance(harness, MockHarness) or (
        (explicit_executor_given or sandbox_backend == 'openshell')
        and harness._executor is None and harness._responder is None)


def _append_schema_instructions(user_prompt: str, schema: dict[str, Any]) -> str:
    return (f'{user_prompt}\n\nReturn ONLY a single {FENCE}json fenced code block whose JSON object conforms '
            f'to this JSON Schema:\n{FENCE}json\n{serialize_json_schema(schema)}\n{FENCE}')


def _artifact(stage, response, effort, size, digest):
    output_size = len((response.stdout or '').strip())
    usage = response.telemetry or StageTelemetry(size, output_size)
    if not output_size:
        usage = replace(usage, output_chars=0)
    return StageArtifact(stage, response.harness, response.model, response.exit_code, response.duration_s, '',
                         response.stderr, response.resolved_model, effort, usage, digest)


def _run_stage(stage: str, harness: ReviewHarness, sys_prompt: str, user_prompt: str, repo: Path, timeout_s: int,
        model: str | None, effort: str | None, *, json_schema: dict[str, Any] | str | None = None,
        cmd_executor: CommandExecutor | None = None, cancel_event: Any = None, sandbox_backend: str = 'local',
        sandbox_workspace_dir: str = '/sandbox/workspace') -> tuple[str, StageArtifact, str, str, str | None]:
    digest = compute_stage_prompt_sha256(user_prompt=user_prompt, system_prompt=sys_prompt, json_schema=json_schema)
    size = len(sys_prompt) + len(user_prompt)

    def failed(code, seconds, message, display=None):
        info = StageArtifact(stage, harness.name, model, code, seconds, '', message, model,
                             effort, StageTelemetry(size), digest)
        return stage, info, '', f'> {display or message}\n', message

    if _cancelled(cancel_event):
        return failed(130, 0., f'Stage {stage} cancelled before start.', 'Stage cancelled before start.')
    start = time.monotonic()
    try:
        extra = {}
        if isinstance(harness, CodexHarness) and sandbox_backend == 'openshell':
            extra.update(container_cwd=sandbox_workspace_dir, skip_git_repo_check=True)
        if isinstance(harness, HostHarness):
            extra.update(stage=stage)
        response = harness.run(prompt=user_prompt, system_prompt=sys_prompt, model=model, effort=effort, cwd=repo,
                               json_schema=json_schema, timeout_s=timeout_s, executor=cmd_executor, **extra)
    except (SandboxError, HostProtocolError):
        raise
    except (OSError, ValueError, HarnessError) as error:
        message = f'Stage {stage} raised {type(error).__name__}: {redact_text(str(error))}'
        return failed(1, round(time.monotonic() - start, 3), message)
    except Exception as error:
        raise _InternalFailure(internal_failure_message(f'{stage} ({harness.name})', error)) from error
    info = _artifact(stage, response, effort, size, digest)
    text = response.stdout or ''
    problem = None
    body = text if text.strip() else '> Stage returned empty output.\n'
    if info.exit_code:
        status = f'exited with code {info.exit_code}'
        why = redact_text(info.stderr.strip()) or f'exit code {info.exit_code}'
        problem = f'Stage {stage} {status}: {why}'
        log = f'{FENCE}\n{info.stderr}\n{FENCE}\n\n' if info.stderr else ''
        body = f'> Stage {status}.\n\n{log}{text}'
    return stage, info, text, body, problem


@dataclass(slots=True)
class StageSpec:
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
    outputs: dict = field(default_factory=dict)
    raw_outputs: dict = field(default_factory=dict)
    bodies: dict = field(default_factory=dict)
    artifacts: dict = field(default_factory=dict)
    errors: dict = field(default_factory=dict)
    failed_stages: list = field(default_factory=list)
    cancelled: bool = False

    def failure_summary(self) -> str:
        return ', '.join(key + (' (output token budget exhausted)' if
            getattr(self.artifacts.get(key), 'output_budget_exhausted', False) else '') for key in self.failed_stages)


def _charge(info, account):
    if account is None:
        return
    usage = info.telemetry
    amount, source = artifact_cost(info)
    if usage and usage.cost_usd is None and amount is not None:
        usage.cost_usd, usage.cost_source = amount, source
    if amount is not None and 0 <= amount < math.inf:
        amount = round(float(amount), 6)
        with account['lock']:
            account['spent_usd'] = round(float(account['spent_usd']) + amount, 6)
        return info.stage, amount, source or 'estimated'


def _budget(account, label, skip=None):
    if account is None or account.get('max_cost_usd') is None:
        return
    ceiling = float(account['max_cost_usd'])
    with account['lock']:
        spent = round(float(account['spent_usd']), 6)
        if spent > round(ceiling, 6):
            account['cap_exceeded'] = True
            if skip is not None and skip not in account['skipped_stages']:
                account['skipped_stages'].append(skip)
            return f'Cost cap exceeded before {label}: {format_cost_usd(spent)} > {format_cost_usd(ceiling)} limit.'


def _record_failure(state, info, reason):
    if state is None:
        return
    item = dict(stage=info.stage, harness=info.harness, model=info.resolved_model or info.model,
                effort=info.effort, exit_code=info.exit_code, duration_s=info.duration_s,
                reason=' '.join(redact_text(reason).split())[:1000],
                telemetry=info.telemetry.to_dict() if info.telemetry else None)
    if info.output_budget_exhausted:
        item.update(error_code='output_budget_exhausted')
    with state['lock']:
        state.setdefault('failures', []).append(item)


def _reason(label, info, error):
    if error is not None:
        return error
    if info.exit_code:
        return f'{label} failed with exit code {info.exit_code}.'
    return f'{label} returned empty output.'


def _store(directory, number, artifacts, info, body):
    info.report_relpath = save_round_artifact(directory, number, info.stage, body)[0]
    artifacts[info.stage] = info


def _activate(state, spec, reason=None):
    if state is None:
        return
    with state['lock']:
        state.update(activated=True, reason=state.get('reason') or reason or '')
        if spec.harness.name:
            state.setdefault('activated_harnesses', set()).add(spec.harness.name)
        if spec.fallback_harness.name:
            state.setdefault('by_stage', {})[spec.stage] = dict(harness=spec.fallback_harness.name,
                                                                model=spec.fallback_model)
        if spec.stage not in state['stages']:
            state['stages'].append(spec.stage)


def run_stage_group(stages: Sequence[StageSpec], *, repo_path: Path, case_path: Path, round_number: int,
        timeout_s: int, max_workers: int, cancel_event: Any, on_cancel: Callable[[], None] | None,
        sandbox_backend: str, sandbox_workspace_dir: str, stage_artifacts: dict[str, StageArtifact],
        notes: list[str], save_outputs: bool = True, stage_label_prefix: str = 'Stage',
        fallback_state: dict[str, Any] | None = None, cost_state: dict[str, Any] | None = None) -> StageGroupResult:
    group = StageGroupResult()

    def stopping():
        if _cancelled(cancel_event):
            group.cancelled = True
            if on_cancel is not None:
                on_cancel()
            return True
        return False

    def attempt(spec, retry):
        prompt, schema = spec.user_prompt, spec.json_schema
        provider, model, effort, command = spec.harness, spec.model, spec.effort, spec.cmd_executor
        if retry:
            provider, model = spec.fallback_harness, spec.fallback_model
            effort, command = spec.fallback_effort, spec.fallback_cmd_executor
            if sandbox_backend == 'openshell':
                if provider.name != 'mock' and command is None:
                    raise SandboxError(f'OpenShell executor required for non-mock fallback harness '
                                       f'{provider.name!r} on stage {spec.stage!r}.')
                if provider.name == 'codex' and isinstance(schema, dict):
                    prompt, schema = _append_schema_instructions(prompt, schema), None
        return _run_stage(spec.stage, provider, spec.system_prompt, prompt, repo_path, timeout_s, model, effort,
                          json_schema=schema, cmd_executor=command, cancel_event=cancel_event,
                          sandbox_backend=sandbox_backend, sandbox_workspace_dir=sandbox_workspace_dir)

    def display(provider, model):
        return provider.name + (f' ({model})' if model else '')

    def execute(spec):
        key = spec.stage
        label = f'{stage_label_prefix} {key!r}'
        limit = _budget(cost_state, label, key)
        if limit:
            info = StageArtifact(key, spec.harness.name, spec.model, 1, 0., f'stages/{key}.md', limit, effort=spec.effort)
            return key, info, '', f'> {limit}\n', limit, limit
        direct = False
        if spec.fallback_harness is not None and fallback_state is not None:
            with fallback_state['lock']:
                active = fallback_state.get('activated_harnesses')
                direct = spec.harness.name in active if isinstance(active, set) else fallback_state['activated']
        result = attempt(spec, direct)
        _, info, raw, body, error = result
        charged = _charge(info, cost_state)
        if spec.fallback_harness is None or _cancelled(cancel_event):
            return *result, None
        destination = display(spec.fallback_harness, spec.fallback_model)
        if direct:
            _activate(fallback_state, spec)
            return *result, (f'{label} routed directly to fallback {destination} '
                             f'(fallback active for {spec.harness.name} in round).')
        if error is None and not info.exit_code and raw.strip():
            return *result, None
        limit = _budget(cost_state, 'fallback for ' + label)
        if limit:
            return key, info, raw, body, limit, limit
        if charged:
            with cost_state['lock']:
                cost_state['extra_attempts'].append(charged)
        reason = _reason(label, info, error)
        _record_failure(fallback_state, info, reason)
        _activate(fallback_state, spec, reason)
        result = attempt(spec, True)
        _charge(result[1], cost_state)
        return *result, f'{label} fell back from {display(spec.harness, spec.model)} to {destination} after failure: {reason}'

    def fail(name, reason):
        group.errors[name] = reason
        group.failed_stages.append(name)
        if save_outputs:
            notes.append(reason)

    def collect(name, info, text, body, error, note):
        if note:
            notes.append(note)
        group.artifacts[name], group.raw_outputs[name], group.bodies[name] = info, text, body
        if save_outputs:
            _store(case_path, round_number, stage_artifacts, info, body)
        if error is None and not info.exit_code and text.strip():
            group.outputs[name] = body
        else:
            reason = _reason(f'{stage_label_prefix} {name!r}', info, error)
            _record_failure(fallback_state, info, reason)
            fail(name, reason)

    if not stages or stopping():
        return group
    if len(stages) == 1:
        outcome = execute(stages[0])
        stopping()
        collect(*outcome)
        return group
    pending = {}
    with ThreadPoolExecutor(max(1, min(len(stages), max_workers))) as pool:
        try:
            for spec in stages:
                if stopping():
                    break
                pending[pool.submit(execute, spec)] = spec.stage
            while pending:
                if stopping():
                    for future in pending:
                        future.cancel()
                for future in wait(pending, timeout=.05, return_when=FIRST_COMPLETED).done:
                    name = pending.pop(future)
                    if future.cancelled():
                        fail(name, f'{stage_label_prefix} {name!r} cancelled.')
                    else:
                        collect(*future.result())
        except BaseException:
            if on_cancel is not None:
                on_cancel()
            for future in pending:
                future.cancel()
            raise
    stopping()
    return group


_GATE, _EXPLORE, _EVIDENCE, _JUDGE, _PLAN = 'charter_gate', 'explorer', 'evidence_provenance', 'verifier_judge', 'verification_plan'
_TREE_CHANGE = 'working tree changed during host-delegated review'


def _separate(findings):
    code, provenance = [], []
    for entry in findings or ():
        sources = entry.get('source_stages') if isinstance(entry, Mapping) else getattr(entry, 'source_stages', None)
        isolated = list(map(str, sources or ())) == [PROVENANCE_STAGE_NAME]
        (provenance if isolated else code).append(entry)
    return code or None, provenance or None


def _audit(policy, base, description, activity, effective):
    delimiter = r'\s*/?\s*untrusted_[a-z0-9_]*\b'

    def unwrap(value, kind):
        tag = 'untrusted_repo_' + kind
        return re.fullmatch(rf'\s*<{tag}\b[^>]*>\r?\n?(.*?)\r?\n?</{tag}>\s*', value or '', re.S | re.I)

    block = policy.wrapped_policy_block
    outer = unwrap(block, 'policy')
    anchored = bool(policy.base_sha and policy.base_sha == base)
    if block:
        first = block.splitlines()[0]
        anchored = bool(anchored and outer and 'source="base_sha"' in first and
                        ('sha="' not in first or f'sha="{base}"' in first))
    excerpts = [*policy.policy_excerpts.values(), *policy.contract_excerpts.values()]
    if not excerpts and block:
        excerpts.append(outer[1] if outer else block)
    charter = policy.policy_docs.charter_doc
    if not charter or (charter not in policy.policy_excerpts and charter not in policy.contract_excerpts):
        excerpts.append(policy.charter_excerpt)
    excerpts.append(description)
    value = effective if activity is None else activity
    outer = unwrap(value, 'activity')
    inner = outer[1] if outer else value
    count = 0
    if activity is None:
        count = len(re.findall('&lt;' + delimiter, inner or '', re.I))
    else:
        excerpts.append(inner)
    for excerpt in excerpts:
        count += len(re.findall('<' + delimiter + r'|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', excerpt or '', re.I))
    return dict(base_sha_policy_isolated=anchored, pr_body_blind_code_isolated=True,
                repo_activity_fenced=bool(effective), neutralized_markers_count=count)


def _references(repo, sha, paths, charter):
    prefix, kind, field, noun = (('Stage 0.5 charter_gate','base_sha','contract_ref','ref') if charter else
                                 ('Stage 3.5 verification_plan','head_sha','referenced_file','path'))
    verified, notes = [], []
    worktree = not charter and sha == 'WORKTREE'
    for raw in paths:
        label = f'{field} {raw!r}'
        if not sha or sha.startswith('-'):
            notes.append(f'{prefix} stripped {label} (invalid {kind} for verification).')
            continue
        path = _normalize_contract_ref_path(raw)
        if path is None:
            notes.append(f'{prefix} stripped invalid {label}.')
            continue
        if path in verified:
            continue
        if worktree:
            status = _inspect_worktree_file(repo, path)
            exists, regular = status.exists, status.is_regular
        else:
            try:
                exists, regular, _ = _ls_tree_entry(repo, sha, path)
            except (RuntimeError, subprocess.SubprocessError, OSError) as error:
                notes.append(f'{prefix} failed to verify {label} ({error}); stripping unverified {noun}.')
                continue
        where = 'in WORKTREE' if worktree else f'at {kind} {sha[:12]}'
        if not exists:
            notes.append(f'{prefix} stripped unverified {label} (not found {where}).')
        elif not regular:
            notes.append(f'{prefix} stripped non-regular {label} ({where}).')
        else:
            verified.append(path)
    return verified, notes


def _shared_cleanup(receipts, session):
    if not session.sandbox_name:
        return
    matching = [key for key, record in receipts.items() if record.get('sandbox_name') == session.sandbox_name]
    for key in matching:
        record = receipts[key]
        record.update(custody_verified=session.custody_verified)
        if not session.custody_verified or record.get('teardown_status') in (
                None, '', 'shared_active', 'pending_teardown', 'not_applicable'):
            record.update(teardown_status=session.teardown_status)
        if record.get('sandbox_teardown_s') is None:
            record.update(sandbox_teardown_s=0.)
    if matching and session.sandbox_teardown_s is not None:
        last = max(matching, key=lambda name: (STAGE_ORDER.index(name) if name in STAGE_ORDER else len(STAGE_ORDER), name))
        receipts[last].update(sandbox_teardown_s=session.sandbox_teardown_s)


def _custody(backend, receipts, error, cleanup_failed, session, mode, host_stages):
    ordered = dict(sorted(receipts.items()))
    records = ordered.values()
    trusted = (not cleanup_failed and error is None and all(r.get('custody_verified') for r in records)
               and (session is None or bool(session.custody_verified)))
    states = {str(r['teardown_status']) for r in records if r.get('teardown_status')}
    if cleanup_failed or error:
        status = 'failed'
    elif mode == 'host' or (mode == 'mixed' and not ordered):
        status = 'host_attested'
    elif not ordered:
        status = getattr(session, 'teardown_status', None) or 'not_applicable'
    elif states & {'failed','teardown_failed'}:
        status = 'failed'
    elif states & {'timeout','timed_out'}:
        status = 'timed_out'
    elif states & {'cancelled','cancelled_before_create'}:
        status = 'cancelled'
    elif states <= {'deleted','stopped','completed'}:
        status = 'completed' if 'completed' in states else 'stopped' if 'stopped' in states else 'deleted'
    else:
        status = min(states)
    names = [r.get('sandbox_name') for r in records] + [getattr(session, 'sandbox_name', None)]
    result = dict(backend=backend, custody_verified=trusted and mode == 'cli', teardown_status=status,
                  sandboxes=list(dict.fromkeys(filter(None, names))), stages=ordered)
    if host_stages:
        result.update(host_attested_stages=sorted(host_stages))
    if session and session.sandbox_name is not None:
        result.update(shared_sandbox=True, sandbox_setup_s=session.sandbox_setup_s,
                      sandbox_teardown_s=session.sandbox_teardown_s)
        if session.staged_archive_sha256:
            result.update(staged_archive_sha256=session.staged_archive_sha256)
    if error:
        result.update(error=error)
    return result, trusted


def _host_group(session, specs, receipts, options):
    if session is None:
        return run_stage_group(specs, **options), [], []
    if not session.check_tree_unchanged()[0]:
        raise _Stop(_TREE_CHANGE)
    results = StageGroupResult()
    pending, stale, uncached = [], [], []
    for spec in specs:
        name = spec.stage
        answer = session.resolve_stage(stage=name, model=spec.model, effort=spec.effort,
            harness_name=spec.harness.name, user_prompt=spec.user_prompt, system_prompt=spec.system_prompt,
            json_schema=spec.json_schema)
        if answer.status in ('ready','cached') and answer.result is not None:
            if answer.sandbox_receipt is not None:
                receipts[name] = dict(answer.sandbox_receipt)
            results.artifacts[name] = _artifact(name, answer.result, spec.effort,
                    len(spec.system_prompt)+len(spec.user_prompt), answer.key.prompt_sha256)
            results.outputs[name] = results.raw_outputs[name] = results.bodies[name] = answer.result.stdout
        elif spec.harness.name == 'host' and answer.pending_task is not None:
            pending.append(answer.pending_task)
            if answer.status == 'stale':
                stale.append(name)
        else:
            uncached.append((spec, answer.key))
    if uncached:
        other = run_stage_group([spec for spec, _ in uncached], **options)
        for attr in ('outputs','raw_outputs','bodies','artifacts'):
            getattr(results, attr).update(getattr(other, attr))
        results.cancelled, results.errors, results.failed_stages = other.cancelled, other.errors, other.failed_stages
        for spec, key in uncached:
            name = spec.stage
            if name in other.outputs:
                info = other.artifacts[name]
                response = HarnessResult(info.harness, info.model, [info.harness], info.exit_code,
                    other.raw_outputs[name], info.stderr, info.duration_s, info.resolved_model, info.telemetry)
                session.save_cached_result(key, response, sandbox_receipt=dict(receipts[name]) if name in receipts else None)
    return results, pending, stale


class _Stop(Exception):
    pass


class _AwaitHost(Exception):
    pass


def _elapsed(start):
    return round(time.monotonic() - start, 3)


def _validate_fallback(label, name, model, effort, model_validator, effort_validator):
    if name is not None:
        name = name.strip()
        if not name:
            raise ValueError(f'{label}harness must be a non-empty string.')
        if name.lower() == 'host':
            raise ValueError(f"{label}harness cannot be 'host'.")
    model = model_validator(model, field_name=label + 'model')
    effort = effort_validator(effort, field_name=label + 'effort')
    if name is None and (model is not None or effort is not None):
        raise ValueError(f'{label}model and {label}effort require {label}harness to be set.')
    return name, model, effort


def _fallback(prefix, name, model, effort, models):
    name, model, effort = _validate_fallback(prefix + 'fallback_', name, model, effort,
                                             validate_model_name, validate_effort_name)
    return name, model or models.get(name), effort


def run_review_pipeline(*, repo: str | Path, base_ref: str, head_ref: str = 'HEAD', out_dir: str | Path,
        harness_name: str = 'claude', stage_harnesses: dict[str, str] | None = None,
        model: str | None = None, effort: str | None = None, harness_models: Mapping[str, str] | None = None,
        stage_models: Mapping[str, str] | None = None, stage_efforts: Mapping[str, str] | None = None,
        allow_default_model: bool = False, title: str = '', timeout_s: int = 300, max_workers: int = 4,
        concurrency_preset: str = 'auto', specialists: tuple[str, ...] | None = None, run_explorer: bool | None = None,
        harness_instances: dict[str, ReviewHarness] | None = None, tier: str = 'auto', sandbox_backend: str = 'local',
        sandbox_config: SandboxConfig | None = None, executor: SandboxExecutor | None = None,
        diff_ctx: DiffContext | None = None, repo_policy: RepoPolicy | None = None,
        prior_head_sha: str | None = None, prior_findings: Sequence[Finding | Mapping[str, Any]] | None = None,
        prior_dropped_findings: Sequence[DroppedFinding | Mapping[str, Any]] | None = None,
        cancel_event: Any = None, include_language_hints: bool = True, pr_body: str | None = None,
        run_evidence_provenance: bool = False, strict_specialists: bool = False, host_dir: str | Path | None = None,
        trust: str = 'trusted', repo_activity: str | None = None, include_repo_activity: bool = False,
        repo_index: RepoIndex | None = None, repo_full_name: str | None = None, pr_number: int | None = None,
        pr_state: str = 'open', escalation_stage_model: str | None = None, generate_verification_plan: bool = False,
        fallback_harness: str | None = None, fallback_model: str | None = None, fallback_effort: str | None = None,
        adjudicator_fallback_harness: str | None = None, adjudicator_fallback_model: str | None = None,
        adjudicator_fallback_effort: str | None = None, max_cost_usd: float | None = None,
        no_tools: bool = False, pi_answer_reserve: int = 0) -> dict[str, object]:
    requested = tier.lower().strip()
    if requested not in REVIEW_TIERS:
        raise ValueError(f"Unsupported review tier {tier!r}; expected one of: {', '.join(REVIEW_TIERS)}")
    if trust.strip().lower() not in ('trusted','untrusted'):
        raise ValueError(f"Unsupported trust level {trust!r}; expected 'trusted' or 'untrusted'")
    root, directory = Path(repo).resolve(), Path(out_dir).resolve()

    def canonical(name):
        return 'host' if name.strip().lower() == 'host' else name

    default = canonical(harness_name.strip())
    overrides = {key: canonical(value) for key, value in (stage_harnesses or {}).items()}
    providers = dict(harness_instances or {})
    model, effort = validate_model_name(model), validate_effort_name(effort)
    escalation = validate_model_name(escalation_stage_model, field_name='escalation_stage_model')
    models = validate_stage_value_map(harness_models, field_name='harness_models', validator=validate_model_name)
    specific = validate_stage_value_map(stage_models, field_name='stage_models', validator=validate_model_name)
    efforts = validate_stage_value_map(stage_efforts, field_name='stage_efforts', validator=validate_effort_name)
    selection = dict(default_harness=default, model=model, harness_models=models, stage_models=specific)
    fallback = _fallback('', fallback_harness, fallback_model, fallback_effort, models)
    alternate = _fallback('adjudicator_', adjudicator_fallback_harness, adjudicator_fallback_model,
                          adjudicator_fallback_effort, models)
    if max_cost_usd is not None:
        if not isinstance(max_cost_usd, (int,float)) or isinstance(max_cost_usd, bool) or not 0 <= max_cost_usd < math.inf:
            raise ValueError('max_cost_usd must be a finite number >= 0.')
        max_cost_usd = round(float(max_cost_usd), 6)
    preset = normalize_concurrency_preset(concurrency_preset)
    if executor is None:
        config = sandbox_config or SandboxConfig(backend=sandbox_backend)
        backend = config.backend
        sandbox = create_executor(config)
    else:
        sandbox = executor
        backend = getattr(getattr(sandbox, 'config', None), 'backend', sandbox_backend)
    if pi_answer_reserve:
        if backend != 'local':
            raise ValueError('Pi answer reservation requires local execution.')
        if 'pi' in providers:
            raise ValueError('Set the answer reserve on the supplied Pi harness directly.')
        providers.update(pi=PiHarness(answer_reserve=pi_answer_reserve, no_tools=no_tools))
    if default == 'host' or 'host' in overrides.values():
        if trust.lower().strip() != 'trusted':
            raise ValueError('Host-delegated reviews require trusted inputs and cannot run with --trust untrusted')
        incompatible = ('--sandbox-backend openshell' if backend == 'openshell' else 'fallback_harness' if fallback[0]
                        else 'adjudicator_fallback_harness' if alternate[0] else None)
        if incompatible:
            raise ValueError('Host-delegated reviews cannot be combined with ' + incompatible)
        host_dir = resolve_host_dir(repo=root, out_dir=directory, host_dir=host_dir)

    existing = (directory / 'case.json').is_file()
    case = load_or_create_case(directory, repo=str(root), base_ref=base_ref, title=title)
    number = 1 + len(case.rounds)
    previous, prior_explorer, findings, history = _history(directory, case, prior_head_sha, prior_findings,
                                                        prior_dropped_findings)
    code_findings, provenance_findings = _separate(findings)
    prior_code, resolved, suppressed = [_separate(items)[0] for items in
                                       (history.prior_findings, history.prior_resolved, history.prior_suppressed)]
    start = time.monotonic()
    diff = diff_ctx
    if diff is None:
        diff = collect_diff_context(root, base_ref, head_ref, prev_head=previous)
    else:
        if not diff.file_diffs and diff.diff_text:
            diff.file_diffs = parse_unified_diff(diff.diff_text)
        if previous is not None and previous != diff.head_sha and diff.delta_diff is None:
            diff.delta_stat, diff.delta_diff, diff.delta_mode = _collect_delta_detail(root, previous, diff.head_sha)
    duration = _elapsed(start)
    record = RoundRecord(number, '', diff.base_sha, diff.head_sha, previous, default,
                         review_tier=requested, sandbox_backend=backend, diff_collect_s=duration,
                         delta_mode=diff.delta_mode, merge_base_sha=diff.merge_base_sha)
    notes, artifacts = record.notes, record.stages
    policy = repo_policy
    if policy is None:
        start = time.monotonic()
        policy = load_repo_policy(root, diff.base_sha)
        record.policy_load_s = _elapsed(start)
    record.policy_warnings = list(policy.warnings)
    level, reason, metrics, active = _resolve_tier_and_diff_summary(requested, diff, policy)
    record.tier, record.diff_summary = level, metrics
    skipped = level == 'skip'
    if skipped:
        record.status, record.status_reason = 'skipped', reason
    docs = policy.policy_docs
    if (not skipped and not _cancelled(cancel_event) and not policy.contract_excerpts
            and (docs.always_include or policy.contract_docs or docs.charter_doc and not policy.charter_excerpt)):
        start = time.monotonic()
        try:
            policy = resolve_contract_docs(root, policy, active)
            record.policy_warnings = list(policy.warnings)
        except (subprocess.CalledProcessError, OSError, ValueError) as error:
            record.policy_warnings.append('policy_contract_docs_failed: unable to resolve contract docs from '
                                          f'base_sha ({type(error).__name__})')
        if record.policy_load_s is not None:
            record.policy_load_s = round(record.policy_load_s + (time.monotonic()-start), 3)
    paths = active or diff.changed_files
    if include_language_hints:
        record.language_hints = infer_language_hints(paths)
    prompt_diff = diff if paths == diff.changed_files else replace(diff, changed_files=paths)
    context = activity = None
    if not skipped and not _cancelled(cancel_event):
        start = time.monotonic()
        try:
            pack = build_context_pack(root, prompt_diff, active_files=active, repo_policy=policy,
                                      high_risk_files=metrics['high_risk_files'])
            context = pack.to_markdown() or None
            notes.extend(pack.warnings)
        except Exception as error:
            notes.append(f'Stage 0 context pack failed; degraded to empty ({type(error).__name__})')
        record.context_pack_s = _elapsed(start)
    if repo_index is not None and repo_full_name and pr_number is not None and not _cancelled(cancel_event):
        try:
            repo_index.upsert_pr(repo_full_name, pr_number, files=active, title=case.title, state=pr_state,
                                 head_sha=diff.head_sha, preserve_existing_state=True)
        except Exception as error:
            notes.append(f'Stage 0 repo index PR upsert failed; degraded ({type(error).__name__})')
    if not skipped and not _cancelled(cancel_event):
        if repo_activity is not None:
            activity = sanitize_and_bound_repo_activity(repo_activity)
        elif include_repo_activity:
            try:
                activity = build_repo_activity_summary(repo_index=repo_index, repo_full_name=repo_full_name,
                    active_files=active, repo_path=root, base_sha=diff.base_sha, exclude_pr_number=pr_number)
            except Exception as error:
                notes.append(f'Stage 0 repo activity collection failed; degraded to empty ({type(error).__name__})')
        activity = redact_text(activity) if activity else None
        if activity:
            metrics.update(repo_activity=activity)
    metrics.update(labels=classify_labels(policy, active),
                   security_audit=_audit(policy, diff.base_sha, pr_body if run_evidence_provenance else None,
                                         repo_activity, activity))
    risk, reasons = classify_round_risk(metrics)
    metrics.update(risk_level=risk, risk_reasons=reasons, stage3_escalated=False, stage3_model=None)
    identity = dict(case_id=case.case_id, round_number=number, head_sha=diff.head_sha, base_sha=diff.base_sha,
                    merge_base_sha=diff.merge_base_sha, tier=level, resolved_tier=level, review_tier=requested)
    receipts, deferred = {}, {}
    receipt_lock = threading.Lock()
    routing = dict(lock=threading.Lock(), activated=False, activated_harnesses=set(), by_stage={}, reason=None, stages=[])
    account = dict(lock=threading.Lock(), max_cost_usd=max_cost_usd, spent_usd=0., extra_attempts=[],
                   cap_exceeded=False, skipped_stages=[])
    session = cleanup = sandbox_error = report = prefilter = None
    staged = cleanup_failed = prepared = forwarded = fast = False
    workdir = root
    planned = {}

    def provider(name):
        key = overrides.get(name, default)
        if key not in providers:
            providers[key] = get_harness(key, no_tools=no_tools)
        return providers[key]

    def backup(choice, prefix):
        key, target, power = choice
        if not key:
            return None, None, None
        if key != 'mock' and not allow_default_model and target is None:
            raise ValueError(f'Explicit model selection is required for {prefix}fallback_harness={key!r}; '
                             f'pass {prefix}fallback_model, harness_models[{key!r}], or allow_default_model=True.')
        return providers.get(key) or get_harness(key, no_tools=no_tools), target, power

    def needs_executor(instance):
        return _should_pass_sandbox_executor(instance, explicit_executor_given=executor is not None, sandbox_backend=backend)

    def command(name, instance):
        if needs_executor(instance):
            return _make_stage_command_executor(name, sandbox, head_sha=diff.head_sha, cancel_event=cancel_event,
                                                receipts_out=receipts, receipts_lock=receipt_lock)

    def spec(name, schema=None, override=None, **prompt_options):
        instance = provider(name)
        record.stage_harnesses[name] = instance.name
        options = dict(round_number=number, title=case.title, repo_policy=policy, context_pack=context,
                       include_language_hints=include_language_hints, prior_head_sha=previous,
                       prior_findings=prior_code or (), prior_resolved=resolved or (), prior_suppressed=suppressed or (),
                       prior_dropped=history.prior_dropped if name == _JUDGE else None,
                       repo_activity=activity if name == _EXPLORE else None,
                       prior_explorer=None, explorer_dossier=None, specialist_reports=None,
                       prefilter_summary=None, clean_pr_fast_path=False)
        options.update(prompt_options)
        system, prompt = build_stage_prompt(name, prompt_diff, pr_body=pr_body, **options)
        if name != _EVIDENCE and pr_body and (system, prompt) != build_stage_prompt(name, prompt_diff, pr_body=None, **options):
            metrics['security_audit']['pr_body_blind_code_isolated'] = False
            warning = f'Security audit failed: pr_body leaked into blind stage {name!r}.'
            if warning not in notes:
                notes.append(warning)
        if schema is not None and instance.name == 'codex' and backend == 'openshell':
            prompt, schema = _append_schema_instructions(prompt, schema), None
        target = override if override is not None else resolve_stage_model(name, instance.name, **selection)
        item = StageSpec(name, instance, system, prompt, target, powers[name], schema, command(name, instance))
        adjudication = name in (_JUDGE, 'thread_reply') and judge_backup[0] is not None
        substitute, secondary, power = judge_backup if adjudication else general_backup
        if (substitute is not None and instance.name != 'host' and (adjudication or instance.name == default)
                and (instance.name, target) != (substitute.name, secondary)):
            item.fallback_harness, item.fallback_model, item.fallback_effort = substitute, secondary, power
            item.fallback_cmd_executor = command(name, substitute)
        return item

    def save(info, body):
        if session is None:
            _store(directory, number, artifacts, info, body)
        else:
            artifacts[info.stage], deferred[info.stage] = info, body

    def cancel(mark=True):
        nonlocal forwarded, cleanup_failed
        if forwarded:
            return
        forwarded = True
        try:
            sandbox.cancel()
        except Exception as error:
            cleanup_failed |= mark
            notes.append(f'Sandbox cancel failed during cleanup: {error}')

    def prepare():
        nonlocal prepared, staged, workdir
        if _cancelled(cancel_event):
            cancel()
            raise _Stop('Review run cancelled before start.')
        remote = isinstance(sandbox, OpenShellExecutor)
        if remote or isinstance(sandbox, LocalExecutor) and session is None:
            used = (any(needs_executor(provider(stage)) for stage in planned)
                    or any(instance is not None and needs_executor(instance)
                           for instance in (general_backup[0], judge_backup[0])))
            if not used and not remote:
                return
            prepared = True
            receipt = sandbox.prepare(cwd=root, head_sha=diff.head_sha, cancel_token=cancel_event) if used else sandbox.prepare()
            label = 'OpenShell sandbox' if remote else 'local worktree'
            if receipt is not None:
                if receipt.cancelled:
                    raise _Stop(f'Review run cancelled during {label} setup.')
                if receipt.exit_code:
                    raise _Stop(receipt.stderr or f'{label[0].upper() + label[1:]} setup failed with exit code {receipt.exit_code}.')
            if not remote and sandbox.staged_worktree_path is not None:
                staged, workdir = True, sandbox.staged_worktree_path
        elif callable(getattr(sandbox, 'prepare', None)):
            prepared = True
            sandbox.prepare()

    def allowed(label, names, optional=False):
        message = _budget(account, label)
        if message:
            for key in names:
                if key not in account['skipped_stages']:
                    account['skipped_stages'].append(key)
            if optional:
                notes.append(message)
                return False
            raise _Stop(message)
        if names != (_EXPLORE,) and _cancelled(cancel_event):
            cancel()
            raise _Stop(f'Review run cancelled before {label}.')
        return True

    def run(items, prefix, group_id, label, parallel=False):
        options = dict(repo_path=workdir, case_path=directory, round_number=number, timeout_s=timeout_s,
                       max_workers=workers if parallel else 1, cancel_event=cancel_event, on_cancel=cancel,
                       sandbox_backend=backend, sandbox_workspace_dir=workspace, stage_artifacts=artifacts,
                       notes=notes, save_outputs=parallel and session is None, stage_label_prefix=prefix,
                       fallback_state=routing, cost_state=account)
        result, pending, stale = _host_group(session, items, receipts, options)
        key = items[0].stage
        info = result.artifacts.get(key)
        interrupted = result.cancelled or (parallel or key != _EXPLORE) and _cancelled(cancel_event)
        fatal = parallel and result.failed_stages and (strict_specialists or len(result.failed_stages) == len(items))
        if interrupted:
            cancel()
        if parallel and session and (not pending or interrupted or fatal):
            for name, artifact in result.artifacts.items():
                save(artifact, result.bodies.get(name, ''))
            if not interrupted:
                notes.extend(result.errors.values())
        if interrupted:
            if not parallel and info:
                save(info, f'> {label} cancelled.\n')
            when = 'during' if parallel or info else 'before'
            raise _Stop(f'Review run cancelled {when} {label}.')
        if fatal:
            message = ('All Stage 2 specialists failed: ' if len(result.failed_stages) == len(items)
                       else 'Stage 2 specialist failure in strict mode: ')
            raise _Stop(message + result.failure_summary())
        if pending:
            completed = set(artifacts)
            if parallel:
                completed.update(result.outputs)
            raise _AwaitHost(dict(identity, ok=False, status='awaiting_host', round_status='awaiting_host', exit_code=3,
                              repo=str(root), out_dir=str(directory), host_dir=str(session.host_dir), stage_group=group_id,
                              pending_stages=[task.stage for task in pending], stale_stages=stale,
                              pending_tasks=[task.to_dict() for task in pending], completed_stages=sorted(completed),
                              tree_snapshot=session.expected_tree_snapshot))
        if not parallel and key not in result.errors and key != _EXPLORE and session and not session.check_tree_unchanged()[0]:
            save(info, result.raw_outputs[key])
            raise _Stop(_TREE_CHANGE)
        return result

    def invalid(info, message, raw):
        save(info, f'> {message}\n\n{FENCE}\n{raw}\n{FENCE}\n')

    def optional_stage(key):
        charter = key == _GATE
        if charter:
            prefix, group_id, schema, consequence = 'Stage 0.5', 'stage_0_5_charter_gate', CHARTER_GATE_SCHEMA, 'to Stage 1/2/3.'
        elif key == _PLAN:
            prefix, group_id, schema = 'Stage 3.5', 'stage_3_5_verification_plan', VERIFICATION_PLAN_SCHEMA
            consequence = 'without downgrading Approve.'
        else:
            prefix, group_id, schema = 'Stage 2 provenance', 'stage_2_provenance', EVIDENCE_PROVENANCE_SCHEMA
            consequence = 'without dropping code findings.'
        label = ('Stage 2' if key == _EVIDENCE else prefix) + ' ' + key
        if not charter and not allowed(label, (key,), optional=True):
            return
        result = run([spec(key, schema)], prefix, group_id, label)
        info = result.artifacts.get(key)
        suffix = '; failing open ' + consequence
        if key in result.errors:
            if info:
                save(info, result.bodies[key])
            notes.append(f'{label} failed ({result.errors[key]})' + suffix)
            return
        raw = result.raw_outputs[key]
        try:
            data = parse_evidence_provenance_output(raw) if key == _EVIDENCE else parse_optional(raw, charter)
        except (ValueError, TypeError) as error:
            notes.append(f'{label} output failed JSON parsing ({error})' + suffix)
            invalid(info, notes[-1], raw)
            return
        if key == _EVIDENCE:
            try:
                evidence = verify_provenance_findings(data, repo=root, diff_ctx=diff, repo_policy=policy,
                                                      prior_findings=provenance_findings)
            except (ValueError, TypeError, RuntimeError, OSError, subprocess.SubprocessError) as error:
                notes.append(f'{label} deterministic verification failed ({error})' + suffix)
                invalid(info, notes[-1], raw)
                return
            save(info, verdict_markdown(evidence, True))
            return evidence
        field = 'contract_refs' if charter else 'referenced_files'
        data[field], warnings = _references(root, diff.base_sha if charter else diff.head_sha, data[field], charter)
        notes.extend(warnings)
        save(info, optional_markdown(data, warnings, charter))
        if not charter:
            record.verification_report[key] = dict(data, notes=warnings)
        elif data['action'] == 'stop':
            record.status_reason = 'charter_gate_stopped'
            notes.append('Stage 0.5 charter_gate stopped review before Stage 1/2/3.')
            data['summary_markdown'] = data['summary_markdown'].strip() or 'Stopped by Stage 0.5 Charter & Scope Gate.'
            counts = record.summary.to_dict()
            counts.pop('recommendation')
            record.verification_report = VerificationReport(recommendation='Comment',
                    summary_markdown=data['summary_markdown'], notes=[notes[-1], *warnings],
                    parse_mode=key, counts=counts).to_dict()
            record.verification_report[key] = data
            return True

    def judge_spec(dossier, specialists_result):
        nonlocal prefilter, fast
        outputs = specialists_result.outputs
        filtered = None
        if selected and outputs:
            try:
                prefilter = prefilter_candidate_claims(outputs, repo=root, diff_ctx=diff, repo_policy=policy,
                                                       expected_specialists=selected)
            except Exception as error:
                notes.append('Stage 2.5 pre-filter failed; falling back to full Markdown '
                             f'({type(error).__name__})')
            else:
                if prefilter.has_any_structured:
                    filtered = prefilter
                actionable = any(drop.severity in ('blocker','should_fix') and not drop.reason.startswith('near_duplicate')
                                 for drop in prefilter.dropped_claims)
                fast = (not specialists_result.failed_stages and len(outputs) == len(selected)
                        and prefilter.all_structured_valid and prefilter.actionable_count == 0
                        and not actionable and not prior_code)
        blockers = int(prefilter.counts.get('blockers', 0)) if prefilter is not None else 0
        current, triggers = classify_round_risk(metrics, prefilter_blockers=blockers)
        metrics.update(risk_level=current, risk_reasons=triggers)
        name = provider(_JUDGE).name
        target = None
        if escalation is not None and current == 'medium_high':
            if _JUDGE in specific:
                notes.append("Stage 3 escalation skipped: explicit stage_models['verifier_judge'] override is set.")
            elif name == 'host':
                notes.append('Stage 3 escalation skipped: host harness binds stage models at session initialization.')
            elif name != default:
                notes.append(f'Stage 3 escalation skipped: verifier_judge harness {name!r} differs from default harness {default!r}.')
            else:
                target = escalation
        item = spec(_JUDGE, JUDGE_VERDICT_SCHEMA, target, explorer_dossier=dossier, specialist_reports=outputs,
                    prefilter_summary=filtered, clean_pr_fast_path=fast)
        metrics.update(stage3_escalated=target is not None, stage3_model=item.model)
        if target is not None:
            notes.append(f"Stage 3 verifier_judge escalated to {target!r} (risk={current}; reasons: {', '.join(triggers)}).")
        return item

    def review():
        nonlocal report
        prepare()
        if gate and optional_stage(_GATE):
            return
        dossier = None
        if explore:
            label = 'Stage 1 explorer'
            allowed(label, (_EXPLORE,))
            group = run([spec(_EXPLORE, prior_explorer=prior_explorer)], 'Stage 1', 'stage_1_explorer', label)
            info = group.artifacts[_EXPLORE]
            if _EXPLORE in group.errors:
                reason = group.errors[_EXPLORE]
                save(info, f'> {reason}\n')
                raise _Stop(reason)
            dossier = group.bodies[_EXPLORE]
            save(info, dossier)
        experts = StageGroupResult()
        if selected:
            allowed('Stage 2 specialists', selected)
            experts = run([spec(name, explorer_dossier=dossier) for name in selected],
                          'Stage 2 specialist', 'stage_2_specialists', 'Stage 2 specialists', True)
        evidence = optional_stage(_EVIDENCE) if run_evidence_provenance else None
        label = 'Stage 3 verifier_judge'
        message = _budget(account, label, _JUDGE)
        if message:
            raise _Stop(message)
        try:
            if _cancelled(cancel_event):
                cancel()
                raise _Stop(f'Review run cancelled before {label}.')
            result = run([judge_spec(dossier, experts)], 'Stage 3', 'stage_3_verifier_judge', label)
            info = result.artifacts[_JUDGE]
            if _JUDGE in result.errors:
                save(info, result.bodies[_JUDGE])
                raise _Stop(result.errors[_JUDGE])
            raw = result.raw_outputs[_JUDGE]
            started = time.monotonic()
            try:
                report = verify_judge_verdict(parse_judge_verdict(raw), repo=root, diff_ctx=diff, repo_policy=policy,
                             prior_findings=code_findings, prior_dropped_findings=history.prior_dropped)
            except JudgeParseError as error:
                record.verify_s = _elapsed(started)
                invalid(info, f'{label} output failed JSON schema parsing: {error}', raw)
                raise _Stop(f'{label} output failed JSON parsing: {error}') from error
            record.verify_s = _elapsed(started)
        except _Stop as stop:
            if evidence is not None and (evidence.active_findings or evidence.suppressed_findings or evidence.resolved_findings):
                notes.extend([str(stop), 'Stage 2 evidence_provenance findings were not merged into the Case File summary '
                                         'because Stage 3 verifier_judge did not produce a verified report.'])
                record.status_reason = str(stop)
            raise
        if experts.failed_stages:
            record.status = 'degraded'
            record.status_reason = 'Completed with partial Stage 2 specialist failure(s): ' + experts.failure_summary()
            if report.recommendation == 'Approve':
                report.recommendation = 'Comment'
                report.notes.append("Recommendation downgraded from 'Approve' to 'Comment' "
                                    'because the review round completed in degraded state.')
        if evidence is not None:
            append_verified_provenance(report, evidence, repo_policy=policy)
        save(info, verdict_markdown(report))
        record.verification_report = report.to_dict()
        record.summary = summarize(report)
        notes.extend(report.notes)
        if (generate_verification_plan and record.status == 'completed' and
                record.summary.recommendation == 'Approve' and not record.summary.blockers):
            optional_stage(_PLAN)

    if not skipped:
        explore = level == 'deep' if run_explorer is None else bool(run_explorer)
        gate = policy.charter_gate.enabled and level in policy.charter_gate.tiers
        selected = TIER_SPECIALISTS[level] if specialists is None else tuple(specialists)
        sequence = ([_GATE] if gate else []) + ([_EXPLORE] if explore else []) + list(selected)
        if run_evidence_provenance:
            sequence.append(_EVIDENCE)
        sequence.append(_JUDGE)
        if generate_verification_plan:
            sequence.append(_PLAN)
        planned = {key: overrides.get(key, default) for key in sequence}
        targets = validate_explicit_stage_models(sequence, stage_harnesses=overrides, allow_default_model=allow_default_model,
                                                 instances=providers, **selection)
        general_backup, judge_backup = backup(fallback, ''), backup(alternate, 'adjudicator_')
        workers, _, warning = resolve_concurrency_settings(max_workers=max_workers, concurrency_preset=preset,
                                                    stages=selected, stage_harnesses=overrides, **selection)
        if warning and len(selected) > 2:
            notes.append(warning)
        powers = {name: resolve_stage_effort(name, effort=effort, stage_efforts=efforts) for name in sequence}
        if 'host' in planned.values():
            binding = HostSessionBinding(repo=str(root), out_dir=str(directory), base_ref=base_ref, head_ref=head_ref,
                      base_sha=diff.base_sha, head_sha=diff.head_sha, round_number=number, tier=level,
                      planned_stages=tuple(sequence), stage_harnesses=planned, stage_models=targets,
                      stage_efforts=powers, merge_base_sha=diff.merge_base_sha, prior_head_sha=previous,
                      case_id=case.case_id if existing else None)
            session = HostSession(host_dir=host_dir, repo=root, out_dir=directory, binding=binding)
            session.initialize()
            host = providers.get('host')
            if host is None:
                providers['host'] = HostHarness(session=session)
            elif isinstance(host, HostHarness) and host.session is None:
                host.session = session
        workspace = getattr(getattr(sandbox, 'config', None), 'workspace_dir', None) or '/sandbox/workspace'
        try:
            review()
        except _AwaitHost as pause:
            return pause.args[0]
        except (_Stop, SandboxError, HarnessError) as failure:
            message = str(failure)
            if isinstance(failure, SandboxError):
                cancel()
                sandbox_error = message = message or 'Sandbox execution failed.'
            elif isinstance(failure, HarnessError):
                message = message or 'Harness execution failed.'
                if isinstance(failure, _InternalFailure):
                    cancel()
                    metrics.update(error_code='internal_error')
            if record.status_reason != message:
                notes.append(message)
            record.status, record.status_reason = 'failed', message
            record.summary = ReviewSummary('Error')
        except BaseException:
            cancel()
            raise
        finally:
            if _cancelled(cancel_event):
                cancel()
            close = getattr(sandbox, 'cleanup', None)
            if not callable(close):
                close = getattr(sandbox, 'teardown', None)
            if callable(close):
                try:
                    final = close()
                    if prepared and isinstance(final, SandboxReceipt):
                        cleanup = final
                        _shared_cleanup(receipts, final)
                except Exception as error:
                    cleanup_failed = True
                    notes.append(f'Sandbox cleanup failed: {error}')
            if record.status == 'failed' and not _cancelled(cancel_event):
                cancel(cleanup_failed)

    attested = [stage for stage, info in artifacts.items() if info.harness == 'host']
    if attested:
        record.execution_mode = 'host' if len(attested) == len(artifacts) else 'mixed'
    elif session and record.status == 'failed':
        record.execution_mode = 'host' if list(planned.values()).count('host') == len(sequence) else 'mixed'
    record.sandbox_receipt, trusted = _custody(backend, receipts, sandbox_error, cleanup_failed, cleanup,
                                              record.execution_mode, attested)
    if not trusted:
        notes.append('Sandbox custody verification failed or incomplete.')
        if record.status == 'completed':
            record.status = 'degraded'
            record.status_reason = record.status_reason or 'Sandbox custody verification failed.'
            if record.summary.recommendation == 'Approve':
                record.summary.recommendation = 'Comment'
                notes.append("Recommendation downgraded from 'Approve' to 'Comment' because sandbox custody verification failed.")
                if report is not None:
                    report.recommendation = 'Comment'
                    report.notes.append(notes[-1])
                    record.verification_report = report.to_dict()
                    if _JUDGE in artifacts:
                        save(artifacts[_JUDGE], verdict_markdown(report))
                elif record.verification_report is not None:
                    record.verification_report.update(recommendation='Comment')
                    record.verification_report.pop(_PLAN, None)

    for key, info in artifacts.items():
        if key in deferred and not info.report_relpath:
            _store(directory, number, artifacts, info, deferred[key])
        record.stage_harnesses[key] = info.harness
        target = info.resolved_model or info.model
        if target:
            record.stage_models[key] = target
        if info.effort:
            record.stage_efforts[key] = info.effort
        if info.telemetry:
            for field_name in ('sandbox_setup_s','sandbox_teardown_s'):
                value = receipts.get(key, {}).get(field_name)
                if value is not None:
                    setattr(info.telemetry, field_name, value)

    def endpoint(name):
        item = artifacts[name]
        return item.harness, item.resolved_model or item.model

    reviewers = artifacts.keys() - {_EXPLORE,_JUDGE,_PLAN,_EVIDENCE,_GATE}
    independent = bool(reviewers and _JUDGE in artifacts and all(endpoint(key) != endpoint(_JUDGE) for key in reviewers))
    guard = bool(number > 1 and (prior_code or resolved or suppressed or history.prior_dropped))
    metrics.update(adjudicator_independent=independent, convergence_guard_active=guard, local_worktree_staged=staged)
    if routing.get('failures'):
        metrics.update(stage_failures=routing['failures'])
    metrics.update(fallback_activated=routing['activated'])
    if routing['activated']:
        metrics.update(fallback_harness=fallback[0], fallback_model=fallback[1])
        if alternate[0]:
            metrics.update(adjudicator_fallback_harness=alternate[0], adjudicator_fallback_model=alternate[1])
        metrics.update(fallback_stages=routing['stages'])
        if routing['by_stage']:
            metrics.update(fallback_by_stage=routing['by_stage'])
        if routing['reason']:
            metrics.update(fallback_reason=routing['reason'])
    costs = summarize_round_cost(artifacts, extra_attempt_costs=account['extra_attempts'], max_cost_usd=max_cost_usd,
                                 cap_exceeded=account['cap_exceeded'], cap_skipped_stages=account['skipped_stages'])
    record.cost_summary, record.cost_usd = costs, costs['total_cost_usd']
    metrics.update(cost_usd=record.cost_usd, max_cost_usd=costs['max_cost_usd'], cost_cap_exceeded=costs['cap_exceeded'])
    record.created_at = utc_now_iso()
    case.rounds.append(record)

    def persist():
        save_round_record(directory, record)
        save_case(directory, case)

    def render():
        before = time.monotonic()
        files = render_case_bundle(directory, case)
        record.render_s = round((record.render_s or 0.) + (time.monotonic()-before), 3)
        persist()
        return files

    if session is None:
        persist()
    outputs = render()
    if session:
        try:
            session.cleanup()
        except (HostProtocolError, OSError) as error:
            notes.append(f'Host session cleanup failed (delete {session.host_dir} manually if retrying): {error}')
            outputs = render()
    timings = {key: getattr(record, key) for key in ('diff_collect_s','policy_load_s','context_pack_s','verify_s','render_s')}
    return dict(identity, ok=record.status != 'failed', delta_mode=record.delta_mode, status=record.status,
                round_status=record.status, status_reason=record.status_reason, execution_mode=record.execution_mode,
                sandbox_backend=backend, sandbox_receipt=record.sandbox_receipt, policy_warnings=record.policy_warnings,
                language_hints=record.language_hints, labels=metrics['labels'], diff_summary=metrics, timings=timings,
                notes=notes, adjudicator_independent=independent, convergence_guard_active=guard,
                fallback_activated=routing['activated'], cost_usd=record.cost_usd, cost_summary=costs,
                stage_harnesses=record.stage_harnesses, stage_models=record.stage_models, stage_efforts=record.stage_efforts,
                summary=record.summary.to_dict(), prefilter_report=prefilter.to_dict() if prefilter is not None else None,
                clean_pr_fast_path=fast, verification_report=record.verification_report,
                stages={key: info.exit_code for key, info in artifacts.items()}, outputs=outputs)
