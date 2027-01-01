from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
from collections.abc import Mapping
from contextlib import ExitStack, closing, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

from . import _arguments
from .compare import (CompareConfigError, ComparisonThresholds, load_candidate_matrix, parse_candidate_spec,
                      render_comparison_markdown, run_corpus_comparison, run_diff_comparison, write_comparison_bundle)
from .doctor import format_doctor_text, run_harness_doctor
from .profile import format_profile_text, profile_case_dir, profile_eval_receipt
from .validate import (combine_validation_reports, validate_case_dir, validate_comparison_receipt,
                       validate_corpus_manifest, validate_eval_receipt)
from .case_store import load_or_create_case
from .case_upload import validate_case_remote, upload_case
from .coordinator import ReviewCoordinator, ReviewPublisher, NoOpPublisher, CoordinatorError, CoordinatorConfig
from .eval_harness import (EVAL_PROFILES, DEFAULT_ABLATION_PROFILES, run_ablation, run_evaluation,
                           write_eval_receipt, format_ablation_markdown)
from .git_context import collect_diff_context
from .github_app import (DEFAULT_MAX_WEBHOOK_BODY_BYTES, GitHubAppConfig, AppServers, create_app_servers, verify_webhook_signature,
                         route_github_event, _validate_public_base_url)
from .github_client import GitHubAppClient, GitHubAPIError, GitHubAuthError, load_private_key_pem
from .github_publisher import GitHubReviewPublisher
from .harnesses import (HarnessError, probe_harnesses, get_harness, validate_stage_value_map, reject_host_harness,
                        validate_effort_name, validate_model_name)
from .host_harness import HostProtocolError
from .init_wizard import (InitConfig, InitResult, ContractDocSpec, parse_harnesses_arg, parse_contract_doc_arg,
                          parse_label_arg, detect_repo_candidates, detect_git_root, run_interactive_init,
                          build_init_plan, apply_init_plan, format_init_result_text)
from .models import SCHEMA_VERSION, REVIEW_TIERS
from .verify import DEFAULT_MAX_INLINE_COMMENTS
from .pipeline import (CONCURRENCY_PRESETS, internal_failure_message, run_review_pipeline, resolve_concurrency_settings,
                       _resolve_tier_and_diff_summary, _validate_fallback)
from .policy import load_repo_policy, RepoPolicy
from .pricing import format_cost_usd
from .prompts import TIER_SPECIALISTS
from .queue_store import QueueStore
from .redact import redact_text, redact_data
from .render import render_case_bundle
from .sandbox import SandboxError, SandboxConfig
from .user_config import (load_user_review_defaults, resolve_user_config_path, UserReviewDefaults,
                          resolve_no_repo_config, resolve_defaults_for_tier, resolve_merged_defaults_for_tier,
                          reject_disabled_harnesses)


def build_parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog='anvil-review', description='Cleanroom multi-harness adversarial code-review pipeline')
    commands = root.add_subparsers(required=True, dest='command', parser_class=_arguments.Options)
    _arguments.register(commands, DEFAULT_MAX_INLINE_COMMENTS, DEFAULT_MAX_WEBHOOK_BODY_BYTES,
                        REVIEW_TIERS, CONCURRENCY_PRESETS, tuple(EVAL_PROFILES))
    return root


def _json(data):
    print(json.dumps(data, indent=2))
    return 0


def _save(path, text):
    target = Path(path).resolve()
    target.parent.mkdir(exist_ok=True, parents=True)
    target.write_text(text, encoding='utf8')


def _select(obj, *names):
    return {name: getattr(obj, name) for name in names}


def _warn(message):
    print('Warning:', redact_text(str(message)), file=sys.stderr)


def _explicit(args, field):
    return getattr(args, '_'+field+'_explicit', False)


def _load_disabled_harnesses(args=None):
    path = None if getattr(args,'no_user_config',False) else resolve_user_config_path()
    if path and path.exists():
        return load_user_review_defaults(path).disabled_harnesses, path
    return (), None


def _handle_harnesses(args):
    custom_timeout = _explicit(args,'canary_timeout') or args.canary_timeout != 45
    if args.doctor:
        if custom_timeout and not args.canary:
            raise ValueError('--canary-timeout requires --canary')
        report = run_harness_doctor(
            **_select(args, 'home_dir', 'strict', 'canary'), repo_dir=args.repo, base_ref=args.base,
            no_user_config=args.no_user_config or (args.home_dir is None and resolve_user_config_path() is None),
            no_repo_config=args.no_repo_config or resolve_no_repo_config(), probe_mcp=not args.skip_mcp_probe,
            mcp_timeout_s=args.mcp_timeout, canary_timeout_s=args.canary_timeout)
        if args.json:
            _json(report)
        else:
            print(format_doctor_text(report))
        return int(not report.get('ok'))
    if (custom_timeout or args.canary or args.strict or args.skip_mcp_probe or args.no_repo_config
            or args.repo is not None or args.home_dir is not None or _explicit(args,'base') or args.base != 'HEAD'
            or _explicit(args,'mcp_timeout') or args.mcp_timeout != 3):
        raise ValueError('Doctor flags (--repo, --base, --no-repo-config, --home-dir, --mcp-timeout, '
                         '--skip-mcp-probe, --canary, --canary-timeout, --strict) require --doctor')
    probes = probe_harnesses()
    disabled = {key.lower() for key in _load_disabled_harnesses(args)[0]}
    output = {}
    for name, info in probes.items():
        output[name] = dict(info, disabled=True) if name.lower() in disabled else info
    if args.json:
        return _json(output)
    for name, info in output.items():
        exists = bool(info.get('available'))
        path = info.get('path') if exists else 'missing'
        extra = [f'{key}={info[key]}' for key in (
            'read_only_mode','confinement_mode','sandbox_compatible','supports_json_schema',
            'supports_effort','supports_model','auth_status','disabled') if info.get(key) is not None]
        print(f"{name:8} available={str(exists):5} version={info.get('version') or '-'} path={path}", *extra)
    return 0


def _handle_init(args):
    maximum = args.max_inline_comments
    if maximum < 0:
        raise ValueError(f'max_inline_comments must be a non-negative integer, got {maximum!r}')
    homes = {name: Path(value).expanduser() if value else None
             for name,value in _select(args,'home_dir','hermes_home').items()}
    actions = _select(args,'dry_run','force')
    selected = parse_harnesses_arg(args.harnesses) if args.harnesses is not None else None
    policy = _select(args,'always_include','charter_doc','contract_doc','ignore_path','label','charter_max_subsystems')
    if not (args.yes or args.json or args.enable_charter_gate or any(v is not None for v in policy.values())) and sys.stdin.isatty():
        try:
            result = run_interactive_init(
                **homes, **actions, repo=args.repo, default_scope=args.scope, default_harnesses=selected,
                default_max_inline_comments=maximum, default_include_comparison_skill=not args.no_comparison_skill,
                default_include_hermes_profiles=not args.no_hermes_profiles)
        except (EOFError, KeyboardInterrupt):
            print('\nSetup cancelled.', file=sys.stderr)
            return 130
        return int(not result.ok)
    scope = args.scope or 'both'
    if selected is None:
        selected = parse_harnesses_arg(None)
    directory, defaults = None, {}
    if scope != 'global':
        start = Path(args.repo).expanduser()
        if not start.is_dir():
            raise ValueError(f'Target --repo directory does not exist: {args.repo}')
        directory = detect_git_root(start) or start.resolve()
        defaults = detect_repo_candidates(directory)

    def items(values, key, convert=str):
        if values is None:
            return defaults.get(key, ())
        clean = [value.strip() for value in values if value.strip()]
        return () if len(clean)==1 and clean[0].lower()=='none' else map(convert,clean)

    charter = defaults.get('default_charter_doc')
    if args.charter_doc is not None:
        charter = args.charter_doc.strip()
        if charter.lower() in ('none',''):
            charter = None
    contracts: list[ContractDocSpec] = list(items(args.contract_doc,'contract_candidates',parse_contract_doc_arg))
    config = InitConfig(
        repo_root=directory, scope=scope, harnesses=selected,
        always_include=list(items(args.always_include,'default_always_include')), charter_doc=charter,
        contract_docs=contracts, charter_gate_tiers=['deep'],
        ignore_paths=list(items(args.ignore_path,'default_ignore_paths')), max_inline_comments=maximum,
        charter_gate_enabled=args.enable_charter_gate, charter_gate_max_subsystems=args.charter_max_subsystems,
        labels=dict(items(args.label,'suggested_labels',parse_label_arg)),
        include_comparison_skill=not args.no_comparison_skill, include_hermes_profiles=not args.no_hermes_profiles)
    plan = build_init_plan(config, **homes)
    result: InitResult = apply_init_plan(plan, config=config, **actions)
    if args.json:
        _json(redact_data(result.to_dict()))
    else:
        print(format_init_result_text(result))
    return int(not result.ok)


def _pairs(args, field):
    values = {}
    for item in getattr(args, field, ()):
        key, sep, value = map(str.strip, item.partition('='))
        if not (key and value and sep):
            spec = field.upper().replace('_','=')
            flag = '--'+field.replace('_','-')
            qualifier = 'non-empty ' if sep else ''
            raise ValueError(f'Expected {qualifier}{spec} for {flag}, got {item!r}')
        values[key] = value
    return values


_HARNESS_MODEL_ENV_VARS = tuple((name, 'ANVIL_REVIEW_MODEL_'+name.upper())
                                for name in ('claude','codex','agy','pi'))


_JUDGE = 'verifier_judge'
_BACKUPS = {prefix: tuple(prefix+field for field in ('harness','model','effort'))
            for prefix in ('fallback_', 'adjudicator_fallback_')}
_BACKUP_FIELDS = tuple(key for fields in _BACKUPS.values() for key in fields)


def _judge_override(mapping, field, value):
    if value is not None:
        if mapping.get(_JUDGE, value) != value:
            raise ValueError(f'Conflicting Stage 3 verifier_judge {field} from '
                             f'--adjudicator-{field} and --stage-{field} verifier_judge=...')
        mapping[_JUDGE] = value


def _routes(args, mode):
    stages = _pairs(args,'stage_harness')
    if mode == 'eval':
        names = args.harness, args.judge_harness
    else:
        names = args.harness, getattr(args,'fallback_harness',None), getattr(args,'adjudicator_fallback_harness',None)
        if getattr(args,'adjudicator_harness',None) is not None:
            judge = str(args.adjudicator_harness).strip()
            if not judge:
                raise ValueError('--adjudicator-harness must not be empty')
            _judge_override(stages,'harness',judge)
    if mode != 'run':
        reject_host_harness(*names, stage_harnesses=stages, harness_models=_pairs(args,'harness_model'))
    disabled, path = _load_disabled_harnesses(args)
    reject_disabled_harnesses(disabled, *names, config_path=path, stage_harnesses=stages)
    return stages, disabled


def _resolve_cli_model_config(args):
    selection = args.model if args.model is not None else os.environ.get('ANVIL_REVIEW_MODEL') or None
    model = validate_model_name(selection, field_name='model')
    effort = validate_effort_name(args.effort, field_name='effort')
    result = {}
    env = {name: value for name,key in _HARNESS_MODEL_ENV_VARS if (value := os.environ.get(key))}
    for field in ('harness_model','stage_model','stage_effort'):
        mapping = env if field == 'harness_model' else {}
        mapping.update(_pairs(args,field))
        validator = validate_effort_name if field.endswith('effort') else validate_model_name
        result[field+'s'] = validate_stage_value_map(mapping, field_name=field+'s', validator=validator)
    for field, validator in (('model',validate_model_name),('effort',validate_effort_name)):
        name = 'adjudicator_'+field
        _judge_override(result['stage_'+field+'s'], field, validator(getattr(args,name,None), field_name=name))
    return model, effort, result['harness_models'], result['stage_models'], result['stage_efforts'], bool(getattr(args,'allow_default_model',False))


def _pins(args):
    model, effort, harnesses, models, efforts, allow = _resolve_cli_model_config(args)
    return dict(model=model, effort=effort, harness_models=harnesses or None, stage_models=models or None,
                stage_efforts=efforts or None, allow_default_model=allow)


def _load_repo_policy_for_run_defaults(args):
    if not (getattr(args,'no_repo_config',False) or resolve_no_repo_config()):
        if getattr(args,'repo',None) and getattr(args,'base',None):
            with suppress(Exception):
                return load_repo_policy(args.repo, str(args.base))


def _resolve_tier_for_user_defaults(args, has_tier_overrides, base_tier, repo_policy=None):
    if base_tier == 'auto' and has_tier_overrides and getattr(args,'repo',None) and getattr(args,'base',None):
        with suppress(Exception):
            diff = collect_diff_context(args.repo, str(args.base), str(getattr(args,'head','HEAD')))
            if repo_policy is None:
                repo_policy = load_repo_policy(args.repo, diff.base_sha or str(args.base))
            tier, _, _, _ = _resolve_tier_and_diff_summary(base_tier, diff, repo_policy)
            return tier
    return base_tier


def _apply_user_defaults_to_run_args(args):
    if _explicit(args,'harness') and str(args.harness).strip().lower() in ('mock','host'):
        return
    user = UserReviewDefaults() if getattr(args,'no_user_config',False) else load_user_review_defaults()
    policy: RepoPolicy | None = _load_repo_policy_for_run_defaults(args)
    repo = policy.defaults if policy is not None else UserReviewDefaults()
    if user.is_empty() and repo.is_empty():
        return
    tier = args.tier if _explicit(args,'tier') else repo.tier or user.tier or args.tier
    overrides = bool(user.tier_overrides or repo.tier_overrides)
    tier = _resolve_tier_for_user_defaults(args, overrides, str(tier), repo_policy=policy)
    settings = resolve_merged_defaults_for_tier(user, repo, tier)
    if not settings:
        return

    def inherit(*fields):
        for field in fields:
            if field in settings and not _explicit(args,field):
                setattr(args,field,settings[field])

    inherit('tier','timeout','sandbox_backend','max_cost_usd')
    if not _explicit(args,'max_workers'):
        inherit('concurrency_preset')
    for field in ('evidence_provenance','verification_plan','strict_specialists','no_tools'):
        if settings.get(field) is True:
            setattr(args,field,True)
    if settings.get('include_language_hints') is False:
        args.no_language_hints = True

    stages = _pairs(args,'stage_harness')
    configured = _pairs(args,'harness_model')
    variables = dict(_HARNESS_MODEL_ENV_VARS)

    def pinned(name):
        return name in configured or (name in variables and os.environ.get(variables[name]))

    if settings.get('harness'):
        inherit('harness')
    if settings.get('adjudicator_harness') and _JUDGE not in stages:
        inherit('adjudicator_harness')
    primary = settings.get('harness') or 'claude'
    judge = stages.get(_JUDGE) or args.adjudicator_harness or args.harness
    delegated = any(str(name).strip().lower()=='host' for name in (judge,args.harness,*stages.values()))

    def fallback(prefix):
        if delegated:
            return
        field = prefix+'harness'
        inherit(field)
        name = settings.get(field)
        if name and name==getattr(args,field,None):
            if not pinned(name):
                inherit(prefix+'model')
            inherit(prefix+'effort')

    if primary == args.harness:
        if not os.environ.get('ANVIL_REVIEW_MODEL'):
            inherit('model')
        inherit('effort','escalation_stage_model')
        fallback('fallback_')
    models, efforts = _pairs(args,'stage_model'), _pairs(args,'stage_effort')
    if judge == (settings.get('adjudicator_harness') or primary):
        if not pinned(judge) and _JUDGE not in models:
            inherit('adjudicator_model')
        if _JUDGE not in efforts:
            inherit('adjudicator_effort')
        fallback('adjudicator_fallback_')


def _build_sandbox_config(args):
    try:
        return SandboxConfig(backend=args.sandbox_backend, openshell_binary=args.openshell_binary, gateway=args.openshell_gateway,
            template=args.openshell_template, from_image=args.openshell_from, policy_path=args.openshell_policy,
            providers=tuple(args.openshell_provider), cpu=args.openshell_cpu, memory=args.openshell_memory)
    except SandboxError as error:
        raise ValueError(str(error)) from error


def _pool(args, stages, routes, pins, width):
    workers, preset, warning = resolve_concurrency_settings(
        max_workers=args.max_workers, concurrency_preset=getattr(args,'concurrency_preset','auto'),
        stages=stages, default_harness=args.harness,
        stage_harnesses=routes, explicit_max_workers=bool(_explicit(args,'max_workers')),
        **{key:pins[key] for key in ('model','harness_models','stage_models')})
    if warning and width > 2:
        _warn(warning)
    return workers, preset


def _backup_options(args, routes, pins):
    options = {}
    for prefix, fields in _BACKUPS.items():
        harness, model, effort = (getattr(args, key, None) for key in fields)
        values = _validate_fallback(prefix, None if harness is None else str(harness), model, effort,
                                    validate_model_name, validate_effort_name)
        options.update(zip(fields,values))
        name, model, _ = values
        if not name:
            continue
        flag = '--'+prefix.replace('_','-')
        if any(value.lower().strip()=='host' for value in (str(args.harness),*routes.values())):
            raise ValueError(f'Host-delegated reviews cannot be combined with {flag}harness')
        effective_model = model or (pins['harness_models'] or {}).get(name)
        if name != 'mock' and not pins['allow_default_model'] and effective_model is None:
            raise ValueError(f'Explicit model selection is required for {prefix}harness={name!r}; '
                             f'pass {flag}model, --harness-model {name}=MODEL, or --allow-default-model.')
        get_harness(name)
    cap = getattr(args,'max_cost_usd',None)
    if cap is not None:
        if isinstance(cap,bool) or not isinstance(cap,(float,int)) or not 0 <= cap < math.inf:
            raise ValueError('--max-cost-usd must be a finite number >= 0.')
        cap = round(float(cap),6)
    return dict(options, max_cost_usd=cap)


def _resolve_default_out_dir(repo, base_ref, head_ref):
    repository = Path(repo).resolve()
    head = head_ref
    if head == 'HEAD':
        with suppress(subprocess.SubprocessError, OSError):
            branch = subprocess.run(['git','-C',str(repository),'rev-parse','--abbrev-ref',head],
                                    timeout=5, check=False, capture_output=True, text=True)
            if not branch.returncode:
                head = branch.stdout.strip() or head
    slug = re.sub('[^A-Za-z0-9._-]+','-',repository.name).strip('-') or 'repo'
    identity = '\0'.join((str(repository),base_ref,head)).encode()
    return Path(tempfile.gettempdir(), 'anvil-review-cases', slug+'-'+hashlib.sha256(identity).hexdigest()[:12])


def _reset_case_dir_for_fresh_run(out_path):
    directory = out_path
    if not directory.exists():
        return
    if not directory.is_dir():
        raise ValueError(f'--out path is not a directory: {directory}')
    if not (directory/'case.json').is_file() and any(directory.iterdir()):
        raise ValueError(f'--fresh refused: {directory} is non-empty and does not contain case.json')
    for name in ('rounds','reports','assets','.host'):
        child = directory/name
        if not child.is_symlink() and child.is_dir():
            shutil.rmtree(child)
    for name in ('case.json','case.html','case.md','pr-comment.md','.case.lock'):
        path = directory/name
        if path.exists() or path.is_symlink():
            path.unlink()


@contextmanager
def _cancellation():
    event = threading.Event()
    previous = {}
    installed = []
    busy = False

    def cancel(number, frame):
        nonlocal busy
        if number in previous:
            signal.signal(number, previous[number])
        # Event.set takes a non-reentrant lock even when a second signal interrupts it.
        if not busy:
            busy = True
            try:
                event.set()
            finally:
                busy = False

    try:
        if threading.current_thread() is threading.main_thread():
            for name in ('SIGINT','SIGTERM'):
                number = getattr(signal,name,None)
                if number is None:
                    continue
                handler = signal.getsignal(number)
                if handler != signal.SIG_IGN:
                    previous[number] = signal.SIG_DFL if handler is None else handler
                    signal.signal(number,cancel)
                    installed.append(number)
        yield event
    finally:
        with ExitStack() as cleanup:
            for number in reversed(installed):
                cleanup.callback(signal.signal,number,previous[number])


def _round_text(result):
    status = result.get('status','completed')
    prefix = f"Round {result['round_number']} {status}"
    if status == 'awaiting_host':
        pending, stale = (','.join(map(str,result.get(field+'_stages') or ())) for field in ('pending','stale'))
        detail = ', stale='+stale if stale else ''
        print(f"{prefix} (pending={pending or 'none'}{detail}): host_dir={result.get('host_dir')}")
        return
    judge = 'independent' if result.get('adjudicator_independent') else 'same-model'
    guard = 'active' if result.get('convergence_guard_active') else 'inactive'
    costs = result.get('cost_summary')
    total = result.get('cost_usd')
    cap = costs.get('max_cost_usd') if isinstance(costs,Mapping) else None
    charge = ''
    if total is not None or cap is not None:
        charge = ', cost='+format_cost_usd(total)
        if cap is not None:
            charge += '/'+format_cost_usd(cap)+(' EXCEEDED' if costs.get('cap_exceeded') else '')
    summary = result['summary']
    counts = ' '.join(f'{k}={summary[k]}' for k in ('blockers','should_fix','subtract','nits','dropped'))
    print(f"{prefix} ({str(result['head_sha'])[:12]}, tier={result.get('tier','auto')}, "
          f"adjudicator={judge}, convergence_guard={guard}{charge}): {summary['recommendation']} [{counts}]")
    reason = result.get('status_reason')
    failures = result.get('diff_summary',{}).get('stage_failures',[])
    if reason and status in ('degraded','failed') and all(row['reason']!=reason for row in failures):
        print(redact_text(reason), file=sys.stderr)
    for row in failures:
        print(row['harness'], '|', row['reason'], file=sys.stderr)
    outputs = result['outputs']
    print('Case HTML:',outputs['case_html'])
    print('PR Comment:',outputs['pr_comment_md'])


def _csv(value):
    return tuple(filter(None,map(str.strip,value.split(','))))


def _handle_run(args):
    _apply_user_defaults_to_run_args(args)
    custom = None if args.stages is None else _csv(args.stages)
    if custom == ():
        raise ValueError('--stages must specify at least one specialist stage')
    routes, _ = _routes(args,'run')
    pins = _pins(args)
    backup = _backup_options(args,routes,pins)
    directory = (Path(args.out).resolve() if args.out is not None else
                 _resolve_default_out_dir(str(args.repo),str(args.base),str(args.head)))
    if getattr(args,'fresh',False):
        _reset_case_dir_for_fresh_run(directory)
    sandbox = _build_sandbox_config(args)
    url = _validate_public_base_url(args.public_base_url)
    stages = custom or TIER_SPECIALISTS.get('standard' if args.tier=='auto' else args.tier,())
    workers, preset = _pool(args,stages,routes,pins,len(stages))
    reserve = args.pi_answer_reserve
    if reserve is None:
        reserve = 4096 if args.sandbox_backend=='local' else 0
    with _cancellation() as event:
        result = run_review_pipeline(
            **_select(args,'repo','title','tier','sandbox_backend','strict_specialists','host_dir','trust',
                      'escalation_stage_model','no_tools'), **pins, **backup,
            base_ref=args.base, head_ref=args.head, out_dir=str(directory), harness_name=args.harness,
            stage_harnesses=routes, timeout_s=args.timeout, max_workers=workers, concurrency_preset=preset,
            specialists=custom, sandbox_config=sandbox, cancel_event=event, include_language_hints=not args.no_language_hints,
            run_evidence_provenance=args.evidence_provenance, generate_verification_plan=args.verification_plan,
            pi_answer_reserve=reserve)
    waiting = result.get('status')=='awaiting_host'
    if not waiting and url is not None:
        case = load_or_create_case(directory, repo=str(args.repo), base_ref=str(args.base), title=str(args.title))
        result['outputs'] = render_case_bundle(directory, case, public_base_url=url)
    if args.json:
        _json(result if waiting else redact_data(result))
    else:
        _round_text(result)
    return 3 if waiting else int(not result.get('ok'))


def _handle_render(args):
    folder = Path(args.case_dir).resolve()
    url = _validate_public_base_url(args.public_base_url)
    remote = args.case_remote
    if remote is not None:
        validate_case_remote(remote,url)
        if not (folder/'case.json').is_file():
            raise FileNotFoundError('Publishing requires an existing case.json.')
    case = load_or_create_case(folder,repo=str(folder),base_ref='HEAD')
    files = render_case_bundle(folder,case,public_base_url=url)
    if remote is not None:
        files['published_url'] = upload_case(folder,remote,url)
    return _json(files)


def _handle_webhook_check(args):
    body = Path(args.payload).read_bytes()
    valid = verify_webhook_signature(os.environ.get(args.secret_env,''),body,args.signature) if args.secret_env else None
    action = route_github_event(args.event,json.loads(body.decode()),**_select(args,'bot_mention','opt_out_tag'))
    return _json(dict(signature_valid=valid, **action.to_dict()))


@dataclass(slots=True)
class ServeRuntime:
    app_config: GitHubAppConfig
    coordinator_config: CoordinatorConfig
    store: QueueStore
    publisher: ReviewPublisher
    coordinator: ReviewCoordinator
    client: GitHubAppClient | None
    cases_dir: Path
    github_configured: bool


def _serve_config_summary(runtime: ServeRuntime):
    app, config = runtime.app_config, runtime.coordinator_config
    result = dict(ok=True, mode='combined' if app.cases_bind_port is None else 'split',
        **_select(app,'bind_host','bind_port','cases_bind_port','public_base_url'),
        case_remote=config.case_remote, cases_dir=str(runtime.cases_dir), db_path=str(runtime.store.db_path),
        **_select(config,'sandbox_backend','allow_unsandboxed_reviews','tier'), harness=config.harness_name,
        **_select(config,'model','effort',*_BACKUP_FIELDS,'max_cost_usd'))
    for name in ('harness_models','stage_harnesses','stage_models','stage_efforts'):
        result[name] = getattr(config,name) or {}
    result.update(_select(config,'allow_default_model','escalation_stage_model','no_tools','use_repo_defaults'),
                  github_configured=runtime.github_configured, app_id=app.app_id or None,
                  api_base_url=runtime.client.api_base_url if runtime.client is not None else None)
    return result


def build_serve_runtime(args: argparse.Namespace) -> ServeRuntime:
    stages, disabled = _routes(args,'serve')
    secret = os.environ.get(args.webhook_secret_env,'')
    if not secret:
        raise ValueError(f'Missing webhook secret in environment variable {args.webhook_secret_env!r}')
    if isinstance(args.max_inline_comments,bool) or args.max_inline_comments < 0:
        raise ValueError('max_inline_comments must be a non-negative integer')
    identity = (args.app_id if isinstance(args.app_id,str) else os.environ.get(args.app_id_env,'')).strip()
    path = args.private_key_path or os.environ.get('ANVIL_REVIEW_PRIVATE_KEY_PATH','').strip()
    pem = load_private_key_pem(path) if path else os.environ.get(args.private_key_env,'')
    if not path and not pem.strip():
        pem = None
    if bool(identity) != bool(pem):
        raise ValueError('Both GitHub App ID and private key must be configured together for GitHub publishing')
    directory = Path(args.cases_dir).resolve()
    database = ':memory:' if str(args.db_path)==':memory:' else Path(args.db_path).resolve()
    pins, sandbox = _pins(args), _build_sandbox_config(args)
    app = GitHubAppConfig(app_id=identity,webhook_secret=secret,cases_dir=directory,private_key_pem=None,
        **_select(args,'bot_mention','opt_out_tag','bind_host','bind_port','cases_bind_port','public_base_url',
                  'debounce_seconds','max_webhook_body_bytes','harness','allow_non_loopback'))
    links = _select(app,'public_base_url','bot_mention')
    config = CoordinatorConfig(
        **pins, **links, **_select(args,'sandbox_backend','allow_unsandboxed_reviews','max_workers','debounce_seconds',
                                   'tier','case_remote','repos_dir','repo_url_template'),
        **{key:getattr(args,key,None) for key in (*_BACKUP_FIELDS,'max_cost_usd','escalation_stage_model')},
        no_tools=bool(getattr(args,'no_tools',False)),
        cases_dir=directory, sandbox_config=sandbox, harness_name=args.harness, stage_harnesses=stages or None,
        timeout_s=args.timeout, include_repo_activity=not args.no_repo_activity, disabled_harnesses=disabled,
        use_repo_defaults=not (getattr(args,'no_repo_config',False) or resolve_no_repo_config()))
    client = GitHubAppClient(identity,pem,api_base_url=args.api_base_url) if identity else None
    with ExitStack() as creation:
        store = creation.enter_context(closing(QueueStore(database)))
        publisher = NoOpPublisher() if client is None else GitHubReviewPublisher(
            client, store, **links, cases_root=directory, defer_case_links=bool(args.case_remote),
            **_select(args,'check_name','max_inline_comments'))
        coordinator = ReviewCoordinator(store, config, publisher=publisher)
        runtime = ServeRuntime(app_config=app, coordinator_config=config, cases_dir=directory,
                               client=client, store=store, publisher=publisher, coordinator=coordinator,
                               github_configured=bool(identity and pem))
        creation.pop_all()
        return runtime


def run_serve_loop(runtime: ServeRuntime, *, stop_event: threading.Event | None=None,
                   on_ready: Callable[[AppServers], None] | None=None, emit_json: bool=False) -> int:
    stop = stop_event or threading.Event()
    terminated = False
    app = runtime.app_config

    def terminate(*unused):
        nonlocal terminated
        terminated = True

    def queued(job):
        return runtime.coordinator.supersede_in_flight(job.repo_full_name,job.pr_number,active_job_id=job.job_id)

    with ExitStack() as signals, ExitStack() as cleanup:
        cleanup.callback(lambda: runtime.store.close())
        cleanup.callback(lambda: runtime.coordinator.stop(cancel_in_flight=True))
        if threading.current_thread() is threading.main_thread():
            previous = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGTERM, terminate)
            signals.callback(signal.signal, signal.SIGTERM, previous)
        runtime.cases_dir.mkdir(exist_ok=True,parents=True)
        runtime.coordinator.recover_interrupted(should_stop=lambda: terminated)
        if terminated:
            stop.set()
            return 0
        servers = create_app_servers(app,queue_store=runtime.store,on_job_enqueued=queued,cases_dir=runtime.cases_dir)
        listeners = [('webhook',servers.webhook_server)]
        if servers.cases_server is not None:
            listeners.append(('cases',servers.cases_server))
        threads = {}

        def close_listener(name, server):
            try:
                if name in threads:
                    server.shutdown()
            finally:
                server.server_close()

        def join_workers():
            for worker in threads.values():
                worker.join(timeout=2.0)

        cleanup.callback(join_workers)
        for name, server in reversed(listeners):
            cleanup.callback(close_listener,name,server)
        runtime.coordinator.start()
        for name, server in listeners:
            worker = threading.Thread(name=f'anvil-review-{name}-http',daemon=True,target=server.serve_forever)
            worker.start()
            threads[name] = worker
        ports = {name:int(server.server_address[1]) for name,server in listeners}
        host, webhook, cases = app.bind_host, ports['webhook'], ports.get('cases')
        if emit_json:
            message = json.dumps(dict(ok=True,status='listening',bind_host=host,webhook_port=webhook,
                                      cases_port=cases,github_configured=runtime.github_configured))
        else:
            mode = 'mode=combined' if cases is None else f'cases_port={cases}'
            message = f'Listening on {host}:{webhook} {mode} github_configured={runtime.github_configured}'
        print(message,flush=True)
        try:
            if on_ready is not None:
                on_ready(servers)
            while not terminated:
                if stop.wait(timeout=0.25):
                    break
            if terminated:
                stop.set()
        except KeyboardInterrupt:
            stop.set()
    return 0


def _handle_serve(args):
    runtime = build_serve_runtime(args)
    if not args.check_config:
        return run_serve_loop(runtime,emit_json=args.json)
    with closing(runtime.store):
        return _json(_serve_config_summary(runtime))


def _handle_eval(args):
    routes, _ = _routes(args,'eval')
    pins = _pins(args)
    multiple = args.ablation or args.profiles is not None
    if not multiple:
        if args.markdown_out:
            raise ValueError('--markdown-out requires --ablation or --profiles')
        if args.select_profile is not None:
            raise ValueError('--select-profile requires --ablation or --profiles')
    profiles = DEFAULT_ABLATION_PROFILES if multiple else (args.profile,)
    if args.profiles is not None:
        profiles = _csv(args.profiles)
    groups = [getattr(EVAL_PROFILES.get(name), 'specialists', ()) or () for name in profiles]
    stages = list(dict.fromkeys(stage for group in groups for stage in group))
    workers, _ = _pool(args, stages, routes, pins, max(map(len,groups),default=0))
    pins['review_model'] = pins.pop('model')
    params = dict(**pins, review_harness=args.harness, stage_harnesses=routes or None,
                  independent_judge=not args.no_independent_judge, max_workers=workers, timeout_s=args.timeout,
                  **_select(args,'judge_harness','judge_model','judge_effort','adjudicate_unmatched','out_dir','sandbox_backend'))
    if multiple:
        receipt = run_ablation(args.manifest, **params, profiles=profiles, select_profile=args.select_profile)
    else:
        receipt = run_evaluation(args.manifest, **params, profile=args.profile)
    if args.out:
        write_eval_receipt(args.out,receipt)
    if args.markdown_out:
        _save(args.markdown_out,format_ablation_markdown(receipt['comparison']))
    if args.json:
        _json(receipt)
    else:
        metrics = receipt['selected_profile']
        print(('Eval ('+receipt['status']+'): profile={profile} precision={precision_pct}% recall={recall_pct}% '
               'f1={f1_pct}% clean_fpr={clean_pr_fpr_pct}% p50={p50_latency_s}s p95={p95_latency_s}s').format_map(metrics))
        for label, path in (('Receipt:',args.out),('Markdown:',args.markdown_out)):
            if path:
                print(label,Path(path).resolve())
    return int(receipt.get('status')=='failed')


def _limits(args):
    return dict(min_precision_pct=args.min_precision, min_recall_pct=args.min_recall,
                max_clean_fpr_pct=args.max_clean_fpr, max_p50_latency_s=args.max_p50_latency)


def _handle_compare(args):
    if bool(args.repo)==bool(args.manifest):
        raise ValueError('compare requires exactly one of --repo or --manifest')
    if args.repo and not args.base:
        raise ValueError('compare with --repo requires --base')
    reject_host_harness(args.judge_harness,exc_type=CompareConfigError)
    candidates, base, metadata = load_candidate_matrix(args.matrix) if args.matrix else ([],None,{})
    candidates.extend(map(parse_candidate_spec,args.candidate))
    baseline = args.baseline if args.baseline is not None else base
    frozen = {key:value if value is not None else metadata.get(key)
              for key,value in _select(args,'baseline_receipt','baseline_profile').items()}
    if not candidates:
        if frozen['baseline_receipt']:
            raise ValueError('compare with --baseline-receipt requires at least 1 challenger candidate')
        raise ValueError('compare requires at least 2 candidates via --matrix or --candidate')
    if args.repo and any(frozen.values()):
        raise ValueError('--baseline-receipt and --baseline-profile are only supported in --manifest corpus mode')
    for candidate in candidates:
        for warning in getattr(candidate,'warnings',()):
            _warn(warning)
    judge = metadata.get('judge') or {}
    adjudicate = bool(args.adjudicate or judge.get('adjudicate'))
    choices = {'judge_'+name:getattr(args,'judge_'+name) or judge.get(name) for name in ('harness','model','effort')}
    disabled, path = _load_disabled_harnesses(args)
    if disabled:
        policy = dict(exc_type=CompareConfigError,config_path=path)
        reject_disabled_harnesses(disabled,choices['judge_harness'] if adjudicate else None,**policy)
        for candidate in candidates:
            reject_disabled_harnesses(disabled,candidate.harness,stage_harnesses=candidate.stage_harnesses,**policy)
    tolerance = args.line_tolerance
    if tolerance is None:
        tolerance = 5 if args.repo else 3
    params = dict(candidates=candidates, baseline=baseline, title=args.title or str(metadata.get('title') or ''),
                  out_dir=args.out_dir, line_tolerance=tolerance, **choices)
    if args.repo:
        receipt = run_diff_comparison(**params, repo=args.repo, base_ref=args.base, head_ref=args.head,
            require_no_degraded=not args.allow_degraded, adjudicate=adjudicate,
            allow_default_model=args.allow_default_model, include_language_hints=not args.no_language_hints)
    else:
        limits = dict(_limits(args), max_failed_cases=args.max_failed_cases,
                      require_no_degraded=False if args.allow_degraded else None)
        defaults = metadata.get('thresholds') or ComparisonThresholds()
        thresholds = ComparisonThresholds(**{key: getattr(defaults,key) if value is None else value
                                             for key,value in limits.items()})
        receipt = run_corpus_comparison(args.manifest, **params, **frozen, thresholds=thresholds,
            adjudicate_unmatched=adjudicate, independent_judge=not args.no_independent_judge)
    files = write_comparison_bundle(receipt, out_dir=args.out_dir, json_path=args.out,
                                    markdown_path=args.markdown_out, html_path=args.html_out)
    if files:
        receipt['outputs'] = files
    if args.json:
        _json(receipt)
    else:
        print(render_comparison_markdown(receipt))
        if files:
            print('Outputs:',json.dumps(files))
    passed = (receipt.get('decision') or {}).get('gate_passed')
    return int(receipt.get('status')=='failed' or (args.strict and not passed))


def _report(args, bundle, formatter):
    if args.out:
        _save(args.out,json.dumps(bundle,indent=2)+'\n')
    if args.json:
        _json(bundle)
    else:
        print(formatter(bundle))


def _validation_text(bundle):
    def label(value):
        return 'PASS' if value else 'FAIL'

    lines = [f"Validation {label(bundle['ok'])}: {bundle['passed_count']} passed, {bundle['failed_count']} failed"]
    for report in bundle.get('reports',[bundle]):
        for check in report['checks']:
            lines.append(f"  [{label(check['passed'])}] {report['target_kind']}.{check['id']}: {check['detail']}")
    return '\n'.join(lines)


def _handle_validate(args):
    reports = []
    if args.manifest:
        reports.append(validate_corpus_manifest(args.manifest,**_select(args,'min_defect_prs','min_clean_prs','check_repos')))
    if args.eval_receipt:
        reports.append(validate_eval_receipt(args.eval_receipt, manifest_path=args.manifest, **_limits(args),
            **_select(args,'profile','allow_simulated','allow_non_independent','max_failed_cases','max_adjudication_errors')))
    if args.comparison_receipt:
        reports.append(validate_comparison_receipt(args.comparison_receipt, **_limits(args),
            require_no_degraded=not args.allow_degraded, **_select(args,'candidate','require_winner')))
    if args.case_dir:
        reports.append(validate_case_dir(args.case_dir, require_completed=not args.allow_degraded,
            check_redaction=not args.skip_redaction_check, allow_host_delegated=args.allow_host_delegated))
    if not reports:
        raise ValueError('validate requires at least one of --manifest, --eval-receipt, --comparison-receipt, or --case-dir')
    bundle = combine_validation_reports(reports) if len(reports)>1 else reports[0]
    _report(args,bundle,_validation_text)
    return int(not bundle['ok'])


def _handle_profile(args):
    if not (args.case_dir or args.eval_receipt):
        raise ValueError('profile requires at least one of --case-dir or --eval-receipt')
    for name,value in _select(args,'top','round').items():
        if value is not None and value < 1:
            raise ValueError(f'--{name} must be >= 1, got {value}')
    reports = []
    if args.case_dir:
        reports.append(profile_case_dir(args.case_dir,round_number=args.round))
    if args.eval_receipt:
        reports.append(profile_eval_receipt(args.eval_receipt,profile_name=args.profile,top_n=args.top))
    if args.check_regressions:
        for report in reports:
            regression = report.get('regressions')
            if isinstance(regression,Mapping) and not regression.get('ok',True):
                report['ok'] = False
    bundle = reports[0]
    if len(reports)>1:
        bundle = dict(schema_version=SCHEMA_VERSION,ok=all(r.get('ok',True) for r in reports),reports=reports)
    output = redact_data(bundle)
    _report(args,output,format_profile_text)
    return int(not output.get('ok',True))


def main(argv: Sequence[str] | None=None) -> int:
    options = build_parser().parse_args(argv)
    command = {'run':_handle_run, 'serve':_handle_serve, 'init':_handle_init, 'webhook-check':_handle_webhook_check, 'harnesses':_handle_harnesses,
               'compare':_handle_compare, 'eval':_handle_eval, 'profile':_handle_profile, 'validate':_handle_validate, 'render':_handle_render}
    if options.command not in command:
        return 2
    try:
        return command[options.command](options)
    except (ValueError, HostProtocolError, OSError, sqlite3.Error, subprocess.SubprocessError, HarnessError,
            GitHubAPIError, GitHubAuthError, CoordinatorError, SandboxError) as error:
        print(json.dumps(dict(ok=False,error=redact_text(str(error)))),file=sys.stderr)
        return 2 if isinstance(error,(ValueError,HostProtocolError)) else 1


def entrypoint() -> int:
    try:
        return main()
    except Exception as error:
        message = internal_failure_message('CLI execution',error)
        print(json.dumps(dict(ok=False,error_code='internal_error',error=message)),file=sys.stderr)
        return 1
