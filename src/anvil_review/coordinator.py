from __future__ import annotations
import base64, json, logging, math, re, subprocess, tempfile, threading, time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack, suppress
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
import urllib.parse
from .case_upload import upload_case, validate_case_remote
from .case_store import load_case, load_or_create_case, load_round_record, save_case
from .git_context import _validate_git_ref, collect_diff_context
from .github_app import extract_finding_fingerprint, extract_review_comment_metadata, is_trusted_bot_comment_author, _obj, _trim
from .github_client import _control, _unsafe
from .github_publisher import _list, _parse, _sanitize_marker_id
from .harnesses import (HarnessError, ReviewHarness, build_sanitized_env, get_harness, reject_host_harness,
                        validate_effort_name, validate_model_name, validate_stage_value_map)
from .pipeline import (_append_schema_instructions, _make_stage_command_executor, _resolve_tier_and_diff_summary,
                       _run_stage, _should_pass_sandbox_executor, normalize_concurrency_preset,
                       resolve_concurrency_settings, resolve_stage_model, run_review_pipeline)
from .policy import load_repo_policy
from .prompts import THREAD_REPLY_SCHEMA, TIER_SPECIALISTS, build_thread_reply_prompt
from .queue_store import ACTIVE_JOB_STATUSES, MAX_INTERRUPTED_CLEANUP_ATTEMPTS, QueueStore, ReviewJob, is_reply_finding_reason
from .redact import redact_text
from .render import _sanitize_public_base_url, render_case_bundle
from .repo_index import RepoIndex
from .sandbox import OpenShellExecutor, SandboxConfig, SandboxExecutor, create_executor
from .user_config import UserReviewDefaults, reject_disabled_harnesses, resolve_merged_defaults_for_tier
from .verify import (Finding, _normalize_finding_path, _read_git_blob_lines, compute_finding_fingerprint,
                     verify_thread_reply_verdict)

_log=logging.getLogger(__name__)

class CoordinatorError(RuntimeError): pass

@runtime_checkable
class ReviewPublisher(Protocol):
    def on_queued(self, job: ReviewJob, *, details_url: str | None=None) -> dict[str, Any] | None: ...
    def on_in_progress(self, job: ReviewJob, *, details_url: str | None=None) -> dict[str, Any] | None: ...
    def on_completed(self, job: ReviewJob, result: Mapping[str, Any], *, details_url: str | None=None) -> dict[str, Any] | None: ...
    def on_failed(self, job: ReviewJob, error: str, *, result: Mapping[str, Any] | None=None, details_url: str | None=None) -> dict[str, Any] | None: ...
    def on_interrupted(self, job: ReviewJob) -> dict[str, Any] | None: ...
    def get_pull_request_review_comment(self, job: ReviewJob, *, comment_id: int) -> dict[str, Any] | None: ...
    def publish_review_comment_reply(self, job: ReviewJob, *, comment_id: int, body: str) -> dict[str, Any] | None: ...

class NoOpPublisher(ReviewPublisher):
    pass

@dataclass(slots=True)
class PreparedCheckout:
    checkout_dir: Path
    base_ref: str
    head_ref: str
    cleanup: Callable[[], None] | None=None

def _backend(config,backend,error):
    if config and config.backend!=backend:
        raise error(f'sandbox_config.backend ({config.backend!r}) must match sandbox_backend ({backend!r}).')

_fallbacks=('fallback','adjudicator_fallback')

@dataclass(slots=True)
class CoordinatorConfig:
    cases_dir: str | Path='.anvil-review/cases'
    sandbox_backend: str='local'
    sandbox_config: SandboxConfig | None=None
    allow_unsandboxed_reviews: bool=False
    max_workers: int=2
    debounce_seconds: float=0.0
    poll_interval_s: float=0.25
    harness_name: str='claude'
    stage_harnesses: dict[str,str] | None=None
    model: str | None=None
    effort: str | None=None
    fallback_harness: str | None=None
    fallback_model: str | None=None
    fallback_effort: str | None=None
    adjudicator_fallback_harness: str | None=None
    adjudicator_fallback_model: str | None=None
    adjudicator_fallback_effort: str | None=None
    max_cost_usd: float | None=None
    harness_models: dict[str,str] | None=None
    stage_models: dict[str,str] | None=None
    stage_efforts: dict[str,str] | None=None
    allow_default_model: bool=False
    tier: str='auto'
    timeout_s: int=300
    stage_max_workers: int=4
    concurrency_preset: str='auto'
    public_base_url: str | None=None
    post_render_command: Sequence[str] | None=None
    post_render_timeout_s: int=60
    repos_dir: str | Path | None=None
    repo_url_template: str | None=None
    include_language_hints: bool=True
    strict_specialists: bool=False
    run_evidence_provenance: bool=False
    include_repo_activity: bool=True
    bot_mention: str='@anvil-review'
    escalation_stage_model: str | None=None
    generate_verification_plan: bool=False
    no_tools: bool=False
    case_remote: str | None=None
    disabled_harnesses: tuple[str,...]=()
    use_repo_defaults: bool=True

    def __post_init__(self) -> None:
        if self.case_remote is not None:
            validate_case_remote(self.case_remote,self.public_base_url)
        reject_host_harness(self.harness_name,self.fallback_harness,self.adjudicator_fallback_harness,
                            stage_harnesses=self.stage_harnesses,harness_models=self.harness_models)
        if self.sandbox_backend not in ('local','openshell'):
            raise ValueError(f"Unsupported sandbox_backend {self.sandbox_backend!r}; expected 'local' or 'openshell'.")
        _backend(self.sandbox_config,self.sandbox_backend,ValueError)
        for key in ('max_workers','stage_max_workers','timeout_s','post_render_timeout_s'):
            if key=='timeout_s':
                self.concurrency_preset=normalize_concurrency_preset(self.concurrency_preset)
                self.disabled_harnesses=tuple(name.lower() for item in self.disabled_harnesses if (name:=_trim(item)))
            value=getattr(self,key)
            if isinstance(value,bool) or value<1:
                raise ValueError(f'{key} must be an integer >= 1')
        for key in ('debounce_seconds','poll_interval_s'):
            value=getattr(self,key)
            if isinstance(value,bool) or not math.isfinite(float(value)):
                raise ValueError(f'{key} must be finite')
            setattr(self,key,float(value))
            if float(value)<0 or key=='poll_interval_s' and not float(value):
                raise ValueError(key+' must be '+('> 0' if key=='poll_interval_s' else '>= 0'))
        if self.post_render_command is not None:
            if isinstance(self.post_render_command,(str,bytes)):
                raise ValueError('post_render_command must be a sequence of strings, not str/bytes')
            args=tuple(map(str,self.post_render_command))
            if not args or any(not a or '\0' in a for a in args):
                raise ValueError('post_render_command must be a non-empty sequence of non-empty strings')
            self.post_render_command=args
        self.cases_dir=Path(self.cases_dir)
        if self.repos_dir is not None:
            self.repos_dir=Path(self.repos_dir)
        if self.stage_harnesses is not None:
            self.stage_harnesses=dict(self.stage_harnesses)
        self.model,self.effort=validate_model_name(self.model),validate_effort_name(self.effort)
        for role in _fallbacks:
            key=role+'_harness'
            name=getattr(self,key)
            if name is not None:
                if not name.strip():
                    raise ValueError(f'{key} must be a non-empty string.')
                if name.strip().lower()=='host':
                    raise ValueError(f"{key} cannot be 'host'.")
                setattr(self,key,name.strip())
            for suffix,validator in (('_model',validate_model_name),('_effort',validate_effort_name)):
                option=role+suffix
                setattr(self,option,validator(getattr(self,option),field_name=option))
            if name is None and any(getattr(self,role+s) is not None for s in ('_model','_effort')):
                raise ValueError(f'{role}_model and {role}_effort require {key} to be set.')
        cost=self.max_cost_usd
        if cost is not None:
            if type(cost) not in (int,float) or not math.isfinite(cost) or cost<0:
                raise ValueError('max_cost_usd must be a finite number >= 0.')
            self.max_cost_usd=round(float(cost),6)
        self.escalation_stage_model=validate_model_name(self.escalation_stage_model,field_name='escalation_stage_model')
        for key in ('harness_models','stage_models','stage_efforts'):
            if getattr(self,key) is not None:
                validator=validate_effort_name if key=='stage_efforts' else validate_model_name
                setattr(self,key,validate_stage_value_map(getattr(self,key),field_name=key,validator=validator))

def validate_coordinator_models(config: CoordinatorConfig) -> None:
    fallbacks={name:getattr(config,name+'_harness') for name in _fallbacks}
    try:
        for name in fallbacks.values():
            if name is not None:
                get_harness(name)
    except HarnessError as exc:
        raise ValueError(str(exc)) from exc
    if config.allow_default_model:
        return
    missing=[]
    for stage,harness in [(None,config.harness_name),*sorted((config.stage_harnesses or {}).items())]:
        if harness!='mock' and resolve_stage_model(stage or '__default__',harness,default_harness=config.harness_name,model=config.model,
                harness_models=config.harness_models,stage_models=config.stage_models if stage is not None else None) is None:
            missing.append(f"{stage or 'default'} (harness={harness})")
    for role,name in fallbacks.items():
        if name not in (None,'mock') and (getattr(config,role+'_model') or (config.harness_models or {}).get(name)) is None:
            missing.append(f'{role} (harness={name})')
    if missing:
        raise ValueError(f"Explicit model selection is required for coordinator [{', '.join(missing)}]; pass --model MODEL, --harness-model HARNESS=MODEL, --stage-model STAGE=MODEL, or --allow-default-model to opt into CLI defaults.")

def _mock(primary,stages,*fallbacks):
    return primary=='mock' and all(v in (None,'mock') for v in fallbacks) and all(v=='mock' for v in (stages or {}).values())

def all_stage_harnesses_mock(config: CoordinatorConfig) -> bool:
    return _mock(config.harness_name,config.stage_harnesses,config.fallback_harness,config.adjudicator_fallback_harness)

def validate_coordinator_sandbox(config: CoordinatorConfig) -> None:
    if not (config.sandbox_backend=='openshell' or config.allow_unsandboxed_reviews or all_stage_harnesses_mock(config)):
        raise ValueError("external_review_requires_openshell: PR reviews in 'serve' require --sandbox-backend openshell unless --allow-unsandboxed-reviews is set (all-mock configurations are exempt).")

@dataclass(slots=True)
class CoordinatorStats:
    enqueued: int=0
    claimed: int=0
    completed: int=0
    failed: int=0
    superseded: int=0
    rejected_unsandboxed: int=0
    cancelled: int=0
    publish_errors: int=0

    def to_dict(self) -> dict[str,int]:
        return asdict(self)

def _valid_case(value):
    return isinstance(value,str) and value and value not in ('.','..') and not re.search(r'^-|[\s/\\\0-\x1f\x7f]',value)

def build_case_details_url(public_base_url: str | None, case_id: str | None) -> str | None:
    url=_sanitize_public_base_url(public_base_url)
    key=_trim(case_id)
    if url is not None and _valid_case(key):
        return url+'/cases/'+urllib.parse.quote(key,safe='')+'/case.html'

def _repo_name(value):
    if not isinstance(value,str) or not value or _unsafe(value):
        raise CoordinatorError("repo_full_name must be a valid 'owner/repo' string.")
    if value.count('/')!=1:
        raise CoordinatorError(f"Expected 'owner/repo' repository name, got {redact_text(value)!r}.")
    if any(part in ('.','..') or not re.fullmatch('[A-Za-z0-9_.-]+',part) for part in value.split('/')):
        raise CoordinatorError(f'Invalid repository path segment in {redact_text(value)!r}.')
    return value

def _ref(raw):
    value=_validate_git_ref(raw,allow_worktree=False)
    if re.search(r'\.\.|:|@\{|\\|//|^/|/$',value):
        raise CoordinatorError(f'Unsafe git ref rejected: {redact_text(value)!r}')
    return value

def _payload_indicates_fork(payload: Mapping[str, Any] | str | None,repo_full_name: str) -> bool:
    if isinstance(payload,str) and payload.strip():
        try:
            payload=json.loads(payload)
        except json.JSONDecodeError:
            return True
    pr=_obj(_obj(payload).get('pull_request'))
    head=pr.get('head')
    if not isinstance(head,Mapping):
        return False
    source=head.get('repo')
    if not isinstance(source,Mapping) or source.get('fork') is True:
        return True
    name=_trim(source.get('full_name'))
    base=_trim(_obj(_obj(pr.get('base')).get('repo')).get('full_name'))
    return bool(name and any(name.lower()!=other.strip().lower() for other in (repo_full_name,base) if other is not None))

def _sources(source):
    url=urllib.parse.urlsplit(source)
    if url.scheme and '@' in url.netloc:
        if not url.hostname:
            if url.scheme in ('http','https'):
                raise CoordinatorError(f'Invalid git clone source {redact_text(source)!r}.')
        else:
            host=url.hostname
            if ':' in host:
                host='['+host+']'
            if url.port is not None:
                host+=f':{url.port}'
            clean=url._replace(netloc=host).geturl()
            if url.scheme in ('http','https'):
                auth=':'.join(urllib.parse.unquote(v or '') for v in (url.username,url.password))
                return clean,redact_text(clean),dict(GIT_CONFIG_COUNT='1',GIT_CONFIG_KEY_0=f'http.{url.scheme}://{host}/.extraheader',
                    GIT_CONFIG_VALUE_0='Authorization: Basic '+base64.b64encode(auth.encode()).decode())
            return source,clean,{}
    return source,redact_text(source),{}

def _detail(process,default):
    for value in (process.stderr,process.stdout):
        if isinstance(value,bytes):
            value=value.decode(errors='replace')
        if value and value.strip():
            return redact_text(value.strip())
    return redact_text(default)

class DefaultGitCheckoutManager:
    def __init__(self, *, repos_dir: Path | None=None, repo_url_template: str | None=None,
                 repo_resolver: Callable[[ReviewJob], str | Path] | None=None, git_timeout_s: int=120) -> None:
        self.root,self.template,self.resolve,self.timeout=repos_dir,repo_url_template,repo_resolver,git_timeout_s

    def resolve_source(self, job: ReviewJob) -> str:
        name=_repo_name(job.repo_full_name)
        if self.resolve is not None:
            source=str(self.resolve(job))
        elif self.root is not None:
            for path in (self.root/(name+'.git'),self.root/name):
                if path.exists() or path.is_symlink():
                    resolved=path.resolve()
                    if self.root.resolve() not in resolved.parents:
                        raise CoordinatorError(f'Repository path for {name!r} escapes repos_dir.')
                    source=str(resolved)
                    break
            else:
                raise CoordinatorError(f'Repository {name!r} not found under repos_dir {self.root}')
        else:
            template='https://github.com/{repo_full_name}.git' if self.template is None else self.template
            owner,repo=name.split('/')
            source=template.replace('{repo_full_name}',name).replace('{repo}',repo).replace('{owner}',owner)
        if source and not source.startswith('-') and not _control(source):
            return source
        raise CoordinatorError(f'Invalid git clone source {redact_text(source)!r}.')

    def _git(self,*args,auth=None,failure=None):
        settings=('core.fsmonitor=false','core.symlinks=false','core.hooksPath=/dev/null','protocol.ext.allow=never')
        command=['git',*(part for setting in settings for part in ('-c',setting)),*args]
        env=build_sanitized_env(dict(GIT_TERMINAL_PROMPT='0',**(auth or {})))
        try:
            result=subprocess.run(command,cwd=None,env=env,timeout=self.timeout,capture_output=True,encoding='utf-8',
                                  text=True,errors='replace',shell=False,check=False)
        except subprocess.TimeoutExpired as exc:
            reason=_detail(exc,f'timed out after {self.timeout}s')
            raise CoordinatorError(f'git command timed out after {self.timeout}s: {reason}') from None
        except OSError as exc:
            raise CoordinatorError(f'git command failed to start: {redact_text(str(exc))}') from None
        if result.returncode and failure:
            raise CoordinatorError(failure+': '+_detail(result,f'exit {result.returncode}'))
        return result

    def prepare(self, job: ReviewJob) -> PreparedCheckout:
        name=_repo_name(job.repo_full_name)
        base,head=_ref(job.base_ref),_ref(job.head_sha)
        source,url,auth=_sources(self.resolve_source(job))
        with ExitStack() as stack:
            folder=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='anvil-review-checkout-')))/'repo'
            local=('-C',str(folder))
            end='--end-of-options'
            def revision(branch):
                return self._git(*local,'rev-parse','--verify',end,branch+'^{commit}')
            def fetch(branch):
                return not self._git(*local,'fetch','--quiet','origin',end,_ref(branch),auth=auth).returncode
            self._git('clone','--no-checkout','--quiet',end,str(source),str(folder),auth=auth,failure=f'git clone failed for {name}')
            self._git(*local,'remote','set-url','origin',end,url,failure=f'git remote scrub failed for {name}')
            if revision(head).returncode:
                refs=[head]
                if job.pr_number>0:
                    refs.append(f'refs/pull/{job.pr_number}/head')
                if not any(fetch(ref) and not revision(head).returncode for ref in refs):
                    raise CoordinatorError(f'Unable to resolve head_sha {head!r} in checkout for {name}#{job.pr_number}')
            resolved=base
            if revision(base).returncode:
                if not revision('origin/'+base).returncode:
                    resolved='origin/'+base
                elif fetch(base):
                    resolved='FETCH_HEAD'
                else:
                    raise CoordinatorError(f'Unable to resolve base_ref {base!r} in checkout for {name}')
            if resolved in ('HEAD','FETCH_HEAD'):
                commit=revision(resolved)
                if commit.returncode or not commit.stdout.strip():
                    raise CoordinatorError(f'Unable to resolve base_ref {base!r} to a commit in checkout for {name}')
                resolved=commit.stdout.strip()
            self._git(*local,'checkout','--detach','--quiet',end,head,failure=f'git checkout {head!r} failed')
            return PreparedCheckout(folder,resolved,head,stack.pop_all().close)

def is_reply_finding_job(job: ReviewJob) -> bool:
    return is_reply_finding_reason(getattr(job,'action_reason',None))

def _read_head_context_excerpt(repo_path: Path, head_sha: str, finding: Finding, *,
                               window: int = 25, max_chars: int = 12_000) -> str:
    path = _normalize_finding_path(finding.path)
    if not path:
        return ''
    try:
        revision = _validate_git_ref(head_sha, allow_worktree=True)
        lines = _read_git_blob_lines(repo_path, revision, path)
    except (ValueError, RuntimeError, OSError):
        return ''
    if not lines:
        return ''
    offset = max(0, finding.line_start - 1 - window)
    stop = max(0, finding.line_end + window)
    excerpt = '\n'.join(f'{number}: {line}' for number, line in enumerate(lines[offset:stop], offset + 1))
    if len(excerpt) <= max_chars:
        return excerpt
    return excerpt[:max_chars - 16].rstrip() + '\n...[truncated]'

def _lookup(folder,token):
    if not (folder/'case.json').is_file() or not token.strip():
        return
    for rnd in reversed(load_case(folder).rounds):
        data=rnd.verification_report
        if data is None:
            with suppress(OSError,ValueError):
                data=load_round_record(folder,rnd.round_number).verification_report
        for kind in ('verified','inline','suppressed','resolved'):
            for entry in _list(_obj(data).get(kind+'_findings')):
                finding=_parse(Finding,entry)
                if finding:
                    fp=finding.fingerprint or compute_finding_fingerprint(finding)
                    if token.strip()==fp or token.strip()==_sanitize_marker_id(fp):
                        finding.fingerprint=fp
                        return finding

def _reply_text(finding,verdict):
    name=verdict.verdict
    label=name.capitalize() if name in ('maintained','withdrawn','clarified') else name
    identity=redact_text(finding.finding_id).strip()
    text=f'**[{label}]** '+(f'`{identity}`: ' if identity else '')+verdict.reply_markdown.strip()
    if name=='withdrawn' and verdict.cited_path and verdict.cited_line:
        text+=f'\n\n**Verified at:** `{verdict.cited_path}:{verdict.cited_line}`'
        if verdict.unreachability_proof:
            text+='\n\n**Unreachability proof:** '+verdict.unreachability_proof.strip()
    return redact_text(text)

def run_thread_reply_check(*, repo: str | Path, head_sha: str, finding: Finding, reply_body: str, repo_name: str='',
                           harness_name: str='claude', model: str | None=None, effort: str | None=None, timeout_s: int=300,
                           sandbox_backend: str='local', sandbox_config: SandboxConfig | None=None, executor: SandboxExecutor | None=None,
                           cancel_event: Any=None, harness_instance: ReviewHarness | None=None, no_tools: bool=False) -> dict[str, Any]:
    reject_host_harness(harness_name)
    root=Path(repo).resolve()
    driver=harness_instance or get_harness(harness_name,no_tools=no_tools)
    reject_host_harness(getattr(driver,'name',None))
    config=sandbox_config or SandboxConfig(backend=sandbox_backend)
    _backend(config,sandbox_backend,CoordinatorError)
    runner=create_executor(config) if executor is None else executor
    use=_should_pass_sandbox_executor(driver,explicit_executor_given=executor is not None,sandbox_backend=sandbox_backend)
    workspace=getattr(getattr(runner,'config',None),'workspace_dir',config.workspace_dir)
    system,prompt=build_thread_reply_prompt(finding=finding,reply_body=reply_body,head_sha=head_sha,repo_name=repo_name,
                                             context_excerpt=_read_head_context_excerpt(root,head_sha,finding))
    schema=THREAD_REPLY_SCHEMA
    if driver.name=='codex' and sandbox_backend=='openshell':
        prompt=_append_schema_instructions(prompt,schema)
        schema=None
    receipts={}
    stage='thread_reply'
    with ExitStack() as cleanup:
        prepare=getattr(runner,'prepare',None)
        if callable(prepare):
            def finish():
                close=getattr(runner,'cleanup',None)
                if callable(close):
                    close()
            cleanup.callback(finish)
            remote=isinstance(runner,OpenShellExecutor)
            receipt=prepare(**(dict(cwd=root,head_sha=head_sha,cancel_token=cancel_event) if remote and use else {}))
            if remote and receipt is not None:
                if receipt.cancelled:
                    raise CoordinatorError('Thread reply verification cancelled during OpenShell sandbox setup.')
                if receipt.exit_code!=0:
                    raise CoordinatorError(receipt.stderr or f'OpenShell sandbox setup failed with exit code {receipt.exit_code}.')
        command=None
        if use:
            command=_make_stage_command_executor(stage,runner,head_sha=head_sha,cancel_event=cancel_event,receipts_out=receipts,receipts_lock=threading.Lock())
        _,artifact,output,_,error=_run_stage(stage,driver,system,prompt,root,timeout_s,model,effort,json_schema=schema,cmd_executor=command,
                                            cancel_event=cancel_event,sandbox_backend=sandbox_backend,sandbox_workspace_dir=workspace)
        if error is not None or artifact.exit_code!=0:
            raise CoordinatorError(error or f'thread_reply stage failed with exit code {artifact.exit_code}')
        verdict=verify_thread_reply_verdict(output,repo=root,head_sha=head_sha,finding=finding)
        return dict(ok=True,verdict=verdict.verdict,downgraded=verdict.downgraded,thread_reply_verdict=verdict.to_dict(),
                    reply_markdown=_reply_text(finding,verdict),cited_path=verdict.cited_path,cited_line=verdict.cited_line,
                    unreachability_proof=verdict.unreachability_proof,notes=list(verdict.notes),stage_receipt=receipts.get(stage))

@dataclass(slots=True)
class InFlightRun:
    job: ReviewJob
    cancel_event: threading.Event=field(default_factory=threading.Event)
    done_event: threading.Event=field(default_factory=threading.Event)
    started_at: float=0.0
    case_id: str | None=None
    details_url: str | None=None
    superseded: bool=False
    finalized: bool=False
    guard: threading.Lock=field(default_factory=threading.Lock,repr=False)
    callbacks: list[Callable[[], None]] | None=field(default_factory=list,repr=False)

    def invoke(self,callback):
        try:
            callback()
        except Exception as exc:
            _log.warning('Cancel callback raised for job %s: %s',self.job.job_id,redact_text(str(exc)))

    def register_cancel_callback(self, callback: Callable[[], None]) -> None:
        with self.guard:
            if self.finalized:
                return
            if self.callbacks is not None and not self.cancel_event.is_set():
                self.callbacks.append(callback)
                return
            self.callbacks = None
            self.cancel_event.set()
        self.invoke(callback)

    def cancel(self, *, mark_superseded: bool=False) -> bool:
        with self.guard:
            if self.finalized:
                return False
            self.superseded |= mark_superseded
            changed = not self.cancel_event.is_set()
            self.cancel_event.set()
            pending,self.callbacks=self.callbacks or (),None
        for callback in pending:
            self.invoke(callback)
        return changed

    def is_finalized(self) -> bool:
        with self.guard:
            return self.finalized

    def mark_finalized(self) -> None:
        with self.guard:
            self.finalized=True

_rejection="external_review_requires_openshell: PR reviews in 'serve' require sandbox_backend='openshell' unless allow_unsandboxed_reviews=True."
_judge='verifier_judge'
_reply='thread_reply'
_stage_keys=dict(stage_harnesses='harness',stage_models='model',stage_efforts='effort')
_defaults=dict(harness_name='harness',timeout_s='timeout',run_evidence_provenance='evidence_provenance',generate_verification_plan='verification_plan')
_options=('model','effort','max_cost_usd','tier','concurrency_preset','escalation_stage_model','strict_specialists','include_language_hints','no_tools',
          *(role+'_'+key for role in _fallbacks for key in _stage_keys.values()))

def _reply_option(values,default):
    values=values or {}
    return values.get(_reply) or values.get(_judge) or default

def _merged(config,settings,policy,tier):
    baseline={_defaults.get(key,key):value for key,value in settings.items() if key not in _stage_keys}
    baseline.update({'adjudicator_'+kind:(settings[key] or {}).get(_judge) for key,kind in _stage_keys.items()})
    merged=resolve_merged_defaults_for_tier(UserReviewDefaults(**baseline),policy.defaults,tier)
    for key in (*_options,*_defaults):
        settings[key]=merged.get(_defaults.get(key,key))
    original=config.stage_harnesses or {}
    for key,kind in _stage_keys.items():
        stages=settings[key] or {}
        if settings['harness_name']!=config.harness_name:
            stages={name:value for name,value in stages.items() if name in original}
        stages.pop(_judge,None)
        if 'adjudicator_'+kind in merged:
            stages[_judge]=merged['adjudicator_'+kind]
        if key!='stage_harnesses' and _reply not in original and (
                _reply_option(original,config.harness_name)!=_reply_option(settings['stage_harnesses'],settings['harness_name'])):
            stages.pop(_reply,None)
        settings[key]=stages or None

def _pr_state(payload):
    pr=_obj(payload.get('pull_request'))
    if pr.get('merged') is True:
        return 'merged'
    state=str(pr.get('state')).strip().lower()
    if state in ('merged','open','closed'):
        return state
    return 'closed' if str(_obj(payload.get('issue')).get('state')).strip().lower()=='closed' else 'open'

def _cleanup(callback,message):
    try:
        callback()
    except Exception as exc:
        _log.warning(message,redact_text(str(exc)))

class ReviewCoordinator:
    def __init__(self, store: QueueStore, config: CoordinatorConfig | None=None, *, publisher: ReviewPublisher | None=None,
                 checkout_manager: Any | None=None, review_runner: Callable[..., Mapping[str, Any]] | None=None,
                 thread_reply_runner: Callable[..., Mapping[str, Any]] | None=None, harness_instances: Mapping[str, ReviewHarness] | None=None,
                 executor_factory: Callable[[ReviewJob, SandboxConfig], SandboxExecutor] | None=None,
                 repo_resolver: Callable[[ReviewJob], str | Path] | None=None, time_fn: Callable[[], float] | None=None) -> None:
        self.store,self.repo_index=store,RepoIndex(store)
        self.config=cfg=config or CoordinatorConfig()
        if review_runner is None:
            validate_coordinator_models(cfg)
            validate_coordinator_sandbox(cfg)
        self.publisher=publisher or NoOpPublisher()
        self._checkout_manager=checkout_manager or DefaultGitCheckoutManager(repos_dir=cfg.repos_dir,repo_url_template=cfg.repo_url_template,repo_resolver=repo_resolver)
        self._review_runner=review_runner or run_review_pipeline
        self._thread_reply_runner=thread_reply_runner
        self._harness_instances=dict(harness_instances or {})
        self._executor_factory=executor_factory
        self.clock=time_fn or time.time
        self.guard,self.lifecycle=threading.RLock(),threading.Lock()
        self.runs,self.locks,self.counted={},{},set()
        self.counters=CoordinatorStats()
        self._stop_event,self._wakeup_event=threading.Event(),threading.Event()
        self._loop_thread=self._executor_pool=None

    def build_details_url(self, case_id: str | None) -> str | None:
        return build_case_details_url(self.config.public_base_url,case_id)

    def stats(self) -> CoordinatorStats:
        with self.guard:
            return replace(self.counters)

    def _active(self):
        with self.guard:
            return list(self.runs.values())

    def active_jobs(self) -> list[ReviewJob]:
        return [run.job for run in self._active()]

    def _locks(self,name,pr):
        key=(name.strip().lower(),int(pr))
        with self.guard:
            if key not in self.locks:
                self.locks[key]=threading.RLock(),threading.RLock()
            return self.locks[key]

    def register_cancel_callback(self, job_id: str, callback: Callable[[], None]) -> bool:
        with self.guard:
            active=self.runs.get(job_id)
        if active:
            active.register_cancel_callback(callback)
        return active is not None

    def _record(self,ids):
        with self.guard:
            self.counted.update(ids)
            self.counters.superseded=len(self.counted)

    def _notify(self,method,*args,**kwargs):
        hook=getattr(self.publisher,method,None)
        if callable(hook):
            try:
                return True,hook(*args,**kwargs)
            except Exception as exc:
                _log.warning('Publisher.%s failed: %s',method,redact_text(str(exc)))
        else:
            _log.warning('Publisher.%s missing or not callable',method)
        with self.guard:
            self.counters.publish_errors+=1
        return False,None

    def _matching(self,name,number,omit):
        return [r for r in self._active() if r.job.repo_full_name==name and r.job.pr_number==number and
                r.job.job_id!=omit and not r.is_finalized() and not is_reply_finding_job(r.job)]

    def supersede_in_flight(self, repo_full_name: str, pr_number: int, *, active_job_id: str | None=None) -> list[str]:
        ids=[r.job.job_id for r in self._matching(repo_full_name,pr_number,active_job_id)
             if r.cancel(mark_superseded=True) or r.superseded]
        self._record(ids)
        return ids

    def check_superseded_in_flight(self) -> list[str]:
        ids=[r.job.job_id for r in self._active() if not r.superseded and not r.is_finalized()
             and self.store.is_superseded(r.job.job_id) and (r.cancel(mark_superseded=True) or r.superseded)]
        self._record(ids)
        return ids

    def enqueue_pr_event(self, repo_full_name: str, pr_number: int, head_sha: str, base_ref: str='main',
                         action_reason: str='pull_request.synchronize', *, requester: str | None=None, is_fork: bool=False,
                         tier_override: str | None=None, payload: dict[str, Any] | str | None=None, debounce_seconds: float | None=None,
                         allow_rerun: bool=False, now_ts: float | None=None) -> tuple[ReviewJob, list[str]]:
        name=_repo_name(repo_full_name)
        delay=self.config.debounce_seconds if debounce_seconds is None else float(debounce_seconds)
        now=float(self.clock() if now_ts is None else now_ts)
        fork=bool(is_fork) or _payload_indicates_fork(payload,name)
        enqueue,publish=self._locks(name,pr_number)
        with enqueue,publish:
            previous = set() if allow_rerun else {
                item.job_id for item in self.store.list_jobs(repo_full_name=name, pr_number=pr_number)
                if item.head_sha == head_sha and item.status in ACTIVE_JOB_STATUSES
            }
            job,stale=self.store.enqueue_job(repo_full_name=name,pr_number=pr_number,head_sha=head_sha,base_ref=base_ref,
                action_reason=action_reason,requester=requester,is_fork=fork,tier_override=tier_override,payload=payload,
                debounce_seconds=delay,allow_rerun=allow_rerun,now_ts=now)
            if stale:
                self._record(stale)
                for run in self._active():
                    if run.job.job_id in stale:
                        run.cancel(mark_superseded=True)
                self.supersede_in_flight(name,pr_number,active_job_id=job.job_id)
            if job.job_id not in previous:
                with self.guard:
                    self.counters.enqueued+=1
                case,_=self.store.get_or_create_pr_case(job.repo_full_name,job.pr_number)
                self._notify('on_queued',job,details_url=self.build_details_url(case))
        self._wakeup_event.set()
        return job,stale

    def _resolve_job_execution_config(self,prepared: PreparedCheckout,job: ReviewJob,*,for_reply: bool=False) -> dict[str,Any]:
        cfg=self.config
        settings={name:getattr(cfg,name) for name in (*_options,*_defaults)}
        settings.update({name:dict(getattr(cfg,name) or {}) or None for name in _stage_keys})
        policy=None
        if cfg.use_repo_defaults:
            with suppress(subprocess.CalledProcessError,OSError,ValueError):
                policy=load_repo_policy(prepared.checkout_dir,prepared.base_ref)
        if policy is not None and not policy.defaults.is_empty():
            tier=job.tier_override or policy.defaults.tier or cfg.tier
            if not for_reply and tier=='auto' and policy.defaults.tier_overrides:
                with suppress(Exception):
                    diff=collect_diff_context(prepared.checkout_dir,prepared.base_ref,prepared.head_ref)
                    tier=_resolve_tier_and_diff_summary('auto',diff,policy)[0]
            _merged(cfg,settings,policy,tier)
        tier=settings['tier']=job.tier_override or settings['tier'] or cfg.tier
        settings['generate_verification_plan']=bool(settings['generate_verification_plan'] or job.action_reason=='issue_comment.test_plan'
                                                   or getattr(job,'verification_plan_requested',False))
        primary=settings['harness_name']
        backups=[settings[role+'_harness'] for role in _fallbacks]
        stages=settings['stage_harnesses']
        reject_host_harness(primary,*backups,stage_harnesses=stages,harness_models=cfg.harness_models)
        reject_disabled_harnesses(cfg.disabled_harnesses,primary,*backups,stage_harnesses=stages)
        reject=not (cfg.sandbox_backend=='openshell' or cfg.allow_unsandboxed_reviews or _mock(primary,stages,*backups))
        settings['requires_openshell_reject']=reject
        if not reject:
            for role,name in zip(_fallbacks,backups):
                if name is None:
                    continue
                try:
                    get_harness(name)
                except HarnessError as exc:
                    raise CoordinatorError(str(exc)) from exc
                if name!='mock' and not cfg.allow_default_model and (settings[role+'_model'] or (cfg.harness_models or {}).get(name)) is None:
                    raise CoordinatorError(f'Explicit model selection is required for {role}_harness={name!r}; set {role}_model in .anvil-review.toml or configure --harness-model/--allow-default-model.')
        preset=settings['concurrency_preset']
        workers,mode,_=resolve_concurrency_settings(max_workers=cfg.stage_max_workers,concurrency_preset=preset,
            stages=TIER_SPECIALISTS.get('standard' if tier=='auto' else tier,()),default_harness=primary,stage_harnesses=stages,
            model=settings['model'],harness_models=cfg.harness_models,stage_models=settings['stage_models'],explicit_max_workers=preset=='auto')
        settings.update(concurrency_preset=mode,stage_max_workers=workers)
        return settings

    def _checkout(self,job,cleanup):
        manager=self._checkout_manager
        checkout=getattr(manager,'checkout',None)
        prepare=getattr(manager,'prepare',None)
        context=None
        if callable(checkout):
            value=checkout(job)
        elif callable(prepare):
            value=prepare(job)
        elif callable(manager):
            value=manager(job)
        else:
            raise CoordinatorError('checkout_manager must provide checkout(), prepare(), or be callable.')
        if (callable(checkout) or not callable(prepare)) and hasattr(value,'__enter__') and hasattr(value,'__exit__'):
            context=value
            value=context.__enter__()
        try:
            if isinstance(value,(str,Path)):
                value=PreparedCheckout(Path(value),job.base_ref,job.head_sha)
            if not isinstance(value,PreparedCheckout):
                raise CoordinatorError(f'Unsupported checkout_manager return type: {type(value).__name__}')
        except BaseException as exc:
            if context is not None:
                context.__exit__(type(exc),exc,exc.__traceback__)
            raise
        if context is not None:
            cleanup.callback(_cleanup,lambda:context.__exit__(None,None,None),'Checkout context cleanup failed: %s')
        if value.cleanup is not None:
            cleanup.callback(_cleanup,value.cleanup,'Failed to clean up ephemeral checkout '+str(value.checkout_dir).replace('%','%%')+': %s')
        return value

    def _post(self,job,folder,case):
        folder=folder.resolve()
        replacements={'case_dir':str(folder),'case_id':case}
        command=[re.sub(r'\{(case_dir|case_id)\}',lambda match:replacements[match[1]],arg) for arg in self.config.post_render_command]
        env=build_sanitized_env(dict(ANVIL_REVIEW_CASE_ID=case,ANVIL_REVIEW_CASE_DIR=str(folder),ANVIL_REVIEW_HEAD_SHA=job.head_sha,
                                    ANVIL_REVIEW_REPO=job.repo_full_name,ANVIL_REVIEW_PR_NUMBER=str(job.pr_number)))
        timeout=self.config.post_render_timeout_s
        try:
            result=subprocess.run(command,env=env,cwd=str(folder) if folder.is_dir() else None,text=True,capture_output=True,
                                  encoding='utf-8',errors='replace',check=False,shell=False,timeout=timeout)
        except subprocess.TimeoutExpired:
            raise CoordinatorError(f'post_render_command timed out after {timeout}s') from None
        except OSError as exc:
            raise CoordinatorError(f'post_render_command failed to start: {redact_text(str(exc))}') from None
        if result.returncode:
            reason=_detail(result,f'exit code {result.returncode}')
            raise CoordinatorError(f'post_render_command failed ({result.returncode}): {reason}')

    def _thread_input(self,job,folder,case):
        mention=self.config.bot_mention
        info=extract_review_comment_metadata(job.payload,bot_mention=mention)
        token=info.finding_fingerprint
        getter=getattr(self.publisher,'get_pull_request_review_comment',None)
        if token is None and info.in_reply_to_id is not None and callable(getter):
            parent=getter(job,comment_id=info.in_reply_to_id)
            if is_trusted_bot_comment_author(parent,bot_mention=mention):
                token=extract_finding_fingerprint(parent.get('body'))
        if not token:
            raise CoordinatorError(f'Unable to resolve anvil-review finding fingerprint for comment {info.comment_id}')
        finding=_lookup(folder,token)
        if finding is None:
            raise CoordinatorError(f'Finding {token!r} not found in Case File {case}')
        return info,token,finding

    def _verify_reply(self,job,prepared,options,common,info,finding):
        name=_reply_option(options['stage_harnesses'],options['harness_name'])
        models=dict(options['stage_models'] or {})
        if _judge in models:
            models.setdefault(_reply,models[_judge])
        model=resolve_stage_model(_reply,name,default_harness=options['harness_name'],model=options['model'],
                                  harness_models=self.config.harness_models,stage_models=models)
        if name!='mock' and model is None and not self.config.allow_default_model:
            raise CoordinatorError(f'Explicit model selection is required for thread_reply (harness={name!r}); set adjudicator_model/model in .anvil-review.toml or configure --harness-model/--allow-default-model.')
        instance=self._harness_instances.get(_reply) or self._harness_instances.get(name)
        runner=self._thread_reply_runner or run_thread_reply_check
        return dict(runner(**common,head_sha=prepared.head_ref,finding=finding,reply_body=info.body,repo_name=job.repo_full_name,
                           harness_name=name,model=model,effort=_reply_option(options['stage_efforts'],options['effort']),
                           timeout_s=options['timeout_s'],harness_instance=instance,no_tools=options['no_tools']))

    def _register(self,job):
        run=InFlightRun(job, started_at=float(self.clock()))
        with self.guard:
            self.runs[job.job_id]=run
        return run

    def _remove(self,run):
        key=run.job.job_id
        with self.guard:
            if self.runs.get(key) is run:
                del self.runs[key]
        run.done_event.set()

    def _execute_job(self,job: ReviewJob,*,pre_registered_run: InFlightRun | None=None) -> dict[str,Any]:
        run=pre_registered_run or self._register(job)
        try:
            return self._process(run)
        finally:
            self._remove(run)

    def _process(self,run):
        job,cfg=run.job,self.config
        name,number,key=job.repo_full_name,job.pr_number,job.job_id
        reply=is_reply_finding_job(job)
        lock=self._locks(name,number)[1]
        case=url=result=None
        cancelled=run.cancel_event.is_set
        def stale():
            return run.superseded or self.store.is_superseded(key)
        def outcome(status,error=None,**extra):
            return dict(job_id=key,repo_full_name=name,pr_number=number,head_sha=job.head_sha,status=status,
                        case_id=case,details_url=url,error=error,result=result,**extra)
        def superseded():
            run.cancel(mark_superseded=True)
            self._record([key])
            return outcome('superseded')
        def fail(reason,transition=False):
            message=redact_text(reason)
            with lock:
                if not transition:
                    if stale() or (not self.store.complete_job(key,status='failed',error=message) and self.store.is_superseded(key)):
                        return superseded()
                run.mark_finalized()
                with self.guard:
                    self.counters.failed+=1
                    self.counters.cancelled+=int(not transition and cancelled())
                    self.counters.rejected_unsandboxed+=int(reason==_rejection)
                if not reply:
                    self._notify('on_failed',job,message,result=result,details_url=url)
            return outcome('failed',message)
        if not reply:
            while not self._stop_event.is_set() and not self.store.is_superseded(key):
                prior=self._matching(name,number,key)
                if not prior:
                    break
                for other in prior:
                    other.cancel(mark_superseded=True)
                    other.done_event.wait(.05)
            if stale():
                return superseded()
        case,_=self.store.get_or_create_pr_case(name,number)
        url=self.build_details_url(case)
        run.case_id,run.details_url=case,url
        if not (cfg.allow_unsandboxed_reviews or cfg.sandbox_backend=='openshell' or all_stage_harnesses_mock(cfg)):
            return fail(_rejection)
        if not reply:
            with lock:
                if stale():
                    return superseded()
                self._notify('on_in_progress',job,details_url=url)
        _repo_name(name)
        if not _valid_case(case):
            raise CoordinatorError(f'Unsafe case_id {redact_text(str(case))!r} rejected.')
        root=cfg.cases_dir.resolve()
        folder=(root/case).resolve()
        if root not in folder.parents:
            raise CoordinatorError(f'Case path escapes cases_dir: {redact_text(case)!r}')
        if not reply:
            pr=_obj(job.payload.get('pull_request'))
            title=_trim(pr.get('title')) or f'{name}#{number}'
            body=pr.get('body')
        with ExitStack() as cleanup:
            try:
                if reply:
                    info,token,finding=self._thread_input(job,folder,case)
                prepared=self._checkout(job,cleanup)
                if not reply and stale():
                    return superseded()
                if cancelled():
                    return fail('Thread reply verification cancelled before execution.' if reply else 'Review run cancelled before pipeline execution.')
                if not reply and not (folder/'case.json').exists():
                    folder.mkdir(exist_ok=True,parents=True)
                    save_case(folder,load_or_create_case(folder,repo=name,base_ref=job.base_ref,title=title,case_id=case,pr_number=number))
                options=dict(self._resolve_job_execution_config(prepared,job,for_reply=reply))
                if options.pop('requires_openshell_reject'):
                    return fail(_rejection)
                sandbox=cfg.sandbox_config or SandboxConfig(backend=cfg.sandbox_backend)
                _backend(sandbox,cfg.sandbox_backend,CoordinatorError)
                executor=create_executor(sandbox) if self._executor_factory is None else self._executor_factory(job,sandbox)
                run.register_cancel_callback(executor.cancel)
                common=dict(repo=prepared.checkout_dir,sandbox_backend=cfg.sandbox_backend,sandbox_config=sandbox,
                            executor=executor,cancel_event=run.cancel_event)
                if reply:
                    result=self._verify_reply(job,prepared,options,common,info,finding)
                else:
                    if stale():
                        return superseded()
                    workers=options.pop('stage_max_workers')
                    result=dict(self._review_runner(**common,**options,base_ref=prepared.base_ref,head_ref=prepared.head_ref,out_dir=folder,
                        harness_models=cfg.harness_models,allow_default_model=cfg.allow_default_model,title=title,max_workers=workers,
                        pr_body=body if isinstance(body,str) else None,include_repo_activity=cfg.include_repo_activity,repo_index=self.repo_index,
                        repo_full_name=name,pr_number=number,pr_state=_pr_state(job.payload)))
                    if stale():
                        return superseded()
                    if cfg.public_base_url and (folder/'case.json').is_file():
                        result['outputs']=render_case_bundle(folder,load_case(folder),public_base_url=cfg.public_base_url)
                    if cfg.post_render_command is not None:
                        if stale():
                            return superseded()
                        if not cancelled():
                            self._post(job,folder,case)
                    if cfg.case_remote is not None and not cancelled():
                        upload_case(folder,cfg.case_remote,cfg.public_base_url)
            except Exception as exc:
                return fail(redact_text(f'{type(exc).__name__}: {exc}'))
        if cancelled() or not result.get('ok',True) or not reply and str(result.get('status'))=='failed':
            if reply:
                return fail(str(result.get('error') or 'Thread reply verification failed.'))
            return fail(str(result.get('status_reason') or ('Review run cancelled.' if cancelled() else 'Review pipeline failed.')))
        with lock:
            if not reply and stale():
                return superseded()
            if not self.store.complete_job(key,status='completed'):
                if reply:
                    return fail('Failed to transition running reply_finding job to completed.')
                if self.store.is_superseded(key):
                    return superseded()
                return fail('Failed to transition running job to completed.',True)
            run.mark_finalized()
            with self.guard:
                self.counters.completed+=1
            if not reply:
                self._notify('on_completed',job,result,details_url=url)
                return outcome('completed')
            text=str(result.get('reply_markdown') or '').strip()
            published=None
            if text and callable(getattr(self.publisher,'publish_review_comment_reply',None)):
                _,published=self._notify('publish_review_comment_reply',job,comment_id=info.in_reply_to_id or info.comment_id,body=text)
                if _obj(published).get('status')=='error':
                    with self.guard:
                        self.counters.publish_errors+=1
            return outcome('completed',action='reply_finding',comment_id=info.comment_id,fingerprint=token,verdict=result.get('verdict'),
                           downgraded=bool(result.get('downgraded')),reply_result=published)

    def _claim(self,now=None):
        job=self.store.claim_next_ready_job(now_ts=float(self.clock() if now is None else now))
        if job is not None:
            with self.guard:
                self.counters.claimed+=1
        return job

    def process_next_job(self, *, now_ts: float | None=None) -> dict[str, Any] | None:
        self.check_superseded_in_flight()
        job=self._claim(now_ts)
        if job is not None:
            return self._execute_job(job)

    def run_once(self, *, now_ts: float | None=None) -> dict[str, Any] | None:
        return self.process_next_job(now_ts=now_ts)

    def recover_interrupted(self, *, max_cleanup_attempts: int=MAX_INTERRUPTED_CLEANUP_ATTEMPTS,
                            should_stop: Callable[[], bool] | None=None) -> list[ReviewJob]:
        with self.lifecycle:
            if self._loop_thread and self._loop_thread.is_alive():
                raise CoordinatorError('recover_interrupted() cannot run while ReviewCoordinator is active')
            try:
                jobs=self.store.fail_interrupted_jobs()
            except Exception as exc:
                _log.warning('Startup crash recovery failed to mark interrupted jobs: %s',redact_text(str(exc)))
                return []
            with self.guard:
                self.counters.failed+=len(jobs)
            try:
                jobs=self.store.list_pending_interrupted_cleanups()
            except Exception as exc:
                _log.warning('Startup crash recovery failed to list pending cleanups: %s',redact_text(str(exc)))
            for job in jobs:
                if should_stop is not None and should_stop():
                    break
                ok,receipt=self._notify('on_interrupted',job)
                done=ok and (receipt is None or _obj(receipt).get('cleanup_complete') is True)
                try:
                    if done:
                        self.store.clear_interrupted_cleanup_pending(job.job_id)
                    else:
                        count,last=self.store.record_interrupted_cleanup_attempt(job.job_id,max_attempts=max_cleanup_attempts)
                        if last:
                            _log.warning('Interrupted Check Run cleanup exhausted %d attempt(s) for job %s; clearing pending marker.',count,redact_text(job.job_id))
                except Exception as exc:
                    action='clear interrupted cleanup marker' if done else 'record interrupted cleanup attempt'
                    _log.warning('Failed to %s: %s',action,redact_text(str(exc)))
            return jobs

    def _dispatch(self,pool):
        tasks=set()
        stopping=self._stop_event.is_set
        try:
            while not stopping():
                self._wakeup_event.clear()
                self.check_superseded_in_flight()
                tasks={f for f in tasks if not f.done()}
                while not stopping() and len(tasks)<self.config.max_workers:
                    job=self._claim()
                    if job is None:
                        break
                    run=self._register(job)
                    try:
                        task=pool.submit(self._execute_job,job,pre_registered_run=run)
                    except BaseException:
                        run.mark_finalized()
                        self._remove(run)
                        with suppress(Exception):
                            self.store.complete_job(job.job_id,status='failed',error='Failed to submit job to worker pool.')
                        raise
                    task.add_done_callback(lambda _:self._wakeup_event.set())
                    tasks.add(task)
                if not stopping():
                    self._wakeup_event.wait(self.config.poll_interval_s)
        finally:
            if tasks:
                wait(tasks,timeout=None if stopping() else 0.)

    def start(self) -> None:
        with self.lifecycle:
            if self._loop_thread and self._loop_thread.is_alive():
                return
            self._stop_event.clear()
            self._wakeup_event.clear()
            pool = ThreadPoolExecutor(max_workers=self.config.max_workers, thread_name_prefix='anvil-review-worker')
            self._executor_pool = pool
            self._loop_thread = threading.Thread(name='anvil-review-coordinator', daemon=True,
                                                 target=lambda: self._dispatch(pool))
            self._loop_thread.start()

    def stop(self, *, timeout: float=10.0, cancel_in_flight: bool=False) -> None:
        with self.lifecycle:
            thread,pool=self._loop_thread,self._executor_pool
            self._stop_event.set()
            self._wakeup_event.set()
        def cancel():
            for run in self._active():
                run.cancel()
        if cancel_in_flight:
            cancel()
        duration=max(0.,float(timeout))
        deadline=time.monotonic()+duration
        if thread:
            thread.join(max(0.,deadline-time.monotonic())*(1. if cancel_in_flight else .75))
            if thread.is_alive():
                cancel()
                thread.join(max(0.,deadline-time.monotonic()) or min(.5,duration))
        if pool:
            pool.shutdown(wait=not (thread and thread.is_alive()),cancel_futures=True)
        with self.lifecycle:
            self._loop_thread=self._executor_pool=None
