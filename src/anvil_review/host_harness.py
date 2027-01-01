from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import subprocess
import threading
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from .case_store import _atomic_write_text, _resolve_contained_path, _validate_stage_name
from .harnesses import CommandExecutor, ReviewHarness, _flags, validate_model_name, validate_effort_name
from .models import SCHEMA_VERSION, HarnessResult, StageTelemetry
from .prompts import serialize_json_schema

__all__ = [
    'HostHarness', 'HostSession', 'HostSessionBinding', 'HostStageResolution',
    'HostPendingTask', 'HostProtocolError', 'StageKey', 'tree_snapshot',
    'resolve_host_dir', 'cleanup_host_dir', 'format_host_task_markdown',
    'compute_stage_prompt_sha256', 'compute_prompt_sha256',
]


class HostProtocolError(Exception):
    pass


def _validated(function,*args,**kwargs):
    try:
        return function(*args,**kwargs)
    except ValueError as error:
        raise HostProtocolError(str(error)) from error


def _nonempty(value):
    return isinstance(value,str) and bool(value.strip())


def _schema(value):
    if value is None or isinstance(value,str) and not value.strip():
        return None
    if isinstance(value,str):
        try:
            value = json.loads(value.strip())
        except ValueError as error:
            raise HostProtocolError(f'Invalid json_schema JSON string: {error}') from error
        if not isinstance(value,dict):
            raise HostProtocolError('json_schema string must decode to a JSON object')
    if not isinstance(value,Mapping):
        raise HostProtocolError(f'Unsupported json_schema type: {type(value).__name__}')
    try:
        return serialize_json_schema(value)
    except (ValueError,TypeError) as error:
        raise HostProtocolError(f'Invalid json_schema mapping: {error}') from error


def format_host_task_markdown(*, system_prompt: str, user_prompt: str, json_schema: dict[str,Any] | str | None=None) -> str:
    role = system_prompt.strip() or '(none)'
    heading = f'## Role Instructions\n\n{role}\n\n'
    schema = _schema(json_schema)
    if schema is not None:
        heading += ('## Output Contract (JSON Schema)\n\nReturn ONLY a single JSON object (raw JSON or a single '
                    '```json fenced code block) conforming strictly to this JSON Schema:\n\n```json\n'+schema+'\n```\n\n')
    return heading+'---\n\n'+user_prompt.rstrip()+'\n'


def compute_prompt_sha256(task_markdown: str) -> str:
    return hashlib.sha256(task_markdown.encode()).hexdigest()


def compute_stage_prompt_sha256(*, system_prompt: str, user_prompt: str, json_schema: dict[str,Any] | str | None=None) -> str:
    text = format_host_task_markdown(system_prompt=system_prompt,user_prompt=user_prompt,json_schema=json_schema)
    return compute_prompt_sha256(text)


def _absolute(value,label):
    if not isinstance(value,(Path,str)):
        raise HostProtocolError(f'{label} must be a path or string, got {type(value).__name__}')
    if not str(value).strip() or '\0' in str(value):
        raise HostProtocolError(f'Invalid path for {label}: {str(value)!r}')
    try:
        return Path(value).resolve()
    except (ValueError,OSError) as error:
        raise HostProtocolError(f'Failed to resolve {label}: {error}') from error


def _separate(host,root,out,verb):
    refusal = f'Refusing to {verb} --host-dir '
    if host.is_relative_to(root) or root.is_relative_to(host):
        raise HostProtocolError(refusal+f'inside or enclosing --repo: {host}')
    if out.is_relative_to(host):
        raise HostProtocolError(refusal+f'equal to or enclosing --out: {host}')


def resolve_host_dir(*, repo: str | Path, out_dir: str | Path, host_dir: str | Path | None=None) -> Path:
    root,out = _absolute(repo,'--repo'),_absolute(out_dir,'--out')
    if out.is_relative_to(root):
        raise HostProtocolError(f'--out ({out}) must be outside --repo ({root}) when host mode is active')
    host = _absolute(out/'.host' if host_dir is None else host_dir,'--host-dir')
    if host.exists() and not host.is_dir():
        raise HostProtocolError(f'--host-dir must be a directory, not an existing file: {host}')
    _separate(host,root,out,'use')
    return host


def _write(path,value):
    if isinstance(value,dict):
        value = json.dumps(dict(value,schema_version=SCHEMA_VERSION),sort_keys=True,indent=2)+'\n'
    try:
        return _atomic_write_text(path,value)
    except OSError as error:
        raise HostProtocolError(f'Failed to write host protocol file {path.name!r}: {error}') from error


def _read(path):
    label = path.name if path.name == 'session.json' else path.parent.name+'/'+path.name
    try:
        text = path.read_text('utf8')
    except (OSError,UnicodeDecodeError) as error:
        raise HostProtocolError(f'Failed to read {label}: {error}') from error
    if path.suffix == '.md':
        return text
    try:
        value = json.loads(text)
    except ValueError as error:
        raise HostProtocolError(f'Invalid JSON in {label}: {error}') from error
    if not isinstance(value,dict):
        raise HostProtocolError(label+' root must be a JSON object')
    return value


_DIRS = ('tasks','answers','cache')


def _owned(host,root,out):
    marker = host/'session.json'
    if marker.is_symlink():
        return False
    if not marker.exists():
        return all(item.name in _DIRS and not item.is_symlink() and item.is_dir() and not any(item.iterdir())
                   for item in host.iterdir())
    if marker.is_file():
        try:
            data = _read(marker)
        except HostProtocolError:
            return False
        binding = data.get('binding')
        return (data.get('schema_version') == SCHEMA_VERSION and isinstance(binding,dict)
                and binding.get('repo') == str(root) and binding.get('out_dir') == str(out))
    return False


def cleanup_host_dir(host_dir: str | Path, *, repo: str | Path, out_dir: str | Path) -> bool:
    host,raw = _absolute(host_dir,'--host-dir'),Path(host_dir)
    root,out = _absolute(repo,'--repo'),_absolute(out_dir,'--out')
    _separate(host,root,out,'delete')
    try:
        link = raw.is_symlink()
        if host.is_dir() and _owned(host,root,out):
            for name in ('session.json',*_DIRS):
                path = host/name
                if path.is_symlink() or path.is_file():
                    path.unlink()
                elif name in _DIRS and path.is_dir():
                    shutil.rmtree(path)
            if not any(host.iterdir()):
                host.rmdir()
        elif not link:
            if not host.exists():
                return False
            if host.is_dir():
                raise HostProtocolError(f'Refusing to delete non-empty directory without valid session.json: {host}')
            raise HostProtocolError(f'Refusing to delete non-directory --host-dir without session.json: {host}')
        if link:
            raw.unlink()
        return True
    except OSError as error:
        raise HostProtocolError(f'Failed to delete host directory {raw}: {error}') from error


def tree_snapshot(repo: str | Path) -> str:
    root = _absolute(repo,'--repo')
    if not root.is_dir():
        raise HostProtocolError(f'Repository path does not exist: {root}')
    env = {k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
    digest = hashlib.sha256()

    def git(*args):
        try:
            proc = subprocess.run(['git','--no-optional-locks','-C',str(root),*args],env=env,
                                  text=False,timeout=30,check=False,capture_output=True)
        except (OSError,subprocess.SubprocessError) as error:
            raise HostProtocolError(f'Git snapshot command failed ({args[0]}): {error}') from error
        if proc.returncode:
            detail = proc.stderr.decode(errors='replace').strip()
            if args[0] == 'rev-parse':
                if args[1] == '--git-dir':
                    raise HostProtocolError(f"Not a valid git repository for tree_snapshot ({root}): {detail or 'git rev-parse failed'}")
                symbolic = git('symbolic-ref','--quiet','HEAD')
                if symbolic is not None:
                    return b'UNBORN:'+symbolic.strip()
                raise HostProtocolError(f'Failed to resolve HEAD in {root}: {detail}')
            if args[0] == 'symbolic-ref':
                return None
            name = 'status' if args[0] == 'status' else ' '.join(args[:2])
            raise HostProtocolError(f'git {name} failed during tree_snapshot: {detail}')
        return proc.stdout

    def frame(label,content):
        for width,data in ((4,label),(8,content)):
            digest.update(len(data).to_bytes(width,'big'))
            digest.update(data)

    git('rev-parse','--git-dir')
    frame(b'HEAD',git('rev-parse','--verify','--end-of-options','HEAD').strip())
    status = git('status','--porcelain=v1','-z','--untracked-files=all')
    frame(b'STATUS',status)
    frame(b'LS_FILES',git('ls-files','-s','-z'))
    frame(b'DIFF_BINARY',git('diff','--binary','--no-ext-diff','--no-color','--end-of-options'))
    records = iter(status.split(b'\0'))
    untracked = set()
    for entry in records:
        if entry:
            if len(entry)<4 or entry[2] != 32:
                raise HostProtocolError('Malformed git status --porcelain=v1 -z entry during tree snapshot')
            if entry.startswith(b'??'):
                untracked.add(entry[3:])
            elif set(entry[:2]).intersection(b'RC'):
                next(records,None)
    for raw in sorted(untracked):
        name = os.fsdecode(raw)
        if Path(name).is_absolute() or '..' in Path(name).parts:
            raise HostProtocolError(f'Unsafe untracked path returned by git status: {name!r}')
        path = root/name
        try:
            if path.is_symlink():
                kind,data = b'symlink',os.fsencode(os.readlink(path))
            elif path.is_file():
                kind,data = b'file',path.read_bytes()
            else:
                kind,data = (b'dir' if path.is_dir() else b'missing'),b''
        except OSError as error:
            raise HostProtocolError(f'Failed to read untracked file {name!r} during tree_snapshot: {error}') from error
        for field,value in ((b'PATH',raw),(b'KIND',kind),(b'BYTES',data)):
            frame(b'UNTRACKED_'+field,value)
    return digest.hexdigest()


def _required(data,keys,label):
    for field in keys:
        if field not in data:
            raise HostProtocolError(f'{label} {field!r}')


def _check_strings(data,names,prefix):
    for key in names:
        if data.get(key) is not None and not isinstance(data[key],str):
            raise HostProtocolError(prefix+key+' must be a string or null')


@dataclass(slots=True,frozen=True)
class StageKey:
    stage: str
    harness: str
    model: str | None
    effort: str | None
    prompt_sha256: str

    def __post_init__(self) -> None:
        _validated(_validate_stage_name,self.stage)
        if not _nonempty(self.harness):
            raise HostProtocolError(f'Invalid harness in StageKey: {self.harness!r}')
        _validated(validate_model_name,self.model,field_name='StageKey.model')
        _validated(validate_effort_name,self.effort,field_name='StageKey.effort')
        if not _nonempty(self.prompt_sha256):
            raise HostProtocolError(f'Invalid prompt_sha256 in StageKey: {self.prompt_sha256!r}')

    def to_dict(self) -> dict[str,Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str,Any]) -> StageKey:
        if not isinstance(data,Mapping):
            raise HostProtocolError('StageKey payload must be a JSON object')
        _required(data,['stage','harness','prompt_sha256'],'StageKey missing required field')
        _check_strings(data,['model','effort'],'StageKey.')
        return cls(**{field:data.get(field) for field in cls.__slots__})


@dataclass(slots=True,frozen=True)
class HostSessionBinding:
    repo: str
    out_dir: str
    base_ref: str
    head_ref: str
    base_sha: str
    head_sha: str
    round_number: int
    tier: str
    planned_stages: tuple[str,...]
    stage_harnesses: dict[str,str]
    stage_models: dict[str,str|None]
    stage_efforts: dict[str,str|None]
    merge_base_sha: str = ''
    prior_head_sha: str | None = None
    case_id: str | None = None

    def normalized(self) -> HostSessionBinding:
        def stage(value):
            return _validated(_validate_stage_name,value)
        values = {name:str(_absolute(getattr(self,name),'binding.'+name)) for name in ('repo','out_dir')}
        if type(self.round_number) != int or self.round_number < 1:
            raise HostProtocolError(f'Invalid round_number in HostSessionBinding: {self.round_number!r}')
        values['planned_stages'] = tuple(map(stage,self.planned_stages))
        for field in ('stage_harnesses','stage_models','stage_efforts'):
            values[field] = {stage(k):str(v) if v is not None or field=='stage_harnesses' else None
                             for k,v in sorted(getattr(self,field).items())}
        for field in ('base_ref','head_ref','base_sha','head_sha','tier','merge_base_sha','prior_head_sha','case_id'):
            value = getattr(self,field)
            if value is not None or field not in ('prior_head_sha','case_id'):
                values[field] = str(value)
        return replace(self,**values)

    def to_dict(self) -> dict[str,Any]:
        output = asdict(self.normalized())
        output['planned_stages'] = list(output['planned_stages'])
        return output

    @classmethod
    def from_dict(cls, data: Mapping[str,Any]) -> HostSessionBinding:
        if not isinstance(data,Mapping):
            raise HostProtocolError('session.json binding must be a JSON object')
        _required(data,cls.__slots__[:-3],'session.json missing required binding field')
        if not isinstance(data['planned_stages'],list):
            raise HostProtocolError('session.json planned_stages must be a list')
        values = {key:data.get(key) for key in cls.__slots__}
        for key in ('stage_harnesses','stage_models','stage_efforts'):
            if not isinstance(values[key],Mapping):
                raise HostProtocolError(f'session.json {key} must be a JSON object')
            values[key] = {str(k):v for k,v in values[key].items()}
        values.update(repo=str(data['repo']),out_dir=str(data['out_dir']),merge_base_sha=data.get('merge_base_sha') or '')
        return cls(**values).normalized()


@dataclass(slots=True,frozen=True)
class HostPendingTask:
    stage: str
    harness: str
    required_model: str | None
    effort: str | None
    prompt_sha256: str
    prompt_lines: int
    prompt_bytes: int
    prompt_abs_path: str
    answer_abs_path: str
    answer_meta_abs_path: str
    stale: bool = False

    def to_dict(self) -> dict[str,Any]:
        return asdict(self)


@dataclass(slots=True,frozen=True)
class HostStageResolution:
    status: str
    key: StageKey
    result: HarnessResult | None = None
    sandbox_receipt: dict[str,Any] | None = None
    pending_task: HostPendingTask | None = None


def _object(data,key,label):
    value = data.get(key)
    if value is not None and not isinstance(value,dict):
        raise HostProtocolError(f'{label} {key} must be a JSON object or null')
    return value


def _cached(data,label):
    prefix = label+' result '
    if not isinstance(data,dict):
        raise HostProtocolError(prefix+'must be a JSON object')
    _required(data,('harness','exit_code','stdout','duration_s'),prefix+'missing required field')
    code,duration = data['exit_code'],data['duration_s']
    if type(code) != int:
        raise HostProtocolError(prefix+f'has invalid exit_code: {code!r}')
    if type(duration) not in (int,float):
        raise HostProtocolError(prefix+f'has invalid duration_s: {duration!r}')
    if duration<0 or not math.isfinite(duration):
        raise HostProtocolError(prefix+'duration_s must be finite and >= 0')
    command = [] if data.get('command') is None else data['command']
    if not isinstance(command,list) or not all(isinstance(word,str) for word in command):
        raise HostProtocolError(prefix+'command must be a list of strings')
    for key in ('stdout','stderr'):
        if not isinstance(data.get(key,''),str):
            raise HostProtocolError(prefix+key+' must be a string')
    _check_strings(data,('model','resolved_model'),prefix)
    stats = StageTelemetry.from_dict(_object(data,'telemetry',prefix.rstrip()))
    if code or not data['stdout'].strip():
        raise HostProtocolError(label+' contains incomplete or empty cached result')
    return HarnessResult(str(data['harness']),data.get('model'),command,code,data['stdout'],data.get('stderr',''),
                         float(duration),data.get('resolved_model'),stats)


def _match(stage,name,expected,actual):
    if expected != actual:
        raise HostProtocolError(f'{name} mismatch for stage {stage!r}: expected {expected!r}, got {actual!r}')


def _answer(key,body,metadata,size):
    stage = key.stage
    label = f'answers/{stage}.json'
    if not metadata.exists():
        if body.exists():
            raise HostProtocolError(f'Missing host answer metadata file for stage {stage!r}: {metadata}')
        return 'missing',None
    data = _read(metadata)
    digest = data.get('prompt_sha256')
    stale = _nonempty(digest) and digest.strip() != key.prompt_sha256
    if not body.exists():
        if stale:
            return 'stale',None
        raise HostProtocolError(f'Missing host answer body file for stage {stage!r}: {body}')
    if data.get('stage') not in (None,stage):
        raise HostProtocolError(f"{label} stage mismatch: expected {stage!r}, got {data['stage']!r}")
    if not _nonempty(digest):
        raise HostProtocolError(label+" missing non-empty 'prompt_sha256'")
    if stale:
        return 'stale',None
    model = _validated(validate_model_name,data.get('model'),field_name=label+' model')
    if key.model is not None:
        _match(stage,'Host model',key.model,model)
    prefix = 'host-attested:'
    resolved = data.get('resolved_model')
    if resolved is not None:
        if not _nonempty(resolved):
            raise HostProtocolError(label+' resolved_model must be a non-empty string')
        resolved = resolved.strip()
        if key.model is not None and resolved != prefix+key.model:
            _match(stage,'Host resolved_model',key.model,resolved)
        model = model or resolved.removeprefix(prefix)
    effort = _validated(validate_effort_name,data.get('effort'),field_name=label+' effort')
    if key.effort is not None:
        _match(stage,'Host effort',key.effort,effort)
    duration,code,errors = data.get('duration_s',0.),data.get('exit_code',0),data.get('stderr','')
    if type(duration) not in (int,float):
        raise HostProtocolError(f'{label} duration_s must be numeric, got {duration!r}')
    duration = float(duration)
    if not math.isfinite(duration) or duration < 0:
        raise HostProtocolError(f'{label} duration_s must be finite and >= 0, got {duration!r}')
    if type(code) != int:
        raise HostProtocolError(f'{label} exit_code must be an integer, got {code!r}')
    if code:
        raise HostProtocolError(f'{label} reported non-zero exit_code={code}')
    if not isinstance(errors,str):
        raise HostProtocolError(label+' stderr must be a string')
    text = _read(body)
    if not text.strip():
        raise HostProtocolError(f'Host answer body for stage {stage!r} is empty or whitespace-only')
    stats = StageTelemetry.from_dict(_object(data,'telemetry',label)) or StageTelemetry()
    stats.prompt_chars = stats.prompt_chars or size
    stats.output_chars = stats.output_chars or len(text.strip())
    attested = model if model and model.startswith(prefix) else prefix+(model or 'default')
    return 'ready',HarnessResult('host',key.model,['host','--stage',stage],0,text,errors,round(duration,3),attested,stats)


class HostSession:
    def __init__(self, *, host_dir: str | Path, repo: str | Path, out_dir: str | Path,
                 binding: HostSessionBinding, initial_tree_snapshot: str | None=None) -> None:
        self.repo_path,self.out_path = _absolute(repo,'--repo'),_absolute(out_dir,'--out')
        self.host_dir = resolve_host_dir(repo=self.repo_path,out_dir=self.out_path,host_dir=host_dir)
        self._original = Path(host_dir).absolute()
        self.binding = binding.normalized()
        if (self.binding.repo,self.binding.out_dir) != (str(self.repo_path),str(self.out_path)):
            raise HostProtocolError('HostSessionBinding repo/out_dir must match HostSession repo/out_dir')
        self._mutex = threading.RLock()
        self._initial = initial_tree_snapshot
        self.expected_tree_snapshot = ''
        self._initialized = False

    @property
    def tasks_dir(self):
        return self.host_dir/'tasks'

    @property
    def answers_dir(self):
        return self.host_dir/'answers'

    @property
    def session_file(self):
        return self.host_dir/'session.json'

    @property
    def cache_dir(self):
        return self.host_dir/'cache'

    def _safe(self,relative):
        path = _validated(_resolve_contained_path,self.host_dir,relative)
        current = self.host_dir
        for part in Path(relative).parts:
            current /= part
            if current.is_symlink():
                raise HostProtocolError(f'Symlink rejected in host session directory: {relative!r}')
        return path

    def _paths(self,stage):
        if not self._initialized:
            self.initialize()
        stage = _validated(_validate_stage_name,stage)
        return tuple(self._safe(f'{folder}/{stage}.{extension}') for folder in _DIRS
                     for extension in (('json',) if folder=='cache' else ('md','json')))

    def _resume(self):
        data = _read(self._safe('session.json'))
        version = data.get('schema_version')
        if version != SCHEMA_VERSION:
            raise HostProtocolError(f'Unsupported session.json schema_version {version!r}; expected {SCHEMA_VERSION!r}')
        prior = HostSessionBinding.from_dict(data.get('binding'))
        differences = []
        for name in prior.__slots__:
            old,new = getattr(prior,name),getattr(self.binding,name)
            if old != new:
                differences.append(f'{name} ({old!r} != {new!r})')
        if differences:
            raise HostProtocolError('Host session binding mismatch in session.json: '+'; '.join(differences)
                                    +f' (delete {self.host_dir} to start a fresh host session)')
        if not _nonempty(data.get('tree_snapshot')):
            raise HostProtocolError('session.json missing valid tree_snapshot')
        return data['tree_snapshot'].strip()

    def initialize(self) -> None:
        with self._mutex:
            try:
                existing = self.session_file.is_symlink() or self.session_file.exists()
                if existing:
                    snapshot = self._resume()
                elif self.host_dir.exists() and not _owned(self.host_dir,self.repo_path,self.out_path):
                    raise HostProtocolError(f'Refusing to initialize non-empty --host-dir with unrelated files: {self.host_dir}')
            except OSError as error:
                raise HostProtocolError(f'Failed to inspect host session directory {self.host_dir}: {error}') from error
            for path in (self.host_dir,self.tasks_dir,self.answers_dir,self.cache_dir):
                if path.is_symlink():
                    raise HostProtocolError(f'Symlink rejected for {path.name}: {path.name!r}')
                try:
                    path.mkdir(exist_ok=True,parents=True)
                except OSError as error:
                    raise HostProtocolError(f'Failed to create host session directory {path}: {error}') from error
            if not existing:
                snapshot = tree_snapshot(self.repo_path) if self._initial is None else self._initial
                if not _nonempty(snapshot):
                    raise HostProtocolError('Initial tree_snapshot must be a non-empty string')
                _write(self._safe('session.json'),dict(binding=self.binding.to_dict(),tree_snapshot=snapshot))
            self.expected_tree_snapshot = snapshot
            self._initialized = True

    def check_tree_unchanged(self) -> tuple[bool,str,str]:
        with self._mutex:
            if not self._initialized:
                self.initialize()
            expected,actual = self.expected_tree_snapshot,tree_snapshot(self.repo_path)
            return expected == actual,expected,actual

    def get_cached_result(self, key: StageKey) -> tuple[HarnessResult,dict[str,Any] | None] | None:
        with self._mutex:
            path = self._paths(key.stage)[-1]
            if path.exists():
                data,label = _read(path),'cache/'+path.name
                if data.get('schema_version') != SCHEMA_VERSION:
                    raise HostProtocolError(f"Unsupported {label} schema_version {data.get('schema_version')!r}")
                if StageKey.from_dict(data.get('key')) == key:
                    return _cached(data.get('result'),label),_object(data,'sandbox_receipt',label)

    def save_cached_result(self, key: StageKey, result: HarnessResult, *, sandbox_receipt: Mapping[str,Any] | None=None) -> Path:
        if result.exit_code or not _nonempty(result.stdout):
            raise HostProtocolError(f'Refusing to cache non-completed or empty result for stage {key.stage!r}')
        if sandbox_receipt is not None and not isinstance(sandbox_receipt,Mapping):
            raise HostProtocolError('sandbox_receipt must be a mapping or None')
        with self._mutex:
            receipt = None if sandbox_receipt is None else dict(sandbox_receipt)
            return _write(self._paths(key.stage)[-1],dict(key=key.to_dict(),result=asdict(result),sandbox_receipt=receipt))

    def resolve_stage(self, *, stage: str, harness_name: str, model: str | None, effort: str | None,
                      system_prompt: str, user_prompt: str, json_schema: dict[str,Any] | str | None=None) -> HostStageResolution:
        plan = self.binding
        if stage not in plan.planned_stages:
            raise HostProtocolError(f'Stage {stage!r} is not in session planned_stages {plan.planned_stages!r}')
        _match(stage,'Harness',plan.stage_harnesses.get(stage),harness_name)
        _match(stage,'Model',plan.stage_models.get(stage),model)
        _match(stage,'Effort',plan.stage_efforts.get(stage),effort)
        text = format_host_task_markdown(system_prompt=system_prompt,user_prompt=user_prompt,json_schema=json_schema)
        key = StageKey(stage,harness_name,model,effort,compute_prompt_sha256(text))
        with self._mutex:
            if cached := self.get_cached_result(key):
                return HostStageResolution('cached',key,*cached)
            status,paths = 'missing',('','','')
            if harness_name == 'host':
                task,meta,body,details,_ = self._paths(stage)
                status,result = _answer(key,body,details,len(system_prompt)+len(user_prompt))
                if result is not None:
                    self.save_cached_result(key,result)
                    return HostStageResolution(status,key,result)
                paths = str(task),str(body),str(details)
            pending = HostPendingTask(stage,harness_name,model,effort,key.prompt_sha256,len(text.splitlines()),
                                      len(text.encode()),*paths,stale=status=='stale')
            if harness_name == 'host':
                info = pending.to_dict()
                del info['stale']
                _write(task,text)
                _write(meta,dict(info,round_number=plan.round_number,has_json_schema=_schema(json_schema) is not None))
            return HostStageResolution(status,key,pending_task=pending)

    def consume_host_answer(self, *, stage: str, model: str | None, effort: str | None, system_prompt: str,
                            user_prompt: str, json_schema: dict[str,Any] | str | None=None) -> HarnessResult:
        answer = self.resolve_stage(stage=stage,harness_name='host',model=model,effort=effort,
                                    system_prompt=system_prompt,user_prompt=user_prompt,json_schema=json_schema)
        if answer.result is not None:
            return answer.result
        if answer.status == 'stale':
            raise HostProtocolError(f'Host answer for stage {stage!r} is stale (prompt_sha256 mismatch)')
        raise HostProtocolError(f'Host answer missing for stage {stage!r}')

    def find_stage_by_prompt_sha256(self, prompt_sha256: str) -> str | None:
        with self._mutex:
            if not self._initialized:
                self.initialize()
            found = [name for name in self.binding.planned_stages if self.binding.stage_harnesses.get(name)=='host'
                     and (path := self._paths(name)[1]).exists() and _read(path).get('prompt_sha256') == prompt_sha256]
            if len(found)==1:
                return found[0]

    def cleanup(self) -> bool:
        with self._mutex:
            self._initialized = False
            raw = self._original
            try:
                if not (raw.is_symlink() or raw.exists()):
                    return False
                target = raw.resolve()
            except OSError as error:
                raise HostProtocolError(f'Failed to resolve host directory {raw}: {error}') from error
            if target != self.host_dir:
                raise HostProtocolError(f'Refusing to delete host directory: {raw} now resolves to {target} instead of {self.host_dir}')
            return cleanup_host_dir(raw,repo=self.repo_path,out_dir=self.out_path)


class HostHarness(ReviewHarness):
    name = 'host'
    confinement_mode = 'host-delegated'

    def __init__(self, *, session: HostSession | None=None, executor: CommandExecutor | None=None) -> None:
        self.session = session
        super().__init__(executor=executor)

    @property
    def session(self) -> HostSession | None:
        return self._session

    @session.setter
    def session(self, value: HostSession | None) -> None:
        self._session = value

    builtin_version = 'host-v1'

    def build_command(self, *, prompt: str, system_prompt: str, cwd: str | Path, model: str | None=None,
                      effort: str | None=None, output_file: str | None=None,
                      json_schema: dict[str,Any] | str | None=None) -> list[str]:
        return ['host','--cwd',str(cwd),*_flags(model=model,effort=effort)]

    def run(self, *, prompt: str, system_prompt: str, cwd: str | Path, timeout_s: int=300, model: str | None=None,
            effort: str | None=None, json_schema: dict[str,Any] | str | None=None,
            executor: CommandExecutor | None=None, stage: str | None=None) -> HarnessResult:
        start = time.monotonic()
        if self.session is None:
            raise HostProtocolError('HostHarness requires an active HostSession')
        model,effort = _validated(validate_model_name,model),_validated(validate_effort_name,effort)
        request = dict(system_prompt=system_prompt,user_prompt=prompt,json_schema=json_schema)
        if stage is None:
            stage = self.session.find_stage_by_prompt_sha256(compute_stage_prompt_sha256(**request))
            if stage is None:
                raise HostProtocolError("HostHarness.run requires 'stage' when no unique task matches prompt_sha256")
        result = self.session.consume_host_answer(stage=stage,model=model,effort=effort,**request)
        return result if result.duration_s>0 else replace(result,duration_s=round(time.monotonic()-start,3))
