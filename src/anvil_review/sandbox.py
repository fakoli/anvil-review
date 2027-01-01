from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
import signal
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid
from abc import ABC, abstractmethod
from contextlib import suppress
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable, Mapping, Sequence

from .harnesses import _ENV

DEFAULT_PROTECTED_SANDBOXES = ('default','main','prod','production','durable','shared')
DEFAULT_LOCAL_ENV_ALLOWLIST = frozenset(_ENV-{'PI_OFFLINE'} | {
    'LC_ALL','LC_CTYPE','XDG_RUNTIME_DIR','REQUESTS_CA_BUNDLE','NODE_EXTRA_CA_CERTS'})
MAX_SANDBOX_NAME_LENGTH = 19
RunnerCallable = Callable[...,Any]
_ERRORS = (OSError,subprocess.SubprocessError)
_INVALID = r'[\s\x00-\x1f\x7f]|^-'


class SandboxError(RuntimeError):
    def __init__(self, message: str, *, sandbox_setup_s: float | None=None, sandbox_teardown_s: float | None=None) -> None:
        self.sandbox_setup_s,self.sandbox_teardown_s = sandbox_setup_s,sandbox_teardown_s
        super().__init__(message)


def _option(name,value):
    if value is None:
        return
    if not isinstance(value,str) or not value.strip():
        raise SandboxError(f'SandboxConfig.{name} must be a non-empty string.')
    pattern = r'[\x00-\x1f\x7f]|^-' if name == 'policy_path' else _INVALID
    if re.search(pattern,value.strip()):
        raise SandboxError(f'Invalid SandboxConfig.{name} {value!r}.')
    return value.strip()


@dataclass(slots=True)
class SandboxConfig:
    backend: str = 'local'
    openshell_binary: str = 'openshell'
    gateway: str | None = None
    template: str | None = None
    from_image: str | None = None
    policy_path: str | None = None
    providers: tuple[str,...] = ()
    protected_sandboxes: tuple[str,...] = DEFAULT_PROTECTED_SANDBOXES
    cpu: str | None = None
    memory: str | None = None
    workspace_dir: str = '/sandbox/workspace'

    def __post_init__(self) -> None:
        if self.backend not in ('local','openshell'):
            raise SandboxError(f"Unsupported sandbox backend {self.backend!r}; expected 'local' or 'openshell'.")
        root = self.workspace_dir
        if not isinstance(root,str) or not root.startswith('/') or re.search(r'[\\\x00-\x1f\x7f]',root):
            raise SandboxError(f'Sandbox workspace_dir must be an absolute POSIX path without control chars, got {root!r}.')
        path = PurePosixPath('/'+root.lstrip('/'))
        if '..' in path.parts:
            raise SandboxError(f"Sandbox workspace_dir must not contain '..' segments, got {root!r}.")
        if not path.name:
            raise SandboxError("Sandbox workspace_dir cannot be '/'; specify a subdirectory such as '/sandbox/workspace'.")
        if path.name == '.git':
            raise SandboxError("Sandbox workspace_dir cannot end in '.git'.")
        self.workspace_dir = posixpath.normpath('/'+root.lstrip('/'))
        for key in ('gateway','template','from_image','policy_path','cpu','memory'):
            setattr(self,key,_option(key,getattr(self,key)))
        if self.template and self.from_image:
            raise SandboxError("SandboxConfig cannot combine 'template' and 'from_image'.")
        if self.template and (self.cpu or self.memory):
            raise SandboxError("SandboxConfig cannot combine 'template' with inline 'cpu' or 'memory' flags.")
        for attr,kind in [('providers','provider'),('protected_sandboxes','sandbox')]:
            values = getattr(self,attr)
            if isinstance(values,(str,bytes)):
                raise SandboxError(f'SandboxConfig.{attr} must be a sequence of {kind} names, not str/bytes.')
            names = []
            for item in values:
                if kind == 'provider':
                    item = _option(attr,item)
                if not isinstance(item,str) or not item.strip():
                    raise SandboxError(f'SandboxConfig.{attr} must contain non-empty strings.')
                names.append(item.strip())
            setattr(self,attr,tuple(names))


@dataclass(slots=True)
class SandboxReceipt:
    backend: str
    sandbox_name: str | None
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    cancelled: bool = False
    custody_verified: bool = False
    teardown_status: str = 'not_applicable'
    staged_archive_sha256: str | None = None
    sandbox_setup_s: float | None = None
    sandbox_teardown_s: float | None = None

    def to_dict(self) -> dict[str,Any]:
        return asdict(self)


def _elapsed(start):
    return round(time.monotonic()-start,3)


def _cancelled(token):
    check = getattr(token,'is_set',None)
    if callable(check):
        return bool(check())
    return bool(token() if callable(token) else getattr(token,'cancelled',False))


def _text(value):
    return value.decode(errors='replace') if isinstance(value,bytes) else '' if value is None else value


@dataclass(slots=True)
class _ProcessOutcome:
    exit_code: int
    stdout: str
    stderr: str
    cancelled: bool = False
    timed_out: bool = False
    terminated_cleanly: bool = True

    def detail(self):
        return self.stderr.strip() or self.stdout.strip() or f'exit {self.exit_code}'

    @classmethod
    def interrupted(cls,when='start'):
        return cls(130,'',f'Execution cancelled before {when}.',True)

    @classmethod
    def expired(cls,exc,seconds,stdout='',stderr=''):
        error = (_text(exc.stderr)+_text(stderr)).rstrip()
        return cls(124,_text(exc.stdout)+_text(stdout),f'{error}\n[timed out after {seconds}s]'.strip(),timed_out=True)


@dataclass(eq=False)
class _ManagedProcess:
    proc: subprocess.Popen
    lock: Any = field(default_factory=threading.Lock,init=False)
    reaped: bool = field(default=False,init=False)

    def __post_init__(self):
        self.pgid = self.proc.pid

    def mark_reaped(self):
        with self.lock:
            self.reaped = True

    def _signal_pg(self,sig):
        # A delayed cancellation must not reach a reused process group ID.
        with self.lock, suppress(OSError):
            if not self.reaped:
                os.killpg(self.pgid,sig)
                return True
        return False

    def group_alive(self):
        return self._signal_pg(0)

    def terminate_group(self,*,grace_period_s=1.0):
        if self._signal_pg(signal.SIGTERM):
            until = time.monotonic()+grace_period_s
            while self.group_alive():
                if time.monotonic() >= until:
                    self._signal_pg(signal.SIGKILL)
                    break
                time.sleep(.02)


def _launch(cmd,cwd,payload,env,timeout,stop,grace,owner,watch_token):
    if stop():
        return _ProcessOutcome.interrupted()
    try:
        process = subprocess.Popen(list(cmd),env=env,cwd=str(cwd) if cwd else None,start_new_session=True,
                stdin=subprocess.DEVNULL if payload is None else subprocess.PIPE,text=True,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    except (FileNotFoundError,PermissionError) as error:
        return _ProcessOutcome(126 if isinstance(error,PermissionError) else 127,'',str(error))
    except (OSError,ValueError) as error:
        raise SandboxError(f'Failed to launch command {cmd[0]!r}: {error}') from error

    group = _ManagedProcess(process)
    with owner._mutex:
        owner._active_procs.add(group)
    done = threading.Event()
    watcher = None
    reaped = False

    def terminate():
        group.terminate_group(grace_period_s=grace)

    def close_streams():
        for pipe in (process.stdin,process.stdout,process.stderr):
            if pipe is not None:
                with suppress(OSError):
                    pipe.close()

    def watch():
        while not done.wait(.03):
            if stop():
                terminate()
                return

    try:
        if stop():
            terminate()
        elif watch_token:
            watcher = threading.Thread(target=watch,daemon=True)
            watcher.start()
        try:
            out,err = process.communicate(input=payload,timeout=timeout if timeout>0 else None)
            reaped = True
            result = _ProcessOutcome(process.returncode if process.returncode is not None else 1,out,err)
        except subprocess.TimeoutExpired as error:
            terminate()
            try:
                out,err = process.communicate(timeout=1+max(0,grace))
                reaped = True
            except subprocess.TimeoutExpired as drain:
                out,err = drain.stdout,drain.stderr
                close_streams()
                reaped = process.poll() is not None
            result = _ProcessOutcome.expired(error,timeout,out,err)
        if group.group_alive():
            terminate()
        if stop():
            result.cancelled,result.exit_code = True,process.returncode or 130
        result.terminated_cleanly = reaped and not group.group_alive()
        return result
    finally:
        done.set()
        if watcher is not None:
            watcher.join(timeout=1.)
        if not reaped or group.group_alive():
            terminate()
        if not reaped:
            close_streams()
            with suppress(subprocess.TimeoutExpired):
                process.wait(timeout=1)
                reaped = True
        if reaped or process.poll() is not None:
            group.mark_reaped()
        with owner._mutex:
            owner._active_procs.discard(group)


class SandboxExecutor(ABC):
    @abstractmethod
    def execute(self, cmd: Sequence[str], *, cwd: str | Path, stdin_text: str | None=None,
                env: Mapping[str,str] | None=None, timeout_s: int=300, head_sha: str | None=None,
                cancel_token: Any=None) -> SandboxReceipt:
        raise NotImplementedError

    @abstractmethod
    def cancel(self) -> None:
        raise NotImplementedError

    def _configure(self,backend,config,grace):
        self.config = config or SandboxConfig(backend=backend)
        if self.config.backend != backend:
            raise SandboxError(f'{type(self).__name__} requires backend={backend!r}, got {self.config.backend!r}.')
        self._tracker = _ProcessGroupTracker(grace_period_s=grace)
        self._mutex = threading.Lock()


class _ProcessGroupTracker:
    def __init__(self,*,grace_period_s=1.0):
        self._grace = grace_period_s
        self._mutex = threading.Lock()
        self._active_procs = set()
        self._active_cancels = set()

    def cancel_all(self):
        with self._mutex:
            pending = tuple(self._active_cancels)
            groups = tuple(self._active_procs)
        for event in pending:
            event.set()
        for group in groups:
            group.terminate_group(grace_period_s=self._grace)

    def run(self,cmd,*,cwd,env,stdin_text,timeout_s,cancel_token=None,external_cancel_event=None):
        event = external_cancel_event or threading.Event()

        def stop():
            if not event.is_set() and _cancelled(cancel_token):
                event.set()
            return event.is_set()

        with self._mutex:
            self._active_cancels.add(event)
        try:
            return _launch(cmd,cwd,stdin_text,env,timeout_s,stop,self._grace,self,cancel_token is not None)
        finally:
            with self._mutex:
                self._active_cancels.discard(event)


def _git(directory,*arguments,timeout=15):
    options = {} if timeout is None else dict(timeout=timeout)
    return subprocess.run(['git','-C',str(directory),*arguments],text=True,capture_output=True,**options)


class LocalExecutor(SandboxExecutor):
    def __init__(self, config: SandboxConfig | None=None, *, allowed_env_keys: Iterable[str] | None=None,
                 grace_period_s: float=1.0) -> None:
        self._configure('local',config,grace_period_s)
        self._allowed = DEFAULT_LOCAL_ENV_ALLOWLIST if allowed_env_keys is None else set(allowed_env_keys)
        self._tree = None
        self._staging = threading.Lock()

    @property
    def staged_worktree_path(self) -> Path | None:
        with self._mutex:
            return self._tree[2] if self._tree else None

    def prepare(self, *, cwd: str | Path | None=None, head_sha: str | None=None,
                cancel_token: Any=None) -> SandboxReceipt | None:
        ref = str(head_sha).strip() if head_sha is not None else ''
        if cwd is None or ref in ('','WORKTREE') or _cancelled(cancel_token):
            return
        if re.search(_INVALID,ref):
            raise SandboxError(f'Invalid head_sha for local worktree staging: {head_sha!r}.')
        source = Path(cwd).resolve()
        if not source.is_dir():
            return

        def already_staged(commit):
            with self._mutex:
                tree = self._tree
            if tree and tree[:2] != (source,commit):
                raise SandboxError('LocalExecutor already holds an active staged worktree; clean up before preparing another.')
            return bool(tree)

        if already_staged(ref):
            return
        try:
            if _git(source,'rev-parse','--git-dir').returncode:
                return
        except _ERRORS:
            return

        def failed(message,code=1,duration=0.,cancel=False):
            return SandboxReceipt('local',None,code,'',message,duration,cancel,True,
                                  'cancelled' if cancel else 'failed',sandbox_setup_s=duration)

        commits = []
        for args,label,detail in [
                (['HEAD'],'checked-out HEAD','checked-out HEAD in git repo'),
                (['--end-of-options',ref+'^{commit}'],f'target commit {ref!r}',f'target ref {ref!r}')]:
            try:
                proc = _git(source,'rev-parse','--verify',*args)
            except _ERRORS as error:
                return failed(f'Failed to resolve {detail}: {error}')
            if proc.returncode:
                return failed((proc.stderr or proc.stdout or '').strip() or
                              f'Failed to resolve {label} for local worktree staging.',proc.returncode)
            commits.append((proc.stdout or '').strip())
        target = commits[1] or ref
        if commits[0] == target:
            return
        if _cancelled(cancel_token):
            return failed('Review run cancelled during local worktree setup.',130,cancel=True)
        with self._staging:
            if already_staged(target):
                return
            start = time.monotonic()
            work = Path(tempfile.mkdtemp(prefix='anvil-review-local-'))/'workspace'
            try:
                proc = _git(source,'worktree','add','--detach','--quiet',str(work),target,timeout=60)
                if not proc.returncode and work.is_dir():
                    with self._mutex:
                        self._tree = source,target,work,_elapsed(start)
                    return
                message,code = (proc.stderr or proc.stdout or '').strip(),proc.returncode or 1
            except _ERRORS as error:
                message,code = str(error),1
            elapsed = _elapsed(start)
            shutil.rmtree(work.parent,ignore_errors=True)
            return failed(message or 'Failed to stage detached local git worktree.',code,elapsed)

    def cleanup(self) -> SandboxReceipt | None:
        with self._staging, self._mutex:
            if not self._tree:
                return
            source,_,work,setup = self._tree
            self._tree = None
        start = time.monotonic()
        try:
            proc = _git(source,'worktree','remove','--force',str(work),timeout=30)
            message = proc.stderr.strip() if proc.returncode else ''
        except _ERRORS as error:
            message = str(error)
        shutil.rmtree(work.parent,ignore_errors=True)
        with suppress(*_ERRORS):
            _git(source,'worktree','prune')
        gone = not (work.exists() or work.parent.exists())
        seconds = _elapsed(start)
        return SandboxReceipt('local',None,int(not gone),'',message,seconds,False,gone,
                              'completed' if gone else 'failed',None,setup,seconds)

    def build_env(self, extra_env: Mapping[str,str] | None=None) -> dict[str,str]:
        return {key:os.environ[key] for key in self._allowed if key in os.environ} | {
            str(key):str(value) for key,value in (extra_env or {}).items()}

    def execute(self, cmd: Sequence[str], *, cwd: str | Path, stdin_text: str | None=None,
                env: Mapping[str,str] | None=None, timeout_s: int=300, head_sha: str | None=None,
                cancel_token: Any=None) -> SandboxReceipt:
        if not cmd:
            raise SandboxError('Command cannot be empty.')
        start = time.monotonic()
        directory = Path(cwd).resolve()
        with self._mutex:
            if self._tree and directory == self._tree[0]:
                directory = self._tree[2]
        outcome = self._tracker.run(cmd,cwd=directory,env=self.build_env(env),timeout_s=timeout_s,
                                    stdin_text=stdin_text,cancel_token=cancel_token)
        state = 'cancelled' if outcome.cancelled else 'timed_out' if outcome.timed_out else 'completed'
        return SandboxReceipt('local',None,outcome.exit_code,outcome.stdout,outcome.stderr,_elapsed(start),
                              outcome.cancelled,outcome.terminated_cleanly,state)

    def cancel(self) -> None:
        self._tracker.cancel_all()


def _environment(env):
    flags = []
    for name,value in (env or {}).items():
        name,value = str(name),str(value)
        if not name or re.search(r'^-|[=\r\n\0]',name):
            raise SandboxError(f'Invalid sandbox environment variable key {name!r}.')
        if re.search(r'[\r\n\0]',value):
            raise SandboxError(f'Sandbox environment variable {name!r} cannot contain newlines or NUL bytes.')
        if re.search(r'^AUTHORIZATION$|API_KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL',name.upper()):
            raise SandboxError(f'Refusing secret-like environment variable {name!r}; configure credentials via SandboxConfig.providers.')
        flags += ['--env',name+'='+value]
    return flags


def _json(text):
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed,dict) else {}
    except ValueError:
        return None


def _state(text):
    obj = _json(text)
    if obj is None:
        match = re.search(r'^(?:status|state|phase)\s*[:=]\s*([a-z_]+)\b',text.strip(),re.M|re.I)
        return match[1].lower() if match else None
    nested = obj.get('sandbox')
    for part in (obj,nested,obj.get('status'),nested.get('status') if isinstance(nested,dict) else None):
        if isinstance(part,dict):
            for key in ('status','state','phase'):
                state = part.get(key)
                if isinstance(state,str) and state.strip():
                    return state.strip().lower()


def _ref(head):
    if head == 'WORKTREE':
        raise SandboxError("OpenShellExecutor cannot stage uncommitted 'WORKTREE'; provide a committed SHA or 'HEAD'.")
    value = 'HEAD' if head is None else head.strip()
    if not value or value.startswith('-'):
        raise SandboxError(f'Invalid git ref {head!r} for workspace staging.')
    return value


@dataclass
class _Round:
    lock: Any = field(default_factory=threading.RLock)
    aborted: threading.Event = field(default_factory=threading.Event)
    name: str | None = None
    digest: str | None = None
    ref: str | None = None
    directory: Path | None = None
    setup: float | None = None
    charged: bool = False
    failure: str | None = None
    final: SandboxReceipt | None = None
    checked: bool = False

    def receipt(self,status,seconds,exit=None,verified=False,teardown=None):
        outcome = exit or _ProcessOutcome(0,'','')
        return SandboxReceipt('openshell',self.name,outcome.exit_code,outcome.stdout,outcome.stderr,seconds,
                              outcome.cancelled,verified,status,self.digest,self.setup,teardown)

    def cancelled(self,when):
        self.aborted.set()
        return self.receipt('pending_teardown' if self.name else 'cancelled_before_create',0.,
                            _ProcessOutcome.interrupted(when),not self.name)


class OpenShellExecutor(SandboxExecutor):
    def __init__(self, config: SandboxConfig | None=None, *, sandbox_name: str | None=None,
                 runner: RunnerCallable | None=None, which: Callable[[str],str | None] | None=None,
                 control_timeout_s: int=60, grace_period_s: float=1.0, teardown_max_polls: int=11,
                 teardown_poll_interval_s: float=.25) -> None:
        self._configure('openshell',config,grace_period_s)
        if teardown_max_polls < 1:
            raise SandboxError('teardown_max_polls must be >= 1.')
        if teardown_poll_interval_s < 0:
            raise SandboxError('teardown_poll_interval_s must be >= 0.0.')
        self._name = sandbox_name
        if sandbox_name is not None:
            self._check_name(sandbox_name)
        self._runner,self._which = runner,which or shutil.which
        self._polls,self._pause,self._control_timeout_s = teardown_max_polls,teardown_poll_interval_s,control_timeout_s
        self._session = self._last_session = None
        self._teardown_tracker = _ProcessGroupTracker(grace_period_s=grace_period_s)
        self._cancel = threading.Event()

    def _check_name(self,name):
        pattern = r'^[a-z0-9][a-z0-9._-]{1,18}\Z'
        if not re.fullmatch(pattern,name):
            raise SandboxError(f'Invalid disposable sandbox name {name!r}; must match {pattern}.')
        protected = {item.lower().strip() for item in self.config.protected_sandboxes}
        if name in protected:
            raise SandboxError(f'Refusing to target protected sandbox name {name!r}.')
        protected.update(DEFAULT_PROTECTED_SANDBOXES,('live','primary'))
        matches = protected.intersection(re.split(r'[-_.]+',name))
        if matches:
            raise SandboxError(f'Refusing sandbox name {name!r} matching protected token(s): {sorted(matches)}.')

    def _allocate_sandbox_name(self):
        candidate = self._name or 'anvil-rev-'+uuid.uuid4().hex[:8]
        self._check_name(candidate)
        return candidate

    def _command(self,operation,*options):
        gateway = self.config.gateway
        return [self.config.openshell_binary,'sandbox',operation,*options]+(['--gateway',gateway] if gateway else [])

    def build_create_command(self, sandbox_name: str) -> list[str]:
        config = self.config
        args = ['--name',sandbox_name,'--detach','--no-tty','--no-auto-providers']
        for flag,value in [('template',config.template),('from',config.from_image),('policy',config.policy_path),
                           *(('provider',name) for name in config.providers),('cpu',config.cpu),('memory',config.memory)]:
            if value:
                args += ['--'+flag,value]
        return self._command('create',*args)

    def build_upload_command(self, sandbox_name: str, staged_dir: Path) -> list[str]:
        return self._command('upload','--no-git-ignore')+[sandbox_name,str(staged_dir),str(PurePosixPath(self.config.workspace_dir).parent)]

    def build_exec_command(self, sandbox_name: str, cmd: Sequence[str], *, timeout_s: int,
                           env: Mapping[str,str] | None=None) -> list[str]:
        return self._command('exec','-n',sandbox_name,'--no-tty','--no-login-shell','--workdir',self.config.workspace_dir,
                             '--timeout',str(max(int(timeout_s),0)),*_environment(env))+['--',*cmd]

    def build_stop_command(self, sandbox_name: str) -> list[str]:
        return self._command('stop')+[sandbox_name]

    def build_delete_command(self, sandbox_name: str) -> list[str]:
        return self._command('delete')+[sandbox_name]

    def build_get_command(self, sandbox_name: str) -> list[str]:
        return self._command('get','-o','json')+[sandbox_name]

    def _control(self,command):
        return self._invoke(command,cwd=None,stdin_text=None,timeout_s=self._control_timeout_s,
                            tracker=self._teardown_tracker)

    def _invoke(self,cmd,*,cwd,stdin_text,timeout_s,cancel_token=None,cancel_event=None,tracker=None):
        if self._runner is None:
            return (tracker or self._tracker).run(cmd,cwd=cwd,stdin_text=stdin_text,env=None,
                timeout_s=timeout_s,cancel_token=cancel_token,external_cancel_event=cancel_event)

        def stop():
            return _cancelled(cancel_event) or _cancelled(cancel_token)

        if stop():
            return _ProcessOutcome.interrupted()
        try:
            value = self._runner(list(cmd),cwd=cwd,stdin_text=stdin_text,timeout_s=timeout_s)
        except subprocess.TimeoutExpired as error:
            return _ProcessOutcome.expired(error,timeout_s)
        if isinstance(value,tuple) and len(value)==3:
            status,output,errors = value
            value = _ProcessOutcome(int(status),_text(output),_text(errors))
        elif not isinstance(value,_ProcessOutcome) and hasattr(value,'returncode'):
            value = _ProcessOutcome(int(value.returncode),_text(getattr(value,'stdout',None)),
                                    _text(getattr(value,'stderr',None)))
        if not isinstance(value,_ProcessOutcome):
            raise SandboxError(f'Unsupported runner return value {type(value).__name__}; expected (exit_code, stdout, stderr) or CompletedProcess.')
        if stop():
            value.cancelled,value.exit_code = True,value.exit_code or 130
        return value

    def _preflight(self):
        binary = self.config.openshell_binary
        resolved = self._which(binary)
        if not resolved:
            raise SandboxError(f'OpenShell binary {binary!r} not found on PATH; failing closed without local fallback.')
        policy = self.config.policy_path
        if policy and not Path(policy).is_file():
            raise SandboxError(f'Configured OpenShell policy file does not exist: {policy!r}.')
        command = [binary,'status','-o','json']
        if self.config.gateway:
            command += ['--gateway',self.config.gateway]
        result = self._control(command)
        if result.exit_code:
            raise SandboxError('OpenShell gateway check failed; failing closed without local fallback: '+result.detail())
        data = _json(result.stdout) or {}
        if 'status' in data:
            state = str(data['status']).strip().lower()
            if state != 'connected':
                raise SandboxError(f'OpenShell gateway is not connected (status={state!r}); failing closed without local fallback.')
        return resolved

    def _dispose(self,name):
        for command in (self.build_stop_command,self.build_delete_command):
            self._control(command(name))
        for index in range(self._polls):
            if index and self._pause:
                time.sleep(self._pause)
            result = self._control(self.build_get_command(name))
            if result.exit_code:
                message = (result.stderr+'\n'+result.stdout).lower()
                if not (result.cancelled or result.timed_out) and any(
                        hint in message for hint in ('not found','not_found','no sandbox','does not exist')):
                    return 'deleted'
                break
            state = _state(result.stdout)
            if state in ('deleted','not_found'):
                return 'deleted'
            if state in ('stopped','terminated','exited','completed'):
                return 'stopped'
            if state not in ('terminating','deleting','stopping'):
                break
        return 'teardown_failed'

    def _close(self,session):
        with session.lock:
            if session.final is None:
                cancelled = session.aborted.is_set()
                if session.name:
                    start = time.monotonic()
                    status = self._dispose(session.name)
                    seconds = _elapsed(start)
                else:
                    seconds = 0.
                    status = 'cancelled_before_create' if cancelled else 'not_applicable'
                session.final = session.receipt(status,round((session.setup or 0)+seconds,3),
                                 _ProcessOutcome(130 if cancelled else 0,'','',cancelled),status!='teardown_failed',seconds)
            return replace(session.final)

    def _run_git(self,repo_cwd,args):
        try:
            return _git(repo_cwd,*args,timeout=None)
        except FileNotFoundError as error:
            raise SandboxError(f'git binary not found for workspace staging: {error}') from error

    def _stage_workspace(self,repo_cwd,head_sha,staging_root):
        ref = _ref(head_sha)
        basename = PurePosixPath(self.config.workspace_dir).name

        def run(message,*args,output=None):
            proc = self._run_git(repo_cwd,list(args))
            if proc.returncode or output and not output.is_file():
                raise SandboxError(f"Failed to {message} for {ref!r}: "+_ProcessOutcome(proc.returncode,proc.stdout,proc.stderr).detail())
            if output is None:
                return proc.stdout.strip()

        tree = run('resolve clean git archive tree','rev-parse','--verify','--end-of-options',ref+'^{tree}')
        archive,workspace = staging_root/'workspace.tar',staging_root/'staged'/basename
        workspace.mkdir(parents=True,exist_ok=True)
        run('stage clean git archive','archive','--format=tar','--output',str(archive),tree,output=archive)
        checksum = hashlib.sha256()
        with archive.open('rb') as stream:
            while chunk := stream.read(65536):
                checksum.update(chunk)
        if tree != '4b825dc642cb6eb9a060e54bf8d69288fbee4904':
            try:
                with tarfile.open(archive,'r:') as bundle:
                    bundle.extractall(path=workspace,filter='data')
            except (OSError,tarfile.TarError) as error:
                raise SandboxError(f'Failed to extract staged git archive: {error}') from error
        if (workspace/'.git').exists():
            raise SandboxError("Staged workspace unexpectedly contains '.git'; refusing upload.")
        return workspace,checksum.hexdigest()

    def _setup(self,session,directory,head,stop,allocated=None):
        ref = _ref(head)
        with session.lock:
            if session.final:
                raise SandboxError('OpenShell round session has already been closed.')
            if allocated is None and stop():
                return session.cancelled('sandbox creation')
            if session.failure is not None:
                raise SandboxError(session.failure or 'Shared OpenShell sandbox setup previously failed.',sandbox_setup_s=session.setup)
            if session.name:
                reason = 'Cannot reuse shared OpenShell sandbox across differing '
                if ref != session.ref:
                    raise SandboxError(reason+f'refs ({session.ref!r} vs {ref!r}).')
                if directory != session.directory:
                    raise SandboxError(reason+f'repos ({session.directory} vs {directory}).')
                return
            if not session.checked:
                self._preflight()
                session.checked = True
            name = allocated or self._allocate_sandbox_name()
            start = time.monotonic()
            try:
                with tempfile.TemporaryDirectory(prefix='anvil-review-stage-') as temp:
                    workspace,session.digest = self._stage_workspace(directory,head,Path(temp))
                    if stop():
                        session.setup = _elapsed(start)
                        result = session.cancelled('sandbox creation')
                        result.duration_s = session.setup
                        return result
                    session.name,session.directory,session.ref = name,directory,ref
                    for build,description in (
                            (lambda: self.build_create_command(name),'create disposable OpenShell sandbox'),
                            (lambda: self.build_upload_command(name,workspace),'upload staged workspace to sandbox')):
                        result = self._invoke(build(),cwd=None,stdin_text=None,timeout_s=self._control_timeout_s,
                                              cancel_event=session.aborted,cancel_token=stop)
                        if result.exit_code or result.timed_out or result.cancelled:
                            session.setup = _elapsed(start)
                        if result.timed_out or result.cancelled:
                            if result.cancelled:
                                session.aborted.set()
                            session.failure = result.stderr or 'OpenShell sandbox setup failed.'
                            return session.receipt('pending_teardown',session.setup,result)
                        if result.exit_code:
                            raise SandboxError(f'Failed to {description} {name!r}: {result.detail()}',sandbox_setup_s=session.setup)
                    session.setup = _elapsed(start)
            except SandboxError as error:
                session.failure = str(error)
                session.setup = error.sandbox_setup_s
                if session.name and allocated is None:
                    teardown = self._close(session)
                    if error.sandbox_teardown_s is None:
                        error.sandbox_teardown_s = teardown.sandbox_teardown_s
                raise

    def prepare(self, *, cwd: str | Path | None=None, head_sha: str | None=None, cancel_token: Any=None) -> SandboxReceipt | None:
        with self._mutex:
            if self._session and not self._session.final:
                raise SandboxError('OpenShell round session is already active; call cleanup() before prepare().')
            session = self._session = _Round()
            self._last_session = None
        if _cancelled(cancel_token):
            return session.cancelled('start')
        try:
            with session.lock:
                self._preflight()
                session.checked = True
                if cwd is not None:
                    failed = self._setup(session,Path(cwd).resolve(),head_sha,
                                         lambda:session.aborted.is_set() or _cancelled(cancel_token))
                    return failed or session.receipt('shared_active',session.setup)
        except BaseException:
            with self._mutex:
                if not session.name and self._session is session:
                    self._session = None
            raise

    def cleanup(self) -> SandboxReceipt | None:
        with self._mutex:
            session = self._session or self._last_session
        if session:
            receipt = self._close(session)
            with self._mutex:
                if self._session is session:
                    self._session,self._last_session = None,session
            return receipt

    def teardown(self) -> SandboxReceipt | None:
        return self.cleanup()

    def execute(self, cmd: Sequence[str], *, cwd: str | Path, stdin_text: str | None=None,
                env: Mapping[str,str] | None=None, timeout_s: int=300, head_sha: str | None=None,
                cancel_token: Any=None) -> SandboxReceipt:
        if not cmd:
            raise SandboxError('Command cannot be empty.')
        directory = Path(cwd).resolve()
        _environment(env)
        with self._mutex:
            single = self._session is None
            session,event = self._session or _Round(),self._cancel
        start = time.monotonic()

        def stop():
            return event.is_set() or session.aborted.is_set() or _cancelled(cancel_token)

        allocated = None
        if single:
            allocated = self._allocate_sandbox_name()
            if stop():
                return session.cancelled('start')
            self._preflight()
            session.checked = True
        before = time.monotonic()
        try:
            receipt = self._setup(session,directory,head_sha,stop,allocated)
            if receipt is None:
                with session.lock:
                    setup = 0. if session.charged else session.setup
                    session.charged = True
                    if not single and stop():
                        return replace(session.cancelled('stage exec'),duration_s=_elapsed(start),sandbox_setup_s=setup)
                    if session.final:
                        raise SandboxError('OpenShell round session has already been closed.')
                command = self.build_exec_command(session.name,cmd,timeout_s=timeout_s,env=env)
                outcome = self._invoke(command,cwd=directory,stdin_text=stdin_text,cancel_token=stop,
                                       cancel_event=session.aborted,timeout_s=timeout_s+10 if timeout_s>0 else 0)
                if outcome.cancelled:
                    session.aborted.set()
                receipt = session.receipt('shared_active',_elapsed(start),outcome)
                receipt.sandbox_setup_s = setup
        except SandboxError as error:
            if single:
                if error.sandbox_setup_s is None:
                    error.sandbox_setup_s = session.setup if session.setup is not None else _elapsed(before)
                if session.name and error.sandbox_teardown_s is None:
                    error.sandbox_teardown_s = self._close(session).sandbox_teardown_s
            raise
        finally:
            if single and session.name:
                final = self._close(session)
        if single:
            receipt.duration_s = _elapsed(start)
            if session.name:
                receipt.custody_verified = final.custody_verified
                receipt.teardown_status = final.teardown_status
                receipt.sandbox_teardown_s = final.sandbox_teardown_s
        return receipt

    def cancel(self) -> None:
        with self._mutex:
            self._cancel.set()
            self._cancel = threading.Event()
            if self._session:
                self._session.aborted.set()
        self._tracker.cancel_all()


def create_executor(config: SandboxConfig | None=None) -> SandboxExecutor:
    config = config or SandboxConfig()
    kind = config.backend
    factory = {'local':LocalExecutor,'openshell':OpenShellExecutor}.get(kind)
    if factory is None:
        raise SandboxError(f'Unsupported sandbox backend {kind!r}.')
    return factory(config)
