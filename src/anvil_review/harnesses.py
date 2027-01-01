from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping, Sequence
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from . import _usage as usage
from .models import HarnessResult, StageTelemetry
from .pricing import estimate_stage_cost

CommandExecutor = Callable[[list[str], str | None, Path, int, dict[str,str]], tuple[int,str,str] | HarnessResult]
HOST_HARNESS_RUN_ONLY_ERROR = "host harness is supported only by 'anvil-review run' and is rejected for this command"
_PI_RESERVE_HOOK = Path(__file__).resolve().parent / 'pi_answer_reserve.mjs'
_BUDGET = re.compile(r'^anvil-review: thinking_budget=([0-9]{1,16}) max_tokens=([0-9]{1,16})$', re.MULTILINE)
_ENV = set(('PATH HOME USER LOGNAME SHELL LANG TERM TMPDIR TMP TEMP XDG_CONFIG_HOME XDG_DATA_HOME '
            'XDG_CACHE_HOME XDG_STATE_HOME SSL_CERT_FILE SSL_CERT_DIR CLAUDE_CONFIG_DIR CODEX_HOME '
            'PI_CODING_AGENT_DIR PI_OFFLINE').split())


class HarnessError(RuntimeError):
    pass


def validate_model_name(value: str | None, *, field_name: str='model') -> str | None:
    if value is None:
        return
    if not isinstance(value,str):
        raise ValueError(f'{field_name} must be a string, got {type(value).__name__}')
    token = value.strip()
    if token.startswith('-'):
        raise ValueError(f"{field_name} must not start with '-': {token!r}")
    if not token:
        raise ValueError(field_name + ' must not be empty or whitespace')
    if re.search(r'[\x00-\x1f\s\x7f]',token):
        raise ValueError(f'{field_name} must not contain whitespace or control characters: {token!r}')
    return token


def validate_effort_name(value: str | None, *, field_name: str='effort') -> str | None:
    return validate_model_name(value,field_name=field_name)


def validate_stage_value_map(mapping: Mapping[str,str] | None, *, field_name: str,
                             validator: Callable[[str | None],str | None]) -> dict[str,str]:
    output = {}
    if mapping is None:
        return output
    if not isinstance(mapping,Mapping):
        raise ValueError(field_name+' must be a mapping')
    for label, raw in mapping.items():
        if not isinstance(label,str):
            raise ValueError(field_name+' keys must be strings')
        name = label.strip()
        if not name or re.search(r'[\x00-\x1f\x7f]',name):
            raise ValueError(f'Invalid key in {field_name}: {label!r}')
        where = f'{field_name}[{name!r}]'
        try:
            value = validator(raw)
        except ValueError as error:
            raise ValueError(f'{where}: {error}') from error
        if value is None:
            raise ValueError(where+' must not be None')
        output[name] = value
    return output


def reject_host_harness(*harness_names: str | None, stage_harnesses: Mapping[str,Any] | None=None,
                        harness_models: Mapping[str,Any] | None=None, exc_type: type[Exception]=ValueError) -> None:
    names = list(harness_names)
    if isinstance(stage_harnesses,Mapping):
        names.extend(stage_harnesses.values())
    if isinstance(harness_models,Mapping):
        names.extend(harness_models)
    if any(usage.clean(name).lower() == 'host' for name in names):
        raise exc_type(HOST_HARNESS_RUN_ONLY_ERROR)


def build_sanitized_env(extra_env: Mapping[str,str] | None=None, *, base_env: Mapping[str,str] | None=None) -> dict[str,str]:
    base = base_env if base_env is not None else os.environ
    return {key:value for key,value in base.items() if key in _ENV or key.startswith('LC_')} | {
        str(key):str(value) for key,value in (extra_env or {}).items()}


def _normalize_json_schema(json_schema):
    if isinstance(json_schema,str):
        return json_schema.strip() or None
    if isinstance(json_schema,dict):
        return json.dumps(json_schema,separators=(',',':'),sort_keys=True)
    if json_schema is not None:
        raise HarnessError('Unsupported json_schema type: '+type(json_schema).__name__)


def _normalize_claude_json_schema(json_schema):
    text = _normalize_json_schema(json_schema)
    data = usage.object_text(text or '')
    if data is None:
        return text
    data.pop('$schema',None)
    return _normalize_json_schema(data)


def _payload(prompt,system='',guard='',schema=None):
    if guard:
        system = system+'\n\n'+guard if system.strip() else guard
    if system:
        prompt += '\n\n---\n\n## System Role\n\n'+system
    if (text := _normalize_json_schema(schema)):
        prompt += ('\n\nReturn ONLY a single ```json fenced code block whose JSON object conforms '
                   'to this JSON Schema:\n```json\n'+text+'\n```')
    return prompt


def _flags(**pairs):
    return [part for flag,value in pairs.items() if value for part in ('--'+flag.replace('_','-'),value)]


def _invoke(command, payload, directory, timeout, environment):
    def decode(value):
        return value.decode(errors='replace') if isinstance(value,bytes) else value or ''
    try:
        completed = subprocess.run(command,cwd=str(directory),input=payload,text=True,timeout=timeout,
                                   capture_output=True,env=environment)
    except FileNotFoundError as error:
        return 127, '', str(error)
    except subprocess.TimeoutExpired as error:
        diagnostic = decode(error.stderr)+f'\n[timed out after {timeout}s]'
        return 124, decode(error.stdout), diagnostic.strip()
    return completed.returncode,completed.stdout,completed.stderr


def _cost(result, *, direct=False):
    stats = result.telemetry
    if not direct or stats.cost_usd is None:
        stats.cost_usd,stats.cost_source = estimate_stage_cost(
            stats,harness=result.harness,model=result.resolved_model or result.model)


def _structured(data):
    value = data['structured_output']
    return value if isinstance(value,str) else json.dumps(value)


class ReviewHarness(ABC):
    name = binary = confinement_mode = ''
    schema_option = telemetry_format = builtin_version = None

    def __init__(self, *, executor: CommandExecutor | None=None) -> None:
        self._executor = executor

    def available_path(self) -> str | None:
        return 'builtin' if not self.binary else shutil.which(self.binary)

    def _probe_cli_text(self,args,*,path=None,timeout_s=5):
        binary = path or self.binary
        if binary:
            try:
                proc = subprocess.run([binary]+args,capture_output=True,text=True,
                                      timeout=timeout_s,env=build_sanitized_env())
                if not proc.returncode:
                    return (proc.stdout or proc.stderr or '').strip() or None
            except (subprocess.SubprocessError,OSError):
                return None

    def _help(self,path):
        args = ['exec','--help'] if isinstance(self,CodexHarness) else ['--help']
        return self._probe_cli_text(args,path=path) or '' if self.schema_option and path else ''

    def _probe_version(self,path):
        if path is not None:
            version = self._probe_cli_text(['--version'],path=path)
            if version:
                return version.splitlines()[0].strip()

    def _probe_capabilities(self,path):
        if self.builtin_version:
            return self.builtin_version,False,self.confinement_mode
        help_text = self._help(path)
        mode = 'restricted' if getattr(self,'_supports_restricted',False) else self.confinement_mode
        schema = bool(self.schema_option and self.schema_option in help_text)
        return self._probe_version(path),schema,mode

    def probe(self) -> dict[str,Any]:
        path = self.available_path()
        version,schema,mode = self._probe_capabilities(path)
        return dict(available=path is not None,binary=self.binary or '(builtin)',path=path,
                    version=version,supports_json_schema=schema,confinement_mode=mode)

    @abstractmethod
    def build_command(self, *, prompt: str, system_prompt: str, cwd: str | Path, model: str | None=None,
                      effort: str | None=None, output_file: str | None=None,
                      json_schema: dict[str,Any] | str | None=None) -> list[str]:
        raise NotImplementedError

    def _stdin_payload(self,prompt,system_prompt,*,json_schema=None):
        return _payload(prompt,system_prompt)

    def _uses_json_output(self,cmd: Sequence[str]):
        return next((b in ('json','stream-json') for a,b in zip(cmd,cmd[1:]) if a == '--output-format'),False)

    def _extract_telemetry(self,raw_stdout,stderr='',*,prompt_chars=0,output_chars=0,json_output=True):
        return usage.telemetry(self.telemetry_format,raw_stdout,prompt_chars,output_chars,json_output)

    def _extract_stdout(self,stdout):
        return stdout.strip()

    def _extract_resolved_model(self,stdout,stderr=''):
        return None

    def _parse_output(self,result,prompt_chars):
        return self._finish(result,prompt_chars,None)

    def _finish(self,result,size,output):
        raw = result.stdout
        result.stdout = output or self._extract_stdout(raw)
        result.resolved_model = self._extract_resolved_model(raw,result.stderr) or result.model
        return self._extract_telemetry(raw,result.stderr,prompt_chars=size,output_chars=len(result.stdout),
                                       json_output=self._uses_json_output(result.command))

    def run(self, *, prompt: str, system_prompt: str, cwd: str | Path, timeout_s: int=300, model: str | None=None,
            effort: str | None=None, json_schema: dict[str,Any] | str | None=None,
            executor: CommandExecutor | None=None) -> HarnessResult:
        return self._dispatch(prompt,system_prompt,cwd,timeout_s,model,effort,json_schema,executor)

    def _run_timeout(self,cmd,stdin_text,cwd,timeout_s,env=None):
        return _invoke(cmd,stdin_text,cwd,timeout_s,build_sanitized_env() if env is None else env)

    def _dispatch(self,prompt,system,root,seconds,model,effort,schema,executor,container=None,skip=False):
        start = time.monotonic()
        model,effort = validate_model_name(model),validate_effort_name(effort)
        directory = Path(root).resolve()
        execute = self._executor if executor is None else executor
        mock, codex = isinstance(self,MockHarness), isinstance(self,CodexHarness)
        with ExitStack() as resources:
            options = {}
            if codex:
                options = self._files(resources,schema,execute is None,skip)
            command = self.build_command(prompt=prompt,system_prompt=system,model=model,effort=effort,
                         cwd=directory if container is None else container,json_schema=schema,**options)
            payload = self._stdin_payload(prompt,system,json_schema=schema)
            size = len(payload or '')
            if mock and execute is None:
                answer = (self._responder(system,payload) if self._responder is not None
                          else self._default_response(system,json_schema=schema))
                response = 0,answer,''
            else:
                env = build_sanitized_env() if mock or codex else build_sanitized_env({'ANVIL_REVIEW_HEADLESS':'1'})
                if execute is not None:
                    response = execute(command,payload,directory,seconds,env)
                else:
                    response = self._run_timeout(command,payload,directory,seconds,env=env)
            if isinstance(response,HarnessResult):
                response.telemetry = response.telemetry or StageTelemetry(size,len(response.stdout or ''))
                _cost(response,direct=True)
                return response
            status,raw,errors = response
            if mock:
                model = model or 'mock-v1'
            result = HarnessResult(self.name,model,command,status,raw,errors.strip(),0.,model)
            if mock:
                if execute is not None:
                    result.stdout = raw.strip()
                result.telemetry = StageTelemetry(size,len(result.stdout))
            elif codex:
                filename = options.get('output_file')
                output = Path(filename).read_text('utf8',errors='replace').strip() if filename and Path(filename).exists() else ''
                result.telemetry = self._finish(result,size,output)
            else:
                result.telemetry = self._parse_output(result,size)
                _cost(result)
            result.duration_s = round(time.monotonic()-start,3)
            return result


class ClaudeHarness(ReviewHarness):
    telemetry_format = name = binary = 'claude'
    confinement_mode = 'setting-sources'
    schema_option = '--json-schema'

    def __init__(self, *, executor: CommandExecutor | None=None, supports_restricted: bool | None=None,
                 supports_safe_mode: bool | None=None) -> None:
        super().__init__(executor=executor)
        self._supports_safe_mode, self._supports_restricted = supports_safe_mode,supports_restricted
        self._lock = threading.RLock()

    def _help(self,path):
        with self._lock:
            text = super()._help(path)
            if text:
                if self._supports_safe_mode is None:
                    self._supports_safe_mode = '--safe-mode' in text
                if self._supports_restricted is None:
                    self._supports_restricted = '--restricted' in text
            return text

    def build_command(self, *, prompt: str, system_prompt: str, cwd: str | Path, model: str | None=None,
                      effort: str | None=None, output_file: str | None=None,
                      json_schema: dict[str,Any] | str | None=None) -> list[str]:
        with self._lock:
            if None in (self._supports_restricted,self._supports_safe_mode):
                self._help(self.available_path())
        schema = _normalize_claude_json_schema(json_schema)
        switches = ['--safe-mode'] if self._supports_safe_mode else []
        switches += ['--restricted'] if self._supports_restricted else ['--setting-sources','user']
        return [self.binary,'-p','--output-format','json' if schema else 'text','--no-session-persistence',
                '--permission-mode','plan','--tools','Read,Glob,Grep','--disable-slash-commands','--strict-mcp-config',
                '--mcp-config','{"mcpServers":{}}',*switches,*_flags(json_schema=schema,model=model,effort=effort)]

    def _extract_stdout(self,stdout):
        data = usage.object_text(stdout) or {}
        if data.get('type') == 'result' or 'structured_output' in data:
            if data.get('structured_output') is not None:
                return _structured(data)
            value = data.get('result')
            if value is not None:
                return value.strip() if isinstance(value,str) else json.dumps(value)
        return stdout.strip()

    def _extract_resolved_model(self,stdout,stderr=''):
        data = usage.object_text(stdout) or {}
        return usage.primary(data) or usage.clean(data.get('model')) or None


class CodexHarness(ReviewHarness):
    telemetry_format = name = binary = 'codex'
    confinement_mode = 'sandbox-read-only'
    schema_option = '--output-schema'

    def build_command(self, *, prompt: str, system_prompt: str, cwd: str | Path, model: str | None=None,
                      effort: str | None=None, output_file: str | None=None,
                      json_schema: dict[str,Any] | str | None=None, schema_file: str | None=None,
                      skip_git_repo_check: bool=False) -> list[str]:
        args = [self.binary,'exec','--sandbox','read-only','--ephemeral','--color','never','--json','--ignore-rules']
        for option in ('project_doc_max_bytes=0','features.hooks=false','features.plugins=false',
                       'features.memories=false','mcp_servers={}'):
            args += ['-c',option]
        if skip_git_repo_check:
            args.append('--skip-git-repo-check')
        args += ['-C',str(cwd)]
        if schema_file is None and not usage.clean(json_schema).startswith('{'):
            schema_file = usage.clean(json_schema)
        for key,value in (('-o',output_file),('--output-schema',schema_file),('-m',model)):
            if value:
                args += [key,value]
        if effort:
            args += ['-c','model_reasoning_effort='+json.dumps(effort)]
        return args+['-']

    def _files(self,resources,schema,local,skip):
        def temporary(prefix,suffix,content):
            with tempfile.NamedTemporaryFile('w',encoding='utf8',prefix='anvil-review-codex-'+prefix,
                                             suffix=suffix,delete=False) as handle:
                resources.callback(Path(handle.name).unlink,missing_ok=True)
                handle.write(content)
                return handle.name
        text = _normalize_json_schema(schema)
        if text and not text.startswith('{') and Path(text).is_file():
            path = str(Path(text))
        else:
            path = temporary('schema-','.json',text) if text else None
        return dict(schema_file=path,output_file=temporary('','.md','') if local else None,skip_git_repo_check=skip)

    def run(self, *, prompt: str, system_prompt: str, cwd: str | Path, timeout_s: int=300, model: str | None=None,
            effort: str | None=None, json_schema: dict[str,Any] | str | None=None,
            executor: CommandExecutor | None=None, container_cwd: str | None=None,
            skip_git_repo_check: bool=False) -> HarnessResult:
        return self._dispatch(prompt,system_prompt,cwd,timeout_s,model,effort,json_schema,executor,container_cwd,skip_git_repo_check)

    def _uses_json_output(self,cmd):
        return '--json' in cmd

    def _extract_resolved_model(self,stdout,stderr=''):
        for text in (stderr,stdout):
            for line in (text or '').splitlines():
                if match := re.fullmatch(r'model:\s+((?a:[-\w.:/]+))',line.strip()):
                    return match[1]

    def _extract_stdout(self,stdout):
        fallback = stdout.strip()
        for data in reversed(usage.events(stdout)):
            kind = data.get('type')
            if kind in usage.CODEX_EVENTS:
                fallback = ''
            item = usage.record(data.get('item'))
            if kind == 'item.completed' and item.get('type') == 'agent_message' and isinstance(item.get('text'),str):
                return item['text'].strip()
        return fallback


class AgyHarness(ReviewHarness):
    telemetry_format = name = binary = 'agy'
    confinement_mode = 'plan-sandbox'
    schema_option = '--json-schema'

    def build_command(self, *, prompt: str, system_prompt: str, cwd: str | Path, model: str | None=None,
                      effort: str | None=None, output_file: str | None=None,
                      json_schema: dict[str,Any] | str | None=None) -> list[str]:
        return [self.binary,'--mode','plan','--sandbox','--input-format','stream-json','--output-format','stream-json',
                '--disable-slash-commands','--settings','{"enableTerminalSandbox":true,"permissions":{"deny":["command(*)"]}}',
                *_flags(json_schema=_normalize_json_schema(json_schema), model=model, effort=effort)]

    def _stdin_payload(self,prompt,system_prompt,*,json_schema=None):
        text = _payload(prompt,system_prompt,'Headless read-only review mode: use ONLY read-only file inspection tools '
            '(read/view/grep/find/list). Do NOT invoke run_command, shell commands, or '
            'write/browser/network tools — headless mode auto-denies command permissions.')
        return json.dumps(dict(event='user',message=dict(content=text)))+'\n'

    def _extract_stdout(self,stdout):
        for row in reversed(usage.events(stdout,True)):
            if row.get('event') == 'result' and isinstance(row.get('result'),dict):
                row = row['result']
            elif row.get('event') != 'result' and row.get('type') != 'result':
                continue
            return _structured(row) if row.get('structured_output') is not None else usage.clean(row.get('response'))
        return stdout.strip()

    def _extract_resolved_model(self,stdout,stderr=''):
        for row in reversed(usage.events(stdout,True)):
            for data in (usage.record(row.get('result')),row):
                name = usage.primary(data)
                if (row.get('event') or row.get('type')) in (None,'session','result','init'):
                    name = name or usage.clean(data.get('resolved_model')) or usage.clean(data.get('model'))
                if name:
                    return name


class PiHarness(ReviewHarness):
    telemetry_format = name = binary = 'pi'
    confinement_mode = 'tools-allowlist'

    def __init__(self, *, executor: CommandExecutor | None=None, no_tools: bool=False, answer_reserve: int=0) -> None:
        super().__init__(executor=executor)
        if type(answer_reserve) != int or answer_reserve < 0:
            raise ValueError('Pi answer reserve must be a non-negative integer')
        self.answer_reserve, self.no_tools = answer_reserve, bool(no_tools)

    def build_command(self, *, prompt: str, system_prompt: str, cwd: str | Path, model: str | None=None,
                      effort: str | None=None, output_file: str | None=None,
                      json_schema: dict[str,Any] | str | None=None) -> list[str]:
        tools = ['--no-tools'] if self.no_tools else ['--tools','read,grep,ls']
        options = _flags(model=model,thinking=effort)
        if model == 'anvil/llm.primary' and effort != 'off' and self.answer_reserve:
            if _PI_RESERVE_HOOK.is_symlink() or not _PI_RESERVE_HOOK.is_file():
                raise HarnessError('Pi answer reserve hook is missing or invalid.')
            options += _flags(extension=str(_PI_RESERVE_HOOK),anvil_answer_reserve=str(self.answer_reserve))
        return [self.binary,'-p','--no-session','--mode','json',*tools,'--no-extensions','--no-skills',
                '--no-context-files','--no-prompt-templates','--no-approve',*options]

    def _stdin_payload(self,prompt,system_prompt,*,json_schema=None):
        guard = ('Single-shot no-tools mode: interactive tools are disabled in this run. '
                 'Do NOT invoke tools or emit XML/DSML tool-call markup; produce your final '
                 'answer directly from the supplied diff, context pack, and stage inputs.')
        return _payload(prompt,system_prompt,guard if self.no_tools else '',json_schema)

    def _extract_stdout(self,stdout):
        result = HarnessResult(self.name,None,[],0,stdout,'',0.)
        self._parse_output(result,0)
        return result.stdout

    def _answer(self,result,stats):
        message = usage.stream_stats(stats,usage.events(result.stdout),True)
        if message is None:
            if stats.tool_call_count is None and result.stdout.strip():
                return result.stdout.strip(),None
            return '', 'Pi stream ended without a completed assistant message.'
        model, provider = (usage.clean(message.get(key)) for key in ('model','provider'))
        if model:
            result.resolved_model = provider+'/'+model if provider and '/' not in model else model
        content = message.get('content')
        text = usage.clean(content)
        if isinstance(content,list):
            text = '\n'.join(value for part in content if usage.record(part).get('type') == 'text'
                             and (value := usage.clean(part.get('text'))))
        reason = stats.stop_reason
        if reason == 'length':
            when = 'during the final answer' if text else 'before a final answer'
            detail = 'stopReason=length'
            for key,value in [('output',stats.last_output_tokens),('reasoning',stats.last_reasoning_tokens)]:
                if value is not None:
                    detail += f', {key}={value}'
            return '',f'Pi output token budget exhausted {when} ({detail}).'
        if reason == 'error':
            return '','Pi reported an assistant error (stopReason=error).'
        if reason not in ('stop',None):
            return '',f'Pi ended without a final answer (stopReason={reason}).'
        return text,None if text else 'Pi returned empty output without a token limit signal.'

    def _parse_output(self,result,prompt_chars):
        stats = StageTelemetry(prompt_chars)
        text,error = self._answer(result,stats)
        if '--anvil-answer-reserve' in result.command:
            receipts = [tuple(map(int,pair)) for pair in _BUDGET.findall(result.stderr)]
            result.stderr = _BUDGET.sub('',result.stderr).strip()
            if receipts:
                cap,maximum = receipts[-1]
                stats.thinking_budget,stats.answer_reserve = cap,maximum-cap
                if any(limit < 1 or limit+self.answer_reserve > bound for limit,bound in receipts):
                    error = 'Pi request did not reserve enough answer tokens.'
                elif (stats.last_reasoning_tokens or 0) > cap:
                    error = ((error+' ') if error else '') + f'Pi exceeded its reasoning budget ({stats.last_reasoning_tokens} > {cap}).'
            if len(receipts) < (stats.turn_count or 1):
                error = error or 'Pi did not confirm a reasoning budget for every turn.'
        if error:
            text = ''
            if result.exit_code == 0 or (result.exit_code == 1 and (stats.stop_reason == 'length' or not result.stderr)):
                result.stderr,result.exit_code = error,1
        result.stdout,stats.output_chars = text,len(text)
        return stats


class MockHarness(ReviewHarness):
    name = 'mock'
    builtin_version = 'mock-v1'
    confinement_mode = 'in-memory'

    def __init__(self, responder: Callable[[str,str],str] | None=None, *, executor: CommandExecutor | None=None) -> None:
        self._responder = responder
        super().__init__(executor=executor)

    def build_command(self, *, prompt: str, system_prompt: str, cwd: str | Path, model: str | None=None,
                      effort: str | None=None, output_file: str | None=None,
                      json_schema: dict[str,Any] | str | None=None) -> list[str]:
        return ['mock','--cwd',str(cwd)]

    def _stdin_payload(self,prompt,system_prompt,*,json_schema=None):
        return _payload(prompt,schema=json_schema)

    run = ReviewHarness.run

    @staticmethod
    def _default_response(system_prompt,*,json_schema=None):
        if _normalize_json_schema(json_schema):
            return '```json\n{"status": "ok"}\n```'
        if 'verification judge' not in system_prompt.lower():
            return '### Findings\nNo verified issues found in this stage.\n'
        sections = ['Blockers','Should Fix','Subtract / Simplify','Nits','Dropped on verification']
        return ('### Recommendation: Approve\nAll checked citations and invariants match the diff.\n\n'
                + ''.join(f'## {title}\nNone.\n\n' for title in sections)
                + 'ANVIL_REVIEW_SUMMARY: recommendation=Approve blockers=0 should_fix=0 subtract=0 nits=0 dropped=0\n')


_REGISTRY = {cls.name:cls for cls in (ClaudeHarness,CodexHarness,AgyHarness,PiHarness,MockHarness)}


def get_harness(name: str, *, no_tools: bool=False) -> ReviewHarness:
    adapter = _REGISTRY.get(name)
    if adapter is None:
        raise HarnessError(f"Unknown harness {name!r}; expected one of: {', '.join(sorted(_REGISTRY))}")
    return adapter(no_tools=no_tools) if adapter is PiHarness else adapter()


def probe_harnesses() -> dict[str,dict[str,Any]]:
    return {name: adapter().probe() for name, adapter in _REGISTRY.items()}
