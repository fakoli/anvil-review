from __future__ import annotations

import json
import os
import queue
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path
from typing import Any

from .models import SCHEMA_VERSION
from .harnesses import probe_harnesses, build_sanitized_env, get_harness
from .policy import load_repo_policy
from .pricing import is_local_model, resolve_model_pricing_match, is_generic_pricing_match
from .redact import redact_text, redact_data
from .user_config import (UserReviewDefaults, resolve_user_config_path, load_user_review_defaults,
                          resolve_merged_defaults_for_tier)


def _family(role):
    runner = (role['harness'] or '').lower()
    model = (role['model'] or '').lower()
    if 'mock' in (runner,model):
        return 'mock'
    if re.search('deepseek|dsv4',model):
        return 'deepseek'
    for vendor in ('qwen','glm'):
        if vendor in model:
            return vendor
    short = model.split('/',1)[-1]
    if re.search('gemini|helium|hydrogen|neon|carbon',short):
        return 'google'
    if re.search('gpt-|o3|o4|codex|astra|terra|sol|luna|reserve',short):
        return 'openai'
    if re.search('claude|opus|sonnet|haiku',short):
        return 'anthropic'
    if is_local_model(role['model'],harness=role['harness']):
        return 'local'
    return {'agy':'google','codex':'openai','claude':'anthropic'}.get(runner,'unknown')


def _launcher(binary,args):
    offline = bool({'--offline','--prefer-offline'}.intersection(args))
    latest = any('@latest' in arg.lower() for arg in args)
    if binary in ('npx','bunx','uvx'):
        if latest:
            return f"{binary} uses '@latest', triggering cold registry lookups and cache-lock contention on headless spawns; pre-install a local package entrypoint."
        if not offline:
            return f"{binary} runs without '--offline' or a pre-installed binary, risking network/cache stalls on parallel spawns."
    if binary=='npm' and {'exec','x'}.intersection(args) and (latest or not offline):
        return "npm exec runs without a pre-installed binary or '--offline', risking registry lookups and cache-lock contention."
    if binary=='pnpm' and 'dlx' in args:
        return 'pnpm dlx fetches packages dynamically on cold spawns; pre-install a local entrypoint.'


def _configs(home,issues):
    root = home/'.gemini/config'
    paths = []
    main = root/'mcp_config.json'
    if main.exists():
        paths.append(main)
    plugins = root/'plugins'
    if plugins.is_dir():
        try:
            folders = sorted(p for p in plugins.iterdir() if p.is_dir())
        except OSError as error:
            issues.append('.gemini/config/plugins: '+redact_text(str(error)))
            folders = []
        for folder in folders:
            for filename in ('mcp_config.json','mcp.json'):
                if (folder/filename).is_file():
                    paths.append(folder/filename)
                    break
    for path in paths:
        source = path.relative_to(home).as_posix()
        plugin = path.parent if path!=main else None
        try:
            data = json.loads(path.read_text(encoding='utf8'))
            if not isinstance(data,dict):
                raise ValueError('root must be a JSON object')
            servers = data.get('mcpServers')
            if servers is None:
                continue
            if not isinstance(servers,dict):
                raise ValueError('mcpServers must be an object')
        except (ValueError,OSError) as error:
            issues.append(source+': '+redact_text(str(error)))
            continue
        for name,settings in sorted(servers.items()):
            if not isinstance(settings,dict):
                continue
            if plugin and plugin.name!=name:
                name = f'plugin:{plugin.name}:{name}'
            spec = dict(name=name,source=source,disabled=bool(settings.get('disabled')))
            command = settings.get('command')
            url = settings.get('serverUrl') or settings.get('url')
            if not isinstance(command,str) or not command.strip():
                if isinstance(url,str) and url.strip():
                    yield dict(spec,transport='http',command='',args=[],cwd=None)
                continue

            def expand(text):
                return text.replace('${PLUGIN_ROOT}',str(plugin)) if plugin else text

            args = settings.get('args')
            cwd = settings.get('cwd')
            directory = plugin
            if isinstance(cwd,str) and cwd.strip():
                directory = Path(expand(cwd.strip()))
                if plugin and not directory.is_absolute():
                    directory = (plugin/directory).resolve()
            yield dict(spec,transport='stdio',command=expand(command.strip()),cwd=directory,
                       args=[expand(str(arg)) for arg in args] if isinstance(args,list) else [])


def _stop(process):
    if process.poll() is None:
        if os.name=='nt':
            with suppress(OSError,subprocess.SubprocessError):
                subprocess.run(['taskkill','/F','/T','/PID',str(process.pid)],timeout=2,capture_output=True)
            if process.poll() is None:
                with suppress(OSError):
                    process.kill()
        else:
            with suppress(OSError):
                os.killpg(process.pid,signal.SIGTERM)
            try:
                process.wait(timeout=.4)
            except subprocess.TimeoutExpired:
                with suppress(OSError):
                    os.killpg(process.pid,signal.SIGKILL)
        with suppress(subprocess.TimeoutExpired):
            process.wait(timeout=1)
    for pipe in (process.stdin,process.stdout,process.stderr):
        if pipe:
            with suppress(OSError):
                pipe.close()


_EMPTY = dict(probe_status='skipped',init_ms=None,tools_list_ms=None,tool_count=None,error=None)


def _probe_stdio_mcp_server(spec,*,timeout_s,env):
    timeout = timeout_s
    binary = str(spec.get('command') or '')
    if not os.path.isabs(binary):
        binary = shutil.which(binary,path=env.get('PATH')) or binary
    folder = spec.get('cwd')
    cwd = str(folder) if isinstance(folder,Path) and folder.is_dir() else tempfile.gettempdir()
    options = {} if os.name=='nt' else dict(start_new_session=True)
    started = time.monotonic()
    result = _EMPTY.copy()
    try:
        child = subprocess.Popen([binary,*map(str,spec.get('args') or ())],env=dict(env),cwd=cwd,text=True,encoding='utf-8',errors='replace',
                                 stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,**options)
    except OSError as error:
        return dict(result,probe_status='spawn_error',error=redact_text(str(error))[:200])
    inbox = queue.Queue()

    def read():
        try:
            with suppress(ValueError,OSError):
                for _ in range(256):
                    line = child.stdout.readline(4194304)
                    if not line:
                        break
                    inbox.put(line)
        finally:
            inbox.put(None)

    def send(method, **data):
        packet = dict(jsonrpc='2.0',method=method,params={})
        packet.update(data)
        child.stdin.write(json.dumps(packet,separators=(',',':'))+'\n')

    try:
        threading.Thread(target=read,daemon=True).start()
        send('initialize',id=1,params=dict(protocolVersion='2024-11-05',capabilities={},
                                           clientInfo=dict(name='anvil-review-doctor',version='1.0')))
        child.stdin.flush()
        while True:
            remaining = started+timeout-time.monotonic()
            if remaining<=0:
                raise queue.Empty
            line = inbox.get(timeout=remaining)
            if line is None:
                result.update(probe_status='exited',error=f'closed stdout before completing handshake (rc={child.poll()})')
                break
            if not line.lstrip().startswith('{'):
                continue
            try:
                packet = json.loads(line)
            except json.JSONDecodeError:
                continue
            seq = packet.get('id')
            if seq!=2 and (seq!=1 or result['init_ms'] is not None):
                continue
            if packet.get('error') is not None:
                result.update(probe_status='rpc_error',error=redact_text(str(packet['error']))[:200])
                break
            elapsed = round(1000*(time.monotonic()-started),1)
            if seq==2:
                payload = packet.get('result')
                tools = payload.get('tools') if isinstance(payload,dict) else None
                result.update(probe_status='ok',tools_list_ms=elapsed,tool_count=len(tools) if isinstance(tools,list) else 0)
                break
            result['init_ms'] = elapsed
            send('notifications/initialized')
            send('tools/list',id=2)
            child.stdin.flush()
    except queue.Empty:
        result.update(probe_status='timeout',error=f'timed out after {timeout:.2f}s')
    except OSError as error:
        result.update(probe_status='exited',error=redact_text(str(error))[:200])
    finally:
        _stop(child)
    return result


def _labels(rows):
    names = [str(row.get('name','')) for row in rows]
    counts = Counter(names)
    return [name if counts[name]==1 else f"{name} ({row.get('source')})" for row,name in zip(rows,names)]


def _mcp(check,home,disabled,probe,callback,timeout):
    warnings,rows,active = [],[],[]
    specs = [] if 'agy' in disabled else list(_configs(home,warnings))
    for spec in specs:
        base = Path(spec['command'].replace('\\','/')).name.lower()
        binary = re.sub(r'\.(exe|cmd|bat)$','',base)
        row = {k:spec[k] for k in ('name','source','transport','disabled')}
        warning = None
        if not spec['disabled'] and spec['transport']=='stdio':
            active.append((spec,row))
            warning = _launcher(binary,[s.strip() for s in spec['args']])
            if warning:
                warnings.append(f"{spec['name']} ({spec['source']}): {warning}")
        row.update(command_basename=binary,launcher_warning=warning,**_EMPTY)
        rows.append(row)
    check('mcp_launcher_hygiene','MCP configs avoid cold remote-registry fetchers',
          f'Audited {len(rows)} MCP server config(s)',warnings)
    if not probe:
        return rows
    success = 'No enabled stdio MCP servers require probing'
    stalled,problems = [],[]
    if active:
        env = build_sanitized_env({'ANVIL_REVIEW_HEADLESS':'1'})
        def inspect_server(entry):
            spec = entry[0]
            if callback is not None:
                return callback(spec,timeout,env)
            return _probe_stdio_mcp_server(spec,timeout_s=timeout,env=env)
        with ThreadPoolExecutor(max_workers=min(4,len(active))) as pool:
            for (_,row),response in zip(active,pool.map(inspect_server,active),strict=True):
                row.update({key:response.get(key,default) for key,default in _EMPTY.items()})
        for row,name in zip(rows,_labels(rows)):
            state = row['probe_status']
            error = row['error']
            if row['transport']!='stdio' or row['disabled']:
                continue
            if state=='timeout':
                stalled.append(f"{name} ({error or f'>{timeout}s'})")
            elif state!='ok':
                problems.append(f"{name} ({state}: {error or 'unavailable in sanitized env'})")
            elif (row['tool_count'] or 0)>0 and re.search('chrome|devtools|playwright|puppeteer|browser',row['name'].lower()):
                problems.append(f"{name} exposes {row['tool_count']} browser tool(s) in headless mode")
        if not stalled and not problems:
            maximum = max(float(row['tools_list_ms'] or 0.) for _,row in active)
            success = f'All {len(active)} enabled stdio MCP server(s) responded (max {maximum:.1f} ms)'
    check('mcp_headless_handshake','Stdio MCP servers complete headless handshake within budget',success,problems,
          ['Stalled MCP server(s) blocking headless turns: '+', '.join(stalled)] if stalled else [])
    return rows


def _canaries(check,roles,available,disabled,no_tools,timeout):
    runs,errors,seen = [],[],set()
    for role,spec in roles.items():
        name = (spec['harness'] or '').lower()
        model,effort = spec['model'],spec['effort']
        target = name,model,effort
        if not name or name in disabled or not available.get(name,{}).get('available'):
            continue
        if (not model and name!='mock') or target in seen:
            continue
        seen.add(target)
        runner = get_harness(name,no_tools=no_tools)
        with tempfile.TemporaryDirectory() as work:
            answer = runner.run(prompt='Reply with the single word OK.',system_prompt='Headless latency canary.',
                                model=model,effort=effort,cwd=work,timeout_s=timeout)
        code,duration = answer.exit_code,answer.duration_s
        ok = code==0 and bool(answer.stdout.strip()) and duration<=timeout
        runs.append(dict(role=role,harness=name,model=model,effort=effort,ok=ok,exit_code=code,duration_s=duration))
        if not ok:
            errors.append(f'{role} ({name}/{model}) exit={code} duration={duration}s')
    maximum = max((float(r['duration_s']) for r in runs),default=0)
    check('live_canary','Live 1-turn harness latency canary',
          f'Verified {len(runs)} unique role target(s) (max {maximum:.2f}s <= {timeout}s)',
          [] if runs else ['No pinned active role targets configured for canary'],errors)
    return runs


def run_harness_doctor(*, home_dir: str | Path | None=None, repo_dir: str | Path | None=None,
                       base_ref: str='HEAD', no_user_config: bool=False, no_repo_config: bool=False,
                       mcp_timeout_s: float=3.0, probe_mcp: bool=True, canary: bool=False, canary_timeout_s: int=45,
                       strict: bool=False, harness_snapshot: Mapping[str,Mapping[str,Any]] | None=None,
                       mcp_prober: Callable[[Mapping[str,Any],float,Mapping[str,str]],dict[str,Any]] | None=None) -> dict[str,Any]:
    if isinstance(mcp_timeout_s,bool) or not isinstance(mcp_timeout_s,(float,int)):
        raise ValueError(f'mcp_timeout_s must be a positive number, got {mcp_timeout_s!r}')
    timeout = float(mcp_timeout_s)
    if not 0<timeout<=60:
        raise ValueError(f'mcp_timeout_s must be in (0, 60], got {mcp_timeout_s!r}')
    if isinstance(canary_timeout_s,bool) or not isinstance(canary_timeout_s,int) or not 1<=canary_timeout_s<=600:
        raise ValueError(f'canary_timeout_s must be an integer in [1, 600], got {canary_timeout_s!r}')
    home = (Path.home() if home_dir is None else Path(home_dir).expanduser()).resolve()
    checks = []

    def check(key,title,success,warnings=(),errors=()):
        status = 'fail' if errors else 'warn' if warnings else 'pass'
        detail = '; '.join(errors or warnings) if errors or warnings else success
        checks.append(dict(id=key,name=title,status=status,passed=not errors,detail=redact_text(detail)))

    operator,repo = UserReviewDefaults(),None
    errors,warnings = [],[]
    if not no_user_config:
        path = resolve_user_config_path() if home_dir is None else home/'.config/anvil-review/config.toml'
        if path and path.exists():
            try:
                operator = load_user_review_defaults(path)
            except (ValueError,OSError) as error:
                errors.append(f'user config: {error}')
    if not no_repo_config and repo_dir is not None:
        prefix = f'repo policy ({base_ref}): '
        try:
            policy = load_repo_policy(Path(repo_dir).resolve(),base_ref)
            repo = policy.defaults
            warnings.extend(prefix+warning for warning in policy.warnings if warning.startswith('policy_config_'))
        except (ValueError,OSError,subprocess.SubprocessError) as error:
            reason = str(error)
            if isinstance(error,subprocess.CalledProcessError) and error.stderr:
                extra = error.stderr
                if isinstance(extra,bytes):
                    extra = extra.decode(errors='replace')
                if extra.strip():
                    reason += f' ({extra.strip()})'
            errors.append(prefix+reason)
    check('config_load','Operator and repository config parse','Configuration loaded cleanly',warnings,errors)
    snapshot = probe_harnesses() if harness_snapshot is None else harness_snapshot
    disabled = set(map(str.lower,operator.disabled_harnesses))
    available = {str(name):dict(info) for name,info in snapshot.items()}
    live = []
    for name,info in available.items():
        if name.lower() in disabled:
            info['disabled'] = True
        elif name!='mock' and info.get('available') and not info.get('disabled'):
            live.append(name)

    defaults = resolve_merged_defaults_for_tier(operator,repo,None)
    roles,invalid,pricing = {},[],[]
    configured = 0
    for role in ('primary','fallback','adjudicator','adjudicator_fallback'):
        prefix = '' if role=='primary' else role+'_'
        spec = roles[role] = {}
        for field in ('harness','model','effort'):
            value = defaults.get(prefix+field)
            spec[field] = (value.strip() or None) if isinstance(value,str) else None
        runner,model = spec['harness'],spec['model']
        name = (runner or '').lower()
        if name:
            configured += 1
            problem = ('disabled' if name in disabled else 'unknown' if name not in available else
                       'unavailable' if not available[name].get('available') else None)
            if problem:
                invalid.append(f'{role} selects {problem} harness {runner!r}')
        if model and name!='mock':
            needle,rate = resolve_model_pricing_match(model,harness=runner)
            if rate is None:
                pricing.append(f'{role} model {model!r} has no reference pricing rule for max_cost_usd')
            elif is_generic_pricing_match(model,harness=runner):
                pricing.append(f'{role} model {model!r} matched generic family fallback {needle!r} instead of an explicit tier pricing rule')
    check('configured_harnesses','Configured harnesses are enabled and installed',
          f'Verified {configured} configured role(s)' if configured else 'Available harnesses: '+', '.join(sorted(live)),
          [] if live or configured else ['No non-mock CLI harness is currently available'],invalid)
    routing = []
    reviewer,judge = roles['primary'],roles['adjudicator']
    if reviewer['harness'] and judge['harness']:
        family = _family(reviewer)
        if family not in ('unknown','mock') and family==_family(judge):
            routing.append(f"primary reviewer ({reviewer['harness']}/{reviewer['model']}) and adjudicator "
                           f"({judge['harness']}/{judge['model']}) share vendor family {family!r}")
    if (repo and operator.harness and repo.harness and is_local_model(operator.model,harness=operator.harness)
        and not is_local_model(repo.model,harness=repo.harness) and is_local_model(repo.fallback_model,harness=repo.fallback_harness)):
        routing.append(f'repo policy ({base_ref}) overrides local primary ({operator.harness}/{operator.model}) onto cloud primary '
                       f'({repo.harness}/{repo.model}) with local demoted to fallback')
    check('role_independence_and_routing','Cross-vendor judge separation and primary/fallback routing',
          'Reviewer and adjudicator routing pass independence checks',routing)
    check('pricing_coverage','Configured models map to explicit pricing rules',
          'All configured models resolve to explicit pricing rules',pricing)
    servers = _mcp(check,home,disabled,probe_mcp,mcp_prober,timeout)
    optional = {}
    if canary:
        optional['canary'] = _canaries(check,roles,available,disabled,bool(defaults.get('no_tools')),canary_timeout_s)
    counts = Counter(row['status'] for row in checks)
    report = dict(schema_version=SCHEMA_VERSION,ok=not (counts['fail'] or strict and counts['warn']),
                  strict=bool(strict),passed_count=counts['pass'],warning_count=counts['warn'],
                  failed_count=counts['fail'],effective_roles=roles,harnesses=available,
                  mcp_servers=servers,checks=checks,**optional)
    return redact_data(report)


def format_doctor_text(report: Mapping[str,Any]) -> str:
    status = 'PASS' if report.get('ok') else 'FAIL'
    lines = [f"Harness Doctor: {status} (passed={report.get('passed_count',0)}, warnings={report.get('warning_count',0)}, failed={report.get('failed_count',0)})"]
    for check in report.get('checks') or ():
        if isinstance(check,Mapping):
            label = str(check.get('status','pass')).upper()
            lines.append(f"  [{label:<4}] {check.get('id')}: {check.get('detail')}")
    rows = [row for row in report.get('mcp_servers') or () if isinstance(row,Mapping)]
    probes = []
    for name,row in zip(_labels(rows),rows):
        state = row.get('probe_status')
        if state not in (None,'skipped'):
            delay,count = row.get('tools_list_ms'),row.get('tool_count')
            summary = 'n/a' if delay is None else f'{delay} ms'
            if count is not None:
                summary += f', tools={count}'
            suffix = f" ({row['error']})" if row.get('error') else ''
            probes.append(f'    - {name}: {state} ({summary}){suffix}')
    if probes:
        lines.extend(['  MCP Headless Handshake:',*probes])
    return '\n'.join(lines)
