from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .models import SCHEMA_VERSION, STAGE_ORDER, RoundRecord
from .case_store import read_case
from .eval_harness import compute_latency_percentiles
from .pricing import is_local_model, resolve_model_pricing, summarize_round_cost, format_cost_usd


_SERIAL = {'charter_gate','explorer','evidence_provenance','verifier_judge','verification_plan'}
_DROPS = ('dropped_judge','dropped_deterministic','suppressed')


def _ordered(stages):
    return [name for name in STAGE_ORDER if name in stages] + sorted(stages.keys()-set(STAGE_ORDER))


class _Issues(list):
    def record(self,key,stage,summary,detail,severity='high'):
        self.append(dict(id=key,severity=severity,stage=stage,summary=summary,detail=detail))

    def report(self):
        high = sum(row['severity']=='high' for row in self)
        return dict(ok=not self,count=len(self),high_count=high,warning_count=len(self)-high,items=list(self))


def detect_case_regressions(rnd: RoundRecord) -> dict[str, Any]:
    issues = _Issues()
    if rnd.diff_summary.get('error_code')=='internal_error':
        issues.record('internal_error',None,rnd.status_reason,rnd.status_reason)
    for failure in rnd.diff_summary.get('stage_failures') or []:
        if isinstance(failure,Mapping) and failure.get('error_code')=='output_budget_exhausted':
            usage = failure.get('telemetry')
            if isinstance(usage,Mapping):
                issues.record('output_budget_exhausted',failure.get('stage'),str(failure.get('reason')),
                              f"thinking_budget={usage.get('thinking_budget')}, answer_reserve={usage.get('answer_reserve')}")
    timeouts = set()
    cold = defaultdict(list)
    for name in _ordered(rnd.stages):
        stage = rnd.stages[name]
        runner, model = stage.harness, stage.resolved_model or stage.model
        label = f"{name} ({runner}/{model or 'default'})"
        duration = stage.duration_s
        detail = f'duration_s={round(duration,3)}'
        if stage.exit_code==124:
            timeouts.add(name)
            issues.record('stage_timeout',name,f'Stage {label} timed out (exit 124)',detail)
        usage = stage.telemetry
        if usage:
            elapsed = usage.model_duration_s
            if elapsed is not None and duration-elapsed>15:
                gap = round(duration-elapsed,3)
                issues.record('pre_turn_stall',name,f'Stage {label} spent {gap}s in pre-turn CLI/MCP startup overhead',
                              f'{detail}, model_duration_s={elapsed}, gap_s={gap}')
            if elapsed is None and duration>=180 and not usage.tool_call_count and 0<(usage.output_tokens or 0)/duration<15:
                speed = round(usage.output_tokens/duration,2)
                issues.record('pre_turn_stall',name,
                              f'Stage {label} ran {round(duration,1)}s at {speed} tok/s with 0 tool calls (likely CLI/MCP startup stall)',
                              f'{detail}, output_tokens={usage.output_tokens}, effective_tok_per_s={speed}')
            if (name not in _SERIAL and stage.exit_code==0 and (usage.input_tokens or 0)>=20000
                and usage.cached_input_tokens is not None and usage.cached_input_tokens/usage.input_tokens<.05):
                cold[runner,model].append(name)
        if (runner not in ('host','mock') and not is_local_model(model,harness=runner)
            and getattr(usage,'cost_usd',None) is None and resolve_model_pricing(model,harness=runner) is None):
            issues.record('unpriced_cloud_stage',name,f'Cloud stage {label} lacks a reference pricing rule',
                          'max_cost_usd caps omit stages without pricing coverage','warning')
    for message in rnd.notes:
        if 'fell back from ' in message:
            match = re.search("'([a-z0-9_]+)'",message)
            name = match[1] if match else None
            label = 'Stage '+(name or 'unknown')
            if 'code 124' in message or 'timed out' in message.lower():
                if name not in timeouts:
                    issues.record('stage_timeout',name,label+' timed out before falling back',message)
            else:
                issues.record('stage_fallback',name,label+' fell back to secondary harness',message,'warning')
    for runner,model in sorted(cold,key=lambda pair:(pair[0],pair[1] or '')):
        names = cold[runner,model]
        if len(names)>=3:
            issues.record('parallel_cold_cache_stampede',None,
                          f"{len(names)} concurrent Stage 2 specialists on {runner}/{model or 'default'} prefilled cold (<5% prefix cache reuse)",
                          'stages='+', '.join(names),'warning')
    return issues.report()


def _efficiency(verified,judge,deterministic,suppressed):
    verified,judge,deterministic,suppressed = (max(0,n) for n in (verified,judge,deterministic,suppressed))
    count = verified+judge or 1
    return dict(verified=verified,dropped_judge=judge,dropped_deterministic=deterministic,suppressed=suppressed,
                total_dropped=judge+deterministic,judge_drop_ratio=round(judge/count,4),judge_drop_pct=round(100.*judge/count,2))


def _total(values):
    known = [v for v in values if v is not None]
    return round(sum(known),3) if known else None


def _waterfall(rnd,names):
    timings = {key:round(rnd.stages[key].duration_s,3) for key in names}
    specialists = {key:t for key,t in timings.items() if key not in _SERIAL}
    successful = {key:t for key,t in specialists.items() if rnd.stages[key].exit_code==0
                  and getattr(rnd.stages[key].telemetry,'output_chars',None)!=0}
    longest = max(specialists.values(),default=None)
    shortest = min(successful.values(),default=None)
    slow = min(successful,key=lambda key:(-successful[key],key),default=None)
    skew = round(successful[slow]-shortest,3) if slow else None
    start = _total([rnd.diff_collect_s,rnd.policy_load_s,rnd.context_pack_s])
    end = _total([rnd.verify_s,rnd.render_s])
    path = dict(stage_0_total_s=start,stage_0_5_s=timings.get('charter_gate'),stage_1_s=timings.get('explorer'),
                stage_2_max_s=longest,stage_2_provenance_s=timings.get('evidence_provenance'),
                stage_3_s=timings.get('verifier_judge'),stage_4_total_s=end)
    return dict(diff_collect_s=rnd.diff_collect_s,policy_load_s=rnd.policy_load_s,context_pack_s=rnd.context_pack_s,
                **path,stage_2_durations=specialists,stage_2_min_s=shortest,stage_2_straggler=slow,
                stage_2_barrier_skew_s=skew,stage_2_failed=[key for key in specialists if key not in successful],
                verify_s=rnd.verify_s,render_s=rnd.render_s,critical_path_s=round(sum(t or 0. for t in path.values()),3),
                sum_stage_durations_s=round(sum(rnd.stages[k].duration_s for k in names),3))


def _tokens(stages):
    usages = [stage.telemetry for stage in stages if stage.telemetry is not None]
    paired = [u for u in usages if (u.input_tokens or 0)>0 and u.cached_input_tokens is not None]
    cached = sum(min(u.input_tokens,u.cached_input_tokens) for u in paired)
    rate = round(100.*cached/sum(u.input_tokens for u in paired),2) if paired else None
    totals = dict(total_prompt_chars=sum(u.prompt_chars for u in usages),total_output_chars=sum(u.output_chars for u in usages),
                  cache_hit_rate_pct=rate)
    for name in ('input_tokens','cached_input_tokens','output_tokens','turn_count','tool_call_count','sandbox_setup_s','sandbox_teardown_s'):
        totals['total_'+name.replace('_count','s')] = _total(getattr(u,name) for u in usages)
    return totals


def _positive_int(name,value):
    if type(value) is not int or value<=0:
        raise ValueError(f'{name} must be an integer >= 1, got {value!r}')


def profile_case_dir(case_dir: str | Path, *, round_number: int | None=None) -> dict[str,Any]:
    root = Path(case_dir).resolve()
    case = read_case(root)
    if not case.rounds:
        raise ValueError(f'Case File contains no rounds: {root}')
    rnd = case.rounds[-1]
    if round_number is not None:
        _positive_int('round_number',round_number)
        rnd = next((r for r in case.rounds if r.round_number==round_number),None)
        if rnd is None:
            available = ', '.join(str(r.round_number) for r in case.rounds)
            raise ValueError(f'Round {round_number} not found in Case File (available: {available})')
    names = _ordered(rnd.stages)
    stages = [rnd.stages[key] for key in names]
    rows = [dict(stage=s.stage,harness=s.harness,model=s.resolved_model or s.model,effort=s.effort,
                 exit_code=s.exit_code,duration_s=round(s.duration_s,3),telemetry=s.telemetry.to_dict() if s.telemetry else None)
            for s in stages]
    pricing = rnd.cost_summary if isinstance(rnd.cost_summary,Mapping) else summarize_round_cost(rnd.stages)
    defaults = dict(total_cost_usd=None,extra_attempt_cost_usd=0.,known_stage_count=0,unknown_stage_count=0,by_source={},max_cost_usd=None)
    costs = {key:pricing.get(key,value) for key,value in defaults.items()}
    costs.update(cap_exceeded=bool(pricing.get('cap_exceeded')),cap_skipped_stages=list(pricing.get('cap_skipped_stages') or []))
    return dict(schema_version=SCHEMA_VERSION,ok=True,target_kind='case_dir',target_path=root.name,case_id=case.case_id,
                round_number=rnd.round_number,tier=rnd.tier,status=rnd.status,status_reason=rnd.status_reason,
                stage_failures=rnd.diff_summary.get('stage_failures',[]),sandbox_backend=rnd.sandbox_backend,cost=costs,
                waterfall=_waterfall(rnd,names),tokens=_tokens(stages),stages=rows,regressions=detect_case_regressions(rnd),
                judge_efficiency=_efficiency(rnd.summary.verified,*(getattr(rnd.summary,k) for k in _DROPS)))


def _quantity(row,label,key,integer=True):
    value = row.get(key)
    if value is None:
        return 0 if integer else None
    kind = 'integer' if integer else 'number'
    field = f'{label}.{key}'
    if type(value) not in (int,float):
        raise ValueError(f'Expected non-negative {kind} for {field}, got {type(value).__name__}')
    if integer:
        if isinstance(value,float) and not value.is_integer():
            raise ValueError(f'Expected non-negative integer for {field}, got {value!r}')
        if value<0:
            raise ValueError(f'Expected non-negative integer for {field}, got {int(value)!r}')
        return int(value)
    error = f'Expected non-negative finite number for {field}, got '
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise ValueError(error+'overflow') from exc
    if not 0<=numeric<math.inf:
        raise ValueError(error+repr(value))
    return numeric


def _profile(name,data,limit):
    selected = data.get('selected_profile')
    if not isinstance(selected,Mapping):
        selected = {}
    base = name+'.selected_profile'
    raw = data.get('cases')
    if raw is not None and not isinstance(raw,list):
        raise ValueError(f'Expected list for {name}.cases, got {type(raw).__name__}')
    cases = [c for c in raw or [] if isinstance(c,Mapping)]
    latencies, slowest = [], []
    categories = ([],[])
    counts = Counter()
    drops = Counter()

    def collect(row,label):
        values = row.get('dropped_by_stage')
        if values is None:
            return 0
        field = label+'.dropped_by_stage'
        if not isinstance(values,Mapping):
            raise ValueError(f'Expected mapping for {field}, got {type(values).__name__}')
        if row is selected and drops:
            return 0
        amounts = {key:_quantity(values,field,key) for key in _DROPS}
        drops.update(amounts)
        return amounts['dropped_judge']

    for i,case in enumerate(cases):
        label = f'{name}.cases[{i}]'
        clean = bool(case.get('is_clean_control'))
        status = str(case.get('status') or '')
        counts['controls'] += clean
        counts['failed'] += status=='failed'
        counts['skipped'] += status=='skipped'
        seconds = _quantity(case,label,'latency_s',False)
        calls = _quantity(case,label,'stage_calls')
        predicted = _quantity(case,label,'predicted_count')
        judge = collect(case,label)
        counts['calls'] += calls
        counts['predicted'] += predicted
        if status!='skipped' and seconds is not None:
            latencies.append(seconds)
            categories[clean].append(seconds)
            slowest.append(dict(case_id=str(case.get('case_id') or ''),latency_s=round(seconds,3),is_clean_control=clean,
                                status=status,stage_calls=calls,predicted_count=predicted,dropped_judge=judge))
    selected_drops = selected.get('dropped_by_stage')
    if selected_drops is not None and not isinstance(selected_drops,Mapping):
        raise ValueError(f'Expected mapping for {base}.dropped_by_stage, got {type(selected_drops).__name__}')
    defect = clean = None
    if not cases:
        median,tail = (round(_quantity(selected,base,k,False) or 0.) for k in ('p50_latency_s','p95_latency_s'))
        for key,field in [('calls','stage_call_count'),('failed','failed_cases'),('skipped','skipped_cases')]:
            counts[key] = _quantity(selected,base,field)
    elif latencies:
        median,tail = compute_latency_percentiles(latencies)
        defect,clean = (compute_latency_percentiles(group)[0] if group else None for group in categories)
    else:
        median = tail = None
    collect(selected,base)
    if cases:
        average = round(counts['calls']/len(cases),2)
    else:
        extras = ['raw_fp'] if 'raw_fp' in selected else ['adjudicated_valid_extra','fp']
        counts['predicted'] = sum(_quantity(selected,base,k) for k in ['tp',*extras])
        average = _quantity(selected,base,'avg_stage_calls_per_case',False) or 0.
    slowest.sort(key=lambda row:(-row['latency_s'],row['case_id']))
    return dict(profile=name,pipeline_tier=selected.get('pipeline_tier'),harness=selected.get('harness'),model=selected.get('model'),
                case_count=len(cases),defect_case_count=len(cases)-counts['controls'],clean_case_count=counts['controls'],
                failed_cases=counts['failed'],skipped_cases=counts['skipped'],p50_latency_s=median,p95_latency_s=tail,
                defect_p50_latency_s=defect,clean_p50_latency_s=clean,
                mean_latency_s=round(sum(latencies)/len(latencies),3) if latencies else None,
                max_latency_s=round(max(latencies),3) if latencies else None,stage_call_count=counts['calls'],
                avg_stage_calls_per_case=average,total_predicted=counts['predicted'],slowest_cases=slowest[:limit],
                judge_efficiency=_efficiency(counts['predicted'],*(drops[k] for k in _DROPS)))


def profile_eval_receipt(receipt_path: str | Path, *, profile_name: str | None=None, top_n: int=5) -> dict[str,Any]:
    _positive_int('top_n',top_n)
    path = Path(receipt_path).resolve()
    receipt = json.loads(path.read_text(encoding='utf8'))
    if not isinstance(receipt,dict):
        raise ValueError(f'Eval receipt root must be a JSON object: {path}')
    entries = receipt.get('profiles')
    if not isinstance(entries,Mapping) or not entries:
        selected = receipt.get('selected_profile')
        name = selected.get('profile') if isinstance(selected,Mapping) else None
        entries = {str(name or 'default'):receipt}
    if profile_name is not None:
        if profile_name not in entries:
            raise ValueError(f"Profile {profile_name!r} not found in {path.name}; available: {', '.join(sorted(entries))}")
        if not isinstance(entries[profile_name],Mapping):
            raise ValueError(f'Invalid profile entry {profile_name!r} in {path}')
        entries = {profile_name:entries[profile_name]}
    profiles = {}
    issues = _Issues()
    for name,entry in entries.items():
        if not isinstance(entry,Mapping):
            continue
        summary = profiles[name] = _profile(name,entry,top_n)
        failed,median = summary['failed_cases'],summary['p50_latency_s']
        if failed:
            issues.record('eval_failed_cases',name,f'Eval profile {name} recorded {failed} failed case(s)',f'failed_cases={failed}')
        if median and median>360:
            issues.record('eval_p50_latency_regression',name,f'Eval profile {name} p50 latency ({median}s) exceeds 360s budget',
                          f'p50_latency_s={median}')
    corpus = receipt.get('corpus')
    return dict(schema_version=SCHEMA_VERSION,ok=True,target_kind='eval_receipt',target_path=path.name,status=receipt.get('status'),
                corpus=dict(corpus) if isinstance(corpus,Mapping) else {},profiles=profiles,regressions=issues.report())


def _case_lines(data):
    get = data.get
    timing = (get('waterfall') or {}).get
    tokens = (get('tokens') or {}).get
    judge = (get('judge_efficiency') or {}).get
    yield f"Case Profile: {get('target_path')} (round {get('round_number')}, tier={get('tier')}, status={get('status')})"
    segments = []
    for part in ('0_total','0_5','1','2_max','2_provenance','3','4_total'):
        value = timing('stage_'+part+'_s')
        if value is not None or part not in ('0_5','2_provenance'):
            segments.append(f"stage_{part.removesuffix('_total')}={value}s")
    yield f"  Critical path: {timing('critical_path_s')}s ({', '.join(segments)})"
    failed = ', '.join(map(str,timing('stage_2_failed') or []))
    if slow:=timing('stage_2_straggler'):
        suffix = f' (failed={failed})' if failed else ''
        yield f"  Stage 2 straggler: {slow} (skew={timing('stage_2_barrier_skew_s')}s){suffix}"
    elif failed:
        yield '  Stage 2 failed: '+failed
    yield (f"  Tokens/cache: prompt_chars={tokens('total_prompt_chars')}, output_chars={tokens('total_output_chars')}, "
           f"in={tokens('total_input_tokens')}, cached={tokens('total_cached_input_tokens')}, "
           f"out={tokens('total_output_tokens')}, cache_hit_rate={tokens('cache_hit_rate_pct')}%")
    cost = (get('cost') or {}).get
    total,limit = cost('total_cost_usd'),cost('max_cost_usd')
    if total is not None or limit is not None:
        label = '  Cost: total='+format_cost_usd(total)
        if limit is not None:
            label += ', cap='+format_cost_usd(limit)+(' [EXCEEDED]' if cost('cap_exceeded') else '')
        yield label+f" (known_stages={cost('known_stage_count',0)}, unknown_stages={cost('unknown_stage_count',0)})"
    yield f"  Judge efficiency: verified={judge('verified')}, dropped_judge={judge('dropped_judge')} ({judge('judge_drop_pct')}%)"


def _eval_lines(data):
    yield f"Eval Receipt Profile: {data.get('target_path')}"
    for name,summary in (data.get('profiles') or {}).items():
        times = []
        for key in ('p50','p95','clean_p50'):
            value = summary.get(key+'_latency_s')
            times.append(key+'='+('n/a' if value is None else f'{value}s'))
        judge = (summary.get('judge_efficiency') or {}).get
        yield (f"  [{name}] cases={summary.get('case_count')} {' '.join(times)} calls={summary.get('stage_call_count')} "
               f"judge_drop={judge('dropped_judge')} ({judge('judge_drop_pct')}%)")
        for item in summary.get('slowest_cases') or []:
            row = item.get
            yield (f"    - {row('case_id')}: {row('latency_s')}s (clean={row('is_clean_control')}, "
                   f"calls={row('stage_calls')}, dropped_judge={row('dropped_judge')})")


def _text(data):
    render = {'case_dir':_case_lines,'eval_receipt':_eval_lines}.get(data.get('target_kind'))
    if not render:
        return json.dumps(dict(data),indent=2)
    lines = list(render(data))
    issues = data.get('regressions')
    if isinstance(issues,Mapping) and int(issues.get('count') or 0)>0:
        lines.append(f"  Regressions: {issues.get('count')} (high={issues.get('high_count',0)}, warning={issues.get('warning_count',0)})")
        for issue in issues.get('items') or []:
            if isinstance(issue,Mapping):
                severity = str(issue.get('severity','warning')).upper()
                lines.append(f"    - [{severity}] {issue.get('id')}: {issue.get('summary')}")
    return '\n'.join(lines)


def format_profile_text(report: Mapping[str,Any]) -> str:
    group = report.get('reports')
    return '\n\n'.join(map(_text,group)) if isinstance(group,list) else _text(report)
