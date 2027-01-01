from __future__ import annotations

import html
import json
import re
import tempfile
import time
import tomllib
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .case_store import utc_now_iso, _atomic_write_text
from .eval_harness import (CorpusManifest, EvalCase, EvalConfigError, EVAL_PROFILES, DEFAULT_LINE_TOLERANCE,
    TARGET_PRECISION_PCT, TARGET_RECALL_PCT, TARGET_CLEAN_FPR_PCT, TARGET_STANDARD_P50_S,
    load_corpus_manifest, run_evaluation, validate_judge_independence, _mapping, _percent, _text, _judge, _integer)
from .git_context import collect_diff_context
from .harnesses import (ReviewHarness, get_harness, reject_host_harness, validate_model_name,
                        validate_effort_name, validate_stage_value_map)
from .models import REVIEW_TIERS
from .pipeline import run_review_pipeline, resolve_concurrency_settings, validate_explicit_stage_models
from .prompts import TIER_SPECIALISTS
from .redact import redact_text, redact_data
from .render import _CSS
from .verify import SEVERITY_RANK

COMPARE_SCHEMA_VERSION = '1.0'
DEFAULT_DIFF_OVERLAP_TOLERANCE = 5
DiffReviewRunner = Callable[...,Mapping[str,Any]]
_HARNESSES = ('agy','claude','codex','mock','pi')
_ROUTES = ('harness_models','stage_harnesses','stage_models','stage_efforts')


class CompareConfigError(ValueError):
    pass


def _check(condition,message):
    if not condition:
        raise CompareConfigError(message)


def _name(value):
    pattern = r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$'
    _check(_text(value),'Candidate name must be a non-empty string')
    _check(re.fullmatch(pattern,value),f'Candidate name must match {pattern!r}, got {value!r}')
    _check('..' not in value,f'Unsafe candidate name {value!r}')
    return value


def _flag(key,value):
    if type(value) is bool:
        return value
    if isinstance(value,str):
        token = value.strip().lower()
        if token in ('1','on','true','yes'):
            return True
        if token in ('0','off','false','no'):
            return False
    raise CompareConfigError(f'{key} must be a boolean, got {value!r}')


def _positive(key,value):
    error = f'{key} must be a positive integer, got {value!r}'
    _check(_integer(value) or isinstance(value,str),error)
    try:
        number = int(value)
    except ValueError as exc:
        raise CompareConfigError(error) from exc
    _check(number>0,f'{key} must be > 0, got {number}')
    return number


@dataclass(slots=True)
class CandidateSpec:
    name: str
    harness: str
    model: str | None = None
    effort: str | None = None
    tier: str = 'standard'
    profile: str = 'no_explorer_ablation'
    stages: tuple[str,...] | None = None
    run_explorer: bool | None = None
    harness_models: dict[str,str] = field(default_factory=dict)
    stage_harnesses: dict[str,str] = field(default_factory=dict)
    stage_models: dict[str,str] = field(default_factory=dict)
    stage_efforts: dict[str,str] = field(default_factory=dict)
    allow_default_model: bool = False
    timeout_s: int = 300
    max_workers: int | None = None
    concurrency_preset: str = 'auto'
    sandbox_backend: str = 'local'
    notes: str = ''
    warnings: list[str] = field(default_factory=list,init=False)

    def __post_init__(self) -> None:
        label = f'Candidate {_name(self.name)!r}'
        _check(_text(self.harness),f'{label} requires a non-empty harness')
        self.harness = self.harness.lower().strip()
        reject_host_harness(self.harness,harness_models=self.harness_models,stage_harnesses=self.stage_harnesses,exc_type=CompareConfigError)
        _check(self.harness in _HARNESSES,f"{label} has unknown harness {self.harness!r}; expected one of: {', '.join(_HARNESSES)}")
        try:
            for key in ('model','effort',*_ROUTES):
                raw = getattr(self,key)
                validate = validate_model_name if 'model' in key else validate_effort_name
                path = self.name+'.'+key
                if key=='stage_harnesses':
                    clean = {str(k).strip():str(v).lower().strip() for k,v in dict(raw).items() if str(k).strip() and str(v).strip()}
                elif key in _ROUTES:
                    clean = validate_stage_value_map(dict(raw),field_name=path,validator=validate)
                else:
                    clean = validate(raw,field_name=path)
                setattr(self,key,clean)
        except ValueError as error:
            raise CompareConfigError(str(error)) from error
        for stage,provider in self.stage_harnesses.items():
            _check(provider in _HARNESSES,f'{label} stage {stage!r} has unknown harness {provider!r}')
        _check(_text(self.tier) and self.tier.lower().strip() in REVIEW_TIERS,
               f'{label} has invalid tier {self.tier!r}; expected one of {REVIEW_TIERS}')
        self.tier = self.tier.lower().strip()
        _check(_text(self.profile) in EVAL_PROFILES,f"{label} has invalid profile {self.profile!r}; expected one of: {', '.join(EVAL_PROFILES)}")
        self.profile = self.profile.strip()
        if self.stages is not None:
            _check(isinstance(self.stages,Sequence),'Candidate stages must be a comma-separated string or list')
            items = self.stages.split(',') if isinstance(self.stages,str) else self.stages
            self.stages = tuple(str(s).strip() for s in items if str(s).strip())
            _check(self.stages,'Candidate stages cannot be empty when specified')
        if self.run_explorer is not None:
            self.run_explorer = _flag(self.name+'.run_explorer',self.run_explorer)
        self.allow_default_model = bool(self.allow_default_model)
        _check(_integer(self.timeout_s) and self.timeout_s>0,f'{label} timeout_s must be > 0, got {self.timeout_s!r}')
        _check(_text(self.sandbox_backend) and self.sandbox_backend.strip().lower() in ('local','openshell'),
               f'{label} sandbox_backend must be local or openshell')
        self.sandbox_backend = self.sandbox_backend.lower().strip()
        self.notes = str(self.notes or '').strip()
        routing = dict(default_harness=self.harness,model=self.model,stage_harnesses=self.stage_harnesses,
                       stage_models=self.stage_models,harness_models=self.harness_models)
        specs = self.stages or (() if self.tier=='skip' else TIER_SPECIALISTS.get(self.tier,TIER_SPECIALISTS['standard']))
        try:
            self.max_workers,self.concurrency_preset,warning = resolve_concurrency_settings(
                **routing,max_workers=self.max_workers,stages=specs,concurrency_preset=self.concurrency_preset,
                explicit_max_workers=self.max_workers is not None,auto_serialize_local=True,context_label=label+' Stage 2')
        except ValueError as exc:
            raise CompareConfigError(f'{label}: {exc}') from exc
        if warning:
            self.warnings.append(warning)
        if not self.allow_default_model:
            stages = []
            if self.tier!='skip' or self.stages:
                explorer = self.tier in ('auto','deep') if self.run_explorer is None else self.run_explorer
                if explorer:
                    stages.append('explorer')
                stages.extend(self.stages or TIER_SPECIALISTS.get('deep' if self.tier=='auto' else self.tier,()))
                stages.append('verifier_judge')
            try:
                validate_explicit_stage_models(stages,**routing,allow_default_model=False)
            except ValueError as exc:
                raise CompareConfigError(f'{label} must pin an explicit model (or set allow_default_model=true): {exc}') from exc

    def to_dict(self) -> dict[str, Any]:
        return dict(asdict(self),stages=list(self.stages) if self.stages is not None else None)


@dataclass(slots=True,frozen=True)
class ComparisonThresholds:
    min_precision_pct: int = TARGET_PRECISION_PCT
    min_recall_pct: int = TARGET_RECALL_PCT
    max_clean_fpr_pct: int = TARGET_CLEAN_FPR_PCT
    max_p50_latency_s: int = TARGET_STANDARD_P50_S
    max_failed_cases: int = 0
    require_no_degraded: bool = True

    def __post_init__(self) -> None:
        for key in self.__slots__[:-1]:
            value = getattr(self,key)
            _check(_integer(value) and value>=0,f'Threshold {key} must be a non-negative integer')
        _check(max(self.min_precision_pct,self.min_recall_pct,self.max_clean_fpr_pct)<=100,'Percentage thresholds must be in [0, 100]')

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any] | None) -> ComparisonThresholds:
        data = data or {}
        return cls(**{k:int(data[k]) for k in cls.__slots__[:-1] if k in data},
                   require_no_degraded=_flag('thresholds.require_no_degraded',data.get('require_no_degraded',True)))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _slug(text):
    return re.sub('[^A-Za-z0-9._-]+','-',text)


def _candidate(entry,cli=False):
    _check(isinstance(entry,Mapping),'Matrix candidate entry must be a table/object')
    _check('name' in entry and 'harness' in entry,"Each matrix candidate must define 'name' and 'harness'")
    params = {key:str(entry[key]) for key in ('name','harness','tier','profile','sandbox_backend','concurrency_preset') if key in entry}
    params.update({key:dict(entry.get(key) or {}) for key in _ROUTES})
    params.update({key:entry.get(key) for key in ('model','effort','stages','run_explorer')})
    params.update(notes=str(entry.get('notes') or ''),allow_default_model=bool(entry.get('allow_default_model')))
    if not cli and entry.get('max_workers') is not None:
        params['max_workers'] = _positive('max_workers',entry['max_workers'])
    if cli:
        for key in ('run_explorer','allow_default_model'):
            if key in entry:
                params[key] = _flag(key,entry[key])
    params['timeout_s'] = _positive('timeout' if cli else 'timeout_s',entry.get('timeout_s',entry.get('timeout',300)))
    if cli and 'max_workers' in entry:
        params['max_workers'] = _positive('max_workers',entry['max_workers'])
    return CandidateSpec(**params)


def parse_candidate_spec(raw: str) -> CandidateSpec:
    _check(_text(raw),'Candidate specification string cannot be empty')
    aliases = dict(stage_harness='stage_harnesses',stage_model='stage_models',stage_effort='stage_efforts',harness_model='harness_models')
    fields,stages = {},[]
    routes = {key:{} for key in _ROUTES}
    for item in filter(None,map(str.strip,raw.split(','))):
        key,separator,value = item.partition('=')
        _check(separator,f'Expected key=value pair in --candidate spec, got {item!r}')
        key,value = key.lower().strip(),value.strip()
        _check(key and value,f'Expected non-empty key and value in --candidate spec, got {item!r}')
        if key in aliases:
            target,separator,setting = value.partition(':')
            _check(separator,f'Expected KEY:VALUE for {key} inside --candidate, got {value!r}')
            _check(target.strip() and setting.strip(),f'Empty {key} mapping entry {value!r}')
            routes[aliases[key]][target.strip()] = setting.strip()
        elif key=='stage':
            stages.append(value)
        elif key=='stages':
            stages.extend(filter(None,map(str.strip,re.split('[;+]',value))))
        else:
            fields[key] = value
    _check('harness' in fields,f'--candidate spec must include harness=..., got {raw!r}')
    name = fields['harness'].lower()
    if 'model' in fields:
        name = '-'.join(filter(None,(name,_slug(fields['model']).strip('-'),fields.get('effort'))))
    fields.setdefault('name',name)
    return _candidate(dict(fields,**routes,stages=stages or None),True)


def _names(specs,suffix=''):
    indexed = {}
    for spec in specs:
        _check(spec.name not in indexed,f'Duplicate candidate name {spec.name!r}{suffix}')
        indexed[spec.name] = spec
    return indexed


def _baseline(specs,baseline):
    _check(len(specs)>=2,'Comparison requires at least 2 distinct candidates (baseline and challenger)')
    names = _names(specs)
    _check(baseline is None or baseline in names,f"Baseline {baseline!r} is not in candidates: {', '.join(sorted(names))}")
    return specs[0].name if baseline is None else baseline


def load_candidate_matrix(path: str | Path) -> tuple[list[CandidateSpec], str | None, dict[str, Any]]:
    source = Path(path).resolve()
    _check(source.is_file(),f'Model matrix file not found: {source}')
    suffix = source.suffix.lower()
    try:
        raw = source.read_bytes()
        _check(suffix in ('.json','.toml'),f'Unsupported matrix format {suffix!r}; expected .toml or .json')
        data = (tomllib if suffix=='.toml' else json).loads(raw.decode())
    except (OSError,UnicodeDecodeError,tomllib.TOMLDecodeError,json.JSONDecodeError) as exc:
        raise CompareConfigError(f'Failed to parse model matrix {source}: {exc}') from exc
    _check(isinstance(data,Mapping),'Model matrix root must be a table or JSON object')
    entries = data.get('candidates')
    _check(isinstance(entries,list) and entries,"Model matrix must define a non-empty 'candidates' list")
    names = _names(map(_candidate,entries),' in matrix')
    meta = {}
    if (raw:=data.get('baseline_receipt')) is not None:
        _check(_text(raw),"Matrix 'baseline_receipt' must be a non-empty string path")
        location = Path(raw.strip())
        if not location.is_absolute():
            neighbor = (source.parent/location).resolve()
            location = location.resolve() if not neighbor.is_file() and location.resolve().is_file() else neighbor
        meta['baseline_receipt'] = str(location)
    if (profile:=data.get('baseline_profile')) is not None:
        _check(_text(profile),"Matrix 'baseline_profile' must be a non-empty string")
        meta['baseline_profile'] = profile.strip()
    baseline = data.get('baseline')
    if baseline is not None:
        if 'baseline_receipt' in meta:
            _check(_name(baseline) not in names,f'Matrix baseline {baseline!r} collides with challenger candidate name in matrix')
        else:
            _check(_text(baseline) in names,f"Matrix baseline {baseline!r} must match one of: {', '.join(sorted(names))}")
            baseline = baseline.strip()
    if data.get('title') is not None:
        meta['title'] = str(data['title']).strip()
    for key in ('thresholds','judge'):
        if (entry:=data.get(key)) is not None:
            _check(isinstance(entry,Mapping),f'Matrix {key!r} must be a table/object')
            if key=='judge':
                reject_host_harness(entry.get('harness'),exc_type=CompareConfigError)
                meta[key] = dict(entry)
            else:
                meta[key] = ComparisonThresholds.from_mapping(entry)
    return list(names.values()),baseline,meta


_METRICS = ('precision_pct','strict_precision_pct','recall_pct','f1_pct','clean_pr_fpr_pct','p50_latency_s','p95_latency_s')
_TOTALS = ('tp','adjudicated_valid_extra','fp','raw_fp','fn','failed_cases')


def _score_row(identity,summary,cases,thresholds,path=None):
    degraded = sum(str(item.get('status') or '') not in ('completed','skipped') for item in cases if isinstance(item,Mapping))
    errors = summary.get('adjudication_errors') or 0
    row = dict(identity,**{key:int(summary[key]) for key in _METRICS+_TOTALS})
    row.update(degraded_cases=degraded,adjudication_errors=len(errors) if isinstance(errors,list) else int(errors),
               stage_call_count=int(summary['stage_call_count']))
    failures = []
    for key,minimum in [('precision_pct',thresholds.min_precision_pct),('recall_pct',thresholds.min_recall_pct)]:
        if row[key]<minimum:
            failures.append(f'{key}={row[key]} < {minimum}')
    limits = dict(clean_pr_fpr_pct=thresholds.max_clean_fpr_pct,p50_latency_s=thresholds.max_p50_latency_s,
                  failed_cases=thresholds.max_failed_cases)
    if thresholds.require_no_degraded:
        limits['degraded_cases'] = 0
    limits['adjudication_errors'] = 0
    failures.extend(f'{key}={row[key]} > {limit}' for key,limit in limits.items() if row[key]>limit)
    return dict(row,gate_passed=not failures,gate_failures=failures,receipt_relpath=path)


def load_baseline_receipt_row(receipt_path: str | Path, *, manifest: CorpusManifest, thresholds: ComparisonThresholds,
    baseline_name: str | None=None, baseline_profile: str | None=None) -> tuple[dict[str, Any], dict[str, Any], str, dict[str, Any]]:
    path = Path(receipt_path).resolve()
    label = 'Baseline receipt '+path.name
    _check(path.is_file(),f'Baseline receipt file not found: {path.name}')
    try:
        receipt = json.loads(path.read_text('utf-8'))
    except (OSError,UnicodeDecodeError,json.JSONDecodeError) as error:
        raise CompareConfigError(f'Failed to parse baseline receipt {path.name}: {error}') from error
    _check(isinstance(receipt,Mapping),label+' JSON root must be an object')
    version = receipt.get('schema_version')
    _check(version=='1.0',f"{label} has unsupported schema_version {version!r}; expected '1.0'")
    digest = str(_mapping(receipt.get('corpus')).get('digest') or '')
    _check(digest,label+' is missing corpus.digest')
    _check(digest==manifest.corpus_digest,
           f'Baseline receipt corpus.digest {digest[:12]} does not match manifest corpus_digest {manifest.corpus_digest[:12]}')
    profiles = _mapping(receipt.get('profiles'))
    summary = receipt.get('selected_profile')
    cases = receipt.get('cases')
    if baseline_profile is None:
        _check(isinstance(summary,Mapping),label+' is missing selected_profile')
        nested = _mapping(profiles.get(str(summary.get('profile') or '').strip())).get('cases')
        if isinstance(nested,list):
            cases = nested
    else:
        key = baseline_profile.strip()
        _check(key,'baseline_profile cannot be empty')
        entry = profiles.get(key)
        if isinstance(entry,Mapping):
            summary,cases = entry.get('selected_profile'),entry.get('cases')
        elif str(_mapping(summary).get('profile') or '')!=key:
            summary = None
        _check(isinstance(summary,Mapping),f'{label} does not contain profile {key!r}')
    cases = list(cases) if isinstance(cases,list) else []
    harness = str(summary.get('harness') or 'unknown').lower().strip()
    model = _text(summary.get('model')) or None
    profile = str(summary.get('profile') or baseline_profile or 'standard').strip()
    if baseline_name is None:
        suffix = _slug(model or profile).strip('.-_')
        generated = f'{harness}-{suffix}' if suffix else harness if model else 'baseline-receipt'
        baseline_name = generated[:64]
    effort = _text(summary.get('effort')) or next((v.strip() for v in _mapping(summary.get('stage_efforts')).values() if _text(v)),None)
    origin = dict(source='baseline_receipt',baseline_receipt_path=path.name)
    identity = dict(name=_name(baseline_name),**origin,harness=harness,model=model,effort=effort,profile=profile,max_workers=None,timeout_s=None)
    values = dict(adjudicated_valid_extra=0,raw_fp=summary.get('fp'),failed_cases=0,stage_call_count=0)
    values.update(summary)
    row = _score_row(identity,values,cases,thresholds)
    status = str(receipt.get('status') or 'measured')
    detail = dict(status=status,**origin,selected_profile=dict(summary),cases=cases)
    return row,detail,status,dict(_mapping(receipt.get('harness_versions')))


def select_comparison_winner(rows: Sequence[Mapping[str, Any]], *, baseline: str, thresholds: ComparisonThresholds) -> dict[str, Any]:
    def quality(item):
        return (-int(item.get('f1_pct',0)),-int(item.get('precision_pct',0)),int(item.get('clean_pr_fpr_pct',100)),
                -int(item.get('recall_pct',0)),int(item.get('p50_latency_s',1000000)))
    passing = [r for r in rows if r.get('gate_passed')]
    if not passing:
        return dict(status='no_passing_candidate',recommended_candidate=None,baseline=baseline,gate_passed=False,
                    reasons=['No candidate met all comparison gates.'])
    best = min(map(quality,passing))
    leaders = sorted((r for r in passing if quality(r)==best),key=lambda r:(r.get('name')!=baseline,str(r.get('name') or '')))
    winner = leaders[0]
    name = winner['name']
    result = dict(recommended_candidate=name,baseline=baseline,gate_passed=True)
    if len(leaders)>1:
        tied = [r['name'] for r in leaders]
        action = 'retaining baseline' if baseline==name else 'selected'
        reason = f"Tie on quality and p50 latency among {', '.join(tied)}; {action} {name!r}."
        return dict(status='tie',**result,tied_candidates=tied,reasons=[reason])
    stats = (f"f1={winner['f1_pct']}%, precision={winner['precision_pct']}%, recall={winner['recall_pct']}%, "
             f"fpr={winner['clean_pr_fpr_pct']}%, p50={winner['p50_latency_s']}s")
    if name==baseline:
        return dict(status='baseline_retains',**result,reasons=[f'Baseline {name!r} leads with {stats}.'])
    for other in rows:
        if other['name']==baseline:
            stats += f" vs baseline f1={other['f1_pct']}%, p50={other['p50_latency_s']}s"
            break
    return dict(status='challenger_wins',**result,reasons=[f'Challenger {name!r} outperformed baseline {baseline!r} ({stats}).'])


def _settings(spec):
    return dict(effort=spec.effort,allow_default_model=spec.allow_default_model,sandbox_backend=spec.sandbox_backend,
                timeout_s=spec.timeout_s,max_workers=spec.max_workers,**{k:dict(getattr(spec,k)) for k in _ROUTES})


def _summary_fields(spec):
    return dict(max_workers=spec.max_workers,concurrency_preset=spec.concurrency_preset,timeout_s=spec.timeout_s)


def _warnings(rows):
    return [str(warning) for row in rows for warning in row.get('warnings') or []]



def run_corpus_comparison(manifest: str | Path, *,
    candidates: Sequence[CandidateSpec],
    baseline: str | None=None,
    baseline_receipt: str | Path | None=None,
    baseline_profile: str | None=None,
    title: str='',
    thresholds: ComparisonThresholds | None=None,
    judge_harness: str | None=None,
    judge_model: str | None=None,
    judge_effort: str | None=None,
    adjudicate_unmatched: bool=False,
    judge_harness_instance: ReviewHarness | None=None,
    independent_judge: bool=True,
    line_tolerance: int=DEFAULT_LINE_TOLERANCE,
    review_runner: Any=None,
    harness_factory: Any=None,
    harness_instances: Mapping[str, ReviewHarness] | None=None,
    out_dir: str | Path | None=None,
    probe_versions: bool | None=None,
    harness_versions: Mapping[str, Any] | None=None) -> dict[str, Any]:
    reject_host_harness(judge_harness,getattr(judge_harness_instance,'name',None),exc_type=CompareConfigError)
    corpus = manifest if hasattr(manifest,'corpus_digest') else load_corpus_manifest(manifest)
    limits = thresholds or ComparisonThresholds()
    specs = list(candidates)
    rows,details,versions,statuses = [],{},dict(harness_versions or {}),set()
    def record(row,detail,status,observations):
        rows.append(row)
        details[row['name']] = detail
        statuses.add(status)
        for name,value in observations.items():
            versions.setdefault(name,value)

    if baseline_receipt is None:
        baseline = _baseline(specs,baseline)
    else:
        _check(specs,'Corpus comparison with --baseline-receipt requires at least 1 challenger candidate')
        names = _names(specs)
        record(*load_baseline_receipt_row(baseline_receipt,manifest=corpus,thresholds=limits,
                                          baseline_name=baseline,baseline_profile=baseline_profile))
        baseline = str(rows[0]['name'])
        _check(baseline not in names,f'Challenger candidate name {baseline!r} collides with frozen baseline')
    root = Path(out_dir).resolve() if out_dir is not None else None
    if root:
        root.mkdir(exist_ok=True,parents=True)
    for spec in specs:
        directory = root/'candidates'/spec.name if root else None
        result = run_evaluation(corpus,**_settings(spec),profile=spec.profile,review_harness=spec.harness,review_model=spec.model,
            judge_harness=judge_harness,judge_model=judge_model,judge_effort=judge_effort,adjudicate_unmatched=adjudicate_unmatched,
            judge_harness_instance=judge_harness_instance,independent_judge=independent_judge,line_tolerance=line_tolerance,
            review_runner=review_runner,harness_factory=harness_factory,harness_instances=harness_instances,out_dir=directory,
            probe_versions=probe_versions,harness_versions=harness_versions)
        relpath = None
        if directory:
            output = directory/'eval-receipt.json'
            _atomic_write_text(output,json.dumps(redact_data(result),indent=2)+'\n')
            relpath = output.relative_to(root).as_posix()
        summary,cases = dict(result['selected_profile']),list(result.get('cases') or [])
        identity = dict(name=spec.name,source='live',harness=spec.harness,model=spec.model,effort=spec.effort,
                        profile=spec.profile,**_summary_fields(spec),warnings=spec.warnings.copy())
        record(_score_row(identity,summary,cases,limits,relpath),dict(status=result['status'],selected_profile=summary,cases=cases),
               str(result.get('status') or 'measured'),result.get('harness_versions') or {})
    reference = next(row for row in rows if row['name']==baseline)
    for row in rows:
        row['deltas_vs_baseline'] = {key:row[key]-reference[key] for key in _METRICS}
    decision = select_comparison_winner(rows,baseline=baseline,thresholds=limits)
    overall = next((s for s in ('mock','failed') if s in statuses),'measured')
    receipt = dict(schema_version=COMPARE_SCHEMA_VERSION,kind='corpus_comparison',created_at=utc_now_iso(),status=overall,
        title=title or f'Corpus comparison ({corpus.corpus_id})',independent_judge=independent_judge,harness_versions=versions,
        corpus=corpus.summary_dict(),thresholds=limits.to_dict(),baseline=baseline,candidates=rows,warnings=_warnings(rows),
        decision=decision,candidate_details=details)
    if baseline_receipt is not None:
        receipt['baseline_receipt'] = dict(path=Path(baseline_receipt).name,profile=reference['profile'],corpus_digest=corpus.corpus_digest)
    return redact_data(receipt)



def build_finding_overlap_matrix(candidate_findings: Mapping[str, Sequence[Mapping[str, Any]]], *,
    baseline: str,
    candidate_wall_times: Mapping[str, float] | None=None,
    line_tolerance: int=DEFAULT_DIFF_OVERLAP_TOLERANCE) -> dict[str, Any]:
    def rank(severity):
        return SEVERITY_RANK.get(severity,-1)
    groups,by_file = [],{}
    for name,findings in candidate_findings.items():
        for index,finding in enumerate(findings):
            path = str(finding.get('path') or '').strip()
            side = str(finding.get('side') or '').strip().upper() or 'RIGHT'
            start = int(finding.get('line_start') or 1)
            end = max(start,int(finding.get('line_end') or start))
            level = str(finding.get('severity') or 'nit').strip().lower()
            entry = dict(candidate=name,finding_index=index,finding_id=str(finding.get('finding_id') or ''),severity=level,
                         title=redact_text(str(finding.get('title') or '').strip()),line_start=start,line_end=end)
            nearby = by_file.setdefault((path,side),[])
            for group in nearby:
                if start<=group['line_end']+line_tolerance and end>=group['line_start']-line_tolerance:
                    group['line_start'] = min(start,group['line_start'])
                    group['line_end'] = max(end,group['line_end'])
                    if rank(level)>rank(group['max_severity']):
                        group['max_severity'] = level
                    break
            else:
                group = dict(cluster_id=f'C{len(groups)+1:02d}',path=path,side=side,line_start=start,line_end=end,
                             max_severity=level,candidates={})
                groups.append(group)
                nearby.append(group)
            members = group['candidates']
            if name not in members or rank(level)>rank(members[name]['severity']):
                members[name] = entry

    groups.sort(key=lambda g:(-rank(g['max_severity']),g['path'],g['line_start'],g['cluster_id']))
    detected = {name:set() for name in candidate_findings}
    actionable = set()
    for number,group in enumerate(groups,1):
        members = group['candidates']
        group.update(cluster_id=f'C{number:02d}',detected_by=sorted(members),representative_title=next(iter(members.values()))['title'])
        for name in members:
            detected[name].add(number)
        if members.get(baseline,{}).get('severity') in ('blocker','should_fix'):
            actionable.add(number)
    reference = detected.get(baseline,set())
    def seconds(key):
        return float((candidate_wall_times or {}).get(key) or 0)
    elapsed = seconds(baseline)
    pairs = {}
    for name,found in detected.items():
        shared,total = len(reference & found),len(reference | found)
        pairs[name] = dict(baseline=baseline,overlap_count=shared,baseline_only_count=len(reference)-shared,
            challenger_only_count=len(found)-shared,jaccard_pct=_percent(shared,total) if total else 100,
            actionable_overlap_pct=_percent(len(found & actionable),len(actionable)) if actionable else 100,
            wall_time_ratio_vs_baseline=round(seconds(name)/elapsed,3) if elapsed>0 else None)
    return dict(line_tolerance=line_tolerance,total_clusters=len(groups),clusters=groups,pairwise_vs_baseline=pairs)


_SEVERITIES = ('blockers','should_fix','subtract','nits')


def _diff_row(spec,result,elapsed,relative):
    verification = result.get('verification_report')
    report = _mapping(verification) if isinstance(verification,Mapping) else _mapping(result.get('summary'))
    raw = _mapping(report.get('counts')) if isinstance(verification,Mapping) else report
    fields = (*_SEVERITIES,'verified','dropped','dropped_judge','dropped_deterministic','inline_selected')
    findings = []
    mode = 'none'
    if isinstance(verification,Mapping):
        findings = [dict(f) for f in report.get('findings') or [] if isinstance(f,Mapping)]
        mode = str(report.get('parse_mode') or mode)
    sandbox = result.get('sandbox_receipt') or {}
    receipts = _mapping(_mapping(sandbox).get('stages'))
    codes = result.get('stages') or {}
    stages,timeouts,failed = {},[],[]
    for name in dict.fromkeys([*codes.keys(),*receipts.keys()]):
        evidence = _mapping(receipts.get(name))
        code = int(evidence.get('exit_code',codes.get(name,0)) or 0)
        timeout = code==124 or 'timed out' in str(evidence.get('stderr') or '').lower()
        if timeout or code:
            (timeouts if timeout else failed).append(name)
        props = {key:str((result.get(route) or {}).get(name) or getattr(spec,key) or '')
                 for key,route in zip(('harness','model','effort'),_ROUTES[1:])}
        stages[name] = dict(props,exit_code=code,duration_s=round(float(evidence.get('duration_s') or 0),3),timed_out=timeout)
    status = str(result.get('round_status') or result.get('status') or 'unknown')
    row = dict(name=spec.name,harness=spec.harness,model=spec.model,effort=spec.effort,
        tier=str(result.get('resolved_tier') or result.get('tier') or spec.tier),**_summary_fields(spec),
        sandbox_backend=spec.sandbox_backend,notes=spec.notes,warnings=spec.warnings.copy(),round_status=status,
        status_reason=str(result.get('status_reason') or ''),degraded=status!='completed',
        recommendation=str(report.get('recommendation') or 'Comment'),parse_mode=mode,
        custody_verified=bool(isinstance(sandbox,Mapping) and sandbox.get('custody_verified',True)),
        teardown_status=str(_mapping(sandbox).get('teardown_status') or 'completed'),wall_time_s=round(elapsed,3),
        counts={k:int(raw.get(k) or 0) for k in fields},timed_out_stages=timeouts,failed_stages=failed,stages=stages,case_relpath=relative)
    return row,findings


def _diff_judge(specs,name,model,effort,allow_default):
    provider = (name or '').lower().strip()
    _check(provider,'Cross-family adjudication requires --judge-harness')
    _check(provider in _HARNESSES,f'Unknown judge_harness {name!r}')
    try:
        model = validate_model_name(model,field_name='judge_model')
        effort = validate_effort_name(effort,field_name='judge_effort')
    except ValueError as error:
        raise CompareConfigError(str(error)) from error
    _check(provider=='mock' or allow_default or model is not None,
           'Cross-family adjudication requires explicit --judge-model (or allow_default_model=True)')
    for spec in specs:
        try:
            validate_judge_independence(review_harness=spec.harness,review_model=spec.model,harness_models=spec.harness_models,
                stage_models=spec.stage_models,stage_harnesses=spec.stage_harnesses,judge_harness=provider,judge_model=model,
                independent_judge=True,uses_llm_judge=True)
        except EvalConfigError as exc:
            raise CompareConfigError(f'Judge conflicts with candidate {spec.name!r}: {exc}') from exc
    return provider,model,effort


def _judge_overlap(groups,repo,base,head,title,judge,model,effort,timeout):
    if not groups:
        return model,[]
    items = []
    for index,group in enumerate(groups):
        first = next(iter(group['candidates'].values()))
        items.append((index,dict(severity=group['max_severity'],category='bug',path=group['path'],
                     line_start=group['line_start'],line_end=group['line_end'],title=group['representative_title'],
                     evidence="Detected by: "+', '.join(group['detected_by']),
                     why_it_matters=f"Reported finding {first.get('finding_id') or index}.",
                     suggested_fix='Verify cited behavior directly against the repository diff.')))
    # A non-clean comparison must pass the same expected-defect check as a corpus case.
    case = EvalCase('diff-comparison',False,base_ref=base,head_ref=head,title=title or 'Diff Comparison Adjudication')
    decisions,resolved,issues = _judge(case,items,repo,base,head,judge,model,effort,timeout)
    for decision in decisions:
        groups[decision['finding_index']]['adjudication'] = {k:decision[k] for k in ('verdict','reason')}
    return resolved,issues



def run_diff_comparison(*,
    repo: str | Path,
    base_ref: str,
    head_ref: str='HEAD',
    candidates: Sequence[CandidateSpec],
    baseline: str | None=None,
    title: str='',
    out_dir: str | Path | None=None,
    line_tolerance: int=DEFAULT_DIFF_OVERLAP_TOLERANCE,
    require_no_degraded: bool=True,
    adjudicate: bool=False,
    judge_harness: str | None=None,
    judge_model: str | None=None,
    judge_effort: str | None=None,
    allow_default_model: bool=False,
    judge_harness_instance: ReviewHarness | None=None,
    harness_instances: Mapping[str, ReviewHarness] | None=None,
    review_runner: DiffReviewRunner | None=None,
    include_language_hints: bool=True) -> dict[str, Any]:
    instance_name = getattr(judge_harness_instance,'name',None)
    reject_host_harness(judge_harness,instance_name,exc_type=CompareConfigError)
    specs = list(candidates)
    baseline = _baseline(specs,baseline)
    source = Path(repo).resolve()
    _check(source.exists(),f'Repository path not found: {source}')
    context = collect_diff_context(source,base_ref,head_ref)
    judge_name = None
    if adjudicate:
        judge_name,judge_model,judge_effort = _diff_judge(specs,judge_harness or instance_name,judge_model,judge_effort,allow_default_model)
        if judge_harness_instance is None:
            judge_harness_instance = get_harness(judge_name)
    mock = review_runner is not None or any(s.harness=='mock' for s in specs) or any(
        getattr(item,'name','')=='mock' for item in (harness_instances or {}).values())
    rows,findings = [],{}
    runner = review_runner or run_review_pipeline
    with (nullcontext(Path(out_dir).resolve()) if out_dir is not None else tempfile.TemporaryDirectory(prefix='anvil-compare-diff-')) as root:
        for spec in specs:
            relative = 'candidates/'+spec.name
            directory = Path(root)/relative
            directory.mkdir(exist_ok=True,parents=True)
            start = time.monotonic()
            result = runner(repo=source,base_ref=base_ref,head_ref=head_ref,out_dir=directory,harness_name=spec.harness,
                model=spec.model,**_settings(spec),title=title or f'Compare: {spec.name}',specialists=spec.stages,
                run_explorer=spec.run_explorer,harness_instances=dict(harness_instances) if harness_instances else None,
                tier=spec.tier,diff_ctx=context,include_language_hints=include_language_hints)
            row,findings[spec.name] = _diff_row(spec,result,time.monotonic()-start,relative if out_dir is not None else None)
            rows.append(row)
    overlap = build_finding_overlap_matrix(findings,baseline=baseline,line_tolerance=line_tolerance,
                                            candidate_wall_times={r['name']:r['wall_time_s'] for r in rows})
    observed,errors = None,[]
    if adjudicate and judge_harness_instance is not None:
        groups = overlap['clusters']
        observed,errors = _judge_overlap(groups,source,base_ref,head_ref,title,judge_harness_instance,judge_model,judge_effort,
                                         max(s.timeout_s for s in specs))
        for row in rows:
            matched = [g for g in groups if row['name'] in g['candidates']]
            valid = sum(g.get('adjudication',{}).get('verdict')=='valid_unannotated_defect' for g in matched)
            row['adjudication'] = dict(confirmed_defects=valid,confirmed_fp=len(matched)-valid,
                                       estimated_precision_pct=_percent(valid,len(matched)) if matched else 100)
    clean,degraded,failed,notes = [],[],[],[]
    for row in rows:
        name = row['name']
        row['pairwise_vs_baseline'] = overlap['pairwise_vs_baseline'][name]
        (degraded if row['degraded'] else clean).append(name)
        if row['round_status']=='failed':
            failed.append(name)
        for key,reason in [('timed_out_stages','timed out'),('failed_stages','failed')]:
            if row[key]:
                notes.append(f"{name}: {reason} in {', '.join(row[key])}")
                break
    status = 'failed_candidates' if failed else 'degraded_candidates' if degraded else 'completed'
    decision = dict(status=status,baseline=baseline,clean_candidates=clean,degraded_candidates=degraded,failed_candidates=failed,
                    gate_passed=not (failed or errors or (require_no_degraded and degraded)),notes=notes)
    target = dict(repo_name=source.name,base_ref=base_ref,head_ref=head_ref,base_sha=context.base_sha,head_sha=context.head_sha,
                  merge_base_sha=context.merge_base_sha,changed_files=len(context.file_diffs))
    return redact_data(dict(schema_version=COMPARE_SCHEMA_VERSION,kind='diff_comparison',created_at=utc_now_iso(),
        status='mock' if mock else 'measured',title=title or f'Diff comparison ({base_ref}..{head_ref})',target=target,baseline=baseline,
        adjudication=dict(enabled=bool(adjudicate),judge_harness=judge_name,judge_model=judge_model,resolved_judge_model=observed,errors=errors),
        candidates=rows,finding_overlap=overlap,warnings=_warnings(rows),decision=decision))


def _gate(item):
    return 'PASS' if item.get('gate_passed') else 'FAIL'


def _diff_cells(row,markup):
    counts = row.get('counts') or {}
    pair = row.get('pairwise_vs_baseline') or {}
    cast = int if markup else str
    values = ('/' if markup else ' / ').join(str(cast(counts.get(key,0))) for key in _SEVERITIES)
    overlap = f"{cast(pair.get('overlap_count',0))} ({cast(pair.get('jaccard_pct',0))}%)"
    return values,overlap


def _md(value):
    return f"`{value}`"


def _table_line(*cells):
    return '| '+' | '.join(map(str,cells))+' |'


def _leading(row,format_cell):
    return (format_cell(row.get('name')),format_cell(row.get('harness'))+' / '+format_cell(row.get('model') or '(default)'))


def _delta(value):
    return f"{int(value):+d}" if int(value) else '0'


def render_comparison_markdown(receipt: Mapping[str, Any]) -> str:
    kind = receipt.get('kind')
    _check(kind in ('diff_comparison','corpus_comparison'),f'Unsupported comparison receipt kind: {kind!r}')
    diff = kind=='diff_comparison'
    decision = receipt.get('decision') or {}
    rows = receipt.get('candidates') or []
    title = receipt.get('title') or ('Model Diff Comparison' if diff else 'Model Corpus Comparison')
    lines = ['# '+str(title),'',f"- **Kind:** {_md(kind)} · **Status:** {_md(receipt.get('status'))} · **Decision:** {_md(decision.get('status'))}"]
    baseline = f"- **Baseline:** {_md(receipt.get('baseline'))}"
    if diff:
        target = receipt.get('target') or {}
        refs = ' .. '.join(_md(target.get(k+'_ref',''))+' '+_md(str(target.get(k+'_sha',''))[:12]) for k in ('base','head'))
        lines.append(f"- **Diff:** {_md(target.get('repo_name',''))} ({refs})")
    else:
        corpus = receipt.get('corpus') or {}
        lines.append(f"- **Corpus:** {_md(corpus.get('corpus_id'))} v{_md(corpus.get('version'))} "
                     f"({_md(corpus.get('defect_pr_count'))} defect / {_md(corpus.get('clean_control_count'))} clean)")
        baseline += f" · **Recommended:** {_md(decision.get('recommended_candidate'))}"
    lines.append(baseline+f" · **Gate Passed:** {_md(decision.get('gate_passed'))}")
    frozen = receipt.get('baseline_receipt')
    if not diff and isinstance(frozen,Mapping):
        lines.append(f"- **Baseline Receipt:** {_md(frozen.get('path'))} ({_md('profile='+str(frozen.get('profile')))})")
    def section(name):
        lines.extend(['','## '+name,''])
    section('Candidate Summary' if diff else 'Metrics Comparison')
    heading = '| Candidate | Harness / Model | Effort | '
    if diff:
        lines.extend([heading+'Status | Verdict | B / SF / Sub / Nits | Dropped | Wall (s) | Overlap vs Base |',
                      '|'+' --- |'*6+' ---: |'*3])
    else:
        lines.extend([heading+'Prec (%) | Strict (%) | Recall (%) | F1 (%) | Clean FPR (%) | p50 (s) | p95 (s) | Delta F1 | Delta p50 | Gate |',
                      '|'+' --- |'*3+' ---: |'*9+' --- |'])
    for row in rows:
        prefix = (*_leading(row,_md),_md(row.get('effort') or '-'))
        if diff:
            counts,overlap = _diff_cells(row,False)
            lines.append(_table_line(*prefix,_md(row.get('round_status')),_md(row.get('recommendation')),counts,
                                     (row.get('counts') or {}).get('dropped',0),f"{row.get('wall_time_s',0.):.2f}",overlap))
        else:
            changes = row.get('deltas_vs_baseline') or {}
            lines.append(_table_line(*prefix,*(row.get(k,0) for k in _METRICS),_delta(changes.get('f1_pct',0))+'%',
                                     _delta(changes.get('p50_latency_s',0))+'s',_md(_gate(row))))
    if diff:
        section('Per-Stage Latency (s) & Exit Codes')
        lines.extend(['| Candidate | Stage | Exit | Duration (s) | Model | Effort |','| --- | --- | ---: | ---: | --- | --- |'])
        for row in rows:
            for key,stage in (row.get('stages') or {}).items():
                lines.append(_table_line(_md(row.get('name')),_md(key),stage.get('exit_code',0),
                    f"{float(stage.get('duration_s',0)):.2f}",_md(stage.get('model') or '-'),_md(stage.get('effort') or '-')))
        section('Finding Overlap Matrix')
        groups = (receipt.get('finding_overlap') or {}).get('clusters') or []
        if groups:
            lines.extend(['| Cluster | Max Severity | Location | Detected By | Title |','|'+' --- |'*5])
        else:
            lines.append('No verified findings emitted by any candidate.')
        for group in groups:
            span = f"{group.get('path')}:{group.get('line_start')}-{group.get('line_end')}"
            lines.append(_table_line(_md(group.get('cluster_id')),_md(group.get('max_severity')),_md(span),
                         ', '.join(map(_md,group.get('detected_by') or [])),group.get('representative_title','')))
    elif decision.get('reasons'):
        section('Decision Rationale')
        lines.extend(f'- {message}' for message in decision['reasons'])
    return redact_text('\n'.join(lines)+'\n')


def _code(value):
    return '<code>'+html.escape(str(value))+'</code>'


def _badge(item,prefix=''):
    color = 'ok' if item.get('gate_passed') else 'bad'
    return f"<span class='badge {color}'>{prefix}{_gate(item)}</span>"


def render_comparison_html(receipt: Mapping[str, Any]) -> str:
    data = redact_data(dict(receipt))
    title = html.escape(str(data.get('title') or 'Anvil Review Model Comparison'))
    decision = data.get('decision') or {}
    labels = [('Kind',data.get('kind')),('Status',data.get('status')),('Decision',decision.get('status')),('Baseline',data.get('baseline'))]
    info = [f'<strong>{label}:</strong> {_code(value or "")}' for label,value in labels]
    frozen = data.get('baseline_receipt')
    if isinstance(frozen,Mapping):
        info.append(f"<strong>Baseline Receipt:</strong> {_code(frozen.get('path') or '')} ({_code(frozen.get('profile') or '')})")
    info.append(_badge(decision,'Gate: '))
    diff = data.get('kind')=='diff_comparison'
    columns = ['Candidate','Harness / Model']
    columns += (['Status','Verdict','Findings (B/SF/Sub/Nit)','Wall (s)','Overlap'] if diff
                else ['Precision','Recall','F1','Clean FPR','p50 (s)','Gate'])
    def tr(cells,tag='td'):
        return '<tr>'+''.join(f'<{tag}>{cell}</{tag}>' for cell in cells)+'</tr>'
    rows = []
    for row in data.get('candidates') or []:
        cells = list(_leading(row,_code))
        if diff:
            counts,overlap = _diff_cells(row,True)
            cells.extend([_code(row.get('round_status')),_code(row.get('recommendation')),counts,
                          f"{float(row.get('wall_time_s',0)):.2f}",overlap])
        else:
            cells.extend(str(int(row.get(k,0)))+'%' for k in ('precision_pct','recall_pct','f1_pct','clean_pr_fpr_pct'))
            cells.extend([str(int(row.get('p50_latency_s',0)))+'s',_badge(row)])
        rows.append(tr(cells))
    styles = [_CSS,'.badge { padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 0.85em; }']
    styles.extend(f'.{key} {{ background: color-mix(in srgb, var(--{key}) 20%, transparent); color: var(--{key}); }}' for key in ('ok','bad'))
    styles.extend(['table { width: 100%; border-collapse: collapse; margin: 1rem 0; }',
                   'th, td { border: 1px solid var(--border); padding: 0.5rem 0.65rem; text-align: left; }'])
    return '\n'.join(['<!doctype html>',"<html lang='en'>",'<head>',"<meta charset='utf-8'>",f'<title>{title}</title>',
        '<style>',*styles,'</style>','</head>','<body>',f'<h1>{title}</h1>',"<p>"+' &middot; '.join(info)+'</p>',
        f"<table><thead>{tr(columns,'th')}</thead><tbody>{''.join(rows)}</tbody></table>",'<h2>Markdown Report</h2>',
        '<pre>'+html.escape(render_comparison_markdown(data))+'</pre>','</body>','</html>',''])


def write_comparison_bundle(receipt: Mapping[str, Any], *, out_dir: str | Path | None=None, json_path: str | Path | None=None,
                            markdown_path: str | Path | None=None, html_path: str | Path | None=None) -> dict[str, str]:
    data = redact_data(dict(receipt))
    documents = dict(json=json.dumps(data,indent=2)+'\n',markdown=render_comparison_markdown(data),html=render_comparison_html(data))
    written = {}
    if out_dir is not None:
        directory = Path(out_dir).resolve()
        for name,extension in zip(documents,('json','md','html')):
            path = directory/f'comparison.{extension}'
            _atomic_write_text(path,documents[name])
            written[name] = str(path)
    for name,explicit in zip(documents,(json_path,markdown_path,html_path)):
        if explicit is not None:
            path = Path(explicit).resolve()
            _atomic_write_text(path,documents[name])
            written[name+'_out'] = str(path)
    return written
