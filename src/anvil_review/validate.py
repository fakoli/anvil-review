from __future__ import annotations

import json
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .redact import redact_text

from .eval_harness import (load_corpus_manifest, EvalConfigError, TARGET_PRECISION_PCT, TARGET_RECALL_PCT,
                           TARGET_CLEAN_FPR_PCT, TARGET_STANDARD_P50_S)

VALIDATE_SCHEMA_VERSION = '1.0'


def _object(path,label):
    if not path.is_file():
        return {}, label+' file not found'
    try:
        data = json.loads(path.read_text(encoding='utf8'))
    except (OSError,UnicodeDecodeError,json.JSONDecodeError) as error:
        return {}, f'Failed to parse {label} JSON: {error}'
    return (data,None) if isinstance(data,dict) else ({},label+' JSON root must be an object')


def _table(value):
    return value if isinstance(value,Mapping) else {}


class _Report:
    def __init__(self,kind,path):
        self.kind = kind
        self.path = Path(path).resolve()
        self.rows = []

    def check(self,key,title,ok,reason):
        self.rows.append(dict(id=key,name=title,passed=bool(ok),detail=redact_text(reason)))

    def result(self,**metadata):
        total = len(self.rows)
        passed = sum(row['passed'] for row in self.rows)
        return dict(schema_version=VALIDATE_SCHEMA_VERSION,ok=0<total==passed,target_kind=self.kind,
                    target_path=self.path.name,passed_count=passed,failed_count=total-passed,
                    checks=self.rows,metadata=metadata)

    def read(self,label,identifier):
        data, error = _object(self.path,label)
        self.check(identifier,label+' parses as JSON object',not error,error or 'Valid JSON object')
        return None if error else data

    def schema(self,data):
        version = data.get('schema_version')
        self.check('schema_version',"schema_version == '1.0'",version=='1.0',f'schema_version={version!r}')

    def metrics(self,data,precision,recall,fpr,latency,target=''):
        values = {}
        for name,limit,missing in [('precision_pct',precision,-1),('recall_pct',recall,-1),
                                   ('clean_pr_fpr_pct',fpr,101),('p50_latency_s',latency,1000000)]:
            value = values[name] = int(data.get(name,missing))
            unit = 's' if name.endswith('_s') else '%'
            comparison = '>=' if missing<0 else '<='
            self.check(name,('Target ' if target else '')+f'{name} {comparison} {limit}',
                       value>=limit if missing<0 else value<=limit,(target or 'observed=')+str(value)+unit)
        return values


def _check_repos(report,cases):
    errors, leaks = [], []
    for entry in cases:
        if not entry.repo_path:
            continue
        directory = Path(entry.repo_path)
        if not directory.is_absolute():
            directory = (report.path.parent/directory).resolve()
        prefix = entry.case_id+': '
        if not directory.exists():
            errors.append(prefix+'missing repo')
            continue

        def git(*args):
            return subprocess.run(['git','-C',str(directory),*args],timeout=15,text=True,capture_output=True)

        for ref in (entry.base_ref,entry.head_ref):
            if git('rev-parse','--verify',ref+'^{commit}').returncode:
                errors.append(prefix+f'unresolved ref {ref!r}')
        fix = _table(entry.metadata).get('fix_sha')
        if isinstance(fix,str) and (sha:=fix.strip()):
            if not git('merge-base','--is-ancestor',sha,entry.head_ref).returncode:
                leaks.append(prefix+'fix_sha is ancestor of head_ref')
            refs = git('for-each-ref','--contains='+sha)
            if not refs.returncode and refs.stdout.strip():
                leaks.append(prefix+'fix_sha reachable from refs')
    report.check('repo_refs_resolvable','All local corpus repo paths and refs resolve',not errors,
                 '; '.join(errors[:5]) or 'All checked refs resolved')
    report.check('fix_sha_cleanroom','No annotated fix_sha leaked into head_ref or refs',not leaks,
                 '; '.join(leaks[:5]) or 'No fix_sha leakage detected')


def validate_corpus_manifest(manifest_path: str | Path, *, min_defect_prs: int=15, min_clean_prs: int=5,
                             check_repos: bool=False) -> dict[str,Any]:
    report = _Report('corpus_manifest',manifest_path)
    title = 'Corpus manifest loads and computes digest'
    try:
        corpus = load_corpus_manifest(report.path)
    except EvalConfigError as error:
        report.check('manifest_parse',title,False,str(error))
        return report.result()
    report.check('manifest_parse',title,True,f'corpus_id={corpus.corpus_id} version={corpus.version} digest={corpus.corpus_digest[:12]}')
    for key,label,limit in [('defect_pr_count','Defect',min_defect_prs),('clean_control_count','Clean control',min_clean_prs)]:
        count = getattr(corpus,key)
        report.check(key,f'{label} PR count >= {limit}',count>=limit,f'observed {key}={count}')
    groups = (set(),set())
    for case in corpus.cases:
        groups[bool(case.is_clean_control)].add((case.repo_path or '',case.base_ref,case.head_ref))
    common = sorted(groups[0].intersection(groups[1]))
    report.check('defect_clean_disjoint','Defect and clean control PR targets are disjoint',not common,
                 f'Overlapping keys: {common[:3]}' if common else 'No overlap')
    if check_repos:
        _check_repos(report,corpus.cases)
    return report.result(**corpus.summary_dict())


def validate_eval_receipt(receipt_path: str | Path, *, manifest_path: str | Path | None=None, profile: str | None=None,
                          min_precision_pct: int=TARGET_PRECISION_PCT, min_recall_pct: int=TARGET_RECALL_PCT,
                          max_clean_fpr_pct: int=TARGET_CLEAN_FPR_PCT, max_p50_latency_s: int=TARGET_STANDARD_P50_S,
                          allow_simulated: bool=False, allow_non_independent: bool=False, max_failed_cases: int=0,
                          max_adjudication_errors: int=0) -> dict[str,Any]:
    report = _Report('eval_receipt',receipt_path)
    data = report.read('Eval receipt','receipt_parse')
    if data is None:
        return report.result()
    report.schema(data)
    status = str(data.get('status') or '')
    report.check('status_measured','Receipt status satisfies authenticity rule',
                 status=='measured' or allow_simulated and status in ('mock','simulated'),
                 f'status={status!r} allow_simulated={allow_simulated}')
    judge = data.get('independent_judge')
    report.check('independent_judge','Independent non-self judge enforced',judge is True or allow_non_independent,
                 f'independent_judge={judge!r}')
    digest = str(_table(data.get('corpus')).get('digest') or '')
    matches = bool(digest)
    reason = 'digest='+digest[:12] if digest else 'missing corpus.digest'
    if digest and manifest_path is not None:
        try:
            expected = load_corpus_manifest(manifest_path).corpus_digest
            matches, reason = digest==expected, f'receipt={digest[:12]} manifest={expected[:12]}'
        except EvalConfigError as error:
            matches, reason = False,str(error)
    report.check('corpus_digest','Corpus digest is present and matches manifest',matches,reason)
    selected = data.get('selected_profile')
    if profile is not None:
        row = _table(data.get('profiles')).get(profile)
        if isinstance(row,Mapping):
            selected = row.get('selected_profile')
        elif _table(selected).get('profile')!=profile:
            selected = None
    present = isinstance(selected,Mapping)
    report.check('target_profile_present','Evaluated profile metrics present',present,
                 f"profile={selected.get('profile')!r}" if present else f"Could not resolve profile={profile or 'selected_profile'!r}")
    if not present:
        return report.result()
    values = report.metrics(selected,min_precision_pct,min_recall_pct,max_clean_fpr_pct,max_p50_latency_s)
    errors = selected.get('adjudication_errors') or []
    for key,value,limit in [('failed_cases',int(selected.get('failed_cases',0)),max_failed_cases),
                            ('adjudication_errors',len(errors) if isinstance(errors,list) else int(errors),max_adjudication_errors)]:
        report.check(key,f'{key} <= {limit}',value<=limit,f'observed={value}')
    return report.result(profile=selected.get('profile'),**values)


def validate_comparison_receipt(receipt_path: str | Path, *, candidate: str | None=None,
                                min_precision_pct: int=TARGET_PRECISION_PCT, min_recall_pct: int=TARGET_RECALL_PCT,
                                max_clean_fpr_pct: int=TARGET_CLEAN_FPR_PCT, max_p50_latency_s: int=TARGET_STANDARD_P50_S,
                                require_no_degraded: bool=True, require_winner: bool=False) -> dict[str,Any]:
    report = _Report('comparison_receipt',receipt_path)
    data = report.read('Comparison receipt','comparison_parse')
    if data is None:
        return report.result()
    kind = data.get('kind')
    report.check('kind_valid','Comparison kind is diff_comparison or corpus_comparison',
                 kind in {'diff_comparison','corpus_comparison'},f'kind={kind!r}')
    report.schema(data)
    raw = data.get('candidates')
    rows = [row for row in raw if isinstance(row,Mapping)] if isinstance(raw,list) else []
    names = [str(row.get('name') or '') for row in rows]
    report.check('candidate_count','At least 2 distinct candidates evaluated',len(names)==len(set(names))>=2,f'candidates={names}')
    base = str(data.get('baseline') or '')
    report.check('baseline_valid','Baseline candidate present',base and base in names,f'baseline={base!r}')
    decision = _table(data.get('decision'))
    if kind=='diff_comparison':
        target = _table(data.get('target'))
        a,b = (target.get(key) or '' for key in ('base_sha','head_sha'))
        report.check('shared_target','Shared diff base_sha and head_sha recorded',a and b,
                     f'base={str(a)[:12]} head={str(b)[:12]}')
        bad = [row.get('name') for row in rows if row.get('degraded')]
        report.check('no_degraded','All candidates completed without degradation',not require_no_degraded or not bad,
                     f'degraded={bad}' if bad else 'All completed cleanly')
        issues = _table(data.get('adjudication')).get('errors') or []
        report.check('adjudication_errors','No cross-family adjudication errors',not issues,f'errors={len(issues)}')
    if kind=='corpus_comparison':
        digest = _table(data.get('corpus')).get('digest')
        report.check('shared_corpus','Shared frozen corpus digest recorded',digest,'digest='+str(digest or '')[:12])
        bad = [row.get('name') for row in rows if any(int(row.get(k,0))>0 for k in ('degraded_cases','failed_cases'))]
        report.check('no_degraded','All candidates ran without degraded or failed corpus cases',not require_no_degraded or not bad,
                     f'degraded_or_failed={bad}' if bad else 'All clean')
        chosen = candidate or decision.get('recommended_candidate')
        winner = next((row for row in rows if row.get('name')==chosen),None)
        if candidate is not None or require_winner:
            report.check('winner_selected','Target or winning candidate exists',winner is not None,f'target={chosen!r}')
        if winner is not None:
            report.metrics(winner,min_precision_pct,min_recall_pct,max_clean_fpr_pct,max_p50_latency_s,f'{chosen}: ')
    return report.result(kind=kind,baseline=base,decision=decision)


def _host(record):
    row = _table(record)
    proof = _table(row.get('sandbox_receipt'))
    return bool(str(row.get('execution_mode')) in ('host','mixed') or proof.get('host_attested_stages')
                or proof.get('teardown_status')=='host_attested'
                or any(_table(stage).get('harness')=='host' for stage in _table(row.get('stages')).values()))


def validate_case_dir(case_dir: str | Path, *, require_completed: bool=True, check_redaction: bool=True,
                      allow_host_delegated: bool=False) -> dict[str,Any]:
    report = _Report('case_dir',case_dir)
    root = report.path
    exists = root.is_dir()
    report.check('case_dir_exists','Case directory exists',exists,'Exists' if exists else 'Directory not found')
    if not exists:
        return report.result()
    missing = [f for f in ('case.json','case.html','case.md','pr-comment.md','assets/style.css') if not (root/f).is_file()]
    report.check('bundle_files','All required rendered Case File artifacts exist',not missing,
                 f'Missing: {missing}' if missing else 'All present')
    case,error = _object(root/'case.json','case.json')
    rounds = case.get('rounds') or []
    index = len(rounds)
    report.check('case_json_valid','case.json parses cleanly',rounds,error or f'rounds={index}')
    current,error = _object(root/f'rounds/round-{index or 1:02d}/round.json','round.json')
    mode = str(current.get('execution_mode') or 'cli')
    status = str(current.get('status') or '')
    receipt = _table(current.get('sandbox_receipt'))
    verified = receipt.get('custody_verified')
    latest_host = _host(current)
    if latest_host or isinstance(rounds,list) and any(map(_host,rounds)):
        report.check('host_delegated','Host-delegated round explicitly allowed via --allow-host-delegated',allow_host_delegated,
                     f'Allowed (execution_mode={mode!r})' if allow_host_delegated else
                     f'Host-delegated round (execution_mode={mode!r}) requires --allow-host-delegated')
    ok,title = verified is True,'Latest round.json has custody_verified=True'
    if latest_host and allow_host_delegated:
        teardown = receipt.get('teardown_status')
        if mode=='host':
            ok = verified is False and teardown=='host_attested'
            title = 'Latest round.json records honest host attestation'
        elif mode=='mixed':
            stages = _table(receipt.get('stages')).values()
            ok = (verified is False and teardown not in {'failed','teardown_failed','timed_out','cancelled'}
                  and all(stage.get('custody_verified') is True for stage in stages if isinstance(stage,Mapping)))
            title = 'Latest mixed round.json records honest host attestation and CLI custody'
        else:
            ok,title = False,'Latest round.json has valid host execution_mode'
    report.check('round_custody',title,not error and ok,
                 error or f'round={index} execution_mode={mode!r} custody_verified={verified}')
    report.check('round_status','Latest round completed cleanly' if require_completed else 'Latest round status present',
                 status=='completed' if require_completed else status,f'status={status!r}')
    if check_redaction:
        leaks = []
        for name in ('case.json','case.md','pr-comment.md','case.html'):
            path = root/name
            if path.is_file():
                content = path.read_text(encoding='utf8',errors='replace')
                if content!=redact_text(content):
                    leaks.append(name)
        report.check('redaction_clean','Rendered outputs contain zero unredacted secrets',not leaks,
                     f'Unredacted tokens found in: {leaks}' if leaks else 'Clean')
    return report.result(round_number=index,round_status=status,execution_mode=mode)


def combine_validation_reports(reports: Sequence[Mapping[str,Any]]) -> dict[str,Any]:
    rows = list(map(dict,reports))
    totals = {key:sum(int(row.get(key,0)) for row in rows) for key in ('passed_count','failed_count')}
    return dict(schema_version=VALIDATE_SCHEMA_VERSION,ok=bool(rows) and all(row.get('ok') for row in rows),
                target_count=len(rows),**totals,reports=rows)
