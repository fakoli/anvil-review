from __future__ import annotations
import logging, re, threading
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
import urllib.parse
from .case_store import load_case, load_round_record
from .github_app import _field, _integer, _obj, _trim
from .github_client import GitHubAPIError, GitHubAppClient, _unsafe
from .models import CaseRecord, ReviewSummary, RoundRecord
from .queue_store import QueueStore, ReviewJob
from .redact import redact_data, redact_text
from .render import _sanitize_contract_ref_md, format_pr_comment
from .verify import DEFAULT_MAX_INLINE_COMMENTS, Finding, INLINE_ELIGIBLE_SEVERITIES, SEVERITY_RANK, VALID_SIDES, VerificationReport

VALID_CHECK_CONCLUSIONS=frozenset('success action_required neutral failure cancelled'.split())
_LOGGER=logging.getLogger(__name__)
_MAX_CACHED_CHECK_RUNS=1024
_MAX_INLINE_BODY_CHARS=60000
_MAX_CHECK_SUMMARY_CHARS=60000
_MAX_CHECK_TITLE_CHARS=255

def _list(value):
    return value if isinstance(value,Sequence) and not isinstance(value,(str,bytes)) else ()

def _natural(value,minimum=0):
    return _integer(value) and value>=minimum

def _id(response,kind=None):
    value=_obj(response).get('id')
    if _natural(value,1):
        return int(value)
    if kind:
        raise GitHubAPIError(502,f"GitHub {kind} creation response missing valid integer 'id'")

def _clip(text,limit):
    return text if len(text)<=limit else text[:limit-3].rstrip()+'...'

def _sanitize_marker_id(case_id):
    visible = re.sub(r'[\0-\x1f\x7f<>]', '', redact_text(case_id))
    return re.sub('-+', '-', visible)

def _marker(kind,*values):
    for raw in values:
        if isinstance(raw,str):
            value=_sanitize_marker_id(raw).strip()
            if value:
                return f'<!-- anvil-review:{kind}={value} -->'
    if kind=='case':
        raise ValueError('case_id produces an empty comment marker after sanitization')
    return ''

def _url(value,*,base=False,markdown=False):
    url=_trim(value)
    if not url or _unsafe(url) or '\\' in url or (base or markdown) and re.search('[()]',url):
        return None
    parsed=urllib.parse.urlsplit(url)
    if parsed.scheme in ('http','https') and parsed.hostname and '@' not in parsed.netloc and not (base and (parsed.fragment or parsed.query)):
        return redact_text(url)

def _parse(cls,raw):
    if isinstance(raw,cls):
        return raw
    if isinstance(raw,Mapping):
        with suppress(KeyError,TypeError,ValueError):
            return cls.from_dict(raw)

def _report(result,directory):
    report=_parse(VerificationReport,result.get('verification_report'))
    number=result.get('round_number')
    if report is None and directory and _integer(number):
        with suppress(OSError,ValueError):
            report=_parse(VerificationReport,load_round_record(directory,number).verification_report)
    return report

def _summary(result,report):
    state=str(result.get('round_status') or result.get('status') or 'completed').lower().strip()
    summary=_obj(result.get('summary'))
    choice=_trim(summary.get('recommendation')) or (report and report.recommendation) or _trim(result.get('recommendation')) or 'Comment'
    totals=report.counts if report else {}
    counts={}
    for name in ('blockers','should_fix','subtract','nits','suppressed','resolved','dropped'):
        counts[name]=next((v for v in (summary.get(name),totals.get(name)) if _natural(v)),0)
    if report and 'blockers' not in summary and 'blockers' not in totals:
        counts['blockers']=sum(f.severity=='blocker' and f.status not in ('resolved','suppressed') for f in report.verified_findings)
    return state,choice,counts

def _conclusion(state,choice,counts):
    if state=='failed' or choice=='Error':
        return 'failure'
    if state!='skipped':
        if counts['blockers'] or choice=='Changes Requested':
            return 'action_required'
        if choice=='Approve' and state!='degraded':
            return 'success'
    return 'neutral'

def map_check_run_conclusion(result: Mapping[str, Any], *, report: VerificationReport | None=None) -> str:
    return _conclusion(*_summary(result,report))

def select_inline_findings(findings: Sequence[Finding], *, max_inline_comments: int=DEFAULT_MAX_INLINE_COMMENTS) -> list[Finding]:
    if not _integer(max_inline_comments):
        raise ValueError('max_inline_comments must be an integer, not bool')
    if max_inline_comments<1:
        return []
    eligible=(f for f in findings if f.inline_eligible and f.severity in INLINE_ELIGIBLE_SEVERITIES
              and f.status not in ('resolved','suppressed') and f.path and f.path.strip() and f.side in VALID_SIDES
              and _natural(f.line_start,1) and _natural(f.line_end,f.line_start))
    return sorted(eligible,key=lambda f:(-SEVERITY_RANK[f.severity],f.path,f.line_start,f.line_end,f.finding_id))[:max_inline_comments]

def format_inline_comment_body(finding: Finding, *, details_url: str | None=None) -> str:
    severity,identity,title,evidence,fix=(redact_text(value).strip() for value in
        (finding.severity,finding.finding_id,finding.title,finding.evidence,finding.suggested_fix))
    ref=_sanitize_contract_ref_md(finding.contract_ref)
    lines=[f'**[{severity}]** '+(f'`{identity}`: ' if identity else '')+title]
    for label,value in (('Evidence',evidence),('Suggested fix',fix),('Contract ref',ref and f'`{ref}`')):
        if value:
            lines.append(f'**{label}:** {value}')
    if url:=_url(details_url,markdown=True):
        lines.append(f'[View Case File]({url})')
    marker=_marker('finding',finding.fingerprint)
    return _clip((marker+'\n' if marker else '')+redact_text('\n\n'.join(lines)),_MAX_INLINE_BODY_CHARS)

def _inline(result,report,default,url):
    selected=report.counts.get('inline_selected') if report else None
    limit=min(default,selected) if _natural(selected) else default
    for source in (result,result.get('policy'),result.get('repo_policy')):
        value=source.get('max_inline_comments') if isinstance(source,Mapping) else getattr(source,'max_inline_comments',None)
        if _natural(value):
            limit=value
            break
    if report:
        items=report.inline_findings or ([] if _natural(selected) and not selected else report.verified_findings)
    else:
        for field in ('verified_findings','findings'):
            items=[f for raw in _list(result.get(field)) if (f:=_parse(Finding,raw))]
            if items:
                break
    comments=[]
    for f in select_inline_findings(items,max_inline_comments=limit):
        item=dict(path=f.path.strip(),line=f.line_end,side=f.side,body=format_inline_comment_body(f,details_url=url))
        if f.line_start!=f.line_end:
            item.update(start_line=f.line_start,start_side=f.side)
        comments.append(item)
    return comments

def _repo(job):
    name=_trim(getattr(job,'repo_full_name',None) or getattr(job,'repo',None))
    if name:
        return name
    raise ValueError('ReviewJob must include a non-empty repo_full_name')

def _number(job):
    return _field('ReviewJob pr_number',getattr(job,'pr_number',None))

def _terminal(exc):
    return isinstance(exc,GitHubAPIError) and exc.status_code in (404,410,422)

class GitHubReviewPublisher:
    def __init__(self, client: GitHubAppClient, queue_store: QueueStore, *, case_dir: str | Path | None=None,
                 cases_root: str | Path | None=None, public_base_url: str | None=None, defer_case_links: bool=False,
                 check_name: str='Anvil Review', bot_mention: str='@anvil-review', max_inline_comments: int=DEFAULT_MAX_INLINE_COMMENTS,
                 max_comment_pages: int=10, default_installation_id: int | None=None, time_fn: Callable[[], datetime] | None=None) -> None:
        self._client,self._queue_store=client,queue_store
        self._case_dir,self._cases_root=(Path(p).resolve() if p is not None else None for p in (case_dir,cases_root))
        self._public_base_url,self._defer_case_links=_url(public_base_url,base=True),defer_case_links
        self._check_name=check_name.strip() or 'Anvil Review'
        self._bot_mention=redact_text(_trim(bot_mention) or '@anvil-review')
        self._max_inline_comments=int(max_inline_comments) if _natural(max_inline_comments) else DEFAULT_MAX_INLINE_COMMENTS
        self.pages=max(int(max_comment_pages),1)
        self.default,self.clock=default_installation_id,time_fn
        self._lock = threading.Lock()
        self._check_run_locks = {}
        self._check_runs = OrderedDict()

    def _timestamp(self):
        clock=self.clock() if self.clock is not None else datetime.now(timezone.utc)
        if clock.tzinfo is None:
            clock=clock.replace(tzinfo=timezone.utc)
        return clock.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')

    def _installation(self,job,result=None):
        payload=_obj(getattr(job,'payload',None))
        for value in (getattr(job,'installation_id',None),_obj(payload.get('installation')).get('id'),
                      payload.get('installation_id'),_obj(result).get('installation_id'),self.default):
            if _natural(value,1):
                return value
        raise ValueError('Cannot determine positive GitHub installation_id from job payload or publisher settings')

    def _target(self,job,result=None):
        repo,number=_repo(job),_number(job)
        sha=_trim(getattr(job,'head_sha',None))
        if not sha:
            raise ValueError('ReviewJob must include a non-empty head_sha')
        return self._installation(job,result),repo,number,sha,_trim(getattr(job,'job_id',None))

    def _resolve_case_dir(self,case_id: str,result: Mapping[str, Any] | None=None) -> Path | None:
        if self._case_dir:
            return self._case_dir
        paths=[]
        if self._cases_root:
            if not case_id or case_id!=_trim(case_id) or re.search(r'[./\\\0-\x1f\x7f]',case_id):
                return None
            primary=(self._cases_root/case_id).resolve()
            if self._cases_root not in primary.parents:
                return None
            paths.append(primary)
        result=result or {}
        direct=result.get('case_dir')
        if isinstance(direct,(str,Path)) and str(direct).strip() and '\0' not in str(direct):
            paths.append(Path(direct).resolve())
        for key in ('case_html','pr_comment_md','case_md'):
            raw=_obj(result.get('outputs')).get(key)
            if _trim(raw) and '\0' not in raw and Path(raw).name in ('case.html','pr-comment.md','case.md'):
                paths.append(Path(raw).resolve().parent)
        for path in paths:
            if (not self._cases_root or self._cases_root in path.parents) and (path/'case.json').is_file():
                return path
        return paths[0] if paths else None

    @staticmethod
    def _check_run_cache_key(job_id,repo,pr_number,head_sha):
        return ('job',job_id) if job_id else ('head',repo,pr_number,head_sha)

    def _get_check_run_key_lock(self,cache_key):
        with self._lock:
            locks = self._check_run_locks
            if cache_key not in locks:
                for key in tuple(locks):
                    if len(locks) < _MAX_CACHED_CHECK_RUNS:
                        break
                    if not locks[key].locked():
                        del locks[key]
                locks[cache_key] = threading.Lock()
            return locks[cache_key]

    def _cached(self,key,remove=False):
        with self._lock:
            return self._check_runs.pop(key,None) if remove else self._check_runs.get(key)

    def _persisted(self,identity):
        if identity:
            try:
                value=self._queue_store.get_job_check_run_id(identity)
                if _natural(value,1):
                    return value
            except Exception as exc:
                _LOGGER.warning('Failed to read persisted check_run_id for job: %s',redact_text(str(exc)))

    def _check(self,target,receipt,title,summary):
        conclusion = receipt.get('conclusion')
        if conclusion is not None and conclusion not in VALID_CHECK_CONCLUSIONS:
            raise ValueError(f'Unsupported GitHub Check Run conclusion: {conclusion!r}')
        inst,repo,number,sha,identity=target
        key=self._check_run_cache_key(identity,repo,number,sha)
        status='completed' if 'conclusion' in receipt else receipt['status']
        now=self._timestamp()
        options=dict(status=status,conclusion=conclusion,external_id=identity,details_url=receipt['details_url'],
                     output=dict(title=_clip(redact_text(title),_MAX_CHECK_TITLE_CHARS),
                                 summary=_clip(redact_text(summary),_MAX_CHECK_SUMMARY_CHARS)),
                     completed_at=now if status=='completed' else None)
        with self._get_check_run_key_lock(key):
            run=self._cached(key) or self._persisted(identity)
            if run:
                try:
                    run=_id(self._client.update_check_run(inst,repo,run,**options)) or run
                except GitHubAPIError as exc:
                    if exc.status_code!=404:
                        raise
                    self._cached(key,True)
                    run=None
            if not run:
                run=_id(self._client.create_check_run(inst,repo,name=self._check_name,head_sha=sha,started_at=now,**options),'Check Run')
            with self._lock:
                self._check_runs[key]=run
                self._check_runs.move_to_end(key)
                while len(self._check_runs)>_MAX_CACHED_CHECK_RUNS:
                    self._check_runs.popitem(last=False)
            if identity:
                try:
                    self._queue_store.set_job_check_run_id(identity,run)
                except Exception as exc:
                    _LOGGER.warning('Failed to persist check_run_id for job: %s',redact_text(str(exc)))
            receipt['check_run_id']=run

    def _render(self,job,receipt,marker,result,report,folder,prefer,fallback):
        case_id=receipt['case_id']
        sha,repo,pr=receipt['head_sha'],receipt['repo'],receipt['pr_number']
        state,choice,counts=_summary(result,report)
        number=result.get('round_number')
        def render(case,rnd):
            return format_pr_comment(case,rnd,latest_round=rnd,public_base_url=self._public_base_url,case_dir=folder)
        body=None
        if prefer and folder and (folder/'case.json').is_file():
            with suppress(OSError,ValueError):
                case=load_case(folder)
                if case.case_id==case_id and case.rounds:
                    rnd=case.rounds[-1]
                    if rnd.status==state and rnd.head_sha==sha and (not _integer(number) or rnd.round_number==number):
                        body=render(case,rnd)
        if body is None:
            override=_trim(result.get('pr_comment_markdown') or result.get('pr_comment'))
            if override:
                body=override+'\n'
            else:
                summary=report.to_review_summary() if report else ReviewSummary(**counts)
                summary.recommendation=choice
                base=str(getattr(job,'base_ref','') or 'main')
                stamp=str(result.get('created_at') or self._timestamp())
                rnd=RoundRecord(number if _integer(number) else 1,stamp,str(result.get('base_sha') or base),sha,
                    _trim(result.get('prior_head_sha')),str(result.get('harness') or 'anvil-review'),summary=summary,status=state,
                    tier=str(result.get('resolved_tier') or result.get('tier') or 'standard'),review_tier=str(result.get('review_tier') or 'auto'),
                    status_reason=str(result.get('status_reason') or ''),verification_report=report.to_dict() if report else None,
                    notes=list(map(str,result.get('notes') or [])))
                body=render(CaseRecord(case_id,str(result.get('title') or f'Review {repo} PR #{pr}'),repo,base,stamp,[rnd]),rnd)
            if marker not in body:
                body=marker+'\n'+body
        if not self._public_base_url and (link:=_url(receipt['details_url'],markdown=True)) and link not in body:
            body=body.rstrip()+f'\n\n- **Case File Link:** [Open Case File]({link})\n'
        if fallback:
            body=body.rstrip()+'\n\n- **Inline review fallback:** Inline comments could not be anchored on the diff (HTTP 422); all verified findings are summarized above and in the Case File.\n'
        return redact_text(body)

    def _find_comment(self,target,markers):
        for page in range(1,self.pages+1):
            comments=self._client.list_issue_comments(*target[:3],per_page=100,page=page)
            if not isinstance(comments,list):
                return
            for entry in comments:
                item=_obj(entry)
                if str(_obj(item.get('user')).get('type')).strip().lower()=='user' and not item.get('performed_via_github_app'):
                    continue
                if _id(item) and any(marker in str(item.get('body') or '') for marker in markers):
                    return item['id']
            if len(comments)<100:
                break

    def _comment(self,target,receipt,markers,known,text):
        inst,repo,pr,sha,_=target
        body=redact_text(text)
        for discover in (False,True):
            cid=self._find_comment(target,markers) if discover else known
            if cid is not None:
                try:
                    self._client.update_issue_comment(inst,repo,cid,body=body)
                    action='updated'
                    break
                except GitHubAPIError as exc:
                    if exc.status_code!=404:
                        raise
        else:
            cid=_id(self._client.create_issue_comment(inst,repo,pr,body=body),'issue comment')
            action='created'
        self._queue_store.set_living_comment_id(repo,pr,cid,head_sha=sha)
        receipt.update(comment_id=cid,comment_action=action)

    def _labels(self,target,result,warnings):
        labels=list(_list(_obj(result.get('diff_summary')).get('labels') or result.get('labels')))
        if labels:
            try:
                applied=self._client.add_issue_labels(*target[:3],labels=labels)
                wanted=dict.fromkeys(value for item in labels if (value:=_trim(item)))
                names=(_obj(item).get('name') for item in _list(applied))
                return list(dict.fromkeys(name for name in names if isinstance(name,str) and name in wanted)) or list(wanted)
            except Exception as exc:
                warnings.append(redact_text(f'Failed to apply PR labels {labels!r} on {target[1]}#{target[2]}: {type(exc).__name__}: {exc}'))
                _LOGGER.warning('%s',warnings[-1])
        return []

    def _publish(self,status,job,details,result=None,error=None):
        target=self._target(job,result)
        inst,repo,pr,sha,_=target
        stored,existing=self._queue_store.get_or_create_pr_case(repo,pr)
        case=_trim(_obj(result).get('case_id')) or stored
        url=None
        if status=='completed' or not self._defer_case_links:
            url=_url(details)
            if not url and self._public_base_url:
                segment=redact_text(case)
                if segment.strip() not in ('','.','..'):
                    url=self._public_base_url.rstrip('/')+'/cases/'+urllib.parse.quote(segment,safe='')+'/case.html'
        receipt=dict(status=status,repo=repo,pr_number=pr,head_sha=sha,case_id=case,details_url=url)
        subject=f'for `{repo}` PR #{pr} (`{sha[:12]}`).'
        reference=f'Case ID: `{case}`'
        if status in ('queued','in_progress'):
            queued=status=='queued'
            title='Queued review' if queued else 'Review in progress'
            text=('Review queued' if queued else 'Running adversarial review')+' '+subject+'\n'+reference
            if queued and (reason:=_trim(getattr(job,'action_reason',None))):
                text+=f'\nTrigger: `{reason}`'
            self._check(target,receipt,f'{title} for PR #{pr}',text)
            return redact_data(receipt)
        failed=status=='failed'
        if failed:
            reason=redact_text(str(error or 'Review execution failed.'))
            text=f'Review failed {subject}\n\nError: {reason}\n\n{reference}'
            receipt.update(conclusion='failure',error=reason,comment_id=existing,comment_action='skipped')
            self._check(target,receipt,f'Review failed for PR #{pr}',text)
            if result is None and existing is None:
                return redact_data(receipt)
        prefer=result is not None
        fallback=False
        if failed and not self._defer_case_links:
            result=dict(status='failed',round_status='failed',status_reason=reason,summary=dict(recommendation='Error')) | dict(result or {})
        if not (failed and self._defer_case_links):
            folder=self._resolve_case_dir(case,result)
            report=_report(result,folder)
        if not failed:
            state,choice,counts=_summary(result,report)
            conclusion=map_check_run_conclusion(result,report=report)
            comments=[] if state in ('failed','skipped') else _inline(result,report,self._max_inline_comments,url)
            warnings=[]
            review=None
            if comments:
                try:
                    review=_obj(self._client.create_pull_request_review(inst,repo,pr,commit_id=sha,event='COMMENT',comments=comments)).get('id')
                except GitHubAPIError as exc:
                    if exc.status_code!=422:
                        raise
                    fallback=True
                    warnings.append(redact_text(f'Inline PR review fell back to summary-only after GitHub HTTP 422: {exc.message}'))
            receipt.update(conclusion=conclusion,inline_attempted=len(comments),inline_posted=0 if fallback else len(comments),
                           inline_fallback_used=fallback,review_id=review if _integer(review) else None,warnings=warnings)
        marker=_marker('case',case,stored)
        markers={marker,_marker('case',stored)}
        body=marker+'\n'+text if failed and self._defer_case_links else self._render(job,receipt,marker,result,report,folder,prefer,fallback)
        self._comment(target,receipt,markers,existing,body)
        if not failed:
            lines=[f'Recommendation: **{choice}** (round status: `{state}`, conclusion: `{conclusion}`).',
                   ' | '.join(f"{key.replace('_',' ').capitalize()}: {value}" for key,value in counts.items()),reference]
            if fallback:
                lines.append('Note: Inline review comments returned HTTP 422; summary-only fallback applied.')
            if reason:=_trim(result.get('status_reason')):
                lines.append('Reason: '+reason)
            self._check(target,receipt,f'{choice} ({state})','\n\n'.join(lines))
            receipt['labels_applied']=self._labels(target,result,warnings)
        return redact_data(receipt)

    def on_queued(self, job: ReviewJob, *, details_url: str | None=None) -> dict[str, Any]:
        return self._publish('queued',job,details_url)

    def on_in_progress(self, job: ReviewJob, *, details_url: str | None=None) -> dict[str, Any]:
        return self._publish('in_progress',job,details_url)

    def on_completed(self, job: ReviewJob, result: Mapping[str, Any], *, details_url: str | None=None) -> dict[str, Any]:
        return self._publish('completed',job,details_url,result)

    def on_failed(self, job: ReviewJob, error: str, *, result: Mapping[str, Any] | None=None, details_url: str | None=None) -> dict[str, Any]:
        return self._publish('failed',job,details_url,result,error)

    def _cancel(self,job):
        inst,repo,pr,sha,identity=self._target(job)
        key=self._check_run_cache_key(identity,repo,pr,sha)
        summary = redact_text(f'Interrupted by a server restart. Comment `{self._bot_mention}` to re-run.')
        output=dict(title=_clip('Review interrupted',_MAX_CHECK_TITLE_CHARS),summary=_clip(summary,_MAX_CHECK_SUMMARY_CHARS))
        options=dict(status='completed',conclusion='cancelled',external_id=identity,output=output,completed_at=self._timestamp())
        closed,failed,terminal=[],[],[]
        receipt=dict(repo=repo,pr_number=pr,head_sha=sha,status='completed',conclusion='cancelled',closed_check_run_ids=closed,
                     failed_check_run_ids=failed,cleanup_complete=True,source='persisted')
        with self._get_check_run_key_lock(key):
            known=getattr(job,'check_run_id',None)
            if not _natural(known,1):
                known=self._persisted(identity) or (identity and self._cached(key))
            if known:
                try:
                    self._client.update_check_run(inst,repo,known,**options)
                except GitHubAPIError as exc:
                    if exc.status_code!=404:
                        raise
                else:
                    closed.append(known)
                    self._cached(key,True)
                    return receipt
            app=self._client.numeric_app_id
            runs=self._client.list_check_runs(inst,repo,sha,check_name=self._check_name,app_id=app,filter_mode='all')
            matches={}
            for item in runs:
                run=_id(item)
                if not run or str(item.get('status')).strip().lower()=='completed' or _trim(item.get('name')) not in (None,self._check_name):
                    continue
                owner=_obj(item.get('app')).get('id')
                if app is not None and (not _integer(owner) or owner!=app):
                    continue
                external=_trim(item.get('external_id'))
                if (external is None and app is not None) or (external and external==identity):
                    matches[run]=None
            for run in matches:
                try:
                    self._client.update_check_run(inst,repo,run,**options)
                    closed.append(run)
                except Exception as exc:
                    fatal=_terminal(exc)
                    (terminal if fatal else failed).append(run)
                    message='Terminal failure closing' if fatal else 'Failed to cancel'
                    _LOGGER.warning('%s orphaned Check Run %s: %s',message,run,redact_text(str(exc)))
            self._cached(key,True)
            receipt.update(source='fallback',cleanup_complete=not failed,terminal_failed_check_run_ids=terminal)
            if terminal and not (closed or failed):
                receipt.update(status='terminal_error',conclusion=None)
            return receipt

    def on_interrupted(self, job: ReviewJob) -> dict[str, Any]:
        try:
            return redact_data(self._cancel(job))
        except Exception as exc:
            fatal=isinstance(exc,ValueError) or _terminal(exc)
            message=redact_text(str(exc))
            _LOGGER.warning('Failed to close interrupted Check Run%s: %s',' (terminal)' if fatal else '',message)
            return redact_data(dict(status='terminal_error' if fatal else 'error',cleanup_complete=fatal,error=message))

    def get_pull_request_review_comment(self, job: ReviewJob, *, comment_id: int) -> dict[str, Any] | None:
        try:
            repo=_repo(job)
            raw=self._client.get_pull_request_review_comment(self._installation(job),repo,_field('comment_id',comment_id))
            if isinstance(raw,Mapping):
                return dict(raw)
        except Exception as exc:
            _LOGGER.warning('Failed to fetch PR review comment %s: %s',comment_id,redact_text(str(exc)))

    def publish_review_comment_reply(self, job: ReviewJob, *, comment_id: int, body: str) -> dict[str, Any]:
        try:
            repo,pr,inst=_repo(job),_number(job),self._installation(job)
            _field('comment_id',comment_id)
            text=_clip(redact_text(str(body or '')).strip(),_MAX_INLINE_BODY_CHARS)
            if not text:
                raise ValueError('Review comment reply body must be non-empty')
            result=self._client.create_pull_request_review_comment_reply(inst,repo,pr,comment_id,body=text)
            return redact_data(dict(status='published',repo=repo,pr_number=pr,comment_id=comment_id,reply_id=_id(result),body=text))
        except Exception as exc:
            message=redact_text(str(exc))
            _LOGGER.warning('Failed to publish PR review comment reply for comment %s: %s',comment_id,message)
            return redact_data(dict(status='error',repo=getattr(job,'repo_full_name',None),pr_number=getattr(job,'pr_number',None),
                                    comment_id=comment_id,reply_id=None,error=message))
