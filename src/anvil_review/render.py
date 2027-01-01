from __future__ import annotations

import re
from collections.abc import Mapping
from html import escape
from pathlib import Path
from urllib.parse import quote

from ._markdown import inline, markdown_to_html, safe_url
from .case_store import case_lock, _atomic_write_text, _resolve_contained_path, _validate_stage_name
from .models import CaseRecord, RoundRecord, STAGE_ORDER
from .pricing import format_cost_usd
from .redact import redact_data, redact_text


_CSS = """:root{color-scheme:light dark;--card:#161d26;--card-alt:#1b2430;--code-bg:#0b1016;--bg:#0f1419;--fg:#e6edf3;--muted:#8b949e;--border:#2a3542;--accent:#f0883e;--info:#58a6ff;--ok:#3fb950;--warn:#d29922;--bad:#f85149}
@media (prefers-color-scheme: light){
:root{--card:white;--card-alt:#f8fafc;--code-bg:#f0f3f6;--bg:#f6f8fa;--fg:#1f2328;--muted:#59636e;--border:#d0d7de;--accent:#bc4c00;--info:#0969da;--ok:#1a7f37;--warn:#9a6700;--bad:#cf222e}}
*{box-sizing:border-box}
body{max-width:1060px;padding:0 1.25rem;margin:2rem auto;background:var(--bg);color:var(--fg);font:1rem/1.55 ui-sans-serif,system-ui,sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
hr,.dropped-item{border:0;border-top:1px solid var(--border)}hr{margin:1.25rem 0}.dropped-item{padding:.5rem 0}
.card,.banner,.counts-bar,.finding-card,.audit-details,pre{border-radius:8px;border:1px solid var(--border);background:var(--card-alt);padding:.65rem .9rem;margin:.75rem 0}
.card{padding:1.15rem 1.3rem;background:var(--card);margin:0 0 1.25rem;border-radius:10px}
.round-header,.badge-row,.counts-bar{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}
.counts-bar{padding:.6rem .85rem;gap:.65rem 1.1rem;font-size:.92rem}
.round-header h2{margin:0 .35rem 0 0}.round-header{margin-bottom:.5rem}.badge-row{gap:.4rem;margin:.4rem 0}
.badge,.pill{display:inline-block;padding:.14rem .55rem;border-radius:999px;font-size:.8rem;font-weight:600;background:var(--card-alt);border:1px solid var(--border)}
.ok{--tone:var(--ok)}.warn,.sev-should_fix{--tone:var(--warn)}.bad,.sev-blocker{--tone:var(--bad)}.info,.sev-subtract{--tone:var(--info)}.sev-nit{--tone:var(--muted)}
span:is(.ok,.warn,.bad,.info){color:var(--tone);border-color:var(--tone)}
.banner,.finding-card{border-left:4px solid var(--tone,var(--border))}
.meta,.finding-citation,.muted,blockquote{color:var(--muted)}.meta,.finding-citation,.dropped-item{font-size:.9rem}
blockquote{margin:.75rem 0;padding:.35rem .9rem;background:var(--card-alt);border-left:3px solid var(--accent)}
.finding-section{margin-top:1.1rem}.finding-section h3{margin-bottom:.6rem}
.finding-card{padding:.85rem 1rem;margin-top:0}.finding-citation{font-size:.88rem;margin-bottom:.45rem}.finding-title{font-weight:650;margin:.35rem 0}
.finding-fields{margin-top:.5rem;font-size:.92rem}.finding-fields p{margin:.3rem 0}
.audit-details{margin:.9rem 0 0}.audit-details summary{font-weight:600;cursor:pointer}
pre,code{background:var(--code-bg);font-size:.88em;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
code{padding:.1rem .3rem;border-radius:4px}pre code{padding:0;background:transparent}
pre{padding:.85rem;margin:1em 0}pre,.table-scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;margin:.75rem 0}
th,td{padding:.5rem .65rem;border-bottom:1px solid var(--border);text-align:left}
.align-center{text-align:center}.align-right{text-align:right}.align-left{text-align:left}
"""

_TITLES = dict(charter_gate='Charter & Scope Gate',explorer='Explorer / Amendment Dossier',
               value_charter='Value & Charter Analysis',subtraction='Subtraction & Simplicity',
               contracts_hygiene='Contracts & Hygiene',simplicity_scope='Simplicity & Scope',
               contracts_simplicity='Contracts & Simplicity',correctness_invariants='Code Correctness & Invariants',
               contracts_gates='Contracts, Docs & Gates',code_correctness='Code Correctness & Invariants',
               evidence_provenance='Evidence & Claim Provenance',verifier_judge='Skeptical Verification Judge',
               verification_plan='Post-Approve Verification Plan')
_PLAN = [('ab_configurations','A/B Configurations',False),('repo_commands','Repository Commands',True),
         ('observability_metrics','Observability Metrics',True),('referenced_files','Verified Referenced Files',True),
         ('stop_criteria','Stop / Do-Not-Run Criteria',False)]
_COUNTS = dict(blockers='Blockers',should_fix='Should Fix',subtract='Subtract',nits='Nits',verified='Verified',
               suppressed='Suppressed',resolved='Resolved',inline_selected='Inline',dropped='Dropped')
_HOST = 'Host-delegated review (operator-attested)'
_CONTROL = re.compile(r'[\x00-\x1f\x7f]')


def _sanitize_public_base_url(public_base_url: str | None) -> str | None:
    return safe_url(public_base_url,public=True)


def _line(text,limit=180,*,contract=False):
    value = ' '.join(redact_text(text).split())
    if contract:
        value = _CONTROL.sub('',value).strip()
    return value if len(value)<=limit else value[:limit-1].rstrip()+'…'


def _sanitize_contract_ref_md(contract_ref: str | None, *, max_len: int=240) -> str:
    return re.sub('[`<>]','',_line(contract_ref,max_len,contract=True)) if isinstance(contract_ref,str) else ''


def _plain(text,limit=180):
    return _line(text,limit).replace('`','')


def _md(text,limit=180):
    return '`'+_plain(text,limit)+'`'


def _angle(text):
    return text.replace('<','&lt;').replace('>','&gt;')


def _code(text):
    return '<code>'+escape(str(text))+'</code>'


def _safe_path(value):
    path = value.strip() if isinstance(value,str) else ''
    if not (_CONTROL.search(path) or ':' in path or '\\' in path or {'','.','..'}.intersection(path.split('/'))):
        return path


def _source(root,value):
    relative = _safe_path(value)
    if not relative:
        return None,None
    path = None
    if root:
        try:
            path = _resolve_contained_path(root,relative)
        except ValueError:
            return None,None
        if not path.is_file():
            return None,None
        relative = path.relative_to(root).as_posix()
    return path,quote(relative) if _safe_path(relative) and safe_url(relative) else None


def _info(raw,field):
    data = raw.get(field)
    if isinstance(data,Mapping):
        return data


def _items(data,key):
    values = data.get(key) or []
    return [value.strip() for value in values if isinstance(value,str) and value.strip()]


def _citation(item):
    start,end = item.line_start,item.line_end
    location = item.path or '(unlocated)'
    if start is not None:
        location = f'{item.path}:{start}'
        if end not in (start,None):
            location += f'-{end}'
    return location+(f' ({item.side})' if item.side else '')


def _fields(item):
    return [('Evidence',item.evidence),('Why it matters',item.why_it_matters),
            ('Suggested fix',item.suggested_fix),('Verification proof',item.verification_proof)]


class _RoundView:
    def __init__(self,rnd):
        self.rnd = rnd
        self.report = None
        self.count = rnd.summary.to_dict()
        self.verdict = self.count.pop('recommendation')
        raw = rnd.verification_report
        if isinstance(raw,Mapping):
            from .verify import VerificationReport
            try:
                self.report = VerificationReport.from_dict(raw)
            except (ValueError,KeyError,TypeError):
                pass
        else:
            raw = {}
        report = self.report
        if report is not None:
            self.verdict = report.recommendation
            counts = self.count
            counts.update(verified=len(report.verified_findings),suppressed=len(report.suppressed_findings),
                          resolved=len(report.resolved_findings),inline_selected=len(report.inline_findings),
                          dropped_deterministic=len(report.dropped_deterministic),
                          dropped_judge=report.dropped_judge_count or len(report.dropped_judge))
            for key in counts:
                counts[key] = int(report.counts.get(key,counts[key]))
            if 'dropped' not in report.counts:
                counts['dropped'] = counts['dropped_judge']+counts['dropped_deterministic']
        self.receipt = receipt = rnd.sandbox_receipt or {}
        self.host = (rnd.execution_mode in ('host','mixed') or receipt.get('teardown_status')=='host_attested'
                     or bool(receipt.get('host_attested_stages')) or any(a.harness=='host' for a in rnd.stages.values()))
        self.gate = rnd.status_reason=='charter_gate_stopped'
        gate = _info(raw,'charter_gate') or {}
        self.gate_summary = str(gate.get('summary_markdown') or raw.get('summary_markdown') or '').strip()
        self.subsystems,self.split,self.refs = (_items(gate,k) for k in ('subsystems_touched','split_recommendations','contract_refs'))
        plan = _info(raw,'verification_plan')
        self.plan = plan is not None
        if self.plan:
            self.summary = str(plan.get('summary') or '').strip()
            self.parts = [(label,code,_items(plan,key)) for key,label,code in _PLAN if isinstance(plan.get(key),list) and plan[key]]
        self.audit = _info(rnd.diff_summary,'security_audit')
        if self.audit is not None:
            count = self.audit.get('neutralized_markers_count')
            self.neutralized = count if type(count)==int and count>=0 else 0
        self.adjudicator = 'independent' if rnd.diff_summary.get('adjudicator_independent') else 'same-model'
        costs = rnd.cost_summary or {}
        self.over = costs.get('cap_exceeded')
        cap = costs.get('max_cost_usd')
        self.cap = format_cost_usd(cap) if cap is not None else ''
        self.cost = format_cost_usd(rnd.cost_usd) if rnd.cost_usd is not None or self.cap else ''
        self.breakdown = f"(judge={self.count['dropped_judge']}, deterministic={self.count['dropped_deterministic']})"

    def security(self,html=False):
        base,blind,fenced = ('yes' if self.audit.get(key,default) else 'no' for key,default in
            [('base_sha_policy_isolated',True),('pr_body_blind_code_isolated',True),('repo_activity_fenced',False)])
        if html:
            return (f'base-SHA policy isolated ({_code(base)}) · blind code stages / {_code("pr_body")} excluded ({_code(blind)}) · '
                    f'repo activity fenced ({_code(fenced)}) · neutralized markers: {_code(self.neutralized)}')
        return (f'- **Untrusted-Content Audit:** base_sha policy isolated (`{base}`) · blind code stages (`pr_body` excluded: `{blind}`) · '
                f'repo activity fenced (`{fenced}`) · neutralized markers: `{self.neutralized}`')

    def plan_lines(self,compact=False):
        lines = []
        if self.plan:
            lines += ['', '### '+_TITLES['verification_plan']]
            if self.summary:
                lines += [_angle(_line(self.summary,280))] if compact else [_angle(self.summary),'']
            for title,code,items in self.parts:
                if items:
                    lines.append(f'- **{title}:**')
                    lines.extend('  - '+(_md(text,160) if code else _angle(_line(text,240))) for text in items[:5 if compact else None])
        return lines

    def charter(self,compact):
        lines = ['### Charter & Scope Gate']
        if self.gate_summary:
            lines += [_angle(_line(self.gate_summary,280))] if compact else [_angle(self.gate_summary),'']
        if self.subsystems:
            lines.append('- **Subsystems touched:** '+', '.join(_md(s,60 if compact else 80) for s in self.subsystems[:8 if compact else None]))
        if self.split:
            lines.append('- **Split recommendations:**')
            lines.extend('  - '+_angle(_line(s,160 if compact else 240)) for s in self.split[:5 if compact else None])
        if self.refs:
            lines.append('- **Verified base-SHA contract refs:** '+', '.join(_md(s,120 if compact else 160) for s in self.refs[:8 if compact else None]))
        return lines

    def highlights(self):
        if self.gate:
            return ['',*self.charter(True)]
        if self.report is None:
            return []
        if not self.report.verified_findings:
            summary = self.report.summary_markdown
            return ['', '### Summary',_line(summary,280)] if summary.strip() else []
        from .verify import SEVERITY_RANK
        def rank(item):
            return -SEVERITY_RANK.get(item.severity,-1),item.path,item.line_start,item.finding_id
        lines = ['', '### Key Takeaways']
        for item in sorted(self.report.verified_findings,key=rank)[:5]:
            span = str(item.line_start)+(f'-{item.line_end}' if item.line_start!=item.line_end else '')
            title,why = _line(item.title,100),_line(item.why_it_matters,120)
            ref = _sanitize_contract_ref_md(item.contract_ref)
            lines.append(f'- **[{_md(item.severity)} · {_md(item.status)}] `{_plain(item.path)}:{span}`:** {title}'
                         +(' — '+why if why else '')+(f' (contract: `{ref}`)' if ref else ''))
        return lines

    def comment(self,link,case_id,root):
        rnd = self.rnd
        status = _plain(rnd.status)
        labels = dict(Verdict=self.verdict,Status=rnd.status,Tier=rnd.resolved_tier,Head=rnd.head_sha[:12],
                      Base=rnd.base_sha[:12],Harness=rnd.harness)
        fields = dict(_COUNTS,subtract='Subtract / Simplify',dropped='Dropped on verification')
        lines = [f'## Anvil Review — Round {rnd.round_number}','',
                 '- '+' · '.join(f'**{key}:** {_md(value)}' for key,value in labels.items()),
                 '- '+' · '.join(f'**{label}:** {self.count[key]}' for key,label in fields.items()
                                 if key not in ('verified','inline_selected'))+' '+self.breakdown.replace('=',': ')]
        if self.host:
            lines.append(f'- **Execution notice:** {_HOST} (`execution_mode={_plain(rnd.execution_mode)}`)')
        if self.audit is not None:
            lines.append(self.security())
        if self.cost:
            cap = f' (cap `{self.cap}`'+(' · EXCEEDED' if self.over else '')+')' if self.cap else ''
            lines.append(f'- **Review Cost:** `{self.cost}`'+cap)
        if self.gate:
            lines.append('- **Charter & Scope Gate:** Stopped before Stage 1/2/3 (`charter_gate_stopped`) · **Recommendation:** `Comment`')
        elif rnd.status_reason or rnd.status in ('skipped','degraded','failed'):
            reason = _line(rnd.status_reason or f'Round ended with status={status}',200)
            lines.append(f'- **Round notice ({status}):** {reason}')
        if link:
            links = f'- **Reports:** [Open Case File]({link}/case.html)'
            judge = rnd.stages.get('verifier_judge')
            if judge and rnd.status not in ('skipped','failed'):
                _,relative = _source(root,judge.report_relpath)
                if relative:
                    links += f' · [Latest Judge Report]({link}/{relative})'
            lines.append(links)
        else:
            lines.append(f'- **Case File:** {_md(case_id)} (Round {rnd.round_number})')
        return lines+self.highlights()+self.plan_lines(True)

    def markdown(self,links):
        rnd = self.rnd
        lines = [f'## Round {rnd.round_number} (`{rnd.head_sha[:12]}`)','',f'- **Recommendation:** {self.verdict}',
                 f'- **Status:** `{rnd.status}` · **Tier:** `{rnd.resolved_tier}` (requested `{rnd.review_tier}`) · **Sandbox:** `{rnd.sandbox_backend}`']
        if self.host:
            lines += [f'> **{_HOST}:** execution_mode=`{rnd.execution_mode}`','']
        if rnd.status_reason:
            lines.append('- **Status reason:** '+rnd.status_reason)
        if self.receipt:
            lines.append(f"- **Sandbox receipt:** custody_verified={bool(self.receipt.get('custody_verified'))}, teardown_status={self.receipt.get('teardown_status','unknown')}")
        if rnd.policy_warnings:
            lines.append('- **Policy warnings:** '+'; '.join(rnd.policy_warnings))
        if self.audit is not None:
            lines.append(self.security())
        if {'adjudicator_independent','convergence_guard_active'} & rnd.diff_summary.keys():
            guard = 'active' if rnd.diff_summary.get('convergence_guard_active') else 'inactive'
            lines.append(f'- **Adjudication:** `{self.adjudicator}` · **Convergence Guard:** `{guard}`')
        if self.cost:
            cap = f' / cap `{self.cap}`'+(' (EXCEEDED)' if self.over else '') if self.cap else ''
            lines.append(f'- **Cost:** `{self.cost}`'+cap)
        lines += ['- **Counts:** '+', '.join(f'{key}={self.count[key]}' for key in _COUNTS if key!='inline_selected')+' '+self.breakdown,'']
        if self.gate:
            lines += [f'> **Charter & Scope Gate (stopped early):** Recommendation=`Comment` · Status=`{rnd.status}` (`charter_gate_stopped`)',
                      '',*self.charter(False),'']
        report = self.report
        if report is not None:
            if not self.gate and report.summary_markdown.strip():
                lines += [report.summary_markdown.strip(),'']
            lines.append('### Verified Findings')
            if not report.verified_findings:
                lines.append('None.')
            for item in report.verified_findings:
                stages = ', '.join(item.source_stages) or 'none'
                lines.append(f'- **[{item.severity} / {item.status}] `{_citation(item)}`** {item.title} '
                             f'(id=`{item.finding_id}`, fp=`{item.fingerprint}`, stages={stages})')
                lines.extend(f'  - {key}: {value}' for key,value in _fields(item))
                if ref := _sanitize_contract_ref_md(item.contract_ref):
                    lines.append(f'  - Contract ref: `{ref}`')
            lines.append('')
            for kind,items in [('suppressed',report.suppressed_findings),('resolved',report.resolved_findings)]:
                if items:
                    lines.append('### '+kind.title()+' Findings')
                    for item in items:
                        suffix = f" (rule={item.suppression_rule or 'policy'})" if kind=='suppressed' else ''
                        lines.append(f'- `[{kind}]` `{_citation(item)}` {item.title}'+suffix)
                    lines.append('')
            lines.append('### Dropped on verification '+self.breakdown)
            drops = [f"- [{kind}] `{_citation(item)}` {item.title or '(untitled)'} — {item.reason}"
                     for kind in ('judge','deterministic') for item in getattr(report,'dropped_'+kind)]
            lines += (drops or ['None.'])+['']
        if links:
            lines += ['### Stage Reports',*links,'']
        if self.plan:
            lines += self.plan_lines()+['']
        return lines

    def _banners(self):
        banners = []
        rnd = self.rnd
        custody_failed = not self.host and self.receipt.get('custody_verified') is False
        if self.audit is not None:
            banners.append(_banner('info','Untrusted-Content Audit:',self.security(True)))
        if self.host:
            stages = self.receipt.get('host_attested_stages')
            suffix = '; host stages: '+_code(', '.join(map(str,stages))) if isinstance(stages,list) and stages else ''
            banners.append(_banner('info',_HOST+':','execution_mode='+_code(rnd.execution_mode)+suffix+'.'))
        if self.gate:
            body = '(recommendation: <code>Comment</code>, status_reason: <code>charter_gate_stopped</code>).'
            body += markdown_to_html(self.gate_summary)
            if self.subsystems:
                body += '<p><strong>Subsystems touched:</strong> '+', '.join(map(_code,self.subsystems))+'</p>'
            body += _group('Split recommendations',self.split)+_group('Verified base-SHA contract refs',self.refs,True)
            banners.append(_banner('info','Charter & Scope Gate stopped review before Stage 1/2/3',body))
        if custody_failed or rnd.status in ('degraded','failed','skipped') or rnd.status_reason and not self.gate:
            tone = 'bad' if custody_failed or rnd.status=='failed' else 'warn' if rnd.status=='degraded' else 'info'
            reason = rnd.status_reason or 'Round status: '+rnd.status
            if custody_failed and self.gate:
                reason = 'Sandbox custody verification failed.'
            banners.append(_banner(tone,'Round '+rnd.status.upper()+':',inline(reason)))
        if rnd.policy_warnings:
            banners.append('<div class="banner warn"><strong>Policy Warnings:</strong>'+_list(rnd.policy_warnings)+'</div>')
        return ''.join(banners)

    def _header(self):
        rnd = self.rnd
        valid = self.receipt.get('custody_verified')
        custody = ('verified','ok') if valid is True else ('n/a','muted')
        if valid is False:
            custody = ('host-attested (unverified)','warn') if self.host else ('unverified','bad')
        verdict = self.verdict.lower()
        tone = 'ok' if 'approve' in verdict else 'bad' if re.search('changes|block|error|fail',verdict) else 'warn'
        state = dict(completed='ok',failed='bad',error='bad',degraded='warn',skipped='warn').get(rnd.status.lower(),'info')
        tags = [(self.verdict,tone),('status: '+rnd.status,state),('tier: '+rnd.resolved_tier,'info'),
                ('sandbox: '+rnd.sandbox_backend,'muted'),('custody: '+custody[0],custody[1]),
                ('teardown: '+str(self.receipt.get('teardown_status','not_applicable')),'muted')]
        if 'adjudicator_independent' in rnd.diff_summary:
            tags.append(('adjudicator: '+self.adjudicator,'ok' if self.adjudicator=='independent' else 'warn'))
        if self.audit is not None:
            tags.append((f'audit: base_sha+blind · neutralized={self.neutralized}','warn' if self.neutralized else 'ok'))
        if self.cost:
            suffix = ' / '+self.cap+(' EXCEEDED' if self.over else '') if self.cap else ''
            tags.append(('cost: '+self.cost+suffix,'bad' if self.over else 'muted'))
        header = f'<div class="round-header"><h2>Round {rnd.round_number}</h2>'
        header += ''.join(_tag(text,'badge '+color) for text,color in tags)+'</div>'
        metadata = _metadata(Head=rnd.head_sha[:12],Base=rnd.base_sha[:12],Harness=rnd.harness,
                             Mode=rnd.execution_mode,Delta=rnd.delta_mode)
        return header+_meta(metadata+' · '+escape(rnd.created_at))

    def _audit_html(self):
        report = self.report
        total = self.count['dropped']
        title = 'Dropped on verification'
        if report is None:
            state = self.rnd.status
            title += f' ({total})'
            message = (f'No verification report recorded (round {state}).' if state in ('failed','skipped') else
                       'Legacy round without structured verification_report; judge and deterministic drop breakdown is unavailable.')
            body = _meta(escape(message))+_list(self.rnd.notes)
        else:
            judge,det = self.count['dropped_judge'],self.count['dropped_deterministic']
            title += f' ({total}: {judge} judge, {det} deterministic)'
            body = f'<h4>LLM-Dropped Judge Claims ({judge})</h4>'
            message = f'Judge reported {judge} dropped claim(s); no structured items recorded.' if judge else 'No LLM-dropped judge claims.'
            body += _drops(report.dropped_judge,message)
            body += _group('Judge & Verification Notes',list(dict.fromkeys([*report.notes,*self.rnd.notes])))
            body += f'<h4>Deterministically Dropped Claims ({det})</h4>'
            body += _drops(report.dropped_deterministic,'No deterministically dropped claims.')
        return f'<details class="audit-details"><summary>{title}</summary>{body}</details>'

    def html(self,rows):
        content = self._header()+self._banners()
        content += '<div class="counts-bar">'+''.join(
            f'<span><strong>{label}:</strong> {self.count[key]}</span>' for key,label in _COUNTS.items())+'</div>'
        report = self.report
        if report is not None:
            if report.summary_markdown.strip() and not self.gate:
                content += _card(markdown_to_html(report.summary_markdown))
            for title,items,suffix in [('Verified',report.verified_findings,' in this round'),
                                       ('Suppressed',report.suppressed_findings,''),
                                       ('Resolved',report.resolved_findings,' from prior rounds')]:
                cards = '\n'.join(map(_finding,items)) or _meta('No '+title.lower()+' findings'+suffix+'.')
                content += _section(f'{title} Findings ({len(items)})',cards)
        if self.plan:
            plan = markdown_to_html(self.summary)+''.join(_group(label,items,code) for label,code,items in self.parts)
            content += _section(_TITLES['verification_plan'],_card(plan))
        content += self._audit_html()
        if rows:
            headings = ''.join('<th>'+label+'</th>' for label in 'Stage Harness Model Status Duration Cost Report'.split())
            content += ('<div class="table-scroll" role="region" aria-label="Review stages" tabindex="0">'
                        '<table><thead><tr>'+headings+'</tr></thead><tbody>'+''.join(rows)+'</tbody></table></div>')
        else:
            content += _meta('No stages executed in this round.')
        return _card(content)


def _card(body):
    return f'<div class="card">{body}</div>'


def _meta(body):
    return f'<p class="meta">{body}</p>'


def _section(title,body):
    return f'<section class="finding-section"><h3>{title}</h3>{body}</section>'


def _banner(tone,title,body):
    return f'<div class="banner {tone}"><strong>{escape(title)}</strong> {body}</div>'


def _metadata(**values):
    return ' · '.join(label+' '+_code(value) for label,value in values.items())


def _list(items,code=False):
    transform = _code if code else inline
    return '<ul>'+''.join('<li>'+transform(item)+'</li>' for item in items)+'</ul>' if items else ''


def _group(label,items,code=False):
    return '<p><strong>'+escape(label)+':</strong></p>'+_list(items,code) if items else ''


def _tag(text,style='pill'):
    return f'<span class="{style}">{escape(text)}</span>'


def _finding(item):
    colors = dict(blocker='bad',should_fix='warn',subtract='info',new='info',persisting='warn',resolved='ok')
    badges = ''.join(_tag(value,'badge '+colors.get(value.lower(),'muted')) for value in (item.severity,item.status))
    if item.status not in ('resolved','suppressed'):
        if item.inline_selected:
            badges += _tag('inline-selected','pill ok')
        elif item.inline_eligible:
            badges += _tag('inline-eligible','pill info')
        else:
            badges += _tag('off-hunk','pill muted')
    if item.suppression_rule:
        badges += _tag('rule: '+item.suppression_rule,'pill muted')
    badges += _tag(item.category)+'<span class="meta">'+_code(item.finding_id)+'</span>'+''.join(map(_tag,item.source_stages))
    fields = [(name,inline(value)) for name,value in _fields(item)]
    if isinstance(item.contract_ref,str) and (ref := _line(item.contract_ref,240,contract=True)):
        fields.append(('Contract ref',_code(ref)))
    fields.append(('Fingerprint',_code(item.fingerprint or '(none)')))
    description = ''.join(f'<p><strong>{name}:</strong> {text}</p>' for name,text in fields)
    return (f'<article class="finding-card sev-{escape(item.severity)}"><div class="badge-row">{badges}</div>'
            f'<div class="finding-title">{escape(item.title)}</div><div class="finding-citation">{_code(_citation(item))}</div>'
            f'<div class="finding-fields">{description}</div></article>')


def _drops(items,message):
    cards = []
    for item in items:
        labels = [_code(item.finding_id) if item.finding_id else '',_tag(item.severity,'pill muted') if item.severity else '']
        stages = item.source_stages or ([item.source_stage] if item.source_stage else [])
        tags = ' '.join(filter(None,labels+list(map(_tag,stages))))
        cards.append(f'<div class="dropped-item"><div class="badge-row">{tags} {_code(_citation(item))}</div>'
                     '<div><strong>'+escape(item.title or '(untitled)')+'</strong> — '+inline(item.reason or 'unspecified')+'</div></div>')
    return '\n'.join(cards) or _meta(escape(message))


def _redacted(record):
    return type(record).from_dict(redact_data(record.to_dict()))


def format_pr_comment(case: CaseRecord, round_rec: RoundRecord | None=None, judge_md: str='', *,
                      latest_round: RoundRecord | None=None, public_base_url: str | None=None,
                      case_dir: str | Path | None=None) -> str:
    case = _redacted(case)
    selected = latest_round if latest_round is not None else round_rec
    current = _redacted(selected) if selected is not None else (case.rounds[-1] if case.rounds else None)
    identifier = case.case_id
    marker = re.sub('-+','-',re.sub(r'[\r\n<>]','',redact_text(identifier)))
    lines = [f'<!-- anvil-review:case={marker} -->']
    base = _sanitize_public_base_url(public_base_url)
    link = base+'/cases/'+quote(identifier,safe='') if base and identifier.strip() not in ('','.','..') else None
    if current is None:
        lines += ['## Anvil Review','',f'- **Case:** {_md(identifier)} · No completed rounds.']
        if link:
            lines.append(f'- **Case File:** [Open Case File]({link}/case.html)')
    else:
        lines += _RoundView(current).comment(link,identifier,Path(case_dir).resolve() if case_dir is not None else None)
    return '\n'.join(lines+[''])


def _page(title,body,prefix=''):
    return ('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f'<title>{escape(title)} · Anvil Review</title>\n<link rel="stylesheet" href="{prefix}assets/style.css">\n'
            '</head>\n<body>\n'+body+'\n</body>\n</html>\n')


def _stage(root,write,export,rnd,stage):
    name = _validate_stage_name(stage)
    title = _TITLES.get(stage,stage)
    artifact = rnd.stages[stage]
    relative = artifact.report_relpath
    slug = f'round-{rnd.round_number:02d}'
    if export and relative:
        expected = f'rounds/{slug}/{name}.md'
        if relative != expected or (root/expected).resolve()!=root/expected:
            raise ValueError('Cannot publish a noncanonical or symlinked stage report.')
    source,raw = _source(root,relative)
    markdown = redact_text(source.read_text('utf8')) if source else ''
    if export and source:
        write(relative,markdown)
    stem = f'reports/{slug}-{name}'
    targets = [('HTML',stem+'.html'),('MD',stem+'.md')]
    if raw:
        targets.append(('Raw',raw))
    write(stem+'.md',markdown or '*(Report artifact unavailable.)*\n')
    model,effort = artifact.resolved_model or artifact.model,artifact.effort
    harness = artifact.harness
    description = [f'`{harness}`']
    metadata = _metadata(Head=rnd.head_sha[:12],Harness=harness)
    model_cell = _code(model) if model else '—'
    if model:
        description.append(f'`{model}`')
        metadata += ' · Model '+_code(model)
    if effort:
        description.append(f'effort=`{effort}`')
        metadata += ' · Effort '+_code(effort)
        model_cell = model_cell+' '+_tag('('+effort+')','meta') if model else _tag('effort='+effort,'meta')
    duration = f'{artifact.duration_s:.2f}s'
    description.append(duration)
    info = _meta(f'Round {rnd.round_number} · {metadata} · Exit {artifact.exit_code} · {duration}')
    body = ('<p><a href="../case.html">&larr; Back to Case File</a></p>\n'
            +_card('<h1>'+escape(title)+'</h1>\n'+info)+'\n'+_card(markdown_to_html(markdown)))
    write(stem+'.html',_page(f'Round {rnd.round_number} {title}',body,'../'))
    cost = '—'
    stats = artifact.telemetry
    if stats and stats.cost_usd is not None:
        cost = format_cost_usd(stats.cost_usd)
        description.append(cost+(' '+stats.cost_source if stats.cost_source else ''))
        if stats.cost_source:
            cost += ' '+_tag('('+stats.cost_source+')','meta')
    status = f'ERR ({artifact.exit_code})' if artifact.exit_code else 'OK'
    links = ' · '.join(f'<a href="{escape(url)}">{label}</a>' for label,url in targets)
    row = (escape(title),_code(harness),model_cell,status,duration,cost,links)
    md_links = ' · '.join(f'[{label}]({url})' for label,url in targets)
    return '<tr><td>'+'</td><td>'.join(row)+'</td></tr>',f"- **{title}** ({', '.join(description)}): {md_links}"


def render_case_bundle(case_dir: str | Path, case: CaseRecord, *, public_base_url: str | None=None,
                       export_dir: Path | None=None) -> dict[str,str]:
    root = Path(case_dir).resolve()
    destination = root if export_dir is None else export_dir.resolve()
    case = _redacted(case)

    def write(relative,text):
        path = _resolve_contained_path(destination,relative)
        _atomic_write_text(path,text)
        return str(path)

    with case_lock(root):
        paths = dict(style_css=write('assets/style.css',_CSS))
        pages = []
        md = [f'# Anvil Review Case File: {case.title}','']
        md.extend(f'- **{label}:** `{value}`' for label,value in [
            ('Case ID',case.case_id),('Repository',case.repo),('Base ref',case.base_ref),('Created',case.created_at)])
        md.append('')
        for rnd in case.rounds:
            view = _RoundView(rnd)
            rows,links = [],[]
            for stage in dict.fromkeys((*STAGE_ORDER,*rnd.stages)):
                if stage in rnd.stages:
                    row,line = _stage(root,write,export_dir is not None,rnd,stage)
                    rows.append(row)
                    links.append(line)
            md.extend(view.markdown(links))
            pages.append(view.html(rows))
        info = _metadata(Case=case.case_id,Repository=case.repo,Base=case.base_ref)+' · Created '+escape(case.created_at)
        heading = _card('<h1>Anvil Review · '+escape(case.title)+'</h1>\n'+_meta(info))
        body = '\n'.join(reversed(pages)) or _card(_meta('No rounds recorded.'))
        paths['case_html'] = write('case.html',_page(case.title,heading+'\n'+body))
        paths['case_md'] = write('case.md','\n'.join(md))
        comment = format_pr_comment(case,case_dir=root,public_base_url=public_base_url)
        paths['pr_comment_md'] = write('pr-comment.md',comment)
        return paths


render_case_files = render_case_bundle
