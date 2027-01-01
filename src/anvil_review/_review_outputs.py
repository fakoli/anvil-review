import json
import re

from .models import SCHEMA_VERSION, ReviewSummary

FENCE = '```'
_OPEN = re.compile(r'^\s*(?:~~~|```)\s*([a-zA-Z0-9_-]*)\s*$', re.M)
_CLOSE = re.compile(r'(?:[ \t]*\r?\n)?[^\S\r\n]*(?:~~~|```)[^\S\r\n]*(?=\r|\n|$)')


def _payload(text, label, hint):
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f'{label} output is empty')
    if len(text) > 512000:
        raise ValueError(f'{label} output exceeds maximum size ({len(text)} > 512000)')
    decoder = json.JSONDecoder()
    try:
        data = decoder.decode(text.strip())
    except json.JSONDecodeError:
        pass
    else:
        if not isinstance(data, dict):
            raise ValueError(f'{label} JSON root must be an object, got {type(data).__name__}')
        return data

    options = []
    failures = 0
    for match in _OPEN.finditer(text):
        if failures >= 32 or len(options) == 16:
            break
        start = text.find('{', match.end())
        if start < 0 or text[match.end():start].strip():
            continue
        try:
            data, end = decoder.raw_decode(text, start)
        except json.JSONDecodeError:
            failures += 1
            continue
        if _CLOSE.match(text, end):
            rank = {'json': 0, '': 1}.get(match[1].lower(), 2)
            options.append((rank, data))
    for _, data in sorted(options, key=lambda pair: pair[0]):
        if hint in data:
            return data
    offset = 0
    while len(options) < 16 and failures < 32:
        start = text.find('{', offset)
        if start < 0:
            break
        try:
            data, offset = decoder.raw_decode(text, start)
        except json.JSONDecodeError as error:
            if error.pos >= len(text)-1:
                break
            offset = start + 1
            failures += 1
        else:
            if hint in data:
                return data
            options.append((3, data))
    if len(options) == 1:
        return options[0][1]
    raise ValueError(f'Could not parse {label} JSON payload')


def parse_optional(text, charter):
    if charter:
        name, hint, summary = 'Charter Gate', 'action', 'summary_markdown'
        lists = ('subsystems_touched', 'split_recommendations', 'contract_refs')
        keys = ('schema_version', hint, 'scope_aligned', 'bundled_unrelated_work', lists[0], summary, *lists[1:])
    else:
        name, hint, summary = 'Verification Plan', 'stop_criteria', 'summary'
        lists = ('ab_configurations','repo_commands','observability_metrics','referenced_files',hint)
        keys = ('schema_version', summary, *lists)
    data = _payload(text, name, hint)
    missing = set(keys).difference(data)
    extra = set(data).difference(keys)
    if missing:
        raise ValueError(f"{name} JSON missing required keys: {', '.join(sorted(missing))}")
    if extra and not charter:
        raise ValueError(f"{name} JSON contains unexpected keys: {', '.join(sorted(extra))}")
    if data['schema_version'] != SCHEMA_VERSION:
        raise ValueError(f"Unsupported {name} schema_version: {data['schema_version']!r}")
    if charter:
        if data[hint] not in {'stop','proceed'}:
            raise ValueError(f"Invalid Charter Gate action {data[hint]!r}; expected 'proceed' or 'stop'")
        if any(type(data[key]) is not bool for key in keys[2:4]):
            raise ValueError('Charter Gate scope_aligned and bundled_unrelated_work must be booleans')
    if not isinstance(data[summary], str):
        raise ValueError(f'{name} {summary} must be a string')
    if not charter:
        data[summary] = data[summary].strip()
    for key in lists:
        if not isinstance(data[key], list) or any(not isinstance(item, str) for item in data[key]):
            raise ValueError(f'{name} {key} must be a list of strings')
        data[key] = list(filter(None, map(str.strip, data[key])))
    return {key: data[key] for key in keys}


def _code(value):
    return f'`{value}`'


def _section(lines, title, values, required=False):
    entries = ['- ' + value for value in values]
    if entries or required:
        lines.extend(['## ' + title, *(entries or ['None.']), ''])


def optional_markdown(data, notes, charter):
    title = '0.5 Charter & Scope Gate' if charter else '3.5 Post-Approve Verification Plan'
    lines = ['### Stage ' + title, '']
    if charter:
        for key in ('action','scope_aligned','bundled_unrelated_work'):
            label = key.capitalize().replace('_',' ')
            lines.append(f'- **{label}:** {_code(data[key])}')
        if data['subsystems_touched']:
            lines.append('- **Subsystems touched:** ' + ', '.join(map(_code, data['subsystems_touched'])))
        lines.append('')
    summary = data['summary_markdown' if charter else 'summary'].strip()
    if summary:
        lines.extend(['## Summary', summary, ''])
    if charter:
        _section(lines, 'Split Recommendations', data['split_recommendations'])
        _section(lines, 'Verified Base-SHA Contract Refs', map(_code, data['contract_refs']))
        _section(lines, 'Reference Verification Notes', notes)
    else:
        _section(lines, 'A/B Configurations', data['ab_configurations'])
        _section(lines, 'Repository Commands', data['repo_commands'])
        _section(lines, 'Observability Metrics', data['observability_metrics'])
        _section(lines, 'Stop / Do-Not-Run Criteria', data['stop_criteria'])
        _section(lines, 'Verified Referenced Files', map(_code, data['referenced_files']))
        _section(lines, 'Verification Plan Notes', notes)
    return '\n'.join(lines)


def _finding(item, provenance=False):
    span = str(item.line_start)
    if item.line_start != item.line_end:
        span += f'-{item.line_end}'
    suffix = ''
    if provenance:
        label = f'{item.severity} / {item.category}'
        if item.contract_ref:
            suffix = f' (contract: {_code(item.contract_ref)})'
    else:
        label = item.status + (' inline' if item.inline_selected else '')
    return (f'**[{label}] {_code(item.path + ":" + span)} ({item.side})** '
            f'{item.title}{suffix} — {item.why_it_matters}')


def _location(item):
    return f'{_code(f"{item.path}:{item.line_start}")} {item.title}'


def _drop(item):
    address = item.path or '(unlocated)'
    if item.path and item.line_start:
        address += f':{item.line_start}'
    return f"{_code(address)} {item.title or '(untitled)'} — {item.reason}"


def verdict_markdown(report, provenance=False):
    title = 'Stage 2 Evidence & Claim Provenance' if provenance else 'Recommendation: ' + report.recommendation
    lines = ['### ' + title, '']
    if report.summary_markdown.strip():
        if provenance:
            lines.append('## Summary')
        lines.extend([report.summary_markdown.strip(), ''])
    if provenance:
        _section(lines, 'Verified Provenance Findings', (_finding(f, True) for f in report.active_findings), True)
    else:
        for severity, heading in [('blocker','Blockers'), ('should_fix','Should Fix'),
                                  ('subtract','Subtract / Simplify'), ('nit','Nits')]:
            _section(lines, heading, (_finding(f) for f in report.verified_findings if f.severity == severity), True)
    _section(lines, 'Suppressed Provenance Findings' if provenance else 'Suppressed',
             (f"{_location(f)} ({f.suppression_rule or 'policy_suppression'})" for f in report.suppressed_findings))
    if provenance:
        _section(lines, 'Dropped on Verification', map(_drop, report.dropped_deterministic))
        _section(lines, 'Provenance Verification Notes', report.notes)
    else:
        _section(lines, 'Resolved Since Prior Round', map(_location, report.resolved_findings))
        _section(lines, 'Dropped on verification', map(_drop, [*report.dropped_judge,*report.dropped_deterministic]), True)
        _section(lines, 'Verification Notes', report.notes)
        counts = ' '.join(f'{key}={int(report.counts.get(key, 0))}'
                          for key in ('blockers','should_fix','subtract','nits','dropped'))
        lines.append(f'ANVIL_REVIEW_SUMMARY: recommendation={report.recommendation} {counts}\n')
    return '\n'.join(lines)


def summarize(report):
    values = dict(verified=len(report.verified_findings), suppressed=len(report.suppressed_findings),
                  resolved=len(report.resolved_findings), inline_selected=len(report.inline_findings),
                  dropped_deterministic=len(report.dropped_deterministic), dropped_judge=report.dropped_judge_count)
    return ReviewSummary.from_dict(dict(values, **report.counts, recommendation=report.recommendation))
