from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from itertools import islice
from pathlib import Path
from typing import Any

from ._review_evidence import (
    Evidence, _inspect_worktree_file, _ls_tree_entry, _normalize_contract_ref_path,
    _normalize_finding_path, _read_git_blob_lines, citation_error,
)
from .git_context import DiffContext
from .models import ReviewSummary, _Serializable
from .policy import RepoPolicy, glob_match

SCHEMA_VERSION = '1.0'
VALID_SEVERITIES = ('blocker', 'should_fix', 'subtract', 'nit')
SEVERITY_RANK = dict(zip(VALID_SEVERITIES, range(3, -1, -1)))
INLINE_ELIGIBLE_SEVERITIES = frozenset(VALID_SEVERITIES[:2])
VALID_SIDES = ('RIGHT', 'LEFT')
VALID_RECOMMENDATIONS = ('Approve', 'Changes Requested', 'Comment')
VALID_STATUSES = ('new', 'persisting', 'resolved', 'suppressed')
VALID_THREAD_REPLY_VERDICTS = ('maintained', 'withdrawn', 'clarified')
DEFAULT_MAX_INLINE_COMMENTS = 5
DEFAULT_PREFILTER_LINE_TOLERANCE = 3
PROVENANCE_STAGE_NAME = 'evidence_provenance'
PROVENANCE_CATEGORIES = frozenset(('governance', 'evidence'))
PROVENANCE_SEVERITIES = ('blocker', 'should_fix', 'nit')
_CLAIM_TEXT = ('path', 'side', 'severity', 'category', 'title')
_FINDING_TEXT = ('finding_id', 'severity', 'category', 'path', 'side', 'title',
                 'evidence', 'why_it_matters', 'suggested_fix', 'verification_proof')
_LINES = ('line_start', 'line_end')
CANDIDATE_CLAIM_REQUIRED_KEYS = frozenset(_CLAIM_TEXT + _LINES)
_LIMIT = 2_000_000
_SUMMARY = ('blockers', 'should_fix', 'subtract', 'nits')


class JudgeParseError(ValueError):
    pass


def _integer(number):
    return isinstance(number, int) and type(number) is not bool


def _optional(text):
    return (text.strip() or None) if isinstance(text, str) else None


def _list():
    return field(default_factory=list)


def _mapping(cls, data):
    if not isinstance(data, Mapping):
        raise ValueError(f'{cls.__name__} payload must be a mapping')


def _span_data(cls, data, names):
    _mapping(cls, data)
    bounds = {key: data[key] for key in _LINES}
    if not all(map(_integer, bounds.values())):
        raise ValueError(f'{cls.__name__} line_start and line_end must be integers')
    rule = data.get('suppression_rule')
    return dict(bounds, **{key: str(data[key]) for key in names},
                schema_version=str(data.get('schema_version', SCHEMA_VERSION)),
                source_stages=list(map(str, data.get('source_stages', ()))),
                inline_eligible=bool(data.get('inline_eligible')),
                suppression_rule=None if rule is None else str(rule))


@dataclass(slots=True)
class Finding(_Serializable):
    finding_id: str
    severity: str
    category: str
    path: str
    line_start: int
    line_end: int
    side: str
    title: str
    evidence: str
    why_it_matters: str
    suggested_fix: str
    verification_proof: str
    source_stages: list[str] = _list()
    schema_version: str = SCHEMA_VERSION
    fingerprint: str = ''
    status: str = 'new'
    inline_eligible: bool = False
    inline_selected: bool = False
    suppression_rule: str | None = None
    contract_ref: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Finding:
        return cls(**_span_data(cls, data, _FINDING_TEXT),
                   fingerprint=str(data.get('fingerprint', '')), status=str(data.get('status', 'new')),
                   inline_selected=bool(data.get('inline_selected')), contract_ref=_optional(data.get('contract_ref')))


@dataclass(slots=True)
class CandidateClaim(_Serializable):
    path: str
    side: str
    line_start: int
    line_end: int
    severity: str
    category: str
    title: str
    source_stages: list[str] = _list()
    related_titles: list[str] = _list()
    inline_eligible: bool = False
    suppression_rule: str | None = None
    schema_version: str = SCHEMA_VERSION

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CandidateClaim:
        return cls(**_span_data(cls, data, _CLAIM_TEXT),
                   related_titles=list(map(str, data.get('related_titles', ()))))


@dataclass(slots=True)
class DroppedFinding(_Serializable):
    title: str = ''
    path: str = ''
    line_start: int | None = None
    line_end: int | None = None
    side: str = ''
    severity: str = ''
    finding_id: str = ''
    source_stage: str = ''
    source_stages: list[str] = _list()
    reason: str = ''
    raw: dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION
    fingerprint: str = ''

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DroppedFinding:
        _mapping(cls, data)
        names = ('title', 'path', 'side', 'severity', 'finding_id', 'source_stage', 'reason', 'fingerprint')
        raw = data.get('raw')
        return cls(**{key: str(data.get(key, '')) for key in names},
                   **{key: data[key] for key in _LINES if _integer(data.get(key))},
                   source_stages=list(map(str, data.get('source_stages', ()))),
                   raw=dict(raw) if isinstance(raw, Mapping) else {},
                   schema_version=str(data.get('schema_version', SCHEMA_VERSION)))


def _report_data(cls, data, findings, dropped):
    _mapping(cls, data)
    values = {key: [Finding.from_dict(item) for item in data.get(key, ())] for key in findings}
    for key in dropped:
        values[key] = [DroppedFinding.from_dict(item) for item in data.get(key, ())]
    return dict(values, schema_version=str(data.get('schema_version', SCHEMA_VERSION)),
                recommendation=str(data.get('recommendation', 'Comment')),
                summary_markdown=str(data.get('summary_markdown', '')),
                parse_mode=str(data.get('parse_mode', 'json')))


@dataclass(slots=True)
class JudgeVerdict(_Serializable):
    schema_version: str = SCHEMA_VERSION
    recommendation: str = 'Comment'
    summary_markdown: str = ''
    findings: list[Finding] = _list()
    dropped_findings: list[DroppedFinding] = _list()
    dropped_deterministic: list[DroppedFinding] = _list()
    parse_mode: str = 'json'
    parse_errors: list[str] = _list()

    @property
    def verdict_summary(self) -> str:
        return self.summary_markdown

    @property
    def dropped_count(self) -> int:
        return len(self.dropped_findings)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JudgeVerdict:
        return cls(**_report_data(cls, data, ('findings',), ('dropped_findings', 'dropped_deterministic')),
                   parse_errors=list(map(str, data.get('parse_errors', ()))))


@dataclass(slots=True)
class VerificationReport(_Serializable):
    schema_version: str = SCHEMA_VERSION
    recommendation: str = 'Comment'
    summary_markdown: str = ''
    verified_findings: list[Finding] = _list()
    inline_findings: list[Finding] = _list()
    suppressed_findings: list[Finding] = _list()
    resolved_findings: list[Finding] = _list()
    dropped_deterministic: list[DroppedFinding] = _list()
    dropped_judge: list[DroppedFinding] = _list()
    dropped_judge_count: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    notes: list[str] = _list()
    parse_mode: str = 'json'

    @property
    def verdict_summary(self) -> str:
        return self.summary_markdown

    def to_review_summary(self) -> ReviewSummary:
        return ReviewSummary(self.recommendation, **{k: int(self.counts.get(k, 0)) for k in (*_SUMMARY, 'dropped')})

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VerificationReport:
        findings = ('verified_findings', 'inline_findings', 'suppressed_findings', 'resolved_findings')
        return cls(**_report_data(cls, data, findings, ('dropped_deterministic', 'dropped_judge')),
                   dropped_judge_count=int(data.get('dropped_judge_count', 0)),
                   counts={str(k): int(v) for k, v in data.get('counts', {}).items()},
                   notes=list(map(str, data.get('notes', ()))))


@dataclass(slots=True)
class PriorRoundContext:
    prior_findings: list[Finding] = _list()
    prior_resolved: list[Finding] = _list()
    prior_suppressed: list[Finding] = _list()
    prior_dropped: list[DroppedFinding] = _list()


@dataclass(slots=True)
class PreFilterResult(_Serializable):
    schema_version: str = SCHEMA_VERSION
    specialist_status: dict[str, str] = field(default_factory=dict)
    all_structured_valid: bool = False
    has_any_structured: bool = False
    candidates: list[CandidateClaim] = _list()
    suppressed_claims: list[CandidateClaim] = _list()
    dropped_claims: list[DroppedFinding] = _list()
    actionable_count: int = 0
    non_actionable_count: int = 0
    counts: dict[str, int] = field(default_factory=dict)
    notes: list[str] = _list()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PreFilterResult:
        _mapping(cls, data)
        status = data.get('specialist_status') or {}
        return cls(str(data.get('schema_version', SCHEMA_VERSION)),
                   {str(k): str(v) for k, v in status.items()},
                   bool(data.get('all_structured_valid')), bool(data.get('has_any_structured')),
                   *([CandidateClaim.from_dict(c) for c in data.get(key) or ()]
                     for key in ('candidates', 'suppressed_claims')),
                   [DroppedFinding.from_dict(d) for d in data.get('dropped_claims') or ()],
                   int(data.get('actionable_count', 0)), int(data.get('non_actionable_count', 0)),
                   {str(k): int(v) for k, v in (data.get('counts') or {}).items()},
                   list(map(str, data.get('notes') or ())))


@dataclass(slots=True)
class ProvenanceVerdict:
    schema_version: str = SCHEMA_VERSION
    summary_markdown: str = ''
    findings: list[Finding] = _list()
    dropped_deterministic: list[DroppedFinding] = _list()
    parse_mode: str = 'json'
    parse_errors: list[str] = _list()


@dataclass(slots=True)
class VerifiedProvenance:
    summary_markdown: str = ''
    active_findings: list[Finding] = _list()
    suppressed_findings: list[Finding] = _list()
    resolved_findings: list[Finding] = _list()
    dropped_deterministic: list[DroppedFinding] = _list()
    notes: list[str] = _list()


@dataclass(slots=True)
class ThreadReplyVerdict(_Serializable):
    schema_version: str = SCHEMA_VERSION
    verdict: str = 'maintained'
    reply_markdown: str = ''
    cited_path: str | None = None
    cited_line: int | None = None
    unreachability_proof: str | None = None
    downgraded: bool = False
    notes: list[str] = _list()
    parse_mode: str = 'json'


def _anchor(value):
    text = re.sub(r'\b(?:ln|lines?)\s*(?:#\s*)?\d+(?:\s*[-–:]\s*\d+)?\b', 'line',
                  value.strip().lower(), flags=re.I)
    return ' '.join(re.sub(r'(?<=[a-zA-Z0-9_./-]):\d+(?:\s*[-–]\s*\d+)?\b', '', text).split())


def _digest(path, *parts):
    key = _normalize_finding_path(path) or path.strip()
    return hashlib.sha256('\x1f'.join((key, *parts)).encode()).hexdigest()[:32]


def _category(item):
    return ' '.join(item.category.lower().split())


def compute_finding_fingerprint(finding: Finding) -> str:
    return _digest(finding.path, finding.side, _category(finding), _anchor(finding.title), _anchor(finding.evidence))


def compute_dropped_fingerprint(dropped: DroppedFinding | Mapping[str, Any]) -> str:
    if isinstance(dropped, DroppedFinding):
        return _claim_id(dropped)
    if isinstance(dropped, Mapping):
        return _digest(str(dropped.get('path') or ''), _anchor(str(dropped.get('title') or '')))
    raise TypeError(f'Unsupported dropped finding object: {type(dropped).__name__}')


def _claim_id(item):
    return _digest(item.path, _anchor(item.title))


def _discard(item, reason):
    stages = item.source_stages.copy()
    result = DroppedFinding(item.title, item.path, item.line_start, item.line_end, item.side, item.severity,
                            source_stage=next(iter(stages), ''), source_stages=stages, reason=reason)
    if isinstance(item, Finding):
        result.finding_id = item.finding_id
        result.schema_version = item.schema_version
        result.fingerprint = _claim_id(item)
    return result


def _bounded(value):
    if isinstance(value, str):
        return value[:500]
    if value is None or isinstance(value, (float, int)):
        return value
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return [str(v)[:200] for v in value[:20]]
    return repr(value)[:200]


def _invalid(item, reason, *, judge=False):
    if not isinstance(item, Mapping):
        return DroppedFinding(reason=reason, raw={'value': repr(item)[:200]})
    raw = {str(k)[:100]: _bounded(v) for k, v in islice(item.items(), 32)}
    keys = ('title', 'path') if judge else ('title', 'path', 'side', 'severity', 'finding_id')
    dropped = DroppedFinding(reason=reason, raw=raw, **{k: str(item[k]) for k in keys if item.get(k) is not None})
    dropped.fingerprint = _claim_id(dropped)
    line = item.get('line_start')
    if _integer(line) and (not judge or line > 0):
        dropped.line_start = line
    if judge:
        stage = item.get('source_stage')
        stages = [stage] if stage and isinstance(stage, str) else []
    else:
        if _integer(item.get('line_end')):
            dropped.line_end = item['line_end']
        stages = item.get('source_stages')
    if isinstance(stages, list):
        dropped.source_stages = [s for s in stages if isinstance(s, str)]
        dropped.source_stage = next(iter(dropped.source_stages), '')
    return dropped


def _skip_space(text, position):
    while position < len(text) and text[position].isspace():
        position += 1
    return position


_TICKS = '```'
_FENCE = re.compile(_TICKS + r'([a-zA-Z0-9_-]*)\s*\r?\n')
_REQUIRED = {'schema_version', 'summary_markdown', 'findings'}
_JUDGE = _REQUIRED | {'recommendation', 'dropped_findings'}
_REPLY = {'schema_version', 'verdict', 'reply_markdown', 'cited_path', 'cited_line', 'unreachability_proof'}


def _payload(text, label, required, signals):
    if not _optional(text):
        raise JudgeParseError(f'{label} output is empty')
    if len(text) > _LIMIT:
        raise JudgeParseError(f'{label} output exceeds maximum size ({len(text)} > {_LIMIT})')
    try:
        value = json.loads(text.strip())
    except json.JSONDecodeError as error:
        failure = f'Could not parse {label} JSON output: {error}'
    else:
        if not isinstance(value, dict):
            raise JudgeParseError(f'{label} JSON root must be an object, got {type(value).__name__}')
        return value, 'json'

    decode = json.JSONDecoder().raw_decode
    failures = found = 0
    best = (4, 4)
    for fenced in (True, False):
        openings = iter(_FENCE.finditer(text))
        position = 0
        while failures < 64 and found < 32:
            if fenced:
                opening = next(openings, None)
                if opening is None:
                    break
                position = _skip_space(text, opening.end())
                if not text.startswith('{', position):
                    continue
                priority = {'json': 0, '': 1}.get(opening[1].lower(), 2)
            else:
                position = text.find('{', position)
                if position < 0:
                    break
                priority = 3
            try:
                obj, position = decode(text, position)
            except json.JSONDecodeError as error:
                failures += 1
                if not fenced and error.pos >= len(text) - 1:
                    break
                position += 1
                continue
            if fenced and not text.startswith(_TICKS, _skip_space(text, position)):
                continue
            found += 1
            if required <= obj.keys():
                tier = int(obj['schema_version'] != SCHEMA_VERSION)
            else:
                tier = 3 if signals.isdisjoint(obj) else 2
            if (tier, priority) < best:
                best = tier, priority
                choice = obj, 'fenced_json' if fenced else 'extracted_json'
        if best[0] < 2:
            return choice
    if found == 1 or best[0] == 2:
        return choice
    raise JudgeParseError(failure)


def _location_error(item, provenance=False, parsing=False):
    if item.severity not in (PROVENANCE_SEVERITIES if provenance else VALID_SEVERITIES):
        return 'invalid_severity'
    if item.side not in VALID_SIDES:
        return 'invalid_side'
    if not (_integer(item.line_start) and _integer(item.line_end)):
        return 'invalid_schema_fields: line_start/line_end must be integers' if parsing else 'invalid_line_range'
    if not 1 <= item.line_start <= item.line_end:
        return 'invalid_line_range'


def _evidence_category(category):
    name = category.lower().strip()
    return name if name in PROVENANCE_CATEGORIES else 'evidence'


def _parse_item(raw, *, stage=None, provenance=False):
    candidate = stage is not None
    fields = _CLAIM_TEXT if candidate else _FINDING_TEXT
    prefix = 'invalid_schema_fields'
    if not isinstance(raw, Mapping):
        raise ValueError(prefix)
    required = set(fields + _LINES)
    if not candidate and not provenance:
        required.add('source_stages')
    if missing := sorted(required.difference(raw)):
        raise ValueError(f"{prefix}: missing {', '.join(missing)}")
    for key in fields:
        value = raw[key]
        if candidate and not _optional(value):
            raise ValueError(f'{prefix}: {key} must be a non-empty string')
        if not isinstance(value, str):
            raise ValueError(f'{prefix}: {key} must be a string')
        if (key in ('finding_id', 'title', 'path') or key == 'category' and not provenance) and not value.strip():
            raise ValueError(f'{prefix}: {key} must be non-empty')
    values = {k: raw[k] for k in fields + _LINES}
    for key in ('title', 'category'):
        values[key] = values[key].strip()
    if candidate:
        values.update(side=raw['side'].strip().upper(), severity=raw['severity'].strip().lower())
        if values['side'] not in VALID_SIDES:
            raise ValueError('invalid_side')
        result = CandidateClaim(**values, source_stages=[stage] if stage else [])
    else:
        values['finding_id'] = raw['finding_id'].strip()
        result = Finding(**values, contract_ref=_optional(raw.get('contract_ref')))
    if reason := _location_error(result, provenance, parsing=True):
        raise ValueError(reason)
    if provenance:
        result.category = _evidence_category(result.category)
        result.source_stages = [PROVENANCE_STAGE_NAME]
    elif not candidate:
        stages = raw['source_stages']
        if not isinstance(stages, list) or any(not isinstance(s, str) for s in stages):
            raise ValueError(f'{prefix}: source_stages must be a list of strings')
        result.source_stages = stages.copy()
    return result


def _mark_provenance(drop):
    drop.source_stage = PROVENANCE_STAGE_NAME
    drop.source_stages = [PROVENANCE_STAGE_NAME]


def _parse_review(text, provenance):
    if provenance:
        label, noun, required, signals = 'Evidence Provenance', 'payload', _REQUIRED, _REQUIRED
        output = ProvenanceVerdict()
    else:
        label, noun, required = 'Judge', 'verdict', _JUDGE
        signals = {'schema_version', 'findings', 'recommendation'}
        output = JudgeVerdict()
    obj, output.parse_mode = _payload(text, label, required, signals)
    if missing := sorted(required - obj.keys()):
        raise JudgeParseError(f"{label} {noun} missing required keys: {', '.join(missing)}")
    version = obj['schema_version']
    if version != SCHEMA_VERSION:
        kind = label if provenance else 'Judge verdict'
        raise JudgeParseError(f'Unsupported {kind} schema_version: {version!r}')
    if not provenance:
        action = obj['recommendation']
        if action not in VALID_RECOMMENDATIONS:
            raise JudgeParseError(f"Invalid Judge recommendation {action!r}; expected one of {', '.join(VALID_RECOMMENDATIONS)}")
        output.recommendation = action
    for key, expected in (('summary_markdown', str), ('findings', list), ('dropped_findings', list)):
        if key in required and not isinstance(obj[key], expected):
            raise JudgeParseError(f"{label} {key} must be a {'string' if expected is str else 'list'}")
    output.summary_markdown = obj['summary_markdown']
    notes = output.parse_errors
    if extras := sorted(obj.keys() - required):
        notes.append(f"Ignored unexpected top-level {label} keys: {', '.join(extras)}")
    for index, raw in enumerate(obj['findings']):
        try:
            output.findings.append(_parse_item(raw, provenance=provenance))
        except ValueError as error:
            drop = _invalid(raw, str(error))
            if provenance:
                _mark_provenance(drop)
            output.dropped_deterministic.append(drop)
            prefix = 'evidence_provenance ' if provenance else ''
            notes.append(f'{prefix}findings[{index}] demoted: {error}')
    if not provenance:
        for index, raw in enumerate(obj['dropped_findings']):
            if isinstance(raw, dict):
                reason = str(raw['reason']) if raw.get('reason') is not None else ''
                output.dropped_findings.append(_invalid(raw, reason, judge=True))
            else:
                notes.append(f'dropped_findings[{index}] ignored: expected object, got {type(raw).__name__}')
    return output


def parse_judge_verdict(raw_output: str) -> JudgeVerdict:
    return _parse_review(raw_output, False)


def parse_evidence_provenance_output(raw_output: str) -> ProvenanceVerdict:
    return _parse_review(raw_output, True)


_EMPHASIS = r'(?:\*\*?|__?)?'
_MARKER = re.compile(
    r'^[ \t]*(?:#{1,6}[ \t]+)?(?:(\x60{3,})[ \t]*)?' + _EMPHASIS + 'CANDIDATE_CLAIMS_JSON'
    + _EMPHASIS + r'[ \t]*:?[ \t]*' + _EMPHASIS + r'[ \t]*(.*)$', re.I | re.M)
_CLAIM_FENCE = re.compile(r'(\x60{3,})[a-zA-Z0-9_-]*[ \t]*')


def _claim_block(text):
    if not _optional(text):
        return None
    if len(text) > _LIMIT:
        raise ValueError('Candidate output exceeds maximum size')
    marker = None
    for marker in _MARKER.finditer(text):
        pass
    if not marker:
        return None
    ticks, tail = marker.groups()
    position = marker.end()
    if tail.strip():
        if tail.strip().startswith(('[', '{')):
            position = marker.start(2)
        elif ticks:
            raise ValueError('unexpected header text on CANDIDATE_CLAIMS_JSON fence')
        elif fence := _CLAIM_FENCE.fullmatch(tail.lstrip(' \t')):
            ticks = fence[1]
        else:
            raise ValueError('unexpected text after CANDIDATE_CLAIMS_JSON marker')
    elif not ticks:
        position = _skip_space(text, position)
        if position == len(text):
            raise ValueError('empty CANDIDATE_CLAIMS_JSON block')
        fence = _CLAIM_FENCE.match(text, position)
        if fence and (fence.end() == len(text) or text.startswith(('\n', '\r\n'), fence.end())):
            position, ticks = fence.end(), fence[1]
        elif text[position] not in '[{':
            raise ValueError('missing JSON payload after CANDIDATE_CLAIMS_JSON marker')
    position = _skip_space(text, position)
    if not text.startswith(('[', '{'), position):
        raise ValueError("expected '[' or '{' in CANDIDATE_CLAIMS_JSON block")
    try:
        payload, end = json.JSONDecoder().raw_decode(text, position)
    except json.JSONDecodeError as error:
        raise ValueError(f'invalid JSON in CANDIDATE_CLAIMS_JSON: {error}') from error
    if ticks and not text.startswith(ticks, _skip_space(text, end)):
        raise ValueError('missing closing code fence for CANDIDATE_CLAIMS_JSON')
    if isinstance(payload, list):
        return payload
    for key in ('claims', 'candidate_claims', 'findings'):
        if isinstance(payload.get(key), list):
            return payload[key]
    raise ValueError('CANDIDATE_CLAIMS_JSON must be a JSON array')


def parse_candidate_claims(raw_output: str, *, stage_name: str = '') -> tuple[str, list[CandidateClaim], list[DroppedFinding], list[str]]:
    label = 'Stage ' + (stage_name or 'specialist')
    try:
        items = _claim_block(raw_output)
    except ValueError as error:
        return 'malformed', [], [], [f'{label}: {error}']
    if items is None:
        return 'absent', [], [], []
    claims, drops, notes = [], [], []
    if len(items) > 500:
        notes.append(f'{label}: CANDIDATE_CLAIMS_JSON exceeded 500 items; truncated.')
    for index, raw in enumerate(items[:500]):
        try:
            claims.append(_parse_item(raw, stage=stage_name))
        except ValueError as error:
            drop = _invalid(raw, str(error))
            if stage_name:
                drop.source_stage = drop.source_stage or stage_name
                if stage_name not in drop.source_stages:
                    drop.source_stages.insert(0, stage_name)
            drops.append(drop)
            notes.append(f'{label} candidate[{index}] malformed: {error}')
    return ('parsed_partial' if notes else 'parsed'), claims, drops, notes


def _clone(item):
    return replace(item, source_stages=list(item.source_stages), contract_ref=_optional(item.contract_ref))


def _history(items, dropped=False, strict=False):
    for item in items or ():
        try:
            if dropped:
                record = DroppedFinding.from_dict(item.to_dict() if isinstance(item, DroppedFinding) else item)
            else:
                record = _clone(item) if isinstance(item, Finding) else Finding.from_dict(item)
        except (ValueError, TypeError, KeyError):
            if strict:
                raise
            continue
        if not record.fingerprint:
            record.fingerprint = _claim_id(record) if dropped else compute_finding_fingerprint(record)
        yield record


def build_prior_round_context(
    verification_reports: Sequence[Mapping[str, Any]], *,
    latest_findings: Sequence[Finding | Mapping[str, Any]] | None = None,
    extra_dropped: Sequence[DroppedFinding | Mapping[str, Any]] | None = None,
) -> PriorRoundContext:
    if latest_findings is None and verification_reports:
        latest = verification_reports[-1].get('verified_findings')
        latest_findings = latest if isinstance(latest, Sequence) else ()
    active, resolved, hidden, dropped = {}, {}, {}, {}
    groups = {'resolved': resolved, 'suppressed': hidden}
    for item in _history(latest_findings):
        groups.get(item.status, active).setdefault(item.fingerprint, item)
    for item in _history(extra_dropped, True):
        dropped.setdefault(item.fingerprint, item)
    for report in reversed(verification_reports):
        if isinstance(report, Mapping):
            for key, group in groups.items():
                for item in _history(report.get(key + '_findings')):
                    group.setdefault(item.fingerprint, item)
            for item in _history(report.get('dropped_judge'), True):
                dropped.setdefault(item.fingerprint, item)
    for key in active:
        resolved.pop(key, None)
        hidden.pop(key, None)
    for group in (active, resolved, hidden):
        for item in group.values():
            dropped.pop(_claim_id(item), None)
    return PriorRoundContext(*(list(group.values()) for group in (active, resolved, hidden, dropped)))


def _safe_pattern(pattern):
    if not 0 < len(pattern) <= 256:
        return False
    groups = []
    repeated = False
    tokens = r'\\[\s\S]|\[(?:\\[\s\S]|[^\]\\])*(?:\]|$)|\{\d+(?:,\d*)?\}|[\s\S]'
    for match in re.finditer(tokens, pattern):
        token = match[0]
        if token in ('+', '*') or token.startswith('{') and len(token) > 1:
            if repeated:
                return False
            groups = [True] * len(groups)
            repeated = True
        elif token == ')' and groups:
            repeated = groups.pop()
        else:
            repeated = token == '?' and not pattern[:match.start()].endswith('(')
            if token == '(':
                groups.append(False)
    return True


def _suppression(item, policy):
    for rule in policy.suppressions if policy is not None else ():
        values = {k: getattr(rule, k) for k in ('path_glob', 'category', 'severity', 'title_pattern')}
        if not any(values.values()):
            continue
        if rule.path_glob is not None and not glob_match(rule.path_glob, item.path):
            continue
        if rule.category is not None and rule.category.strip().lower() != item.category.strip().lower():
            continue
        if rule.severity is not None and rule.severity.strip().lower() != item.severity.lower():
            continue
        pattern = rule.title_pattern
        if pattern is not None:
            try:
                if not _safe_pattern(pattern) or not re.search(pattern, item.title):
                    continue
            except re.error:
                continue
        label = ', '.join(f'{k}={v}' for k, v in values.items() if v is not None)
        item.suppression_rule = label + (f' ({rule.reason})' if rule.reason else '')
        if isinstance(item, Finding):
            item.status = 'suppressed'
            item.inline_selected = False
        return True
    return False


def _rank(item):
    return -SEVERITY_RANK[item.severity], item.path, item.line_start, item.line_end


def _merge(items, drops, *, candidates=False, tolerance=0, provenance=False):
    if len(items) < 2:
        return items
    distance = max(0, int(tolerance)) if candidates else 0
    buckets = {}
    for index, item in enumerate(items):
        buckets.setdefault((item.path, item.side), []).append(index)

    def matches(a, b):
        if not candidates and a.fingerprint == b.fingerprint:
            return True
        if max(a.line_start, b.line_start) > min(a.line_end, b.line_end) + distance:
            return False
        return candidates or (not provenance and _category(a) == _category(b)) or _anchor(a.title) == _anchor(b.title)

    kept = []
    for indexes in buckets.values():
        winners = []
        for index in sorted(indexes, key=lambda i: _rank(items[i]) if candidates else -SEVERITY_RANK[items[i].severity]):
            item = items[index]
            winner = next((w for w in winners if matches(w, item)), None)
            if winner is None:
                winners.append(item)
                kept.append(index)
                continue
            winner.source_stages = list(dict.fromkeys(winner.source_stages + item.source_stages))
            if candidates:
                if item.title != winner.title and item.title not in winner.related_titles:
                    winner.related_titles.append(item.title)
                reason = f'near_duplicate (within +/-{distance} lines of {winner.path}:{winner.line_start})'
            else:
                winner.contract_ref = winner.contract_ref or item.contract_ref
                reason = 'duplicate'
            drops.append(_discard(item, reason))
    if candidates:
        kept.sort(key=lambda i: (*_rank(items[i]), items[i].title))
    else:
        kept.sort()
    return [items[index] for index in kept]


def _assess(parsed, repo, context, policy, prior, provenance):
    evidence = Evidence(repo, context)
    result = VerifiedProvenance(parsed.summary_markdown, notes=list(parsed.parse_errors))
    drops = result.dropped_deterministic
    drops.extend(_history(parsed.dropped_deterministic, True, strict=True))
    if provenance:
        for drop in drops:
            _mark_provenance(drop)
    valid = []
    for source in parsed.findings:
        item = _clone(source)
        if provenance:
            item.category = _evidence_category(item.category)
            item.source_stages = [PROVENANCE_STAGE_NAME]
        problem = _location_error(item) or evidence.check(item)
        if problem:
            drops.append(_discard(item, problem))
            continue
        evidence.contract(item, result.notes)
        item.fingerprint = compute_finding_fingerprint(item)
        valid.append(item)
    current = _merge(valid, drops, provenance=provenance)
    previous = {}
    for old in _history(prior, strict=not provenance):
        if old.status in ('new', 'persisting'):
            previous.setdefault(old.fingerprint, old)
    for item in current:
        if _suppression(item, policy):
            result.suppressed_findings.append(item)
        else:
            item.status = 'persisting' if item.fingerprint in previous else 'new'
            result.active_findings.append(item)
    for item in current:
        previous.pop(item.fingerprint, None)
    for item in previous.values():
        item.status, item.inline_selected = 'resolved', False
        result.resolved_findings.append(item)
    return result


def verify_provenance_findings(
    provenance: ProvenanceVerdict | str, *, repo: str | Path, diff_ctx: DiffContext,
    repo_policy: RepoPolicy | None = None, prior_findings: Sequence[Finding | Mapping[str, Any]] | None = None,
) -> VerifiedProvenance:
    if isinstance(provenance, str):
        provenance = parse_evidence_provenance_output(provenance)
    return _assess(provenance, repo, diff_ctx, repo_policy, prior_findings, True)


def _severities(items):
    counts = Counter(item.severity for item in items)
    return {key: counts[name] for key, name in zip(_SUMMARY, VALID_SEVERITIES)}


def _finish(report, additions, policy, provenance):
    slots = policy.max_inline_comments if policy is not None else DEFAULT_MAX_INLINE_COMMENTS
    slots = max(0, slots - len(report.inline_findings))
    choices = []
    for item in additions:
        item.inline_selected = False
        if item.inline_eligible and item.severity in INLINE_ELIGIBLE_SEVERITIES:
            choices.append(item)
    choices.sort(key=lambda item: (*_rank(item), item.finding_id))
    for item in choices[:slots]:
        item.inline_selected = True
        report.inline_findings.append(item)
    active = report.verified_findings
    active.extend(additions)
    discarded = len(report.dropped_deterministic)
    judge = report.dropped_judge_count
    report.counts = dict(_severities(active), verified=len(active),
                         new=sum(f.status == 'new' for f in active),
                         persisting=sum(f.status == 'persisting' for f in active),
                         suppressed=len(report.suppressed_findings), resolved=len(report.resolved_findings),
                         dropped_deterministic=discarded, dropped_judge=judge, dropped=discarded + judge,
                         inline_eligible=sum(bool(f.inline_eligible) for f in active),
                         inline_selected=len(report.inline_findings))
    counts = _severities(additions) if provenance else report.counts
    blockers, fixes = counts['blockers'], counts['should_fix']
    old = report.recommendation
    request = 'Changes Requested'
    if blockers and old != request:
        why = 'provenance blocker(s) were found' if provenance else 'blocker(s) remain'
        reason, action = f'{blockers} verified {why}.', request
    elif provenance and old == 'Approve' and fixes:
        reason, action = f'{fixes} verified provenance should_fix finding(s) were found.', 'Comment'
    elif not provenance and old == request and not (blockers or fixes) and (discarded or report.suppressed_findings):
        reason, action = 'all blocking/should-fix claims were dropped or suppressed.', 'Comment'
    else:
        return report
    report.notes.append(f'Recommendation adjusted from {old!r} to {action!r} because {reason}')
    report.recommendation = action
    return report


def append_verified_provenance(report: VerificationReport, provenance: VerifiedProvenance, *,
                               repo_policy: RepoPolicy | None = None) -> VerificationReport:
    additions = []
    for source, destination, status in (
        (provenance.active_findings, report.verified_findings, None),
        (provenance.suppressed_findings, report.suppressed_findings, 'suppressed'),
        (provenance.resolved_findings, report.resolved_findings, 'resolved'),
    ):
        known = {item.fingerprint for item in destination}
        for value in source:
            item = _clone(value)
            if item.fingerprint and item.fingerprint in known:
                if not status:
                    report.dropped_deterministic.append(_discard(item, 'duplicate'))
                continue
            known.add(item.fingerprint)
            item.inline_selected = False
            if status:
                item.status = status
                destination.append(item)
            else:
                additions.append(item)
    report.notes.extend(provenance.notes)
    report.dropped_deterministic.extend(DroppedFinding.from_dict(item.to_dict()) for item in provenance.dropped_deterministic)
    return _finish(report, additions, repo_policy, True)


def verify_judge_verdict(
    verdict: JudgeVerdict | str, *, repo: str | Path, diff_ctx: DiffContext, repo_policy: RepoPolicy | None = None,
    prior_findings: Sequence[Finding | Mapping[str, Any]] | None = None,
    prior_dropped_findings: Sequence[DroppedFinding | Mapping[str, Any]] | None = None,
) -> VerificationReport:
    if isinstance(verdict, str):
        verdict = parse_judge_verdict(verdict)
    result = _assess(verdict, repo, diff_ctx, repo_policy, prior_findings, False)
    past = {}
    for item in _history(prior_dropped_findings, True):
        if item.path.strip() and _anchor(item.title):
            past.setdefault(item.fingerprint, item.reason)
    if past:
        for item in result.active_findings:
            key = _claim_id(item)
            if item.status == 'new' and key in past:
                hint = f' ({past[key]})' if past[key] else ''
                result.notes.append(f'Convergence notice: finding {item.finding_id} ({item.path}) matches previously dropped claim {key}{hint}.')
    report = VerificationReport(recommendation=verdict.recommendation, summary_markdown=result.summary_markdown,
                                suppressed_findings=result.suppressed_findings, resolved_findings=result.resolved_findings,
                                dropped_deterministic=result.dropped_deterministic, notes=result.notes,
                                dropped_judge=list(_history(verdict.dropped_findings, True, True)),
                                dropped_judge_count=verdict.dropped_count, parse_mode=verdict.parse_mode)
    return _finish(report, result.active_findings, repo_policy, False)


def prefilter_candidate_claims(
    specialist_outputs: Mapping[str, str], *, repo: str | Path, diff_ctx: DiffContext,
    repo_policy: RepoPolicy | None = None, expected_specialists: Sequence[str] | None = None,
    line_tolerance: int = DEFAULT_PREFILTER_LINE_TOLERANCE,
) -> PreFilterResult:
    evidence = Evidence(repo, diff_ctx)
    output = PreFilterResult()
    expected = list(specialist_outputs if expected_specialists is None else expected_specialists)
    status = output.specialist_status
    parsed = []
    dropped = output.dropped_claims
    for stage in sorted(set(expected).union(specialist_outputs)):
        if stage not in specialist_outputs:
            status[stage] = 'missing'
            continue
        status[stage], claims, invalid, notes = parse_candidate_claims(specialist_outputs[stage], stage_name=stage)
        output.notes.extend(notes)
        parsed.extend(claims)
        dropped.extend(invalid)
    output.all_structured_valid = bool(expected) and all(status[s] == 'parsed' for s in expected)
    output.has_any_structured = any(s not in ('absent', 'missing') for s in status.values())
    invalid_count = len(dropped)
    raw_count = len(parsed) + invalid_count
    missing = outside = 0
    remaining = []
    for claim in parsed:
        if error := evidence.check(claim):
            dropped.append(_discard(claim, error))
            if error.startswith('invalid_'):
                invalid_count += 1
            elif error.startswith('line_out_of_bounds'):
                outside += 1
            else:
                missing += 1
        elif _suppression(claim, repo_policy):
            output.suppressed_claims.append(claim)
        else:
            remaining.append(claim)
    output.candidates = _merge(remaining, dropped, candidates=True, tolerance=line_tolerance)
    levels = _severities(output.candidates)
    output.actionable_count = levels['blockers'] + levels['should_fix']
    output.non_actionable_count = levels['subtract'] + levels['nits']
    suppressed = len(output.suppressed_claims)
    output.counts = dict(raw_candidates=raw_count, merged_candidates=len(output.candidates),
                         actionable=output.actionable_count, non_actionable=output.non_actionable_count,
                         **levels, dropped_invalid=invalid_count, dropped_missing_path=missing,
                         dropped_out_of_bounds=outside, dropped_suppressed=suppressed,
                         dropped_duplicate=len(remaining) - len(output.candidates), dropped_total=len(dropped) + suppressed)
    return output


_ESCAPES = {n: f'\\x{n:02x}' for n in (*range(32), 127)}
_ESCAPES.update(str.maketrans({'\n': r'\n', '\r': r'\r', '\t': r'\t', '<': '&lt;', '>': '&gt;'}))


def _inline(text):
    return text.translate(_ESCAPES)


def format_prefilter_summary_markdown(result: PreFilterResult, *, clean_pr_fast_path: bool = False) -> str:
    def location(item, lines):
        path = _inline((item.path or '(unlocated)') if isinstance(item, DroppedFinding) else item.path).replace('`', '\\`')
        return f'`{path}:{lines}`' if lines else f'`{path}`'

    counts = result.counts
    status = ', '.join(f'{_inline(k)}={_inline(v)}' for k, v in sorted(result.specialist_status.items()))
    raw = int(counts.get('raw_candidates', 0))
    remaining = int(counts.get('merged_candidates', len(result.candidates)))
    parts = [f'raw={raw}', f'remaining={remaining} (actionable={result.actionable_count}, non_actionable={result.non_actionable_count})']
    for key in ('invalid', 'missing_path', 'out_of_bounds', 'suppressed', 'duplicate'):
        default = len(result.suppressed_claims) if key == 'suppressed' else 0
        name = 'dropped_' + key
        parts.append(f'{name}={int(counts.get(name, default))}')
    state = 'active' if clean_pr_fast_path else 'inactive'
    rows = ['## Stage 2.5 Deterministic Pre-Filter Summary', f'- Clean-PR fast path: `{state}`',
            '- Specialist structured claims status: ' + (status or '(none)'),
            '- Candidate counts: ' + ', '.join(parts)]
    rows.append('- Merged candidate claims' + (' (verify against repository lines):' if result.candidates else ': none'))
    for n, item in enumerate(result.candidates, 1):
        span = str(item.line_start)
        if item.line_start != item.line_end:
            span += f'-{item.line_end}'
        tag = 'in_diff_hunk' if item.inline_eligible else 'outside_diff_hunk'
        stages = ', '.join(map(_inline, item.source_stages)) or 'unknown'
        row = (f'  {n}. [{item.severity}] {location(item, span)} ({item.side}, {_inline(item.category)}, {tag})'
               f' — {_inline(item.title)} (sources: {stages})')
        if item.related_titles:
            row += ' [collapsed titles: ' + '; '.join(map(_inline, item.related_titles[:5])) + ']'
        rows.append(row)
    if result.suppressed_claims or result.dropped_claims:
        rows.append('- Pre-filtered (suppressed/dropped before Stage 3):')
    for item in result.suppressed_claims[:10]:
        rule = _inline(item.suppression_rule or 'policy_suppression')
        rows.append(f'  - `[suppressed]` {location(item, str(item.line_start))} {_inline(item.title)} ({rule})')
    for item in result.dropped_claims[:15]:
        title = _inline(item.title or '(untitled)')
        rows.append(f'  - `[dropped]` {location(item, item.line_start)} {title} — {_inline(item.reason)}')
    return '\n'.join(rows + [''])


def verify_thread_reply_verdict(raw_output: str, *, repo: str | Path, head_sha: str,
                                finding: Finding | None = None) -> ThreadReplyVerdict:
    try:
        data, mode = _payload(raw_output, 'ThreadReply', _REPLY, {'schema_version', 'reply_markdown', 'verdict'})
        if missing := sorted(_REPLY.difference(data)):
            raise JudgeParseError('missing required keys: ' + ', '.join(missing))
        if data['schema_version'] != SCHEMA_VERSION:
            raise JudgeParseError(f"unsupported schema_version: {data['schema_version']!r}")
        verdict = data['verdict']
        if verdict not in VALID_THREAD_REPLY_VERDICTS:
            raise JudgeParseError(f'invalid verdict: {verdict!r}')
        reply = _optional(data['reply_markdown'])
        if not reply:
            raise JudgeParseError('reply_markdown must be a non-empty string')
    except JudgeParseError as error:
        message = ('Unable to parse structured verification output; maintaining the original finding '
                   'pending valid code-level verification at the head commit.')
        return ThreadReplyVerdict(reply_markdown=message, notes=[f'thread_reply_parse_error: {error}'], parse_mode='fallback')
    output = ThreadReplyVerdict(verdict=verdict, reply_markdown=reply, parse_mode=mode)
    if extra := sorted(data.keys() - _REPLY):
        output.notes.append('ignored_unexpected_keys: ' + ', '.join(extra))
    path = _normalize_finding_path(data['cited_path'])
    number = data['cited_line']
    line = number if _integer(number) and number > 0 else None
    proof = _optional(data['unreachability_proof'])
    if verdict == 'withdrawn':
        if not proof:
            issue = 'missing_unreachability_proof'
        elif not _optional(data['cited_path']):
            issue = 'missing_cited_path'
        elif not path:
            issue = 'invalid_cited_path'
        elif not line:
            issue = 'invalid_cited_line'
        else:
            issue = citation_error(repo, head_sha, finding, path, line)
        if issue:
            note = 'anti_sycophancy_downgrade: withdrawal lacked verified file:line at head_sha'
            output.notes.append(f'{note} ({issue})')
            output.reply_markdown += f'\n\n> **{note}** (`{issue}`). Finding remains maintained.'
            output.verdict, output.downgraded = 'maintained', True
            return output
    else:
        for key, value in (('cited_path', path), ('cited_line', line), ('unreachability_proof', proof)):
            if data[key] is not None and value is None:
                output.notes.append('stripped_invalid_' + key)
    output.cited_path, output.cited_line, output.unreachability_proof = path, line, proof
    return output
