from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .case_store import utc_now_iso
from .git_context import parse_unified_diff, DiffContext
from .harnesses import (ReviewHarness, MockHarness, HarnessError, reject_host_harness, get_harness,
                        validate_effort_name, validate_model_name, validate_stage_value_map, build_sanitized_env)
from .pipeline import run_review_pipeline, validate_explicit_stage_models
from .prompts import LIGHT_SPECIALISTS, STANDARD_SPECIALISTS, DEEP_SPECIALISTS
from .redact import redact_text
from .verify import VALID_SIDES, VALID_SEVERITIES

SCHEMA_VERSION = '1.0'
VALID_CORPUS_SOURCES = ('swr_bench','aacr_bench','martian','local')
DEFAULT_SCORED_SEVERITIES = ('blocker','should_fix')
DEFAULT_LINE_TOLERANCE = 3
TARGET_PRECISION_PCT, TARGET_CLEAN_FPR_PCT, TARGET_RECALL_PCT = 75, 10, 50
TARGET_STANDARD_P50_S, TARGET_LIGHT_P50_S = 360, 180


class EvalConfigError(ValueError):
    pass


def _require(ok, message):
    if not ok:
        raise EvalConfigError(message)


def _text(value):
    return isinstance(value,str) and value.strip()


def _integer(value):
    return isinstance(value,int) and not isinstance(value,bool)


def _safe(value):
    return isinstance(value,str) and not re.search(r'[\x00-\x1f\x7f]', value)


def _segment(value, key):
    _require(_safe(value), f"{key} must be a non-empty safe single-segment identifier")
    _require(value and value.strip()==value, f"{key} must be a non-empty single-segment identifier without surrounding whitespace")
    _require(not re.search(r'[\\/:]|\.\.',value) and value[0]!='.', f"{key} must be a safe single path segment, got {value!r}")


def _relative(raw, key='path'):
    _require(_safe(raw), f"{key} must be a non-empty safe relative path")
    path = raw.strip()
    bad = f"{key} must be a safe relative path, got {raw!r}"
    _require(path and not re.search(r'\\|//|^/',path),bad)
    _require(':' not in path.partition('/')[0], f"{key} must not contain drive or scheme prefixes, got {raw!r}")
    path = re.sub(r'^(\./)+','',path)
    _require(path,bad)
    for component in path.split('/'):
        _require(component.lower() not in ('','.','..','.git'), f"{key} contains unsafe path segment {component!r}: {raw!r}")
    return path


def _options(data, key, owner):
    value = data.get(key)
    if value is None:
        return {}
    _require(isinstance(value,Mapping),f"{owner}.{key} must be a mapping/object")
    return dict(value)


def _choice(owner, key, value, choices):
    _require(value in choices, f"{owner} has invalid {key} {value!r}; expected one of: {', '.join(choices)}")


@dataclass(slots=True,frozen=True)
class EvalProfile:
    name: str
    pipeline_tier: str
    specialists: tuple[str,...]
    run_explorer: bool
    description: str
    p50_target_s: int = TARGET_STANDARD_P50_S

    def __post_init__(self) -> None:
        _segment(self.name,'EvalProfile.name')
        prefix = f"EvalProfile {self.name!r}"
        _require(self.pipeline_tier in ('deep','light','standard'),f"{prefix} pipeline_tier must be one of: deep, light, standard")
        _require(type(self.run_explorer) is bool,f"{prefix} run_explorer must be a boolean")
        _require(isinstance(self.specialists,tuple) and all(map(_text,self.specialists)),
                 f"{prefix} specialists must be a tuple of non-empty stage names")
        _require(_integer(self.p50_target_s) and self.p50_target_s>0,f"{prefix} p50_target_s must be a positive integer")

    @property
    def expected_llm_calls(self) -> int:
        return 1 + self.run_explorer + len(self.specialists)

    def to_dict(self) -> dict[str, Any]:
        return dict(name=self.name,pipeline_tier=self.pipeline_tier,specialists=list(self.specialists),
                    run_explorer=self.run_explorer,expected_llm_calls=self.expected_llm_calls,
                    p50_target_s=self.p50_target_s,description=self.description)


EVAL_PROFILES = {p.name:p for p in (
    EvalProfile('single_pass','light',(),False,'Single-pass baseline (1 LLM review call + Stage 4 deterministic gate).',180),
    EvalProfile('light_2spec','light',LIGHT_SPECIALISTS,False,'Light tier (no Explorer, 2 parallel specialists + Judge + Stage 4).',180),
    EvalProfile('standard_3spec','standard',STANDARD_SPECIALISTS,True,'Standard tier (Explorer + 3 non-overlapping specialists + Judge + Stage 4).'),
    EvalProfile('deep_4spec','deep',DEEP_SPECIALISTS,True,'Deep tier (Explorer + 4 specialists + Judge + Stage 4).'),
    EvalProfile('no_explorer_ablation','standard',STANDARD_SPECIALISTS,False,'Standard default topology (3 specialists + Judge with Stage 1 Explorer disabled).')
)}
DEFAULT_ABLATION_PROFILES = tuple(EVAL_PROFILES)
DEFAULT_SELECTION_ORDER = (*DEFAULT_ABLATION_PROFILES[:2],'no_explorer_ablation',*DEFAULT_ABLATION_PROFILES[2:4])


def get_eval_profile(name: str) -> EvalProfile:
    if isinstance(name,str) and name.strip() in EVAL_PROFILES:
        return EVAL_PROFILES[name.strip()]
    raise EvalConfigError(f"Unknown evaluation profile {name!r}; expected one of: {', '.join(EVAL_PROFILES)}")


def _check_span(span, label):
    object.__setattr__(span,'path',_relative(span.path,type(span).__name__+'.path'))
    first,last = span.line_start,span.line_end
    _require(_integer(first) and _integer(last),f"{label} line_start and line_end must be integers")
    _require(1<=first<=last,f"{label} has invalid line range {first}..{last}")
    if isinstance(span,ExpectedDefect):
        _choice(label,'severity',span.severity,VALID_SEVERITIES)
    _choice(label,'side',span.side,VALID_SIDES)


def _span_args(data,label):
    _require({'line_start','line_end'}<=data.keys(), f"{label} must specify both line_start and line_end")
    return dict(path=data.get('path'),line_start=data['line_start'],line_end=data['line_end'],side=data.get('side','RIGHT'))


@dataclass(slots=True,frozen=True)
class DefectSpan:
    path: str
    line_start: int
    line_end: int
    side: str = 'RIGHT'

    def __post_init__(self) -> None:
        _check_span(self,'DefectSpan')

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DefectSpan:
        _require(isinstance(data,Mapping),"DefectSpan entry must be an object")
        return cls(**_span_args(data,'DefectSpan'))


def _default(data,key,fallback):
    return fallback if data.get(key) is None else data[key]


@dataclass(slots=True)
class ExpectedDefect:
    id: str
    path: str
    line_start: int
    line_end: int
    severity: str = 'should_fix'
    description: str = ''
    keywords: list[str] = field(default_factory=list)
    side: str = 'RIGHT'
    category: str | None = None
    extra_spans: list[DefectSpan] = field(default_factory=list)

    def __post_init__(self) -> None:
        _require(_text(self.id),"ExpectedDefect.id must be a non-empty string")
        self.id = self.id.strip()
        owner = f"ExpectedDefect {self.id!r}"
        _check_span(self,owner)
        _require(isinstance(self.description,str),f"{owner} description must be a string")
        _require(isinstance(self.keywords,list) and all(map(_text,self.keywords)),f"{owner} keywords must be a list of non-empty strings")
        self.keywords = list(map(str.strip,self.keywords))
        _require(self.category is None or _text(self.category),f"{owner} category must be a non-empty string when set")
        _require(isinstance(self.extra_spans,list),f"{owner} extra_spans must be a list")
        spans = []
        for span in self.extra_spans:
            _require(isinstance(span,(Mapping,DefectSpan)),f"{owner} extra_spans entries must be DefectSpan objects")
            spans.append(span if isinstance(span,DefectSpan) else DefectSpan.from_dict(span))
        self.extra_spans = spans

    def all_spans(self) -> tuple[DefectSpan, ...]:
        return (DefectSpan(self.path,self.line_start,self.line_end,self.side),*self.extra_spans)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if not self.extra_spans:
            del data['extra_spans']
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExpectedDefect:
        _require(isinstance(data,Mapping),"ExpectedDefect entry must be an object")
        identifier = data.get('id',data.get('defect_id'))
        owner = f"ExpectedDefect {identifier!r}"
        location = _span_args(data,owner)
        extras = _default(data,'extra_spans',[])
        _require(isinstance(extras,list),f"{owner} extra_spans must be a list")
        return cls(identifier,**location,severity=data.get('severity','should_fix'),category=data.get('category'),
                   description=_default(data,'description',''),keywords=_default(data,'keywords',[]),
                   extra_spans=list(map(DefectSpan.from_dict,extras)))


_REFS = ('base_sha','head_sha','base_ref','head_ref')
_MAPS = ('fixtures','mock_responses','metadata')


@dataclass(slots=True)
class EvalCase:
    case_id: str
    is_clean_control: bool
    expected_defects: list[ExpectedDefect] = field(default_factory=list)
    repo_path: str | None = None
    base_ref: str = 'main'
    head_ref: str = 'HEAD'
    base_sha: str | None = None
    head_sha: str | None = None
    diff_text: str | None = None
    fixtures: dict[str,Any] = field(default_factory=dict)
    mock_responses: dict[str,Any] = field(default_factory=dict)
    title: str = ''
    ground_truth_command: str | list[str] | None = None
    language: str | None = None
    source: str = 'local'
    metadata: dict[str,Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _segment(self.case_id,'EvalCase.case_id')
        label = f"EvalCase {self.case_id!r}"
        _require(type(self.is_clean_control) is bool,f"{label} is_clean_control must be a boolean")
        _require(isinstance(self.expected_defects,list),f"{label} expected_defects must be a list")
        identifiers = set()
        for item in self.expected_defects:
            _require(isinstance(item,ExpectedDefect),f"{label} expected_defects must contain ExpectedDefect items")
            _require(item.id not in identifiers,f"{label} has duplicate expected defect id {item.id!r}")
            identifiers.add(item.id)
        if self.is_clean_control:
            _require(not identifiers,f"Clean control case {self.case_id!r} must have empty expected_defects")
        else:
            _require(identifiers,f"Defect case {self.case_id!r} must declare at least one expected defect")
        _require(self.repo_path is None or (_safe(self.repo_path) and self.repo_path.strip()),
                 f"{label} repo_path must be a non-empty safe string when set")
        for name in ('base_ref','head_ref','base_sha','head_sha'):
            ref = getattr(self,name)
            if ref is None and name.endswith('sha'):
                continue
            key = f"EvalCase[{self.case_id}].{name}"
            _require(_safe(ref),f"{key} must be a safe non-empty git ref or SHA")
            _require(ref and not re.search(r'^-|\.\.|\s',ref),f"Invalid git ref or SHA for {key}: {ref!r}")
        _require(self.diff_text is None or isinstance(self.diff_text,str),f"{label} diff_text must be a string when set")
        _require(_text(self.source),f"{label} source must be a non-empty string")
        self.source = self.source.lower().strip()
        _choice(label,'source',self.source,VALID_CORPUS_SOURCES)
        command = self.ground_truth_command
        if isinstance(command,str):
            _require(command.strip(),f"{label} ground_truth_command cannot be empty")
        elif isinstance(command,list):
            _require(command and all(isinstance(x,str) and x for x in command),
                     f"{label} ground_truth_command list must contain non-empty strings")
        elif command is not None:
            raise EvalConfigError(f"{label} ground_truth_command must be a string or string list")
        for key in _MAPS:
            _require(isinstance(getattr(self,key),dict),f"{label} {key} must be a mapping")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvalCase:
        _require(isinstance(data,Mapping),"EvalCase entry must be an object")
        identifier = data.get('case_id',data.get('id'))
        label = f"EvalCase[{identifier!r}]"
        _require('is_clean_control' in data,f"EvalCase {identifier!r} must specify is_clean_control")
        defects = data.get('expected_defects',[])
        _require(isinstance(defects,list),f"EvalCase {identifier!r} expected_defects must be a list")
        expected = list(map(ExpectedDefect.from_dict,defects))
        params = {}
        for key in _REFS:
            if data.get(key) is not None:
                _require(isinstance(data[key],str),f"{label}.{key} must be a string")
                params[key] = data[key]
        params.update({key:_options(data,key,label) for key in _MAPS})
        language = data.get('language')
        return cls(identifier,data['is_clean_control'],expected,data.get('repo_path'),**params,
                   diff_text=data.get('diff_text'),title=str(data.get('title') or ''),
                   ground_truth_command=data.get('ground_truth_command'),source=data.get('source','local'),
                   language=None if language is None else str(language))


def compute_corpus_digest(corpus_id, version, cases):
    entries = []
    for case in cases:
        entry = {key:getattr(case,key) for key in EvalCase.__slots__ if key not in ('metadata','mock_responses')}
        entry['expected_defects'] = [item.to_dict() for item in case.expected_defects]
        entries.append(entry)
    encoded = json.dumps(dict(version=version,corpus_id=corpus_id,cases=entries),sort_keys=True,separators=(',',':'))
    return hashlib.sha256(encoded.encode()).hexdigest()


@dataclass(slots=True)
class CorpusManifest:
    corpus_id: str
    version: str
    cases: list[EvalCase]
    corpus_digest: str = ''
    schema_version: str = SCHEMA_VERSION
    description: str = ''
    metadata: dict[str,Any] = field(default_factory=dict)
    base_dir: Path | None = None

    def __post_init__(self) -> None:
        for key in ('corpus_id','version'):
            value = getattr(self,key)
            _require(_text(value),f"CorpusManifest.{key} must be a non-empty string")
            setattr(self,key,value.strip())
        _require(isinstance(self.cases,list) and self.cases,"CorpusManifest.cases must be a non-empty list")
        _require(isinstance(self.metadata,dict),"CorpusManifest.metadata must be a mapping")
        identifiers = set()
        for item in self.cases:
            _require(isinstance(item,EvalCase),"CorpusManifest.cases must contain EvalCase items")
            _require(item.case_id not in identifiers,f"Duplicate case_id {item.case_id!r} in corpus {self.corpus_id!r}")
            identifiers.add(item.case_id)
        digest = compute_corpus_digest(self.corpus_id,self.version,self.cases)
        _require(not self.corpus_digest or self.corpus_digest==digest,
                 f"CorpusManifest {self.corpus_id!r} corpus_digest mismatch: expected {digest}, got {self.corpus_digest}")
        self.corpus_digest = digest

    @property
    def clean_control_count(self) -> int:
        return sum(item.is_clean_control for item in self.cases)

    @property
    def defect_pr_count(self) -> int:
        return len(self.cases)-self.clean_control_count

    @property
    def total_expected_defects(self) -> int:
        return sum(len(item.expected_defects) for item in self.cases)

    def summary_dict(self) -> dict[str, Any]:
        return dict(corpus_id=self.corpus_id,version=self.version,digest=self.corpus_digest,total_cases=len(self.cases),
                    defect_pr_count=self.defect_pr_count,clean_control_count=self.clean_control_count,
                    total_expected_defects=self.total_expected_defects)

    def to_dict(self) -> dict[str, Any]:
        return dict(schema_version=self.schema_version,corpus_id=self.corpus_id,version=self.version,
                    corpus_digest=self.corpus_digest,description=self.description,metadata=dict(self.metadata),
                    cases=[case.to_dict() for case in self.cases])

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, base_dir: Path | None=None) -> CorpusManifest:
        _require(isinstance(data,Mapping),"Corpus manifest must be a JSON object")
        entries = data.get('cases')
        _require(isinstance(entries,list) and entries,"Corpus manifest must define a non-empty cases list")
        cases = list(map(EvalCase.from_dict,entries))
        digest = data.get('corpus_digest')
        _require(digest is None or _text(digest),"CorpusManifest.corpus_digest must be a non-empty string when provided")
        return cls(data.get('corpus_id'),str(data.get('version') or '1.0'),cases,(digest or '').strip(),
                   str(data.get('schema_version') or SCHEMA_VERSION),str(data.get('description') or ''),
                   _options(data,'metadata','CorpusManifest'),base_dir)


def load_corpus_manifest(path: str | Path) -> CorpusManifest:
    source = Path(path).resolve()
    _require(source.is_file(),f"Corpus manifest not found: {source}")
    try:
        data = json.loads(source.read_text('utf-8'))
    except (OSError,UnicodeDecodeError,json.JSONDecodeError) as error:
        raise EvalConfigError(f"Failed to parse corpus manifest {source}: {error}") from error
    return CorpusManifest.from_dict(data,base_dir=source.parent)


def _lower(value):
    return (value or '').strip().lower() or None


def validate_judge_independence(*,
    review_harness: str,
    review_model: str | None=None,
    harness_models: Mapping[str, str | None] | None=None,
    stage_harnesses: Mapping[str, str] | None=None,
    stage_models: Mapping[str, str | None] | None=None,
    judge_harness: str | None=None,
    judge_model: str | None=None,
    independent_judge: bool=True,
    uses_llm_judge: bool | None=None,
    harness_instances: Mapping[str, ReviewHarness] | None=None) -> None:
    if not independent_judge:
        return
    judge,model = _lower(judge_harness),_lower(judge_model)
    if not judge:
        _require(not uses_llm_judge and not model,"independent_judge=True requires a non-empty judge_harness when an LLM scorer or judge_model is specified")
        return
    primary = _lower(review_harness)
    _require(primary,"review_harness must be a non-empty string")
    defaults = {_lower(k):_lower(v) for k,v in (harness_models or {}).items() if _lower(k) and _lower(v)}
    review = _lower(review_model)

    def check(label,name,explicit=None):
        resolved = explicit or defaults.get(name) or (review if name==primary else None)
        prefix = "Self-judging configuration rejected when independent_judge=True: "
        if name==judge:
            raise EvalConfigError(prefix + f"judge_harness={judge_harness!r} matches evaluated {label} harness={name!r} (judge_model={judge_model!r}, evaluated_model={resolved!r})")
        if model and resolved==model:
            raise EvalConfigError(prefix + f"judge_model={judge_model!r} matches evaluated {label} model={resolved!r}")

    check('default',primary,review)
    for name in sorted(defaults):
        check('harness:'+name,name)
    for stage in sorted(set(stage_models or {}) | set(stage_harnesses or {})):
        check(f'stage:{stage}',_lower((stage_harnesses or {}).get(stage)) or primary,_lower((stage_models or {}).get(stage)))
    for key,instance in (harness_instances or {}).items():
        if name := _lower(getattr(instance,'name',None)):
            check(f'instance:{key}',name)


@dataclass(slots=True)
class CaseMatchResult:
    tp: int
    fp: int
    fn: int
    matched_pairs: list[tuple[int,str]]
    missed_defect_ids: list[str]
    unmatched_finding_indices: list[int]


DefectMatcher = Callable[[EvalCase,Mapping[str,Any],ExpectedDefect],bool]
ReviewRunner = Callable[[EvalCase,EvalProfile],Mapping[str,Any]]
HarnessFactory = Callable[[EvalCase,EvalProfile],ReviewHarness | dict[str,ReviewHarness]]
_PROSE = ('title','evidence','why_it_matters','suggested_fix')


def match_case_findings(predicted: Sequence[Mapping[str, Any]], expected: Sequence[ExpectedDefect], *,
                        line_tolerance: int=DEFAULT_LINE_TOLERANCE, require_keywords: bool=False,
                        defect_matcher: DefectMatcher | None=None, case: EvalCase | None=None) -> CaseMatchResult:
    _require(line_tolerance>=0,"line_tolerance must be non-negative")
    custom = defect_matcher is not None
    if custom and len(predicted) and len(expected):
        _require(case is not None,"case must be provided when defect_matcher is used")
    edges = {}
    for index,item in enumerate(predicted if len(expected) else ()):
        first = item.get('line_start')
        last = item.get('line_end',first)
        numeric = _integer(first) and _integer(last)
        try:
            path = _relative(item.get('path'))
        except EvalConfigError:
            path = None
        if not custom and (not path or not numeric or not 1<=first<=last):
            continue
        side = str(item.get('side') or 'RIGHT')
        words = ' '.join(str(item.get(key,'')) for key in ('title','category',*_PROSE[1:])).lower()
        options = []
        for number,defect in enumerate(expected):
            if custom and not defect_matcher(case,item,defect):
                continue
            hits = sum(word.lower() in words for word in defect.keywords)
            if not custom and require_keywords and defect.keywords and not hits:
                continue
            distance = 0
            if numeric:
                spans = [s for s in defect.all_spans() if (not path or s.path==path) and (custom or side==s.side)]
                if not spans and not custom:
                    continue
                distance = min(s.line_start-last if last<s.line_start else max(0,first-s.line_end) for s in spans or [defect])
            if custom or distance<=line_tolerance:
                options.append((distance,-hits,number))
        if options:
            edges[index] = sorted(options)

    assignment = {}
    def place(index, visited):
        for *_,number in edges[index]:
            if number not in visited:
                visited.add(number)
                if number not in assignment or place(assignment[number],visited):
                    assignment[number] = index
                    return True
        return False

    for index in sorted(edges,key=lambda i:edges[i][0]):
        place(index,set())
    pairs = sorted((index,expected[n].id) for n,index in assignment.items())
    missing = [d.id for n,d in enumerate(expected) if n not in assignment]
    extras = sorted(set(range(len(predicted))).difference(assignment.values()))
    return CaseMatchResult(len(pairs),len(extras),len(missing),pairs,missing,extras)


def compute_latency_percentiles(latencies: Sequence[float]) -> tuple[int, int]:
    samples = sorted(max(0.,float(x)) for x in latencies) or [0]
    return round(samples[(len(samples)-1)//2]),round(samples[math.ceil(len(samples)*.95)-1])


def _percent(value,total):
    return round(100*value/total) if total>0 else 0


def _case_checkout(case,base_dir,scratch):
    label = f"EvalCase {case.case_id!r}"
    if case.repo_path:
        root = Path(case.repo_path)
        if base_dir and not root.is_absolute() and (base_dir/root).resolve().exists():
            root = base_dir/root
        root = root.resolve()
        _require(root.exists(),f"{label} repo_path does not exist: {root}")
        return root, case.base_sha or case.base_ref, case.head_sha or case.head_ref, None
    _require(case.fixtures or case.diff_text,f"{label} requires repo_path, fixtures, or diff_text when running without review_runner")
    root = (scratch/'repo').resolve()
    root.mkdir(parents=True,exist_ok=True)

    def git(*command,patch=None):
        result = subprocess.run(['git','-C',str(root),'-c','core.fsmonitor=false',*command],
                                env=build_sanitized_env(),capture_output=True,input=patch,check=patch is None,
                                encoding='utf-8',errors='replace')
        if result.returncode:
            detail = result.stderr.strip() or f"exit code {result.returncode}"
            raise EvalConfigError(f"{label} diff_text failed to apply cleanly: {detail}")
        return result.stdout.strip()

    def populate(files):
        for name,content in files.items():
            _require(isinstance(content,str),f"Fixture file {name!r} content must be a string")
            target = (root/_relative(name,'fixture file path')).resolve()
            _require(root in target.parents,f"Fixture file escapes repo root: {name!r}")
            target.parent.mkdir(exist_ok=True,parents=True)
            target.write_text(content,'utf-8')
        git('add','-A')

    git('init','-b','main')
    git('config','user.name','Anvil Eval')
    git('config','user.email','eval@example.invalid')
    base = case.fixtures.get('base_files')
    head = case.fixtures.get('head_files',case.fixtures.get('files'))
    for name,files in [('base',base),('head',head)]:
        _require(files is None or isinstance(files,Mapping),f"{label} fixtures.{name}_files must be a mapping")
    populate(base or {'.gitkeep':''})
    git('commit','-m','base')
    start = git('rev-parse','HEAD')
    if head is not None:
        for path in root.iterdir():
            if path.name!='.git':
                if path.is_symlink() or not path.is_dir():
                    path.unlink()
                else:
                    shutil.rmtree(path)
        populate(head)
    elif case.diff_text:
        git('apply','--index','-',patch=case.diff_text)
    git('commit','--allow-empty','-m','head')
    end = git('rev-parse','HEAD')
    context = None
    if head is None and case.diff_text:
        files = parse_unified_diff(case.diff_text)
        context = DiffContext(repo=str(root),base_ref=case.base_ref,head_ref=case.head_ref,base_sha=start,head_sha=end,
                              changed_files=[item.path for item in files],diff_stat='',commit_log='',diff_text=case.diff_text,
                              merge_base_sha=start,file_diffs=files)
    return root,start,end,context


def _detect_stage_from_prompt(system_prompt):
    text = system_prompt.lower()
    for name,marker in {
        'explorer':'1 (codebase explorer)',
        'correctness_invariants':'2 specialist (code correctness & invariants auditor)',
        'contracts_hygiene':'2 specialist (contracts & hygiene auditor)',
        'simplicity_scope':'2 specialist (simplicity & scope auditor)',
        'contracts_simplicity':'2 specialist (contracts, hygiene & simplicity auditor)',
        'value_charter':'2a (value & charter analyst)',
        'subtraction':'2b (subtraction & simplicity auditor)',
        'contracts_gates':'2c (contracts, docs & gates auditor)',
        'code_correctness':'2d (deep code correctness & invariants auditor)',
        'verifier_judge':'3 (skeptical verification judge)'}.items():
        if 'stage '+marker in text:
            return name
    return 'specialist'


def _mock_for(case,profile):
    bucket = case.mock_responses.get(profile.name)
    responses = bucket if isinstance(bucket,Mapping) else case.mock_responses
    def respond(system_prompt,user_prompt):
        key = _detect_stage_from_prompt(system_prompt)
        judge = key=='verifier_judge'
        value = responses.get(key)
        if value is None and not judge:
            value = responses.get('specialist')
        if isinstance(value,(str,Mapping)):
            return value if isinstance(value,str) else json.dumps(value)
        if not judge:
            return "### Findings\nNo verified issues found in this stage.\n"
        return json.dumps(dict(schema_version=SCHEMA_VERSION,recommendation='Approve',summary_markdown='No defects verified.',
                               findings=[],dropped_findings=[]))
    return MockHarness(responder=respond)


def _mapping(value):
    return value if isinstance(value,Mapping) else {}


def _breakdown(counts,reasons):
    judge,deterministic = counts['dropped_judge'],counts['dropped_deterministic']
    return dict(dropped_judge=judge,dropped_deterministic=deterministic,
                dropped_deterministic_by_reason=dict(sorted(reasons.items())),
                suppressed=counts['suppressed'],total_dropped=judge+deterministic)


def _scored(result,severities):
    report = result.get('verification_report')
    counts,reasons = {},{}
    keys = ('dropped_judge','dropped_deterministic','suppressed')
    if isinstance(report,Mapping):
        items = report.get('verified_findings')
        for key in keys:
            entries = report.get(key if key!='suppressed' else 'suppressed_findings',[])
            if isinstance(entries,Sequence):
                counts[key] = len(entries)
                if key=='dropped_deterministic':
                    for entry in entries:
                        if isinstance(entry,Mapping):
                            why = str(entry.get('reason') or 'unknown')
                            reasons[why] = reasons.get(why,0)+1
            else:
                counts[key] = _mapping(report.get('counts')).get(key,0)
        counts['dropped_judge'] = report.get('dropped_judge_count',counts['dropped_judge'])
    else:
        items = result.get('findings')
        counts = {key:_mapping(result.get('summary')).get(key,0) for key in keys}
    counts = {key:int(v) for key,v in counts.items()}
    counts = _breakdown(counts,reasons)
    return ([dict(x) for x in items if isinstance(x,Mapping) and str(x.get('severity') or '') in severities]
            if isinstance(items,Sequence) else []), counts


def _finite(value):
    return isinstance(value,(float,int)) and not isinstance(value,bool) and math.isfinite(value)


def _extract_case_latency_s(result, *, wall_elapsed_s, case_dir):
    for name in ['duration_s','latency_s']:
        if _finite(value:=result.get(name)):
            return max(0.,float(value))
    elapsed = max(0.,wall_elapsed_s)
    if case_dir is None:
        return elapsed
    number = result.get('round_number')
    if not _integer(number) or number<1:
        number = 1
    try:
        data = json.loads((case_dir/'rounds'/f'round-{number:02d}'/'round.json').read_text('utf-8'))
    except (OSError,ValueError,TypeError):
        return elapsed
    times = {key:float(x.get('duration_s',0)) for key,x in _mapping(data.get('stages')).items()
             if isinstance(x,Mapping) and _finite(x.get('duration_s',0))}
    prefix = times.pop('charter_gate',0)+times.pop('explorer',0)
    suffix = [times.pop(k,0) for k in ('evidence_provenance','verifier_judge','verification_plan')]
    return max(elapsed,sum(suffix,prefix+max(times.values(),default=0)))


def _extract_stage_calls(result, profile):
    if _integer(value:=result.get('stage_calls')):
        return max(value,0)
    count = len(_mapping(result.get('stages')))
    return count if count or result.get('status') in ('failed','skipped') else profile.expected_llm_calls


VALID_ADJUDICATION_VERDICTS = ('valid_unannotated_defect','false_positive')


def _object_schema(**fields):
    return dict(type='object',properties=fields,required=list(fields),additionalProperties=False)


ADJUDICATION_SCHEMA = _object_schema(verdicts=dict(type='array',items=_object_schema(
    finding_index=dict(type='integer',minimum=0),verdict=dict(type='string',enum=list(VALID_ADJUDICATION_VERDICTS)),
    reason=dict(type='string'))))


def _verdict_list(text):
    decoder = json.JSONDecoder()
    try:
        data = decoder.decode(text)
        if isinstance(data,dict):
            return data.get('verdicts')
    except ValueError:
        pass
    cursor = 0
    while (start:=text.find('{',cursor))>=0:
        try:
            data,cursor = decoder.raw_decode(text,start)
        except ValueError:
            cursor = start+1
        else:
            if isinstance(data.get('verdicts'),list):
                return data['verdicts']


def _decisions(text,indices):
    if not text.strip():
        return {},['Adjudicator returned empty output']
    entries = _verdict_list(text.strip())
    if not isinstance(entries,list):
        return {},["Adjudicator output did not contain a valid JSON object with 'verdicts'"]
    seen,answers,errors = set(),{},[]
    for item in entries:
        if not isinstance(item,Mapping):
            errors.append('Adjudicator emitted non-object verdict entry')
            continue
        index = item.get('finding_index')
        if not _integer(index) or index not in indices:
            errors.append(f'Adjudicator emitted unexpected finding_index={index!r}')
        elif index in seen:
            answers.pop(index,None)
            errors.append(f'Adjudicator emitted duplicate finding_index={index}')
        else:
            seen.add(index)
            decision = item.get('verdict')
            if decision in VALID_ADJUDICATION_VERDICTS:
                reason = redact_text(str(item.get('reason') or '').strip())[:400]
                answers[index] = decision,reason or f"Classified as {decision}."
            else:
                errors.append(f'Invalid adjudication verdict {decision!r} for index {index}')
    errors.extend(f'Adjudicator omitted finding_index={i}' for i in indices if i not in answers)
    return answers,errors


def _judge(case,items,root,base,head,judge,model,effort,timeout):
    diff = f'{base}...{head}'
    instructions = (
        "You are an independent offline evaluation adjudicator auditing candidate code-review findings.\n"
        f"For each candidate finding below, inspect the actual repository files at the checked-out HEAD and `git diff {diff}` directly (do not trust the finding summary unverified).\n"
        "Classify each candidate finding strictly into one of two verdicts:\n"
        "- `valid_unannotated_defect`: A concrete, demonstrable, non-trivial defect (correctness bug, crash/null-deref, security/fail-open flaw, data loss/corruption, race condition, resource/file-descriptor leak, "
        f"or broken runtime API/state contract) that actually exists in the code changed or exposed by `git diff {diff}` at the cited location.\n"
        "- `false_positive`: Anything else — including false or misread code claims, unreachable scenarios, intentional documented behavior, pre-existing untouched code unrelated to the diff, documentation/changelog/comment nits, test-only suggestions, style/refactor preferences, speculative defensive hardening, or duplicates of another finding for the same root cause.\n"
        "Emit ONLY valid JSON conforming to the provided schema.")
    candidates = []
    for index,item in items:
        candidate = dict(finding_index=int(index))
        candidate.update({k:str(item.get(k) or '') for k in ('severity','category','path')})
        candidate.update({k:item.get(k) for k in ('line_start','line_end')})
        candidate.update({k:redact_text(str(item.get(k) or '')) for k in _PROSE})
        candidates.append(candidate)
    prompt = (f'Case ID: {case.case_id}\nGit diff range: {diff}\nPR Title: {redact_text(case.title)}\n\n'
              'Verify each unmatched finding below against the repository source files and diff, then return '
              '`{"verdicts": [{"finding_index": ..., "verdict": ..., "reason": ...}]}` covering every finding_index once.\n\n'
              + json.dumps(candidates,indent=2)+'\n')
    indices = [i for i,_ in items]
    resolved,answers = None,{}
    try:
        response = judge.run(system_prompt=instructions,prompt=prompt,json_schema=ADJUDICATION_SCHEMA,
                             model=model,effort=effort,timeout_s=timeout,cwd=root)
    except Exception as exc:
        errors = [f'adjudicator invocation failed: {exc}']
        failure = 'invocation error'
    else:
        resolved = _text(response.resolved_model) or None
        if response.exit_code:
            failure = f'exited with code {response.exit_code}'
            errors = ['adjudicator '+failure+': '+redact_text((response.stderr or response.stdout or '').strip())[:180]]
        else:
            answers,errors = _decisions(response.stdout or '',indices)
            failure = 'omitted or invalidated verdict'
    results = []
    for index in indices:
        verdict,reason = answers.get(index,('false_positive',f'Fail-closed: adjudicator {failure}.'))
        results.append(dict(finding_index=index,verdict=verdict,reason=reason))
    return results,resolved,[redact_text(f'{case.case_id}: {msg}')[:240] for msg in errors]


def _mock(value):
    return isinstance(value,MockHarness) or _lower(getattr(value,'name',None))=='mock'


def _versions(names,probe):
    versions = {}
    for name in dict.fromkeys(names):
        if _lower(name)=='mock':
            entry = dict(version='mock-v1',available=True,confinement_mode='in-memory')
        else:
            try:
                result = get_harness(name).probe() if probe else {}
                entry = {k:result.get(k) for k in ('version','available','confinement_mode')}
            except HarnessError as exc:
                entry = dict(version=None,available=False,error=str(exc))
        versions[name] = entry
    return versions


def _validate_stages(options, profiles, instances):
    stages = {}
    for profile in profiles:
        if profile.run_explorer:
            stages['explorer'] = None
        stages.update(dict.fromkeys(profile.specialists))
        stages['verifier_judge'] = None
    try:
        validate_explicit_stage_models(list(stages),default_harness=_lower(options['review_harness']) or 'claude',
            model=options['review_model'],instances=instances,stage_harnesses=options['stage_harnesses'],
            stage_models=options['stage_models'],harness_models=options['harness_models'],
            allow_default_model=options['allow_default_model'])
    except ValueError as error:
        raise EvalConfigError(str(error)) from error


def _independence(options,instances):
    validate_judge_independence(**{k:options[k] for k in ('review_harness','review_model','stage_harnesses','stage_models',
        'harness_models','judge_harness','judge_model','independent_judge')},harness_instances=instances,
        uses_llm_judge=bool(options['uses_llm_judge'] or options['adjudicate_unmatched']))


def _severity_set(values):
    selected = frozenset(values)
    _require(selected and selected.issubset(VALID_SEVERITIES),
             f"scored_severities must be a non-empty subset of: {', '.join(VALID_SEVERITIES)}")
    return selected


def _prepare(options):
    ablation = 'profiles' in options
    review,judge = options['review_harness'],options['judge_harness']
    routes = options['stage_harnesses']
    reject_host_harness(review,judge,stage_harnesses=routes,harness_models=options['harness_models'],exc_type=EvalConfigError)
    if ablation:
        _require(options['profiles'],"profiles must be a non-empty sequence of profile names")
    manifest = options['manifest']
    if isinstance(manifest,(str,Path)):
        manifest = options['manifest'] = load_corpus_manifest(manifest)
    profiles = {}
    if ablation:
        for key in options.pop('profiles'):
            profile = get_eval_profile(key)
            _require(profile.name not in profiles,f"Duplicate ablation profile {profile.name!r}")
            profiles[profile.name] = profile
    else:
        profile = options.pop('profile')
        if isinstance(profile,str):
            profile = get_eval_profile(profile)
        profiles[profile.name] = profile
        options['scored_severities'] = _severity_set(options['scored_severities'])
    try:
        for key in ('review_model','effort','judge_model','judge_effort','harness_models','stage_models','stage_efforts'):
            validate = validate_model_name if 'model' in key else validate_effort_name
            if key.endswith('s'):
                tokens = {str(k):v for k,v in (options[key] or {}).items() if v is not None}
                options[key] = validate_stage_value_map(tokens,field_name=key,validator=validate)
            else:
                options[key] = validate(options[key],field_name=key)
    except ValueError as error:
        raise EvalConfigError(str(error)) from error
    injected = options['judge_harness_instance']
    name = getattr(injected,'name',None)
    if judge and name and _lower(judge)!=_lower(name):
        raise EvalConfigError(f"judge_harness={judge!r} conflicts with judge_harness_instance.name={name!r}")
    judge = options['judge_harness'] = judge or name
    reject_host_harness(judge,exc_type=EvalConfigError)
    active = None
    if options['adjudicate_unmatched']:
        _require(judge,'adjudicate_unmatched=True requires judge_harness (or judge_harness_instance)')
        _require(options['allow_default_model'] or _lower(judge)=='mock' or _mock(injected) or options['judge_model'] is not None,
                 'adjudicate_unmatched=True requires explicit judge_model (or allow_default_model=True)')
    instances = options['harness_instances']
    runner = options['review_runner']
    factory = options['harness_factory']
    _independence(options,instances)
    if runner is None and factory is None:
        _validate_stages(options,profiles.values(),instances)
    if not ablation and options['adjudicate_unmatched']:
        active = injected if injected is not None else get_harness(str(judge))
    names = [review,*(routes or {}).values()]
    if judge:
        names.append(judge)
    mock = (runner is not None or any(_lower(n)=='mock' for n in names)
            or any(map(_mock,(instances or {}).values())) or _mock(injected))
    status = 'mock' if mock else 'measured'
    if options['status'] is not None:
        status = options['status'] = _lower(options['status'])
        _require(status,'status must be a non-empty string')
        _require(status!='measured' or not mock,"status='measured' is not allowed when mock harnesses or review_runner are used")
    probe = options['probe_versions']
    if probe is None:
        probe = status=='measured' and factory is None and instances is None and injected is None
    versions = options['harness_versions']
    receipt = dict(schema_version=SCHEMA_VERSION,created_at=None,status=status,independent_judge=options['independent_judge'],
                   harness_versions=_versions(names,probe) if versions is None else dict(versions),corpus=manifest.summary_dict())
    return receipt,profiles,active


def _summarize(cases,latencies,controls):
    totals = {key:sum(row[key] for row in cases) for key in ('tp','adjudicated_valid_extra','raw_fp','fp','fn')}
    hits,extra,raw,false,missed = totals.values()
    f1 = _percent(2*hits,2*hits+false+missed)
    if extra and hits:
        p,r = (hits+extra)/(hits+raw),hits/(hits+missed)
        f1 = round(100*(2*p*r)/(p+r))
    clean = [row for row in cases if row['false_positive_on_clean']]
    median,tail = compute_latency_percentiles(latencies)
    calls = sum(row['stage_calls'] for row in cases)
    drops = [row['dropped_by_stage'] for row in cases]
    reasons = {}
    for counts in drops:
        for reason,count in counts['dropped_deterministic_by_reason'].items():
            reasons[reason] = reasons.get(reason,0)+count
    counts = {key:sum(d[key] for d in drops) for key in ('dropped_judge','dropped_deterministic','suppressed')}
    return dict(precision_pct=_percent(hits+extra,hits+raw),strict_precision_pct=_percent(hits,hits+raw),
                recall_pct=_percent(hits,hits+missed),f1_pct=f1,clean_pr_fpr_pct=_percent(len(clean),controls),
                p50_latency_s=median,p95_latency_s=tail,stage_call_count=calls,avg_stage_calls_per_case=round(calls/len(cases)) if cases else 0,
                **totals,clean_control_false_positive_prs=len(clean),clean_control_false_positive_findings=sum(r['predicted_count'] for r in clean),
                failed_cases=sum(r['status']=='failed' for r in cases),skipped_cases=sum(r['status']=='skipped' for r in cases),
                dropped_by_stage=_breakdown(counts,reasons))


def _models(values):
    return next(iter(values)) if len(values)==1 else sorted(values) or None


def _contained(parent,case,error):
    path = (parent/case.case_id).resolve()
    _require(path.is_relative_to(parent),f"EvalCase {case.case_id!r} {error}")
    return path



def run_evaluation(manifest: CorpusManifest | str | Path, *,
    profile: str | EvalProfile='standard_3spec',
    review_harness: str='claude',
    review_model: str | None=None,
    effort: str | None=None,
    harness_models: Mapping[str, str | None] | None=None,
    stage_harnesses: Mapping[str, str] | None=None,
    stage_models: Mapping[str, str | None] | None=None,
    stage_efforts: Mapping[str, str | None] | None=None,
    allow_default_model: bool=False,
    judge_harness: str | None=None,
    judge_model: str | None=None,
    judge_effort: str | None=None,
    adjudicate_unmatched: bool=False,
    judge_harness_instance: ReviewHarness | None=None,
    independent_judge: bool=True,
    uses_llm_judge: bool | None=None,
    scored_severities: Sequence[str]=DEFAULT_SCORED_SEVERITIES,
    line_tolerance: int=DEFAULT_LINE_TOLERANCE,
    require_keywords: bool=False,
    defect_matcher: DefectMatcher | None=None,
    review_runner: ReviewRunner | None=None,
    harness_factory: HarnessFactory | None=None,
    harness_instances: Mapping[str, ReviewHarness] | None=None,
    out_dir: str | Path | None=None,
    sandbox_backend: str='local',
    timeout_s: int=300,
    max_workers: int=4,
    status: str | None=None,
    probe_versions: bool | None=None,
    harness_versions: Mapping[str, Any] | None=None) -> dict[str, Any]:
    options = locals().copy()
    receipt,profiles,judge = _prepare(options)
    profile, = profiles.values()
    corpus = options['manifest']
    layers = dict(stage_harnesses or {})
    runner_args = dict(harness_name=review_harness,stage_harnesses=layers,model=options['review_model'],
                       effort=options['effort'],allow_default_model=allow_default_model,timeout_s=timeout_s,
                       max_workers=max_workers,specialists=profile.specialists,run_explorer=profile.run_explorer,
                       tier=profile.pipeline_tier,sandbox_backend=sandbox_backend,
                       **{k:options[k] or None for k in ('stage_models','stage_efforts','harness_models')})
    cases,latencies,errors = [],[],[]
    seen_models,judges = {},set()
    with tempfile.TemporaryDirectory(prefix='anvil-review-eval-') as directory:
        root = Path(directory).resolve()
        work = (root/'repos').resolve()
        destination = ((Path(out_dir).resolve() if out_dir is not None else root/'cases')/profile.name).resolve()
        for case in corpus.cases:
            case_dir = None
            repo,base,head = root,case.base_sha or case.base_ref,case.head_sha or case.head_ref
            start = time.monotonic()
            if review_runner is not None:
                result = dict(review_runner(case,profile))
            if review_runner is None or (adjudicate_unmatched and not case.is_clean_control and (case.repo_path or case.fixtures or case.diff_text)):
                scratch = _contained(work,case,'scratch path escapes workspace')
                repo,base,head,context = _case_checkout(case,corpus.base_dir,scratch)
            if review_runner is None:
                case_dir = _contained(destination,case,'output directory escapes evaluation root')
                instances = dict(harness_instances or {})
                if harness_factory is not None:
                    created = harness_factory(case,profile)
                    if isinstance(created,ReviewHarness):
                        created = {created.name:created}
                    _require(isinstance(created,Mapping),'harness_factory must return a ReviewHarness or dict[str, ReviewHarness]')
                    instances.update(created)
                    _independence(options,instances)
                    if any(map(_mock,instances.values())):
                        _require(options['status']!='measured',"status='measured' is not allowed when harness_factory returns MockHarness")
                        if status is None:
                            receipt['status'] = 'mock'
                    _validate_stages(options,[profile],instances)
                elif _lower(review_harness)=='mock' and 'mock' not in instances:
                    instances['mock'] = _mock_for(case,profile)
                result = run_review_pipeline(**runner_args,repo=repo,base_ref=base,head_ref=head,out_dir=case_dir,
                                             title=case.title or case.case_id,harness_instances=instances or None,diff_ctx=context)
            duration = _extract_case_latency_s(result,wall_elapsed_s=time.monotonic()-start,case_dir=case_dir)
            latencies.append(duration)
            for stage,value in _mapping(result.get('stage_models')).items():
                if _text(value):
                    seen_models.setdefault(str(stage),set()).add(value.strip())
            findings,dropped = _scored(result,options['scored_severities'])
            match = match_case_findings(findings,case.expected_defects,case=case,line_tolerance=line_tolerance,
                                        require_keywords=require_keywords,defect_matcher=defect_matcher)
            decisions = []
            if judge is not None and not case.is_clean_control and match.fp:
                unresolved = [(i,findings[i]) for i in match.unmatched_finding_indices]
                decisions,resolved,issues = _judge(case,unresolved,repo,base,head,judge,options['judge_model'],options['judge_effort'],timeout_s)
                if resolved:
                    judges.add(resolved)
                errors.extend(issues)
            extra = sum(item['verdict']=='valid_unannotated_defect' for item in decisions)
            cases.append(dict(case_id=case.case_id,is_clean_control=case.is_clean_control,status=str(result.get('status') or 'completed'),
                tp=match.tp,fp=match.fp-extra,raw_fp=match.fp,adjudicated_valid_extra=extra,fn=match.fn,
                predicted_count=len(findings),expected_count=len(case.expected_defects),false_positive_on_clean=case.is_clean_control and bool(findings),
                latency_s=round(duration,3),stage_calls=_extract_stage_calls(result,profile),
                matched_defects=[dict(finding_index=i,defect_id=d) for i,d in match.matched_pairs],
                missed_defects=match.missed_defect_ids,unmatched_finding_indices=match.unmatched_finding_indices,
                adjudications=decisions,dropped_by_stage=dropped))
    stats = _summarize(cases,latencies,corpus.clean_control_count)
    if cases and stats['failed_cases']==len(cases) and receipt['status']=='measured':
        receipt['status'] = 'failed'
    selected = dict(profile=profile.name,pipeline_tier=profile.pipeline_tier,specialists=list(profile.specialists),
        specialist_count=len(profile.specialists),run_explorer=profile.run_explorer,harness=review_harness,model=options['review_model'],
        harness_models=options['harness_models'],stage_harnesses=layers,stage_models=options['stage_models'],stage_efforts=options['stage_efforts'],
        resolved_stage_models={k:_models(v) for k,v in sorted(seen_models.items())},allow_default_model=allow_default_model,
        judge_harness=options['judge_harness'],judge_model=options['judge_model'],judge_effort=options['judge_effort'],
        adjudicate_unmatched=bool(adjudicate_unmatched),resolved_judge_model=_models(judges),
        adjudication_calls=sum(bool(row['adjudications']) for row in cases),adjudication_errors=errors,**stats)
    receipt.update(created_at=utc_now_iso(),selected_profile=selected,cases=cases)
    return receipt


def _choose(rows,requested):
    if requested is not None:
        for item in rows:
            if item['profile']==requested:
                return item.copy(),f'Explicitly selected profile {requested!r}.'
        available = ', '.join(item['profile'] for item in rows)
        raise EvalConfigError(f"select_profile {requested!r} was not evaluated; available: {available}")
    ranks = {name:i for i,name in enumerate(DEFAULT_SELECTION_ORDER)}
    ordered = sorted(rows,key=lambda r:(ranks.get(r['profile'],100),int(r['specialist_count']),bool(r['run_explorer'])))
    for row in ordered:
        limit = getattr(EVAL_PROFILES.get(row['profile']),'p50_target_s',TARGET_STANDARD_P50_S)
        if (int(row['precision_pct'])>=TARGET_PRECISION_PCT and int(row['clean_pr_fpr_pct'])<=TARGET_CLEAN_FPR_PCT
                and int(row['recall_pct'])>=TARGET_RECALL_PCT and int(row['p50_latency_s'])<=limit):
            return row.copy(),("Selected simplest topology meeting all v1 targets "
                f"(precision_pct={row['precision_pct']} >= {TARGET_PRECISION_PCT}, clean_pr_fpr_pct={row['clean_pr_fpr_pct']} <= {TARGET_CLEAN_FPR_PCT}, "
                f"recall_pct={row['recall_pct']} >= {TARGET_RECALL_PCT}, p50_latency_s={row['p50_latency_s']}).")
    best = min(ordered,key=lambda r:(-int(r['f1_pct']),int(r['clean_pr_fpr_pct'])))
    return best.copy(),(f"No profile met all v1 targets; selected highest-F1 topology {best['profile']!r} "
                        f"(f1_pct={best['f1_pct']}, clean_pr_fpr_pct={best['clean_pr_fpr_pct']}).")


def format_ablation_markdown(comparison: Sequence[Mapping[str, Any]]) -> str:
    output = ["| Profile | Tier | Specialists | Explorer | Precision (%) | Recall (%) | F1 (%) | Clean FPR (%) | p50 (s) | p95 (s) | Stage Calls |",
              "| --- | --- | ---: | :---: |"+" ---: |"*7]
    metrics = ('precision_pct','recall_pct','f1_pct','clean_pr_fpr_pct','p50_latency_s','p95_latency_s','stage_call_count')
    for row in comparison:
        cells = [f"`{row[k]}`" for k in ('profile','pipeline_tier')]
        cells.extend([str(int(row['specialist_count'])),'yes' if row.get('run_explorer') else 'no'])
        output.append('| '+' | '.join(cells+[str(int(row[k])) for k in metrics])+' |')
    return '\n'.join(output)+'\n'



def run_ablation(manifest: CorpusManifest | str | Path, *,
    profiles: Sequence[str]=DEFAULT_ABLATION_PROFILES,
    select_profile: str | None=None,
    review_harness: str='claude',
    review_model: str | None=None,
    effort: str | None=None,
    harness_models: Mapping[str, str | None] | None=None,
    stage_harnesses: Mapping[str, str] | None=None,
    stage_models: Mapping[str, str | None] | None=None,
    stage_efforts: Mapping[str, str | None] | None=None,
    allow_default_model: bool=False,
    judge_harness: str | None=None,
    judge_model: str | None=None,
    judge_effort: str | None=None,
    adjudicate_unmatched: bool=False,
    judge_harness_instance: ReviewHarness | None=None,
    independent_judge: bool=True,
    uses_llm_judge: bool | None=None,
    scored_severities: Sequence[str]=DEFAULT_SCORED_SEVERITIES,
    line_tolerance: int=DEFAULT_LINE_TOLERANCE,
    require_keywords: bool=False,
    defect_matcher: DefectMatcher | None=None,
    review_runner: ReviewRunner | None=None,
    harness_factory: HarnessFactory | None=None,
    harness_instances: Mapping[str, ReviewHarness] | None=None,
    out_dir: str | Path | None=None,
    sandbox_backend: str='local',
    timeout_s: int=300,
    max_workers: int=4,
    status: str | None=None,
    probe_versions: bool | None=None,
    harness_versions: Mapping[str, Any] | None=None) -> dict[str, Any]:
    options = locals().copy()
    receipt,topologies,_ = _prepare(options)
    options.pop('select_profile')
    options.update(probe_versions=False,harness_versions=receipt['harness_versions'])
    results = {name:run_evaluation(**options,profile=profile) for name,profile in topologies.items()}
    statuses = {str(item['status']) for item in results.values()}
    if receipt['status']=='measured' and 'failed' in statuses:
        receipt['status'] = 'failed'
    elif status is None and 'mock' in statuses:
        receipt['status'] = 'mock'
    comparison = [dict(item['selected_profile']) for item in results.values()]
    selected,reason = _choose(comparison,select_profile)
    receipt.update(created_at=utc_now_iso(),profiles=results,selected_profile=selected,selection_reason=reason,
                   comparison=comparison,markdown_table=format_ablation_markdown(comparison))
    return receipt


def write_eval_receipt(path: str | Path, receipt: Mapping[str, Any]) -> Path:
    from contextlib import suppress
    output = Path(path).resolve()
    output.parent.mkdir(exist_ok=True,parents=True)
    payload = json.dumps(dict(receipt),indent=2)+'\n'
    stream = tempfile.NamedTemporaryFile('w',dir=output.parent,encoding='utf-8',delete=False,prefix='.'+output.name+'.',suffix='.tmp')
    try:
        with stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(stream.name,output)
    except BaseException:
        with suppress(OSError):
            Path(stream.name).unlink(missing_ok=True)
        raise
    return output
