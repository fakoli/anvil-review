from __future__ import annotations

import codecs
import re
import subprocess
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field, fields, replace
from fnmatch import fnmatchcase
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .user_config import UserReviewDefaults

MAX_POLICY_FILE_BYTES = MAX_CONTRACT_FILE_BYTES = 8192
MAX_POLICY_TOTAL_BYTES = 16384
MAX_CONTRACT_TOTAL_BYTES = 24576
CONFIG_FILENAME = '.anvil-review.toml'
_DEFAULT_MAX_INLINE_COMMENTS = 5
_TIERS = ("light","standard","deep")
_CONTROLS = re.compile(r"[\x00-\x1f\x7f]")
_SAFE = "a safe non-empty POSIX relative path"


@dataclass(slots=True)
class SuppressionRule:
    path_glob: str | None = None
    category: str | None = None
    severity: str | None = None
    title_pattern: str | None = None
    reason: str = ''


@dataclass(slots=True)
class TierThresholds:
    light_max_lines: int = 150
    light_max_files: int = 3
    deep_min_lines: int = 1000
    deep_min_files: int = 15


@dataclass(slots=True)
class PolicyDocsConfig:
    always_include: list[str] = field(default_factory=list)
    charter_doc: str | None = None


@dataclass(slots=True)
class ContractDocRule:
    path_globs: list[str] = field(default_factory=list)
    doc: str = ''
    max_bytes: int = MAX_CONTRACT_FILE_BYTES


@dataclass(slots=True)
class CharterGateConfig:
    enabled: bool = False
    tiers: list[str] = field(default_factory=lambda: list(_TIERS))
    max_subsystems: int | None = None


def _defaults():
    from .user_config import UserReviewDefaults
    return UserReviewDefaults()


@dataclass(slots=True)
class RepoPolicy:
    base_sha: str
    ignore_paths: list[str] = field(default_factory=list)
    suppressions: list[SuppressionRule] = field(default_factory=list)
    max_inline_comments: int = _DEFAULT_MAX_INLINE_COMMENTS
    tier_thresholds: TierThresholds = field(default_factory=TierThresholds)
    workflow_files: list[str] = field(default_factory=list)
    policy_excerpts: dict[str,str] = field(default_factory=dict)
    wrapped_policy_block: str = ''
    warnings: list[str] = field(default_factory=list)
    policy_docs: PolicyDocsConfig = field(default_factory=PolicyDocsConfig)
    contract_docs: list[ContractDocRule] = field(default_factory=list)
    contract_excerpts: dict[str,str] = field(default_factory=dict)
    charter_excerpt: str = ''
    charter_gate: CharterGateConfig = field(default_factory=CharterGateConfig)
    label_rules: dict[str,list[str]] = field(default_factory=dict)
    defaults: UserReviewDefaults = field(default_factory=_defaults)

    def is_ignored(self, relpath: str) -> bool:
        return any(glob_match(pattern,relpath) for pattern in self.ignore_paths)


def _normalize_relpath(relpath: str) -> str:
    return re.sub(r"^(?:\./)+","",relpath.replace("\\","/")).lstrip("/")


def _text(value):
    return isinstance(value,str) and bool(value.strip())


def _normalize_safe_repo_relpath(value):
    if (_text(value) and not _CONTROLS.search(value) and "\\" not in value
            and value[0] != "/" and value[-1] != "/" and not value.lstrip().startswith(":")):
        pieces = value.split("/")
        if {".",".."}.isdisjoint(pieces):
            return "/".join(filter(None,pieces))
    return None


def _is_safe_repo_relpath(value):
    return bool(_normalize_safe_repo_relpath(value))


def glob_match(pattern: str, relpath: str) -> bool:
    tokens, parts = (list(filter(None, item.replace("\\","/").split("/"))) for item in (pattern,relpath))
    if not tokens or not parts:
        return False
    if len(tokens)==1 and "**" not in pattern:
        return fnmatchcase(parts[-1],tokens[0])
    positions = {0}
    for token in tokens:
        if not positions:
            return False
        if token == "**":
            positions = range(min(positions),len(parts)+1)
        else:
            positions = {i+1 for i in positions if i<len(parts) and fnmatchcase(parts[i],token)}
    return len(parts) in positions


def _matches(globs, paths):
    return any(glob_match(pattern,path) for pattern in globs for path in paths)


def classify_labels(policy: RepoPolicy, active_files: Sequence[str]) -> list[str]:
    paths = [_normalize_relpath(str(path)) for path in active_files or () if path]
    return sorted(key for key,patterns in policy.label_rules.items() if _matches(patterns,paths))


def _positive(value):
    return type(value) is int and value > 0


def _table_rules(name, raw, cls, invalid):
    if not isinstance(raw,list):
        invalid(f"{name} must be an array of tables; using default []")
        return
    keys = [item.name for item in fields(cls)]
    for index, row in enumerate(raw):
        label = f"{name}[{index}]"
        if not isinstance(row,dict):
            invalid(f"{label} must be a table; skipping entry")
            continue
        extra = sorted(row.keys()-set(keys))
        problem = ""
        if extra:
            problem = f" has unknown key(s) {', '.join(extra)}"
        elif cls is SuppressionRule:
            bad = next((key for key in keys[:-1] if key in row and not _text(row[key])),None)
            if bad:
                problem = f".{bad} must be a non-empty string"
            else:
                try:
                    re.compile(row.get("title_pattern",""))
                except re.error as error:
                    problem = f".title_pattern is invalid regex ({error})"
                if not problem:
                    if not isinstance(row.get("reason",""),str):
                        problem = ".reason must be a string"
                    elif not row.keys()-{"reason"}:
                        problem = " must specify at least one matcher field"
        else:
            patterns = row.get("path_globs")
            cap = row.get("max_bytes",MAX_CONTRACT_FILE_BYTES)
            path = _normalize_safe_repo_relpath(row.get("doc"))
            if not isinstance(patterns,list) or not patterns:
                problem = ".path_globs must be a non-empty list of glob strings"
            else:
                for number,pattern in enumerate(patterns):
                    if not _text(pattern) or _CONTROLS.search(pattern):
                        problem = f".path_globs[{number}] must be a safe non-empty glob string"
                        break
                else:
                    if not path:
                        problem = f".doc must be {_SAFE}"
                    elif not _positive(cap):
                        problem = ".max_bytes must be a positive integer"
                    else:
                        row = dict(row,doc=path,max_bytes=min(cap,MAX_CONTRACT_TOTAL_BYTES))
        if problem:
            invalid(label+problem+"; skipping rule")
        else:
            yield cls(**row)


def _gate(raw, invalid):
    gate = CharterGateConfig()
    enabled = raw.get("enabled",False)
    if isinstance(enabled,bool):
        gate.enabled = enabled
    else:
        invalid("charter_gate.enabled must be a boolean; using default False")
    tiers = raw.get("tiers",gate.tiers)
    if not tiers or not isinstance(tiers,list):
        invalid(f"charter_gate.tiers must be a non-empty list of review tiers {_TIERS}; using defaults")
    else:
        chosen = {}
        for i,value in enumerate(tiers):
            key = f"charter_gate.tiers[{i}]"
            if not isinstance(value,str):
                invalid(f"{key} must be one of {_TIERS}; ignoring entry")
            elif value.lower().strip() not in _TIERS:
                invalid(f"{key}={value!r} is not a valid review tier {_TIERS}; ignoring entry")
            else:
                chosen[value.lower().strip()] = None
        if chosen:
            gate.tiers = list(chosen)
        else:
            invalid("charter_gate.tiers contained no valid review tiers; using defaults")
    if "max_subsystems" in raw:
        if _positive(raw["max_subsystems"]):
            gate.max_subsystems = raw["max_subsystems"]
        else:
            invalid("charter_gate.max_subsystems must be a positive integer (>= 1); ignoring field")
    return gate


def _labels(raw, invalid):
    result = {}
    if not isinstance(raw,dict):
        invalid("labels must be a table; ignoring")
        return result
    for name,patterns in raw.items():
        label = name.strip()
        key = f"labels[{label!r}]"
        if not 1 <= len(label) <= 50 or _CONTROLS.search(name):
            invalid(f"labels.{name!r} must be a non-empty safe label string (<= 50 chars, no control chars); skipping")
        elif not patterns or not isinstance(patterns,list):
            invalid(f"{key} must be a non-empty list of glob strings; skipping")
        else:
            accepted = []
            for i,pattern in enumerate(patterns):
                if _text(pattern) and not _CONTROLS.search(pattern):
                    accepted.append(pattern.strip())
                else:
                    invalid(f"{key}[{i}] must be a non-empty glob string without control chars; skipping entry")
            if accepted:
                result[label] = accepted
            else:
                invalid(f"{key} contained no valid glob patterns; skipping")
    return result


def _parse_policy_toml(raw_bytes: bytes, warnings: list[str]):
    from .user_config import parse_repo_review_defaults

    def invalid(message):
        warnings.append("policy_config_invalid_field: "+message)

    def unknown(name):
        warnings.append("policy_config_unknown_field: ignoring unknown "+name)

    def table(name, cls):
        section = config.get(name,{})
        if not isinstance(section,dict):
            invalid(f"{name} must be a table; using defaults")
            return {}
        for extra in sorted(section.keys()-{f.name for f in fields(cls)}):
            unknown(name+"."+extra)
        return section

    def strings(name, value, paths=False):
        if not isinstance(value,list):
            kind = "relative paths" if paths else "strings"
            invalid(f"{name} must be a list of {kind}; using default []")
            return []
        result = []
        for i,item in enumerate(value):
            if paths:
                item = _normalize_safe_repo_relpath(item)
            if _text(item):
                result.append(item)
            else:
                kind = _SAFE if paths else "a non-empty string"
                invalid(f"{name}[{i}] must be {kind}; ignoring entry")
        return result

    def number(name, value, default):
        if type(value) is int and value >= 0:
            return value
        invalid(f"{name} must be a non-negative integer; using default {default}")
        return default

    config = {}
    try:
        config = tomllib.loads(raw_bytes.decode())
    except UnicodeDecodeError as exc:
        warnings.append(f"policy_config_decode_error: {CONFIG_FILENAME} is not valid UTF-8 ({exc}); using defaults")
    except tomllib.TOMLDecodeError as exc:
        warnings.append(f"policy_config_parse_error: invalid {CONFIG_FILENAME} syntax ({exc}); using defaults")

    known = {"ignore_paths","max_inline_comments","tier_thresholds","suppressions","policy_docs",
             "contract_docs","charter_gate","labels","defaults"}
    for key in sorted(config.keys()-known):
        unknown(f"{CONFIG_FILENAME} key {key!r}")
    ignore = strings("ignore_paths",config.get("ignore_paths",[]))
    inline = number("max_inline_comments",config.get("max_inline_comments",_DEFAULT_MAX_INLINE_COMMENTS),_DEFAULT_MAX_INLINE_COMMENTS)
    settings = table("tier_thresholds",TierThresholds)
    limits = TierThresholds(**{f.name:number("tier_thresholds."+f.name,settings.get(f.name,f.default),f.default)
                               for f in fields(TierThresholds)})
    if limits.deep_min_lines < limits.light_max_lines or limits.deep_min_files < limits.light_max_files:
        invalid("tier_thresholds light_max must not exceed deep_min; using defaults")
        limits = TierThresholds()
    suppress = list(_table_rules("suppressions",config.get("suppressions",[]),SuppressionRule,invalid))
    docs = table("policy_docs",PolicyDocsConfig)
    included = strings("policy_docs.always_include",docs.get("always_include",[]),True)
    charter = _normalize_safe_repo_relpath(docs.get("charter_doc"))
    if "charter_doc" in docs and not charter:
        invalid(f"policy_docs.charter_doc must be {_SAFE}; ignoring field")
    contracts = list(_table_rules("contract_docs",config.get("contract_docs",[]),ContractDocRule,invalid))
    gate = _gate(table("charter_gate",CharterGateConfig),invalid)
    labels = _labels(config.get("labels",{}),invalid)
    defaults = parse_repo_review_defaults(config["defaults"], warnings) if "defaults" in config else _defaults()
    return ignore,suppress,inline,limits,PolicyDocsConfig(included,charter),contracts,gate,labels,defaults


def _clean(text):
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]","",re.sub(r"\r\n?","\n",text))


class _Base:
    def __init__(self,repo,ref,notes):
        if not _text(ref):
            raise ValueError("base_ref_or_sha must be a non-empty git ref or SHA")
        if ref.strip()[0]=="-":
            raise ValueError(f"Invalid git ref or SHA: {ref!r}")
        self.root = Path(repo).resolve()
        self.notes = notes
        self.sha = self.git("rev-parse","--verify",ref.strip()+"^{commit}").decode().strip()

    def git(self,*args):
        return subprocess.run(["git","-C",str(self.root),*args],capture_output=True,check=True).stdout

    def warn(self,message):
        if message not in self.notes:
            self.notes.append(message)

    def path(self,value,setting):
        name = _normalize_safe_repo_relpath(value)
        if not name:
            self.warn(f"policy_invalid_path: skipping unsafe {setting} path {value!r}")
        return name

    def read(self,name,required=False):
        entry = self.git("ls-tree",self.sha,"--",name).partition(b"\t")[0].decode(errors="replace").split()
        if len(entry)<2:
            if required:
                self.warn(f"policy_missing_contract_doc: {name} not found at {self.sha}")
        else:
            mode,kind = entry[:2]
            if kind=="blob" and mode in {"100644","100755"}:
                return self.git("show",self.sha+":"+name)
            self.warn(f"policy_non_regular_file: skipping {name} at {self.sha} (mode={mode}, type={kind})")
        return None

    def excerpt(self,name,cap,kind="prose"):
        data = self.read(name,kind!="prose")
        if not data:
            return ""
        label = "contract_doc" if kind=="contract" else "prose"
        prefix = f"policy_{label}_truncated: {name} "
        if cap <= 0:
            self.warn(prefix+f"omitted (byte cap reached; original {len(data)} bytes)")
            return ""
        decoded = codecs.utf_8_decode(data[:cap],"replace",len(data)<=cap)[0].encode()
        text = decoded[:cap].decode(errors="ignore")
        if kind!="prose":
            text = _clean(text)
        if max(len(data),len(decoded))>cap:
            self.warn(prefix+f"truncated to {len(text.encode())} bytes (original {len(data)} bytes)")
        return text

    def charter(self,docs,limit):
        name = docs.charter_doc and self.path(docs.charter_doc,"policy_docs.charter_doc")
        return self.excerpt(name,min(limit,MAX_POLICY_FILE_BYTES),"charter") if name else ""

    def collect(self,caps,total,kind,exclude=()):
        result = {}
        for name,cap in caps.items():
            if name not in exclude:
                text = self.excerpt(name,min(cap,total),kind)
                if text:
                    result[name] = text
                    total -= len(text.encode())
        return result

    def wrap(self,docs):
        sections = []
        for title,body in docs.items():
            safe = re.sub(r"<(?=\s*(?:/|untrusted_repo_policy\b))","&lt;",_clean(body),flags=re.I)
            sections.append(f"### {title}\n{safe}")
        if not sections:
            return ""
        return f'<untrusted_repo_policy source="base_sha" sha="{self.sha}">\n'+"\n\n".join(sections)+"\n</untrusted_repo_policy>"


def resolve_contract_docs(repo: str | Path, policy: RepoPolicy, active_files: Sequence[str], *,
                          max_contract_total_bytes: int = MAX_CONTRACT_TOTAL_BYTES,
                          max_charter_bytes: int = MAX_POLICY_FILE_BYTES) -> RepoPolicy:
    if max_contract_total_bytes < 0:
        raise ValueError('max_contract_total_bytes must be non-negative')
    base = _Base(repo,policy.base_sha,policy.warnings.copy())
    charter = policy.charter_excerpt or base.charter(policy.policy_docs,max_charter_bytes)
    active = [_normalize_relpath(name) for name in active_files if name]
    caps = {}
    for value in policy.policy_docs.always_include:
        if name := base.path(value,"policy_docs.always_include"):
            caps[name] = MAX_CONTRACT_FILE_BYTES
    for rule in policy.contract_docs:
        if _matches(rule.path_globs,active) and (name:=base.path(rule.doc,"contract_docs.doc")):
            if _positive(rule.max_bytes):
                caps[name] = max(rule.max_bytes,caps.get(name,0))
            else:
                base.warn(f"policy_config_invalid_field: skipping contract_docs rule for {name} with non-positive max_bytes={rule.max_bytes!r}")
    excerpts = base.collect(caps,max_contract_total_bytes,"contract",policy.policy_excerpts)
    return replace(policy,contract_excerpts=excerpts,charter_excerpt=charter,warnings=base.notes,
                   wrapped_policy_block=base.wrap(policy.policy_excerpts | excerpts))


def load_repo_policy(repo: str | Path, base_ref_or_sha: str, *, max_file_bytes: int = MAX_POLICY_FILE_BYTES,
                     max_total_bytes: int = MAX_POLICY_TOTAL_BYTES, active_files: Sequence[str] | None = None) -> RepoPolicy:
    if min(max_file_bytes,max_total_bytes)<0:
        raise ValueError('max_file_bytes and max_total_bytes must be non-negative')
    base = _Base(repo,base_ref_or_sha,[])
    policy = RepoPolicy(base.sha,warnings=base.notes)
    data = base.read(CONFIG_FILENAME)
    if data is not None:
        (policy.ignore_paths,policy.suppressions,policy.max_inline_comments,policy.tier_thresholds,
         policy.policy_docs,policy.contract_docs,policy.charter_gate,policy.label_rules,
         policy.defaults) = _parse_policy_toml(data,base.notes)
    paths = base.git("ls-tree","-r","--name-only","-z",base.sha,"--",".github/workflows")
    policy.workflow_files = sorted(path for path in paths.decode(errors="replace").split("\0") if path.endswith((".yaml",".yml")))
    policy.policy_excerpts = base.collect(dict.fromkeys(("AGENTS.md","CONTRIBUTING.md"),max_file_bytes),max_total_bytes,"prose")
    if active_files is not None:
        return resolve_contract_docs(base.root,policy,active_files,max_charter_bytes=max_file_bytes)
    policy.charter_excerpt = base.charter(policy.policy_docs,max_file_bytes)
    policy.wrapped_policy_block = base.wrap(policy.policy_excerpts)
    return policy
