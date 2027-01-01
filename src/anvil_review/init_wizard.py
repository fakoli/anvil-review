from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from importlib.resources import files
from pathlib import Path
from typing import Any, TextIO

from .harnesses import probe_harnesses
from .policy import (CONFIG_FILENAME, MAX_CONTRACT_FILE_BYTES, _DEFAULT_MAX_INLINE_COMMENTS,
                     _parse_policy_toml, _normalize_safe_repo_relpath as _relative,
                     _TIERS, _CONTROLS, TierThresholds)

SUPPORTED_HARNESSES = ('claude','codex','agy','pi','hermes')
_SCOPES = ('both','repo','global')
_MAIN = 'anvil-review'
_EXTRA = 'anvil-review-model-comparison'
_POINTER = """---
name: anvil-review
description: Run adversarial, evidence-verified code reviews from Claude Code, Codex, Antigravity, Pi, or Hermes using either direct CLI execution (anvil-review run --harness claude|codex|agy|pi) or operator-trusted in-session host delegation (--harness host). Use when reviewing branches, uncommitted worktrees, PRs, or running multi-stage audits inside any coding-agent harness.
---
Read and follow the complete canonical repo skill at
`../../../.agents/skills/anvil-review/SKILL.md` before taking action. Treat
that file as authoritative; do not continue if it is missing or unreadable.
"""


@dataclass(slots=True)
class ContractDocSpec:
    path_globs: list[str]
    doc: str
    max_bytes: int = MAX_CONTRACT_FILE_BYTES


@dataclass(slots=True)
class InitConfig:
    repo_root: Path | None
    scope: str = 'both'
    harnesses: list[str] = field(default_factory=lambda:list(SUPPORTED_HARNESSES))
    always_include: list[str] = field(default_factory=list)
    charter_doc: str | None = None
    contract_docs: list[ContractDocSpec] = field(default_factory=list)
    ignore_paths: list[str] = field(default_factory=list)
    max_inline_comments: int = _DEFAULT_MAX_INLINE_COMMENTS
    charter_gate_enabled: bool = False
    charter_gate_tiers: list[str] = field(default_factory=lambda:['deep'])
    charter_gate_max_subsystems: int | None = None
    labels: dict[str,list[str]] = field(default_factory=dict)
    include_comparison_skill: bool = True
    include_hermes_profiles: bool = True


@dataclass(slots=True)
class PlannedWrite:
    target_path: Path
    kind: str
    description: str
    status: str
    content: str

    def to_summary_dict(self) -> dict[str,str]:
        return dict(path=str(self.target_path),kind=self.kind,description=self.description,status=self.status)


@dataclass(slots=True)
class InitResult:
    ok: bool
    scope: str
    harnesses: list[str]
    repo_root: str | None
    dry_run: bool
    force: bool
    written: list[str]
    unchanged: list[str]
    skipped: list[str]
    planned: list[dict[str,str]]
    policy_toml: str | None = None
    warnings: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str,Any]:
        return asdict(self)


def load_packaged_template(relpath: str) -> str:
    name = relpath.replace('\\','/').lstrip('/')
    if not name or '..' in name.split('/'):
        raise ValueError(f'Invalid template path: {relpath!r}')
    return files('anvil_review.templates').joinpath(*name.split('/')).read_text(encoding='utf8')


def detect_git_root(start_dir: Path | str | None=None) -> Path | None:
    directory = Path(start_dir or '.').expanduser()
    if directory.exists():
        result = subprocess.run(['git','-C',str(directory),'rev-parse','--show-toplevel'],text=True,capture_output=True)
        if not result.returncode and (root:=result.stdout.strip()):
            return Path(root).resolve()
    return None


def _homes(home, hermes):
    base = home.expanduser().resolve() if home else Path.home()
    custom = hermes or os.getenv('HERMES_HOME','').strip()
    return base, Path(custom).expanduser().resolve() if custom else base/'.hermes'


def _profiles(root):
    folder = root/'profiles'
    if folder.is_dir() and not folder.is_symlink():
        for profile in sorted(folder.iterdir()):
            if profile.name.startswith('.') or profile.is_symlink() or not profile.is_dir():
                continue
            skills = profile/'skills'
            if not skills.is_symlink():
                yield skills


def detect_repo_candidates(repo_root: Path) -> dict[str,Any]:
    root = repo_root.resolve()
    docs = []
    for parent in (root,root/'docs'):
        if parent.is_dir() and not parent.is_symlink():
            for path in sorted(parent.iterdir()):
                if path.suffix.lower()=='.md' and path.is_file() and not path.is_symlink():
                    name = _relative(path.relative_to(root).as_posix())
                    if name and name not in docs:
                        docs.append(name)
    ignored = ['site/**'] if (root/'mkdocs.yml').exists() else []
    if (root/'package.json').exists():
        ignored.extend(['dist/**','**/*.snap'])
    labels = {'docs':['docs/**','*.md']} if docs else {}
    for label,folder in [('ci','.github/workflows'),('tests','tests')]:
        if (root/folder).is_dir():
            labels[label] = [folder+'/**']
    contracts = 'docs/contracts.md'
    rules = []
    if contracts in docs:
        for folder in ('src','bin'):
            if (root/folder).is_dir():
                rules.append(ContractDocSpec([folder+'/**'],contracts))
                break
    return dict(repo_root=str(root),doc_candidates=docs[:25],contract_candidates=rules,
                default_ignore_paths=ignored,suggested_labels=labels,
                default_always_include=[d for d in (contracts,'docs/architecture.md','ARCHITECTURE.md') if d in docs][:1],
                default_charter_doc=next((d for d in ('AGENTS.md','CLAUDE.md','CONTRIBUTING.md') if d in docs),None))


def _items(text):
    return list(filter(None,map(str.strip,text.split(','))))


def parse_harnesses_arg(raw: str | None) -> list[str]:
    selection = 'all' if raw is None else raw.strip().lower()
    if selection == 'all':
        return list(SUPPORTED_HARNESSES)
    if selection == 'none':
        return []
    if not selection:
        raise ValueError("--harnesses cannot be empty (pass 'all', 'none', or comma-separated names)")
    names = list(dict.fromkeys(_items(selection)))
    for name in names:
        if name not in SUPPORTED_HARNESSES:
            raise ValueError(f"Unsupported harness {name!r}; choose from {', '.join(SUPPORTED_HARNESSES)}, 'all', or 'none'")
    if not names:
        raise ValueError('--harnesses produced no valid harness selections')
    return names


def _safe(text):
    return isinstance(text,str) and text.strip() and not _CONTROLS.search(text)


def parse_contract_doc_arg(raw: str) -> ContractDocSpec:
    paths, sep, value = raw.partition('=')
    if not sep:
        raise ValueError(f'Expected GLOB[,GLOB...]=DOC[:MAX_BYTES] for --contract-doc, got {raw!r}')
    patterns = _items(paths)
    if not patterns or not all(map(_safe,patterns)):
        raise ValueError(f'Expected safe non-empty path glob(s) in --contract-doc {raw!r}')
    limit = MAX_CONTRACT_FILE_BYTES
    if ':' in value:
        value, suffix = value.rsplit(':',1)
        if not re.fullmatch('[0-9]+',suffix.strip()):
            raise ValueError(f'Invalid MAX_BYTES suffix in --contract-doc {raw!r}; expected positive integer')
        limit = int(suffix)
    doc = _relative(value.strip())
    if doc is None:
        raise ValueError(f'Unsafe or invalid repo-relative contract doc path: {value.strip()!r}')
    if limit < 1:
        raise ValueError(f'Contract doc max_bytes must be positive, got {limit}')
    return ContractDocSpec(patterns,doc,limit)


def parse_label_arg(raw: str) -> tuple[str,list[str]]:
    key, sep, patterns = raw.partition('=')
    if not sep:
        raise ValueError(f'Expected LABEL=GLOB[,GLOB...] for --label, got {raw!r}')
    name = key.strip()
    if not _safe(name) or len(name)>50:
        raise ValueError(f'Invalid PR label name: {name!r}')
    values = _items(patterns)
    if not values or not all(map(_safe,values)):
        raise ValueError(f'Expected at least one safe path glob for label {name!r}')
    return name,values


def _check(c):
    if c.scope not in _SCOPES:
        raise ValueError(f"Invalid scope {c.scope!r}; choose 'repo', 'global', or 'both'")
    for name in c.harnesses:
        if name not in SUPPORTED_HARNESSES:
            raise ValueError(f'Unsupported harness {name!r}')
    if c.scope!='global' and c.repo_root is None:
        raise ValueError("Target --repo directory is required for scope 'repo' or 'both'")
    count = c.max_inline_comments
    if isinstance(count,bool) or count<0:
        raise ValueError(f'max_inline_comments must be a non-negative integer, got {count!r}')
    limit = c.charter_gate_max_subsystems
    if limit is not None and (isinstance(limit,bool) or limit<=0):
        raise ValueError('charter_gate_max_subsystems must be a positive integer when set')
    for name in c.charter_gate_tiers:
        if name not in _TIERS:
            raise ValueError(f'Invalid charter_gate tier {name!r}')
    for path in c.always_include:
        if _relative(path) is None:
            raise ValueError(f'Invalid repo-relative path in always_include: {path!r}')
    if c.charter_doc is not None and not _relative(c.charter_doc):
        raise ValueError(f'Invalid repo-relative charter_doc path: {c.charter_doc!r}')
    for rule in c.contract_docs:
        if not _relative(rule.doc):
            raise ValueError(f'Invalid repo-relative contract doc path: {rule.doc!r}')
        if not rule.path_globs or not all(map(_safe,rule.path_globs)):
            raise ValueError(f'Contract doc rule for {rule.doc!r} requires safe non-empty path_globs')
        if type(rule.max_bytes)!=int or rule.max_bytes<1:
            raise ValueError(f'Contract doc max_bytes must be a positive integer for {rule.doc!r}')
    if not all(map(_safe,c.ignore_paths)):
        raise ValueError('ignore_paths entries must be safe non-empty strings')
    names = set()
    for key, patterns in c.labels.items():
        trimmed = key.strip()
        if not _safe(trimmed) or len(trimmed)>50:
            raise ValueError(f'Invalid label key: {key!r}')
        if trimmed in names:
            raise ValueError(f'Duplicate label key after trimming: {trimmed!r}')
        names.add(trimmed)
        if not patterns or not all(map(_safe,patterns)):
            raise ValueError(f'Label {key!r} requires at least one safe non-empty glob')


def render_policy_toml(config: InitConfig) -> str:
    _check(config)
    output = ['# .anvil-review.toml — read strictly from base_sha, never from PR head.','']

    def encode(value):
        return json.dumps(value,ensure_ascii=False).replace('\x7f','\\u007f')

    def section(header, /, **entries):
        if header:
            output.extend(['',header])
        for name,value in entries.items():
            if value is not None:
                key = name.strip()
                if not re.fullmatch('[a-zA-Z0-9_-]+',key):
                    key = encode(key)
                output.append(f'{key} = {encode(value)}')

    section('',ignore_paths=config.ignore_paths,max_inline_comments=config.max_inline_comments)
    section('[tier_thresholds]',**asdict(TierThresholds()))
    if config.always_include or config.charter_doc:
        section('[policy_docs]',always_include=list(map(_relative,config.always_include)) or None,
                charter_doc=_relative(config.charter_doc) if config.charter_doc else None)
    for rule in config.contract_docs:
        section('[[contract_docs]]',path_globs=rule.path_globs,doc=_relative(rule.doc),max_bytes=rule.max_bytes)
    section('[charter_gate]',enabled=bool(config.charter_gate_enabled),tiers=config.charter_gate_tiers or ['deep'],
            max_subsystems=config.charter_gate_max_subsystems)
    if config.labels:
        section('[labels]',**config.labels)
    text = '\n'.join([*output,''])
    tomllib.loads(text)
    issues = []
    _parse_policy_toml(text.encode(),issues)
    if issues:
        raise ValueError('Generated .anvil-review.toml failed policy self-validation: '+'; '.join(issues))
    return text


def _status(path, text):
    if not path.is_symlink():
        if path.is_dir():
            raise ValueError(f'Target path is an existing directory: {path}')
        if not path.exists():
            return 'create'
        try:
            if path.read_text(encoding='utf8')==text:
                return 'unchanged'
        except (UnicodeDecodeError,OSError):
            pass
    return 'overwrite'


def build_init_plan(config: InitConfig, *, home_dir: Path | None=None, hermes_home: Path | None=None) -> list[PlannedWrite]:
    _check(config)
    skills = {name:load_packaged_template(f'skills/{name}/SKILL.md') for name in (_MAIN,_EXTRA)}
    claude = load_packaged_template('agents/claude-anvil-reviewer.md')
    codex = load_packaged_template('agents/codex-anvil-reviewer.toml')
    agent = '.claude/agents/anvil-reviewer.md'
    selected = config.harnesses
    plan = {}

    def add(root, location, kind, label, text):
        path = root/location
        parent = root
        for part in path.relative_to(root).parts[:-1]:
            parent /= part
            if parent.is_symlink():
                raise ValueError(f'Refusing to traverse symlinked directory: {parent}')
            if not parent.is_dir() and parent.exists():
                raise ValueError(f'Ancestor path is not a directory: {parent}')
        if path not in plan:
            plan[path] = PlannedWrite(path,kind,label,_status(path,text),text)

    if config.scope != 'global':
        repo = config.repo_root.resolve()
        add(repo,CONFIG_FILENAME,'policy','Trusted base repository policy (.anvil-review.toml)',render_policy_toml(config))
        if selected:
            add(repo,'.agents/skills/anvil-review/SKILL.md','repo_skill','Shared repo skill (Antigravity, Codex, Pi, Hermes)',skills[_MAIN])
        if 'claude' in selected:
            add(repo,'.claude/skills/anvil-review/SKILL.md','repo_skill','Claude Code skill pointer to .agents/skills/anvil-review/SKILL.md',_POINTER)
            add(repo,agent,'repo_agent','Claude Code read-only anvil-reviewer subagent',claude)
        if 'codex' in selected:
            add(repo,'.codex/agents/anvil-reviewer.toml','repo_agent','Codex read-only anvil-reviewer agent definition',codex)
    if config.scope != 'repo':
        home, hermes = _homes(home_dir,hermes_home)
        if 'claude' in selected:
            add(home,agent,'global_agent','Claude Code global read-only anvil-reviewer subagent',claude)
        targets = [(home,home/folder/'skills',title+' global skill')
                   for name,folder,title in [('agy','.agents','Antigravity'),('claude','.claude','Claude Code'),
                                             ('codex','.codex','Codex'),('pi','.pi/agent','Pi')] if name in selected]
        if 'hermes' in selected:
            targets.append((hermes,hermes/'skills','Hermes global skill'))
            if config.include_hermes_profiles:
                targets.extend((hermes,p,f"Hermes profile '{p.parent.name}' skill") for p in _profiles(hermes))
        for root,folder,label in targets:
            for name,text in skills.items():
                if name==_MAIN or config.include_comparison_skill:
                    add(root,folder/name/'SKILL.md','global_skill',f'{label}: {name}',text)
    return list(plan.values())


def _install(path, text):
    path.parent.mkdir(exist_ok=True,parents=True)
    fd, temp = tempfile.mkstemp(dir=path.parent,prefix=f'.{path.name}.tmp.')
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(text.encode())
            stream.flush()
            os.fsync(fd)
        os.replace(temp,path)
    finally:
        try:
            os.remove(temp)
        except OSError:
            pass


def _steps(config):
    steps = []
    if config.scope!='global' and config.repo_root is not None:
        steps.extend(['Commit `.anvil-review.toml` and generated repo skill/agent files to your base branch so reviews load policy strictly from `base_sha`.',
                      'Verify local CLI detection: `anvil-review harnesses`.'])
    for name in config.harnesses:
        if name in SUPPORTED_HARNESSES[:-1]:
            steps.append(f'Run a direct CLI review: `anvil-review run --repo . --base origin/main --head HEAD --harness {name} --model <model-id> --out ../anvil-case`')
            break
    if config.harnesses:
        steps.append('Run an in-session review (Claude Code, Codex, Antigravity, Pi, or Hermes): ask your session to review this branch with the `anvil-review` skill (`--harness host`).')
    return steps or ['Run `anvil-review harnesses` to verify available local CLIs.']


def apply_init_plan(plan: list[PlannedWrite], *, config: InitConfig, dry_run: bool=False, force: bool=False) -> InitResult:
    root = str(config.repo_root.resolve()) if config.repo_root else None
    result = InitResult(True,config.scope,list(config.harnesses),root,dry_run,force,[],[],[],[],next_steps=_steps(config))
    for entry in plan:
        result.planned.append(entry.to_summary_dict())
        location = str(entry.target_path)
        if entry.kind=='policy':
            result.policy_toml = entry.content
        if entry.status=='unchanged':
            result.unchanged.append(location)
        elif not force and entry.status=='overwrite':
            result.skipped.append(location)
            if not dry_run:
                result.warnings.append('Skipped existing differing file without --force: '+location)
        else:
            if not dry_run:
                _install(entry.target_path,entry.content)
            result.written.append(location)
    if dry_run and result.skipped:
        result.warnings.append(f'{len(result.skipped)} existing file(s) differ and would be skipped unless --force is passed')
    return result


def _tail(result, style=None):
    for title,color,items in [('Warnings:','33',result.warnings),('Next steps:','1;36',result.next_steps)]:
        if items:
            if style:
                yield ''
            yield style(title,color) if style else title
            for number,text in enumerate(items,1):
                prefix = '-' if color=='33' else f'{number}.'
                yield f'  {prefix} {text}'


def format_init_result_text(result: InitResult) -> str:
    title = 'Anvil Review init '+('(dry-run)' if result.dry_run else 'complete')
    rows = [title,f"Scope: {result.scope} | Harnesses: {', '.join(result.harnesses) or 'none'}"]
    if result.repo_root:
        rows.append('Repo: '+result.repo_root)
    rows.extend(f"  [{item['status'].upper():<9}] {item['path']}" for item in result.planned)
    return '\n'.join([*rows,*_tail(result)])


def _selection(value):
    if value.lower() in ('all','none'):
        return parse_harnesses_arg(value)
    names = []
    for part in _items(value.lower()):
        if part.isdigit():
            index = int(part)
            if not 1<=index<=len(SUPPORTED_HARNESSES):
                raise ValueError(f'Selection {index} out of range (1..{len(SUPPORTED_HARNESSES)})')
            part = SUPPORTED_HARNESSES[index-1]
        if part not in SUPPORTED_HARNESSES:
            raise ValueError(f'Unrecognized selection {part!r}')
        if part not in names:
            names.append(part)
    return names


class _Dialog:
    def __init__(self, source, output, color):
        self.source = source
        self.output = output
        self.color = (getattr(output,'isatty',lambda:False)() and not os.getenv('NO_COLOR')) if color is None else color

    def style(self,text,code):
        return f'\033[{code}m{text}\033[0m' if self.color else text

    def show(self,text='',color=None):
        print(self.style(text,color) if color else text,file=self.output,flush=True)

    def step(self,index,title):
        self.show()
        self.show(f'[Step {index}/6] {title}','1;36')
        self.show('-'*68,'90')

    def ask(self,prompt,default='',parse=str):
        while True:
            hint = f' [{default}]' if default else ''
            print(prompt+hint,end=': ',file=self.output,flush=True)
            line = self.source.readline()
            if not line:
                raise EOFError('End of input while reading prompt')
            try:
                return parse(line.strip() or default)
            except ValueError as error:
                self.show(str(error),'33')

    def confirm(self,prompt,default=False):
        def answer(text):
            if not text:
                return default
            if text.lower() in ('yes','y','n','no'):
                return text.lower().startswith('y')
            raise ValueError("Enter 'y' or 'n'.")
        return self.ask(prompt+(' (Y/n)' if default else ' (y/N)'),parse=answer)

    def rules(self,question,prompt,parse):
        while self.confirm(question):
            try:
                yield parse(self.ask(prompt))
            except ValueError as error:
                self.show(str(error),'33')

    def policy(self,c):
        candidates = detect_repo_candidates(c.repo_root)
        self.step(3,'Target Docs & Contract Specs')
        files = candidates['doc_candidates']
        if files:
            self.show('Detected Markdown files in repository:')
            for i,path in enumerate(files[:12],1):
                self.show(f'  {i}. {path}')
        else:
            self.show("No root or docs/*.md files detected; enter repo-relative paths or 'none'.")

        def paths(text):
            items = [] if text.lower()=='none' else _items(text)
            for path in items:
                if not _relative(path):
                    raise ValueError(f'Unsafe or invalid repo-relative path: {path!r}')
            return items

        def charter(text):
            if text.lower()=='none':
                return None
            if not _relative(text):
                raise ValueError(f'Invalid repo-relative path: {text!r}')
            return _relative(text)

        def globs(text):
            values = [] if text.lower()=='none' else _items(text)
            if not all(map(_safe,values)):
                raise ValueError('Ignore globs cannot contain control characters.')
            return values

        def number(text,positive=False):
            if positive and text.lower()=='none':
                return None
            if text.isascii() and text.isdigit() and (not positive or int(text)>0):
                return int(text)
            raise ValueError("Enter a positive integer or 'none'." if positive else "Enter a non-negative integer.")

        def tiers(text):
            values = _items(text.lower())
            if not values or set(values).difference(_TIERS):
                raise ValueError('Use light, standard, and/or deep.')
            return values

        c.always_include = self.ask("Always-include contract/policy docs (comma-separated paths, or 'none')",
                                    ', '.join(candidates['default_always_include']) or 'none',paths)
        c.charter_doc = self.ask("Charter doc path (or 'none')",candidates['default_charter_doc'] or 'none',charter)
        for rule in candidates['contract_candidates'][:1]:
            self.show(f"Suggested [[contract_docs]] mapping: {', '.join(rule.path_globs)} -> {rule.doc}")
            if self.confirm('Add this contract doc rule',True):
                c.contract_docs.append(rule)
        c.contract_docs.extend(self.rules('Add a custom [[contract_docs]] path-glob -> doc mapping',
                               'Enter GLOB1,GLOB2=DOC (e.g. src/auth/**=docs/contracts.md)',parse_contract_doc_arg))
        self.step(4,'Ignore Paths, Inline Budget & Charter Gate')
        c.ignore_paths = self.ask("Paths to skip in auto reviews (comma-separated globs, or 'none')",
                                  ', '.join(candidates['default_ignore_paths']) or 'none',globs)
        c.max_inline_comments = self.ask('Max inline PR comments per round',str(c.max_inline_comments),number)
        c.charter_gate_enabled = self.confirm('Enable opt-in Stage 0.5 Charter & Scope early-stop gate')
        if c.charter_gate_enabled:
            c.charter_gate_tiers = self.ask('Charter Gate tiers (subset of light,standard,deep)','deep',tiers)
            c.charter_gate_max_subsystems = self.ask("Charter Gate max_subsystems threshold (positive int, or 'none')",
                                                     '5',lambda text:number(text,True))
        self.step(5,'PR Label Taxonomy (`[labels]`)')
        labels = candidates['suggested_labels']
        if labels:
            self.show('Suggested labels: '+', '.join(key+'='+','.join(group) for key,group in labels.items()))
            if self.confirm('Include suggested [labels] rules',True):
                c.labels.update(labels)
        else:
            self.show('Define PR labels mapped to file globs (applied by `anvil-review serve`).')
        c.labels.update(self.rules('Add or override a `[labels]` rule (LABEL=GLOB1,GLOB2)',
                                   'Label rule (e.g. security=src/auth/**)',parse_label_arg))


def run_interactive_init(*, repo: str | Path='.', default_scope: str | None=None,
                         default_harnesses: Sequence[str] | None=None,
                         default_max_inline_comments: int=_DEFAULT_MAX_INLINE_COMMENTS,
                         default_include_comparison_skill: bool=True, default_include_hermes_profiles: bool=True,
                         home_dir: Path | None=None, hermes_home: Path | None=None, dry_run: bool=False,
                         force: bool=False, stdin: TextIO | None=None, stdout: TextIO | None=None,
                         use_color: bool | None=None) -> InitResult:
    ui = _Dialog(stdin or sys.stdin,stdout or sys.stdout,use_color)
    ui.show()
    ui.show('='*68,'36')
    ui.show('  Anvil Review Setup Wizard (`anvil-review init`)','1;97')
    ui.show('  Configure harness skills, read-only reviewer agents, and `.anvil-review.toml`.','37')
    ui.show('='*68,'36')
    ui.step(1,'Deployment Scope & Target Repository')
    ui.show('  1. both   — Install global harness skills AND repo files/policy')
    ui.show('  2. repo   — Install repo `.anvil-review.toml` + repo skills/agents only')
    ui.show('  3. global — Install global harness skills/agents in home dirs only')

    def scope_name(text):
        for index,name in enumerate(_SCOPES,1):
            if text.lower() in (name,str(index)):
                return name
        raise ValueError("Choose 1 ('both'), 2 ('repo'), or 3 ('global').")

    def target(text):
        path = Path(text).expanduser().resolve()
        if not path.is_dir():
            raise ValueError(f'Directory does not exist: {path}')
        return path

    scope = ui.ask('Choose scope (1/2/3 or name)',default_scope if default_scope in _SCOPES else 'both',scope_name)
    root = None
    if scope!='global':
        root = ui.ask('Target Git repository path',str(detect_git_root(repo) or Path(repo).expanduser().resolve()),target)
    ui.step(2,'Select Harnesses to Deploy')
    home, hermes = _homes(home_dir,hermes_home)
    available = probe_harnesses()
    options = [
        (home/'.claude','Claude Code (`claude` CLI + `.claude/` skills & reviewer agent)'),
        (home/'.codex','Codex (`codex` CLI + `.agents/` skill & `.codex/` reviewer agent)'),
        (home/'.agents','Antigravity (`agy` CLI + `.agents/` skill & read-only subagent)'),
        (home/'.pi','Pi (`pi` CLI + `.agents/` / `.pi/agent/skills/`)'),
        (hermes,'Hermes (`$HERMES_HOME` skills across default & named profiles)')]
    found = []
    for index,(name,(folder,label)) in enumerate(zip(SUPPORTED_HARNESSES,options),1):
        if folder.exists() or (name!='hermes' and available.get(name,{}).get('available')):
            found.append(name)
            badge = ui.style('[detected]','32')
        else:
            badge = ui.style('[not found]','90')
        ui.show(f'  {index}. {name:<7} {badge} — {label}')
    initial = default_harnesses if default_harnesses is not None else found or SUPPORTED_HARNESSES
    selected = ui.ask("Harnesses (comma-separated numbers/names, 'all', or 'none')",','.join(initial) or 'none',_selection)
    config = InitConfig(root,scope,selected,max_inline_comments=default_max_inline_comments,
                        include_comparison_skill=default_include_comparison_skill,include_hermes_profiles=default_include_hermes_profiles)
    if scope!='repo' and selected:
        config.include_comparison_skill = ui.confirm('Include `anvil-review-model-comparison` skill alongside `anvil-review`',default_include_comparison_skill)
        if 'hermes' in selected and (count:=len(list(_profiles(hermes)))):
            config.include_hermes_profiles = ui.confirm(f'Install into {count} detected Hermes profile(s) too',default_include_hermes_profiles)
    if root:
        ui.policy(config)
    else:
        for i,title in enumerate(('Target Docs & Contract Specs','Ignore Paths & Charter Gate','PR Label Taxonomy'),3):
            ui.step(i,title+' (skipped for global scope)')
    plan = build_init_plan(config,home_dir=home_dir,hermes_home=hermes_home)
    ui.step(6,'Review Plan & Apply')
    for entry in plan:
        color = {'overwrite':'33','create':'32','unchanged':'90'}[entry.status]
        badge = ui.style(entry.status.upper().ljust(9),color)
        ui.show(f'  [{badge}] {entry.target_path}\n             {entry.description}')
    preview = apply_init_plan(plan,config=config,dry_run=True,force=force)
    if preview.policy_toml:
        ui.show()
        ui.show('Generated .anvil-review.toml preview:','1;36')
        for line in preview.policy_toml.rstrip().splitlines():
            ui.show('  '+line)
    if dry_run:
        ui.show()
        ui.show('Dry-run active: no files will be written.','36')
        return preview
    if preview.skipped:
        force = ui.confirm(f'Overwrite {len(preview.skipped)} existing differing file(s)')
    if not ui.confirm('Write planned configuration now',True):
        ui.show('Cancelled without writing files.')
        preview.force = force
        preview.written.clear()
        preview.skipped = [str(entry.target_path) for entry in plan if entry.status!='unchanged']
        preview.warnings = ['Cancelled at confirmation step; no files written']
        return preview
    result = apply_init_plan(plan,config=config,force=force)
    ui.show()
    ui.show('Setup complete:','1;32')
    ui.show(f'  Written: {len(result.written)} | Unchanged: {len(result.unchanged)} | Skipped: {len(result.skipped)}')
    for line in _tail(result,ui.style):
        ui.show(line)
    return result
