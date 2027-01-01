from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .git_context import _validate_git_ref
from .policy import _normalize_safe_repo_relpath


def _relative(value):
    if isinstance(value, str):
        path = value.strip()
        if path and not (path[1:2] == ':' and path[0].isalpha()):
            return path


def _normalize_finding_path(raw_path: str) -> str | None:
    path = _relative(raw_path)
    if path and not re.search(r'[\x00-\x1f\x7f\\]', path):
        path = re.sub(r'^(?:\./)+', '', path)
        if {'', '.', '..', '.git'}.isdisjoint(path.lower().split('/')):
            return path


def _normalize_contract_ref_path(raw_doc_path: str) -> str | None:
    path = _relative(raw_doc_path)
    if path and '.git' not in path.lower().split('/'):
        return _normalize_safe_repo_relpath(path)


def _revision(value, head=False):
    if isinstance(value, str) and not value.startswith('-') and re.search(r'[\s\x00-\x1f\x7f]', value):
        raise ValueError(f'Git ref contains whitespace or control chars: {value!r}')
    return _validate_git_ref(value, allow_worktree=head)


def _git(root, *args):
    command = ['git', '--literal-pathspecs', '-C', str(root), '-c', 'core.fsmonitor=false']
    return subprocess.run(command + list(args), capture_output=True)


def _ls_tree_entry(repo_path: Path, rev: str, relpath: str) -> tuple[bool, bool, str | None]:
    result = _git(repo_path, 'ls-tree', '-z', '--end-of-options', rev, '--', relpath)
    if result.returncode:
        message = result.stderr.decode(errors='replace').strip()
        raise RuntimeError(f'git ls-tree failed for {rev!r}: {message}')
    entry = result.stdout.partition(b'\0')[0].decode(errors='replace')
    info, _, name = entry.partition('\t')
    tokens = info.split()
    if name != relpath or len(tokens) < 3:
        return False, False, None
    regular = tokens[1] == 'blob' and tokens[0] in {'100644', '100755'}
    return True, regular, tokens[2] if regular else None


@dataclass(slots=True)
class _File:
    exists: bool
    is_regular: bool = False
    is_binary: bool = False
    line_count: int = 0
    reason: str = ''

    def check(self, end, span, binary=False):
        if self.reason:
            return self.reason
        if binary:
            return 'binary_file'
        if not self.line_count:
            return 'empty_file'
        if end > self.line_count:
            return f'line_out_of_bounds: cited {span} > max_lines={self.line_count}'


def _read(root, revision, path, missing='missing_path_at_head', *, inspect=True):
    if revision == 'WORKTREE':
        try:
            target = root
            for component in path.split('/'):
                target /= component
                if inspect and target.is_symlink():
                    return _File(True, reason='non_regular_file')
            target = target.resolve()
            if not target.is_relative_to(root):
                return _File(False, reason='invalid_path')
            if not target.exists():
                return _File(False, reason='missing_path_at_head')
            if not target.is_file():
                return _File(True, reason='non_regular_file')
            content = target.read_bytes()
        except OSError:
            return _File(True, reason='binary_or_unreadable')
    else:
        exists, regular, sha = _ls_tree_entry(root, revision, path)
        if not regular:
            return _File(exists, reason='non_regular_file' if exists else missing)
        result = _git(root, 'cat-file', '-p', '--end-of-options', sha)
        if result.returncode:
            return _File(True, reason='binary_or_unreadable')
        content = result.stdout
    if b'\0' in content:
        return _File(True, True, True, reason='binary_file')
    if inspect:
        return _File(True, True, line_count=len(content.splitlines()))
    return content.decode(errors='replace').splitlines()


def _inspect_worktree_file(repo_path: Path, relpath: str) -> _File:
    return _read(repo_path, 'WORKTREE', relpath)


def _read_git_blob_lines(repo_path: Path, rev: str, relpath: str) -> list[str] | None:
    lines = _read(repo_path, rev, relpath, inspect=False)
    return lines if isinstance(lines, list) else None


def _commentable(diff, left, start, end):
    def covers(numbers):
        return end - start < len(numbers) and all(n in numbers for n in range(start, end + 1))

    if not diff.hunks:
        return covers(diff.left_commentable_lines if left else diff.right_commentable_lines)
    for hunk in diff.hunks:
        if left:
            if hunk.old_start <= start and end < hunk.old_start + hunk.old_count:
                if any(start <= n <= end for n in hunk.left_lines) or not (hunk.left_lines or hunk.lines):
                    return True
        elif hunk.right_lines:
            if covers(hunk.right_lines):
                return True
        elif not hunk.lines and hunk.new_start <= start and end < hunk.new_start + hunk.new_count:
            return True
    return False


class Evidence:
    def __init__(self, repo, context):
        self.root = Path(repo).resolve()
        self.head = _revision(context.head_sha, True)
        self.left = _revision(context.merge_base_sha or context.base_sha)
        self.base = _revision(context.base_sha)
        self.files = {}
        self.originals = {}
        self.blobs = {}
        self.documents = {}
        for diff in context.file_diffs:
            self.files[_normalize_finding_path(diff.path)] = diff
            if diff.old_path:
                self.originals[_normalize_finding_path(diff.old_path)] = diff

    def check(self, claim):
        path = _normalize_finding_path(claim.path)
        if not path:
            return 'invalid_path'
        claim.path = path
        left = claim.side == 'LEFT'
        diff = self.files.get(path)
        lookup = path
        if left:
            if diff and diff.status in ('R', 'C'):
                lookup = _normalize_finding_path(diff.old_path) or path
            diff = self.originals.get(path, diff)
        key = (self.left if left else self.head, lookup)
        if key not in self.blobs:
            missing = 'missing_path_at_base' if left else 'missing_path_at_head'
            self.blobs[key] = _read(self.root, *key, missing)
        start, end = claim.line_start, claim.line_end
        issue = self.blobs[key].check(end, f'{start}-{end}', diff and diff.is_binary)
        if not issue:
            claim.inline_eligible = bool(diff and _commentable(diff, left, start, end))
        return issue

    def contract(self, finding, notes):
        ref = finding.contract_ref
        if not ref:
            return
        document, separator, anchor = ref.partition('#')
        path = _normalize_contract_ref_path(document)
        anchor = anchor.strip()
        if not path:
            issue = 'invalid_path'
        elif separator and not re.fullmatch('[a-zA-Z0-9_.-]+', anchor):
            issue = 'invalid_anchor'
        else:
            if path not in self.documents:
                self.documents[path] = _ls_tree_entry(self.root, self.base, path)
            exists, regular, _ = self.documents[path]
            if regular:
                finding.contract_ref = path + separator + anchor
                return
            issue = 'non_regular_file' if exists else 'missing_path_at_base'
        notes.append(f'stripped_invalid_contract_ref: {finding.finding_id} ({ref!r}) -> {issue}')
        finding.contract_ref = None


_COMMON = set("""
abs add all any append bool build call close create decode delete dict dump dumps elif encode
enumerate extend fetch filter float for format get getattr handle hasattr if init int isinstance
issubclass items join keys len list load loads main map max min next open parse pop print process
put range read render repr reset return reversed round run save send set setattr setup sorted
split str strip sum super teardown tuple type update values while with write zip
""".split())
_CODE = set("""
.bash .c .cc .cjs .cpp .cs .cxx .go .h .hh .hpp .java .js .jsx .kt .kts .mjs .php
.py .pyi .rb .rs .scala .sh .swift .ts .tsx .zsh
""".split())
_DECL = r'(?:async\s+def|def|class|function|func|fn)'
_NAME = r'([a-zA-Z_][a-zA-Z_0-9]{2,})'
_DEFINITION = re.compile(r'\b' + _DECL + r'\s+' + _NAME + r'\b')
_CALL = re.compile(r'(?<![.\w])' + _NAME + r'\s*\(')
_DELIMITER = re.compile(r"""'{3}|"{3}|/\*|//|-- |[#'"\x60]""")


def _code(text):
    pieces = []
    position = 0
    while match := _DELIMITER.search(text, position):
        pieces.append(text[position:match.start()])
        token = match[0]
        position = match.end()
        if token in ('//', '#', '-- '):
            stop = text.find('\n', position)
            position = len(text) if stop < 0 else stop
        elif len(token) > 1:
            closing = '*/' if token == '/*' else token
            stop = text.find(closing, position)
            position = len(text) if stop < 0 else stop + len(closing)
        else:
            while position < len(text):
                char = text[position]
                if char == '\n' and token != '\x60':
                    break
                position += 1
                if char == token:
                    break
                if char == '\\' and position < len(text) and text[position] != '\n':
                    position += 1
        pieces.append('\n' * text.count('\n', match.start(), position) or ' ')
    return ''.join(pieces) + text[position:]


def _header_end(lines, first):
    balance = 0
    header = first
    for index in range(first, min(first + 25, len(lines))):
        code = _code(lines[index]).strip()
        if balance is not None:
            balance += code.count('(') + code.count('[') - code.count(')') - code.count(']')
            if balance <= 0:
                header = index
                if code.endswith((':', '{')):
                    break
                balance = None
                where = bool(re.search(r'\bwhere\b', code))
        elif code:
            if code.startswith('{'):
                return index
            if re.match(r'where\b', code):
                where = True
            elif not where or re.match(r'(?:' + _DECL + r'|if|for|while)\b', code):
                break
    return header


def _scope(lines, start, stop):
    for first in reversed(range(max(0, start - 120), stop)):
        declaration = _DEFINITION.search(lines[first])
        if not declaration:
            continue
        indent = len(lines[first]) - len(lines[first].lstrip())
        last = _header_end(lines, first)
        for index in range(last + 1, min(len(lines), last + 200)):
            line = lines[index]
            body = line.lstrip()
            if not body or body.startswith(('#', '//', '/*', '*')):
                continue
            if len(line) - len(body) <= indent and not body.startswith((')', ']', '{', '->')):
                break
            last = index
        if start <= last:
            return first, max(last + 1, stop), declaration[1]
        break
    return None


def _production(path):
    file = PurePosixPath(path)
    name = file.name.lower()
    return (file.suffix.lower() in _CODE
            and {'test', 'tests', '__tests__', 'spec', 'specs'}.isdisjoint(p.lower() for p in file.parts[:-1])
            and not name.startswith('test_') and name not in {'tests.py', 'conftest.py'}
            and not file.stem.lower().endswith(('_test', '_tests', '_spec', '.test', '.spec'))
            and not file.stem.endswith(('Test', 'Tests', 'Spec')))


def _linked(root, revision, finding, path, number):
    source = _normalize_finding_path(finding.path)
    lines = source and _read_git_blob_lines(root, revision, source)
    if not lines:
        return False
    start = max(0, finding.line_start - 1)
    stop = min(len(lines), max(finding.line_end, finding.line_start))
    scope = _scope(lines, start, stop)
    if source == path:
        first, end, _ = scope or (0, len(lines), None)
        radius = 80 if scope else 15
        return first < number <= end and finding.line_start - radius <= number <= finding.line_end + radius
    if not _production(path):
        return False
    cited = _read_git_blob_lines(root, revision, path)
    if not cited:
        return False
    names = {name for line in lines[max(0, start-2):stop+2] for name in _CALL.findall(line)}
    if scope:
        names.add(scope[2])
    names = {name for name in names - _COMMON if not (name.startswith('__') and name.endswith('__'))}
    if not names:
        return False
    prefix = _code('\n'.join(cited[:number+10])).split('\n')
    return any(word in names for line in prefix[max(0, number-11):] for word in re.findall(r'\w+', line))


def citation_error(repo, head, finding, path, line):
    try:
        root = Path(repo).resolve()
        revision = _revision(head, True)
        error = _read(root, revision, path).check(line, str(line))
        if not error and finding is not None and not _linked(root, revision, finding, path, line):
            return f'unrelated_cited_path: {path}:{line} is not linked to {finding.path}'
        return error
    except (ValueError, RuntimeError, OSError) as error:
        return f'git_verification_error: {error}'
