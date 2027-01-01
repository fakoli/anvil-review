from __future__ import annotations

import codecs
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

MAX_DIFF_CHARS = 120000
MAX_FUNCTION_CONTEXT_BYTES = 16384
_PREFIXES = ["--src-prefix=a/", "--dst-prefix=b/"]
_LOG = ["--oneline", "--no-decorate", "--end-of-options"]


@dataclass(slots=True)
class Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str
    right_lines: set[int] = field(default_factory=set)
    left_lines: set[int] = field(default_factory=set)
    lines: list[str] = field(default_factory=list)


@dataclass(slots=True)
class FileDiff:
    path: str
    old_path: str | None = None
    status: str = 'M'
    is_binary: bool = False
    is_generated_or_lockfile: bool = False
    hunks: list[Hunk] = field(default_factory=list)
    right_commentable_lines: set[int] = field(default_factory=set)
    left_commentable_lines: set[int] = field(default_factory=set)
    added_lines: int = 0
    deleted_lines: int = 0
    header_lines: list[str] = field(default_factory=list)


@dataclass(slots=True)
class DiffContext:
    repo: str
    base_ref: str
    head_ref: str
    base_sha: str
    head_sha: str
    changed_files: list[str]
    diff_stat: str
    commit_log: str
    diff_text: str
    delta_stat: str | None = None
    delta_diff: str | None = None
    merge_base_sha: str = ''
    file_diffs: list[FileDiff] = field(default_factory=list)
    omitted_files: list[str] = field(default_factory=list)
    truncated_files: list[str] = field(default_factory=list)
    delta_mode: str = 'none'


def is_generated_or_lockfile(path: str) -> bool:
    file = PurePosixPath(path.lower().replace("\\", "/"))
    return (file.name in {"package-lock.json","npm-shrinkwrap.json","pnpm-lock.yaml","bun.lockb","go.sum"}
            or file.name.endswith((".lock",".min.js",".min.mjs",".min.css",".snap",".js.map",".css.map",
                                   ".pb.go","_pb2.py","_pb2_grpc.py",".g.dart",".freezed.dart",".generated.ts",".generated.js"))
            or not {"dist","build","out","coverage",".next",".nuxt","__snapshots__","node_modules","vendor"}.isdisjoint(file.parts[:-1]))


def is_safe_repo_relpath(path: str) -> bool:
    return bool(isinstance(path, str) and path and path[0] not in "-:"
                and not re.search(r"[\\\x00-\x1f\x7f]", path)
                and {"", ".", "..", ".git"}.isdisjoint(path.lower().split("/")))


def _validate_git_ref(ref: str, *, allow_worktree: bool = False) -> str:
    if not (isinstance(ref, str) and ref):
        raise ValueError('Git ref must be a non-empty string')
    if ref[0] == "-":
        raise ValueError(f"Git ref must not start with '-': {ref!r}")
    if re.search(r"[\s\x00-\x1f\x7f]", ref):
        raise ValueError(f"Git ref must not contain whitespace or control characters: {ref!r}")
    if not allow_worktree and ref == "WORKTREE":
        raise ValueError("'WORKTREE' is not valid in this git ref position")
    return ref


def _path(token, prefix=""):
    if len(token) >= 2 and token[0] == token[-1] == '"':
        token = re.sub(rb'\\(?:[0-3][0-7]{2}|[abtnvfr"\\])',
                       lambda match: codecs.escape_decode(match[0])[0],
                       token[1:-1].encode()).decode(errors="replace")
    return token.removeprefix(prefix)


def _file(lines):
    title = lines[0][11:]
    quoted = re.match(r' *("(?:[^"\\]|\\.)*") *("(?:[^"\\]|\\.)*")', title)
    if quoted:
        original, current = _path(quoted[1],"a/"), _path(quoted[2],"b/")
    elif same := re.fullmatch(r"a/(.*) b/\1", title):
        original = current = same[1]
    elif title.startswith("a/") and " b/" in title:
        original, current = title[2:].split(" b/", 1)
    else:
        first, space, rest = title.partition(" ")
        original, current = first.removeprefix("a/"), (rest if space else title).removeprefix("b/")
    entry = FileDiff(current, header_lines=lines)
    before = after = source = dest = None
    for line in lines[1:]:
        if line.startswith(("new file mode ", "deleted file mode ")):
            entry.status = "A" if line.startswith("new") else "D"
        elif change := re.fullmatch("(rename|copy) (from|to) (.*)", line):
            entry.status = change[1][0].upper()
            if change[2] == "from":
                source = _path(change[3])
            else:
                dest = _path(change[3])
        elif line.startswith(("--- ", "+++ ")):
            value = _path(line[4:].rstrip("\t"))
            if line[0] == "-":
                before = None if value == "/dev/null" else value.removeprefix("a/")
            else:
                after = None if value == "/dev/null" else value.removeprefix("b/")
        elif line == "GIT binary patch" or (line.startswith("Binary files ") and line.endswith(" differ")):
            entry.is_binary = True
    if entry.status in ("C","R"):
        entry.old_path = source or before or original
        entry.path = dest or after or current
    elif entry.status == "D":
        entry.path = before or original
    elif entry.status == "A":
        entry.path = after or current
    else:
        entry.path = after or before or current or original
    entry.is_generated_or_lockfile = is_generated_or_lockfile(entry.path)
    return entry


def _sections(lines, start):
    positions = [index for index, line in enumerate(lines) if line.startswith(start)]
    for begin, end in zip(positions, positions[1:]+[len(lines)]):
        yield lines[begin:end]


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    result = []
    for section in _sections((diff_text or "").splitlines(), "diff --git "):
        boundary = next((i for i,s in enumerate(section) if s.startswith("@@ ")),len(section))
        entry = _file(section[:boundary])
        result.append(entry)
        for header, *body in _sections(section[boundary:], "@@ "):
            ranges = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", header)
            if ranges is None:
                continue
            chunk = Hunk(*map(int, ranges.groups("1")), header, lines=body)
            entry.hunks.append(chunk)
            old, new = chunk.old_start, chunk.new_start
            for row in body:
                if row.startswith(("+"," ")):
                    chunk.right_lines.add(new)
                    new += 1
                    entry.added_lines += row[0] == "+"
                    old += row[0] == " "
                elif row.startswith("-"):
                    chunk.left_lines.add(old)
                    entry.deleted_lines += 1
                    old += 1
            entry.right_commentable_lines.update(chunk.right_lines)
            entry.left_commentable_lines.update(chunk.left_lines)
    return result


def _manifest(unit, limit, partial, missing):
    seen = set(partial)
    groups = [("truncated", partial), ("omitted", [name for name in missing if name not in seen])]
    label = f"[diff budget manifest (max_{unit}={limit}): "
    full = label + "; ".join(f"{kind}: {', '.join(files)}" for kind,files in groups if files) + "]"
    if unit == "bytes" and len(full.encode()) > limit:
        return label + ", ".join(f"{len(files)} {kind}" for kind,files in groups if files) + "]"
    return full


def _format_byte_budget_manifest(max_bytes, truncated_files, omitted_files):
    return _manifest("bytes", max_bytes, truncated_files, omitted_files)


def _priority(path, generated=None):
    docs = PurePosixPath(path).suffix.lower() in {".md",".txt",".rst",".adoc"}
    return (is_generated_or_lockfile(path) if generated is None else generated, docs, path)


def _fit(files, limit, *, strict=False):
    def size(text):
        return len(text.encode()) if strict else len(text)

    def order(item):
        return _priority(item.path, item.is_generated_or_lockfile) if strict else item.is_generated_or_lockfile

    blocks, omitted, clipped = [], [], []
    free = limit
    for item in sorted(files, key=order):
        parts = ["\n".join(item.header_lines)]
        remaining = free - bool(blocks) - size(parts[0])
        for chunk in item.hunks:
            patch = "\n".join([chunk.header, *chunk.lines])
            cost = size(patch)+1
            if cost > remaining:
                break
            remaining -= cost
            parts.append(patch)
        if remaining < 0 or (item.hunks and len(parts) == 1):
            omitted.append(item.path)
            continue
        free = remaining
        blocks.append((item.path,parts))
        if len(parts) <= len(item.hunks):
            omitted.append(item.path)
            clipped.append(item.path)

    # The character limit excludes the notice. The byte limit includes it.
    suffix = ""
    if omitted:
        suffix = _manifest("chars", limit, clipped, omitted)
        if strict:
            while blocks:
                suffix = _format_byte_budget_manifest(limit, clipped, omitted)
                if free >= size(suffix)+2:
                    break
                name, parts = blocks[-1]
                if name not in omitted:
                    omitted.append(name)
                if len(parts) <= 2:
                    free += size("\n".join(parts))+1
                    blocks.pop()
                    if name in clipped:
                        clipped.remove(name)
                else:
                    free += size(parts.pop())+1
                    if name not in clipped:
                        clipped.append(name)
            else:
                suffix = ""
    body = "\n".join(piece for _,parts in blocks for piece in parts)
    return "\n\n".join(filter(None,(body,suffix))), omitted, clipped


def _run(repo, *args, timeout=None, check=False):
    result = subprocess.run(["git","-C",str(repo),*args], check=check, timeout=timeout,
                            text=True, capture_output=True, encoding="utf-8", errors="replace")
    return None if result.returncode else result.stdout


def resolve_ref(repo: str | Path, ref: str, *, timeout_s: int | None = None) -> str:
    if _validate_git_ref(ref, allow_worktree=True) == "WORKTREE":
        return ref
    return _run(Path(repo).resolve(), "rev-parse","--verify","--end-of-options",
                ref+"^{commit}", check=True, timeout=timeout_s).strip()


def _refs(root, base, head, timeout=None):
    start = resolve_ref(root, base, timeout_s=timeout)
    end = resolve_ref(root, head, timeout_s=timeout)
    target = "HEAD" if head == "WORKTREE" else end
    common = (_run(root,"merge-base","--end-of-options",start,target,timeout=timeout) or "").strip() or start
    history = common+".."+target
    return start,end,common,history,common if head == "WORKTREE" else history


def collect_function_context_diff(repo: str | Path, base_ref: str, head_ref: str = "HEAD", *,
                                  paths: Sequence[str] | None = None, max_bytes: int = MAX_FUNCTION_CONTEXT_BYTES) -> str:
    if max_bytes < 1:
        return ""
    _validate_git_ref(base_ref)
    _validate_git_ref(head_ref, allow_worktree=True)
    selected = set(filter(is_safe_repo_relpath, paths)) if paths is not None else None
    if selected == set():
        return ""
    root = Path(repo).resolve()
    revisions = ["--end-of-options", _refs(root, base_ref, head_ref, 15)[-1], "--"]
    include = set(selected or ())
    if selected:
        status = _run(root,"diff","--name-status","-M","-z",*revisions,timeout=15)
        fields = iter((status or "").split("\0"))
        for change in fields:
            if change:
                old = next(fields,"")
                if change.startswith(("C","R")) and next(fields,None) in selected and is_safe_repo_relpath(old):
                    include.add(old)
    raw = _run(root,"--literal-pathspecs","diff","--no-ext-diff","--no-textconv","--no-color",
               "-M","-W","-U3",*_PREFIXES,*revisions,*sorted(include,key=_priority),timeout=15,check=True)
    entries = (item for item in parse_unified_diff(raw) if selected is None or item.path in selected)
    return _fit(entries,max_bytes,strict=True)[0]


def _patch(root, revision, budget, expanded=False):
    args = ["--end-of-options",revision,"--"]
    stats = _run(root,"diff","--stat","-M",*args,check=True).strip("\n")
    options = ["-W"] if expanded else []
    files = parse_unified_diff(_run(root,"diff","-M",*_PREFIXES,*options,*args,check=True))
    return stats,files,*_fit(files,budget)


def _collect_delta_detail(repo_path: Path, prev_head: str, head: str, *, max_chars: int = MAX_DIFF_CHARS) -> tuple[str,str,str]:
    for revision in (prev_head,head):
        _validate_git_ref(revision,allow_worktree=True)
    target = head if head != "WORKTREE" else "HEAD"
    prefix = f"[rebased_fallback: prior head {prev_head} "
    if _run(repo_path,"cat-file","-e","--end-of-options",prev_head+"^{commit}") is None:
        reason = "was not found in repository (rebased or GC'd)"
    elif _run(repo_path,"merge-base","--is-ancestor","--end-of-options",prev_head,target) is not None:
        span = prev_head if head == "WORKTREE" else prev_head+".."+head
        stats,_,text,*_ = _patch(repo_path,span,max_chars)
        return stats,text,"direct"
    else:
        reason = f"is not an ancestor of {target}"
        output = _run(repo_path,"range-diff","--no-color","--end-of-options",prev_head+"..."+target)
        if output and output.strip():
            prefix += reason+"; showing range-diff]\n\n"
            limit = max(0,max_chars-len(prefix))
            text = output.strip("\n")
            if len(text) > limit:
                kept, remaining = [], limit
                for row in text.splitlines():
                    remaining -= len(row)+bool(kept)
                    if remaining < 0:
                        break
                    kept.append(row)
                text = "\n\n".join(filter(None,("\n".join(kept),f"[range-diff truncated after {limit} chars]")))
            return "",prefix+text,"rebased_fallback"
        reason += " and range-diff is unavailable"
    return "",prefix+reason+"; review full diff against merge-base]","rebased_fallback"


def collect_delta(repo: str | Path, prev_head: str, head: str, *, max_chars: int = MAX_DIFF_CHARS) -> tuple[str, str]:
    return _collect_delta_detail(Path(repo).resolve(),prev_head,head,max_chars=max_chars)[:2]


def collect_diff_context(repo: str | Path, base: str, head: str = "HEAD", *, prev_head: str | None = None,
                         max_chars: int = MAX_DIFF_CHARS, function_context: bool = False) -> DiffContext:
    _validate_git_ref(base)
    _validate_git_ref(head,allow_worktree=True)
    if prev_head is not None:
        _validate_git_ref(prev_head,allow_worktree=True)
    root = Path(repo).resolve()
    start,end,common,history,revision = _refs(root,base,head)
    args = ["--end-of-options",revision,"--"]
    names = _run(root,"diff","--name-only","-M","-z",*args)
    if names is None:
        paths = [s for s in _run(root,"diff","--name-only","-M",*args,check=True).splitlines() if s.strip()]
    else:
        paths = list(filter(None,names.split("\0")))
    stats,files,patch,missing,partial = _patch(root,revision,max_chars,function_context)
    log = (_run(root,"log",*_LOG,history,"--") or "").strip("\n")
    result = DiffContext(str(root),base,head,start,end,paths,stats,log,patch,merge_base_sha=common,
                         file_diffs=files,omitted_files=missing,truncated_files=partial)
    if prev_head is not None and end != prev_head:
        result.delta_stat,result.delta_diff,result.delta_mode = _collect_delta_detail(root,prev_head,head,max_chars=max_chars)
    return result


def collect_touched_file_commits(repo: str | Path, base_sha: str, active_files: Sequence[str], *, max_commits: int = 5) -> list[str]:
    _validate_git_ref(base_sha)
    if isinstance(max_commits,bool) or not isinstance(max_commits,int) or max_commits < 1:
        return []
    paths = dict.fromkeys(filter(is_safe_repo_relpath,active_files))
    root = Path(repo).resolve()
    if paths and root.is_dir():
        try:
            raw = _run(root,"--literal-pathspecs","log","-n",str(max_commits),*_LOG,base_sha,"--",*paths,timeout=15)
            return [s.strip() for s in (raw or "").splitlines() if s.strip()]
        except (subprocess.SubprocessError,OSError):
            pass
    return []
