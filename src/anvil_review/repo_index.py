from __future__ import annotations

import re
import sqlite3
import subprocess
from collections.abc import Sequence
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TYPE_CHECKING

from .git_context import collect_touched_file_commits, is_safe_repo_relpath
from .policy import _clean

if TYPE_CHECKING:
    from .queue_store import QueueStore

MAX_REPO_ACTIVITY_BYTES = 4096
_STOP = set(("src lib test tests spec py pyi rs ts tsx js jsx mjs cjs go md rst txt json toml yaml yml "
             "init __init__ __main__ mod index main utils helpers common core base types").split())
_START, _END = "<untrusted_repo_activity>\n", "\n</untrusted_repo_activity>"
_OVERHEAD = len(_START+_END)
_KEEP_FILES = object()


def _terms(values, limit, paths=False):
    seen = set()
    if limit > 0:
        for value in ([values] if isinstance(values,str) else values):
            if isinstance(value,str):
                for match in re.finditer("[a-zA-Z_0-9]+",value):
                    token = match[0].lower()
                    if token in seen or (paths and (len(token)<2 or token in _STOP)):
                        continue
                    yield match[0]
                    seen.add(token)
                    if len(seen)>=limit:
                        return


def format_fts5_or_query(terms: Sequence[str] | str, *, max_terms: int = 32) -> str:
    return " OR ".join('"'+word+'"' for word in _terms(terms,max_terms))


def sanitize_and_bound_repo_activity(raw_text: str, *, max_bytes: int = MAX_REPO_ACTIVITY_BYTES) -> str:
    room = max_bytes-_OVERHEAD
    if room<=0 or not isinstance(raw_text,str):
        return ""
    block = re.fullmatch(r"\s*<untrusted_repo_activity\b[^>]*>(.*?)</untrusted_repo_activity>\s*",raw_text,re.I|re.S)
    content = _clean(block[1] if block else raw_text).strip()
    raw = re.sub(r"<(?=\s*[/A-Za-z!?])","&lt;",content).encode()
    body = raw[:room].decode(errors="ignore").rstrip()
    marker = "\n... [truncated]"
    if len(raw)>room>len(marker):
        prefix = raw[:room-len(marker)].decode(errors="ignore").rstrip()
        if prefix:
            body = prefix+marker
    return _START+body+_END if body else ""


def _inline(value,limit=200):
    line = " ".join(_clean("" if value is None else str(value)).split())
    if len(line)>limit:
        line = line[:limit-3].rstrip()+"..."
    return line.replace("<","&lt;").replace(">","&gt;")


def _name(value,field="repo_full_name"):
    if isinstance(value,str) and value.strip():
        return value.strip()
    raise ValueError(f"{field} must be a non-empty string")


def _key(repo,number,optional=False):
    from .queue_store import _validate_pr_number
    return _name(repo),None if optional and number is None else _validate_pr_number(number)


def _pr(repo,number,state):
    key = _key(repo,number)
    normalized = _name(state,"state").lower()
    if normalized not in ("open","merged","closed"):
        raise ValueError(f"Unsupported PR state {state!r}; expected one of: closed, merged, open")
    return *key,normalized


def _strings(**items):
    for key,value in items.items():
        if not isinstance(value,str):
            raise ValueError(f"{key} must be a string")


def _timestamp(value):
    return (value.strip() if isinstance(value,str) else "") or datetime.now(timezone.utc).isoformat()


class RepoIndex:
    def __init__(self, store_or_path: QueueStore | str | Path, *, timeout: float = 30.0) -> None:
        from .queue_store import QueueStore
        self._owned = not isinstance(store_or_path,QueueStore)
        self._db = QueueStore(store_or_path,timeout=timeout) if self._owned else store_or_path

    @property
    def store(self) -> QueueStore:
        return self._db

    def close(self) -> None:
        if self._owned:
            self._db.close()

    def __enter__(self) -> RepoIndex:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _save(self,repo,number,state,title,head,updated,paths=_KEEP_FILES,preserve=False):
        key = _pr(repo,number,state)
        if paths is not _KEEP_FILES:
            _strings(title=title,head_sha=head)
            paths = sorted(set(filter(is_safe_repo_relpath,paths)))
        with self.store._write_tx() as db:
            db.execute("""INSERT INTO pr_index(repo_full_name,pr_number,state,title,head_sha,updated_at)
                VALUES(?,?,?,coalesce(?,''),coalesce(?,''),?)
                ON CONFLICT(repo_full_name,pr_number) DO UPDATE SET
                state=case when ? then pr_index.state else excluded.state end,title=coalesce(?,pr_index.title),
                head_sha=coalesce(?,pr_index.head_sha),updated_at=excluded.updated_at""",
                (*key,title,head,_timestamp(updated),bool(preserve),title,head))
            if paths is not _KEEP_FILES:
                db.execute("delete from pr_files where repo_full_name=? and pr_number=?",key[:2])
                db.executemany("insert into pr_files(repo_full_name,pr_number,path) values (?,?,?)",
                               ((*key[:2],path) for path in paths))

    def upsert_pr(self, repo_full_name: str, pr_number: int, *, state: str, title: str, head_sha: str,
                  files: Sequence[str] = (), updated_at: str | None = None, preserve_existing_state: bool = False) -> None:
        self._save(repo_full_name,pr_number,state,title,head_sha,updated_at,files,preserve_existing_state)

    def update_pr_state(self, repo_full_name: str, pr_number: int, *, state: str, title: str | None = None,
                        head_sha: str | None = None, updated_at: str | None = None) -> None:
        self._save(repo_full_name,pr_number,state,title,head_sha,updated_at)

    def upsert_issue(self, repo_full_name: str, item_number: int, *, kind: str, state: str, title: str,
                     summary: str, updated_at: str | None = None) -> None:
        repo,number = _key(repo_full_name,item_number)
        category = _name(kind,"kind").lower()
        if category not in {"issue","pr","adr"}:
            raise ValueError(f"Unsupported item kind {kind!r}; expected one of: adr, issue, pr")
        status = _name(state,"state").lower()
        _strings(title=title,summary=summary)
        key = repo,category,number
        with self.store._write_tx() as db:
            db.execute("""insert into issue_index(repo_full_name,kind,item_number,state,title,summary,updated_at)
                       values(?,?,?,?,?,?,?) on conflict(repo_full_name,kind,item_number) do update set
                       (state,title,summary,updated_at)=(excluded.state,excluded.title,excluded.summary,excluded.updated_at)""",
                       (*key,status,title,summary,_timestamp(updated_at)))
            if getattr(self.store,"fts_available",True):
                with suppress(sqlite3.OperationalError):
                    db.execute("delete from issue_fts where repo_full_name=? and kind=? and item_number=?",key)
                    db.execute("insert into issue_fts(repo_full_name,kind,item_number,title,summary) values(?,?,?,?,?)",
                               (*key,title,summary))

    def find_overlapping_open_prs(self, repo_full_name: str, active_files: Sequence[str], *,
                                  exclude_pr_number: int | None = None) -> list[dict[str, Any]]:
        repo,skip = _key(repo_full_name,exclude_pr_number,True)
        paths = sorted(set(filter(is_safe_repo_relpath,active_files)))
        matches = {}
        if paths:
            with self.store._read_tx() as db:
                for start in range(0,len(paths),400):
                    batch = paths[start:start+400]
                    sql = f"""select pr_number,title,head_sha,updated_at,path from pr_files
                        join pr_index using(repo_full_name,pr_number)
                        where repo_full_name=? and pr_number is not ? and state='open'
                        and path in ({','.join('?'*len(batch))}) order by path"""
                    for number,title,head,updated,path in db.execute(sql,(repo,skip,*batch)):
                        if number not in matches:
                            matches[number] = dict(pr_number=number,title=title,head_sha=head,
                                                   updated_at=updated,overlapping_files=[])
                        matches[number]["overlapping_files"].append(path)
        return [matches[number] for number in sorted(matches)]

    def search_related_items(self, repo_full_name: str, terms: Sequence[str] | str, *, limit: int = 5,
                             exclude_pr_number: int | None = None) -> list[dict[str, Any]]:
        repo = _name(repo_full_name)
        if type(limit) is not int or limit<1:
            return []
        _,skip = _key(repo,exclude_pr_number,True)
        if getattr(self.store,"fts_available",True) and (query:=format_fts5_or_query(terms)):
            with suppress(sqlite3.OperationalError),self.store._read_tx() as db:
                rows = db.execute("""select i.item_number,i.kind,i.state,i.title,i.summary,i.updated_at
                    from issue_fts join issue_index i using(repo_full_name,kind,item_number)
                    where issue_fts match ? and i.repo_full_name=? and (i.kind!='pr' or i.item_number is not ?)
                    order by bm25(issue_fts),i.updated_at desc,i.item_number limit ?""",(query,repo,skip,limit))
                return [dict(row) for row in rows]
        return []

    def build_repo_activity_summary(self, repo_full_name: str, active_files: Sequence[str], *,
                                    repo_path: str | Path | None = None, base_sha: str | None = None,
                                    exclude_pr_number: int | None = None, search_terms: Sequence[str] | None = None,
                                    max_commits: int = 5, max_related_items: int = 5,
                                    max_bytes: int = MAX_REPO_ACTIVITY_BYTES) -> str:
        return build_repo_activity_summary(repo_index=self,repo_full_name=repo_full_name,active_files=active_files,
                    repo_path=repo_path,base_sha=base_sha,exclude_pr_number=exclude_pr_number,search_terms=search_terms,
                    max_commits=max_commits,max_related_items=max_related_items,max_bytes=max_bytes)


def build_repo_activity_summary(*, repo_index: RepoIndex | None = None, repo_full_name: str | None = None,
                                active_files: Sequence[str] = (), repo_path: str | Path | None = None,
                                base_sha: str | None = None, exclude_pr_number: int | None = None,
                                search_terms: Sequence[str] | None = None, max_commits: int = 5,
                                max_related_items: int = 5, max_bytes: int = MAX_REPO_ACTIVITY_BYTES) -> str:
    if type(max_bytes) is not int or max_bytes<=_OVERHEAD:
        return ""
    blocks = []

    def section(title,items):
        if items:
            blocks.append("### "+title+"\n- "+"\n- ".join(items))

    indexed = repo_index is not None and repo_full_name
    if indexed and active_files:
        siblings = []
        for row in repo_index.find_overlapping_open_prs(repo_full_name,active_files,exclude_pr_number=exclude_pr_number):
            shared = ", ".join(_inline(path,160) for path in row["overlapping_files"])
            siblings.append(f"Open PR #{row['pr_number']} modifies overlapping files [{shared}] (merge-order coordination hazard).")
        section("Open Sibling PR Overlap",siblings)
    if active_files and base_sha and repo_path is not None:
        with suppress(ValueError,OSError,subprocess.SubprocessError):
            history = collect_touched_file_commits(repo_path,base_sha,active_files,max_commits=max_commits)
            section("Recent Git History on Touched Files",list(filter(None,map(_inline,history))))
    if indexed:
        terms = list(_terms(active_files,24,True)) if search_terms is None else search_terms
        if terms:
            related = []
            for row in repo_index.search_related_items(repo_full_name,terms,limit=max_related_items,exclude_pr_number=exclude_pr_number):
                heading = f"[{_inline(row['kind'],16)} #{row['item_number']} ({_inline(row['state'],24)})] {_inline(row['title'],140)}"
                related.append(": ".join(filter(None,(heading,_inline(row["summary"])))))
            section("Related Repository Items",related)
    return sanitize_and_bound_repo_activity("\n\n".join(blocks),max_bytes=max_bytes)
