from __future__ import annotations
import json, logging, math, sqlite3, threading, time, uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

MAX_ERROR_CHARS = 8192
MAX_PAYLOAD_BYTES = 2097152
MAX_INTERRUPTED_CLEANUP_ATTEMPTS = 3
DEFAULT_MAX_ACTIVE_REPLY_JOBS_PER_PR = 5
REPLY_FINDING_PREFIX = 'pull_request_review_comment.'
REPLY_FINDING_REASON = REPLY_FINDING_PREFIX + 'created'
REPLY_FINDING_REASONS = REPLY_FINDING_REASON, 'reply_finding'
INTERRUPTED_JOB_ERROR = 'interrupted: server restarted'
CLAIMABLE_JOB_STATUSES = 'queued', 'debouncing'
ACTIVE_JOB_STATUSES = (*CLAIMABLE_JOB_STATUSES, 'running')
COMPLETABLE_STATUSES = 'completed', 'failed'
JOB_STATUSES = (*ACTIVE_JOB_STATUSES, 'superseded', *COMPLETABLE_STATUSES)
_PR = 'repo_full_name=? and pr_number=?'
_ACTIVE = "status in ('queued','running','debouncing')"
_REPLY = f"(action_reason like '{REPLY_FINDING_PREFIX}%' or action_reason in {REPLY_FINDING_REASONS})"
_ORDER = ' order by created_at,rowid'
_STATE_FIELDS = 'repo_full_name,pr_number,case_id,living_comment_id,last_head_sha'
_ISSUE_FTS_SCHEMA_STATEMENT = """create virtual table if not exists issue_fts using fts5(
repo_full_name unindexed, kind unindexed, item_number unindexed, title, summary)"""
_SCHEMA = """
create table if not exists webhook_deliveries(delivery_id text primary key,event_name text not null,received_at text not null);
create table if not exists review_jobs(
job_id text primary key, repo_full_name text not null, pr_number integer not null,
head_sha text not null, base_ref text not null, action_reason text not null, requester text,
is_fork integer not null default 0, tier_override text, payload_json text not null,
status text not null, debounce_until real not null, created_at text not null, updated_at text not null, error text);
create index if not exists idx_review_jobs_status_debounce on review_jobs(status,debounce_until,created_at);
create index if not exists idx_review_jobs_pr_status on review_jobs(repo_full_name,pr_number,status);
create table if not exists pr_state(repo_full_name text not null, pr_number integer not null,
case_id text not null, living_comment_id integer, last_head_sha text, primary key(repo_full_name,pr_number));
create table if not exists pr_files(repo_full_name text not null, pr_number integer not null,
path text not null, primary key(repo_full_name,pr_number,path));
create index if not exists idx_pr_files_repo_path on pr_files(repo_full_name,path);
create table if not exists pr_index(repo_full_name text not null, pr_number integer not null,
state text not null,title text not null,head_sha text not null,updated_at text not null,primary key(repo_full_name,pr_number));
create index if not exists idx_pr_index_repo_state on pr_index(repo_full_name,state);
create table if not exists issue_index(repo_full_name text not null,item_number integer not null,
kind text not null,state text not null,title text not null,summary text not null,updated_at text not null,
primary key(repo_full_name,kind,item_number))"""

class ReplyConcurrencyLimitError(ValueError): pass

def is_reply_finding_reason(action_reason: str | None) -> bool:
    key = str(action_reason or '').lower().strip()
    return key.startswith(REPLY_FINDING_PREFIX) or key in REPLY_FINDING_REASONS

@dataclass(slots=True)
class ReviewJob:
    job_id: str
    repo_full_name: str
    pr_number: int
    head_sha: str
    base_ref: str
    action_reason: str
    requester: str | None
    is_fork: bool
    tier_override: str | None
    payload_json: str
    status: str
    debounce_until: float
    created_at: str
    updated_at: str
    error: str | None = None
    check_run_id: int | None = None
    cleanup_pending: bool = False
    cleanup_attempts: int = 0
    verification_plan_requested: bool = False

    @property
    def payload(self) -> dict[str, Any]:
        return json.loads(self.payload_json or '{}')

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

def _job(row):
    if row is not None:
        fields = {key:row[key] for key in ReviewJob.__annotations__}
        for key in ('job_id','repo_full_name','head_sha','base_ref','action_reason','payload_json',
                    'status','created_at','updated_at'):
            fields[key] = str(fields[key])
        fields['debounce_until'] = float(fields['debounce_until'])
        for key in ('pr_number','cleanup_attempts','check_run_id'):
            if key != 'check_run_id' or fields[key] is not None:
                fields[key] = int(fields[key])
        for key in ('cleanup_pending','verification_plan_requested','is_fork'):
            fields[key] = bool(fields[key])
        return ReviewJob(**fields)

def _now():
    return datetime.now(tz=timezone.utc).isoformat()

def _require(**fields):
    for name,value in fields.items():
        if not value:
            raise ValueError(f'{name} must be non-empty')

def _id(value):
    _require(job_id=isinstance(value,str) and value.strip())
    return value

def _positive(name, value):
    if not isinstance(value,int) or isinstance(value,bool) or value < 1:
        raise ValueError(f'{name} must be a positive integer')
    return value

def _number(name,value,integer=False):
    if isinstance(value,bool):
        kind = 'an integer' if integer else 'a finite number'
        raise ValueError(f'{name} must be {kind}, not bool')
    if integer:
        if int(value) < 0:
            raise ValueError(f'{name} must be non-negative')
        return int(value)
    if not math.isfinite(float(value)):
        raise ValueError(f'{name} must be finite')
    return float(value)

def _validate_pr_number(pr_number: int) -> int:
    return _number('pr_number',pr_number,True)

def _key(repo,number):
    _require(repo_full_name=repo)
    return repo,_validate_pr_number(number)

def _encode(payload):
    if payload is None:
        return '{}'
    if not isinstance(payload,(dict,str)):
        raise ValueError('payload must be a dict, JSON object string, or None')
    data = payload if isinstance(payload,str) else json.dumps(payload,sort_keys=True,separators=(',',':'))
    if len(data.encode()) > MAX_PAYLOAD_BYTES:
        raise ValueError(f'payload exceeds maximum size of {MAX_PAYLOAD_BYTES} bytes')
    if isinstance(payload,str):
        try:
            obj=json.loads(data)
        except json.JSONDecodeError:
            raise ValueError('payload string must be valid JSON') from None
        if not isinstance(obj,dict):
            raise ValueError('payload JSON must decode to a JSON object')
    return data

class QueueStore:
    def __init__(self, db_path: str | Path, *, timeout: float=30.0) -> None:
        timeout = _number('timeout',timeout)
        if timeout<=0:
            raise ValueError('timeout must be positive')
        _require(db_path=str(db_path).strip())
        self.db_path = ':memory:'
        if str(db_path) != self.db_path:
            target = Path(db_path)
            if target.is_dir():
                raise ValueError(f'db_path must not be a directory: {target}')
            if not target.name:
                raise ValueError(f'db_path must reference a file: {target}')
            target.parent.mkdir(exist_ok=True,parents=True)
            self.db_path=target
        self._lock,self._closed = threading.RLock(),False
        self.fts_available = False
        db=self._conn=sqlite3.connect(str(self.db_path),timeout=timeout,check_same_thread=False,isolation_level=None)
        db.row_factory=sqlite3.Row
        try:
            for setting in ('journal_mode=WAL', 'foreign_keys=ON', f'busy_timeout={max(int(1000*timeout),1)}'):
                db.execute('PRAGMA '+setting+';')
            with self._write_tx() as db:
                for statement in _SCHEMA.split(';'):
                    db.execute(statement)
                columns={r[1].lower() for r in db.execute('pragma table_info(review_jobs)')}
                for field in ('check_run_id','cleanup_pending','cleanup_attempts','verification_plan_requested'):
                    if field not in columns:
                        default='' if field=='check_run_id' else ' not null default 0'
                        db.execute(f'alter table review_jobs add {field} integer{default}')
                try:
                    db.execute(_ISSUE_FTS_SCHEMA_STATEMENT)
                    self.fts_available=True
                except sqlite3.OperationalError as error:
                    logging.getLogger(__name__).warning('SQLite FTS5 unavailable for issue_fts; full-text search disabled (%s)',error)
        except BaseException:
            self.close()
            raise

    @contextmanager
    def _transaction(self,write=None):
        with self._lock:
            if self._closed:
                raise RuntimeError('QueueStore is closed')
            db=self._conn
            if write is None:
                yield db
                return
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            finish = 'ROLLBACK'
            try:
                yield db
                if write:
                    finish = 'COMMIT'
            finally:
                if db.in_transaction:
                    db.execute(finish)

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._transaction(True) as connection:
            yield connection

    @contextmanager
    def _read_tx(self) -> Iterator[sqlite3.Connection]:
        with self._transaction(False) as connection:
            yield connection

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed=True
                self._conn.close()

    def __enter__(self) -> QueueStore:
        return self

    def __exit__(self,*args: object) -> None:
        self.close()

    def record_delivery_if_new(self, delivery_id: str, event_name: str) -> bool:
        _require(delivery_id=delivery_id,event_name=event_name)
        with self._write_tx() as db:
            return bool(db.execute('insert or ignore into webhook_deliveries(delivery_id,event_name,received_at) values(?,?,?)',(delivery_id,event_name,_now())).rowcount)

    def release_delivery(self, delivery_id: str) -> None:
        if delivery_id:
            with self._write_tx() as db:
                db.execute('delete from webhook_deliveries where delivery_id=?',(delivery_id,))

    def enqueue_job(self, repo_full_name: str, pr_number: int, head_sha: str, base_ref: str='main',
                    action_reason: str='pull_request.opened', *, requester: str | None=None, is_fork: bool=False,
                    tier_override: str | None=None, payload: dict[str, Any] | str | None=None,
                    debounce_seconds: float=0.0, debounce_until: float | None=None, allow_rerun: bool=False,
                    allow_concurrent: bool=False, max_concurrent_replies: int=DEFAULT_MAX_ACTIVE_REPLY_JOBS_PER_PR,
                    now_ts: float | None=None) -> tuple[ReviewJob, list[str]]:
        key=_key(repo_full_name,pr_number)
        _require(head_sha=head_sha,base_ref=base_ref,action_reason=action_reason)
        if now_ts is not None:
            now_ts=_number('now_ts',now_ts)
        if debounce_until is not None:
            debounce_until=_number('debounce_until',debounce_until)
        delay=max(0.,_number('debounce_seconds',debounce_seconds))
        data=_encode(payload)
        reply=is_reply_finding_reason(action_reason)
        plan='issue_comment.test_plan'
        requested=action_reason==plan
        stale=[]
        with self._write_tx() as db:
            current=now_ts if now_ts is not None else time.time()
            until=debounce_until if debounce_until is not None else _number('debounce_until',current+delay)
            stamp=_now()
            query='select * from review_jobs where '+_PR+' and '
            if allow_concurrent and reply:
                comment=json.loads(data).get('comment')
                cid=comment.get('id') if isinstance(comment,dict) else None
                if type(cid) is int and cid>0:
                    duplicate=db.execute(query+_REPLY+f" and ({_ACTIVE} or status='completed') and json_extract(payload_json,'$.comment.id')=? order by created_at desc,rowid desc limit 1",(*key,cid)).fetchone()
                    if duplicate:
                        return _job(duplicate),[]
                cap=max(1,max_concurrent_replies) if type(max_concurrent_replies) is int else DEFAULT_MAX_ACTIVE_REPLY_JOBS_PER_PR
                count=db.execute(f'select count(*) from review_jobs where {_PR} and {_ACTIVE} and {_REPLY}',key).fetchone()[0]
                if count>=cap:
                    raise ReplyConcurrencyLimitError(f'Active reply job limit ({cap}) reached for {key[0]}#{key[1]}')
            elif not allow_concurrent:
                where=f'{_ACTIVE} and not {_REPLY}'
                if not allow_rerun:
                    match=db.execute(query+where+' and head_sha=? order by created_at desc,rowid desc limit 1',(*key,head_sha)).fetchone()
                    if match:
                        return _job(match),[]
                for row in db.execute(f'select job_id,action_reason,verification_plan_requested from review_jobs where {_PR} and '+where+_ORDER,key):
                    stale.append(row[0])
                    requested |= row[1]==plan or bool(row[2])
                if stale:
                    db.execute(f"update review_jobs set status='superseded',updated_at=? where {_PR} and "+where,(stamp,*key))
            job=ReviewJob(str(uuid.uuid4()),*key,head_sha,base_ref,action_reason,requester,bool(is_fork),tier_override,data,
                          'debouncing' if current<until else 'queued',until,stamp,stamp,verification_plan_requested=requested and not reply)
            values=job.to_dict()
            db.execute(f"insert into review_jobs({','.join(values)}) values({','.join('?'*len(values))})",tuple(values.values()))
            return job,stale

    def claim_next_ready_job(self, now_ts: float | None=None) -> ReviewJob | None:
        if now_ts is not None:
            now_ts=_number('now_ts',now_ts)
        with self._write_tx() as db:
            candidate="select job_id from review_jobs where status in ('debouncing','queued') and debounce_until<=?"+_ORDER+' limit 1'
            row=db.execute(candidate,(time.time() if now_ts is None else now_ts,)).fetchone()
            if row is None:
                return None
            identity = row['job_id']
            claimed = db.execute("update review_jobs set status='running',updated_at=? where job_id=? and status in ('debouncing','queued')",
                                 (_now(),identity))
            if claimed.rowcount == 1:
                return _job(db.execute('select * from review_jobs where job_id=?',(identity,)).fetchone())

    def _update(self,condition,params,**changes):
        changes['updated_at']=_now()
        assignments=','.join(name+'=?' for name in changes)
        with self._write_tx() as db:
            return db.execute(f'update review_jobs set {assignments} where {condition}',(*changes.values(),*params)).rowcount==1

    def complete_job(self, job_id: str, *, status: str='completed', error: str | None=None) -> bool:
        if status not in COMPLETABLE_STATUSES:
            raise ValueError(f'status must be one of {COMPLETABLE_STATUSES}, got {status!r}')
        if error is not None and len(error)>MAX_ERROR_CHARS:
            error=error[:MAX_ERROR_CHARS-3]+'...'
        return self._update("job_id=? and status='running'",(job_id,),status=status,error=error)

    def set_job_check_run_id(self, job_id: str, check_run_id: int) -> bool:
        return self._update('job_id=?',(_id(job_id),),check_run_id=_positive('check_run_id',check_run_id))

    def get_job_check_run_id(self, job_id: str) -> int | None:
        _id(job_id)
        with self._transaction() as db:
            row=db.execute('select check_run_id from review_jobs where job_id=?',(job_id,)).fetchone()
            return int(row[0]) if row and row[0] is not None else None

    def fail_interrupted_jobs(self) -> list[ReviewJob]:
        with self._write_tx() as db:
            jobs=[_job(row) for row in db.execute("select * from review_jobs where status='running'"+_ORDER)]
            if jobs:
                timestamp=_now()
                db.execute("update review_jobs set status='failed',cleanup_pending=1,error=?,updated_at=? where status='running'",(INTERRUPTED_JOB_ERROR,timestamp))
                for job in jobs:
                    job.status,job.cleanup_pending,job.error,job.updated_at='failed',True,INTERRUPTED_JOB_ERROR,timestamp
            return jobs

    def list_pending_interrupted_cleanups(self, *, limit: int=100) -> list[ReviewJob]:
        return self._jobs({'status':'failed','cleanup_pending':1},_positive('limit',limit))

    def record_interrupted_cleanup_attempt(self, job_id: str, *, max_attempts: int=MAX_INTERRUPTED_CLEANUP_ATTEMPTS) -> tuple[int, bool]:
        _id(job_id)
        maximum=_positive('max_attempts',max_attempts)
        with self._write_tx() as db:
            changed=db.execute("""update review_jobs set cleanup_attempts=cleanup_attempts+1,
                cleanup_pending=(cleanup_attempts+1<?),updated_at=? where job_id=? and cleanup_pending=1""",
                (maximum,_now(),job_id))
            if changed.rowcount:
                attempts=db.execute('select cleanup_attempts from review_jobs where job_id=?',(job_id,)).fetchone()[0]
                return attempts,attempts>=maximum
            return 0,False

    def clear_interrupted_cleanup_pending(self, job_id: str) -> bool:
        return self._update('job_id=? and cleanup_pending=1',(_id(job_id),),cleanup_pending=0)

    def is_superseded(self, job_id: str) -> bool:
        with self._transaction() as db:
            return bool(db.execute("select 1 from review_jobs where job_id=? and status='superseded'",(job_id,)).fetchone())

    def get_or_create_pr_case(self, repo_full_name: str, pr_number: int) -> tuple[str, int | None]:
        key=_key(repo_full_name,pr_number)
        with self._write_tx() as db:
            state=db.execute('select case_id,living_comment_id from pr_state where '+_PR,key).fetchone()
            if state:
                return state[0],state[1]
            identity=str(uuid.uuid4())
            db.execute(f'insert into pr_state({_STATE_FIELDS}) values(?,?,?,null,null)',(*key,identity))
            return identity,None

    def set_living_comment_id(self, repo_full_name: str, pr_number: int, comment_id: int, head_sha: str | None=None) -> None:
        key=_key(repo_full_name,pr_number)
        with self._write_tx() as db:
            db.execute(f"""insert into pr_state({_STATE_FIELDS}) values(?,?,?,?,?) on conflict(repo_full_name,pr_number)
            do update set last_head_sha=ifnull(excluded.last_head_sha,last_head_sha),living_comment_id=excluded.living_comment_id""",
                       (*key,str(uuid.uuid4()),int(comment_id),head_sha))

    def get_job(self, job_id: str) -> ReviewJob | None:
        with self._transaction() as db:
            return _job(db.execute('select * from review_jobs where job_id=?',(job_id,)).fetchone())

    def _jobs(self,filters,limit):
        where=' and '.join(k+'=?' for k in filters) or '1'
        with self._transaction() as db:
            return [_job(row) for row in db.execute('select * from review_jobs where '+where+_ORDER+' limit ?',(*filters.values(),limit))]

    def list_jobs(self, *, repo_full_name: str | None=None, pr_number: int | None=None, status: str | None=None, limit: int | None=None) -> list[ReviewJob]:
        if pr_number is not None:
            pr_number=_validate_pr_number(pr_number)
        filters=dict(repo_full_name=repo_full_name,pr_number=pr_number,status=status)
        return self._jobs({k:v for k,v in filters.items() if v is not None},-1 if limit is None else _number('limit',limit,True))

    def stats(self) -> dict[str, int]:
        with self._read_tx() as db:
            result=dict.fromkeys(JOB_STATUSES,0)
            result.update(db.execute('select status,count(*) from review_jobs group by status'))
            result['total']=sum(result.values())
            result['deliveries']=db.execute('select count(*) from webhook_deliveries').fetchone()[0]
            return result
