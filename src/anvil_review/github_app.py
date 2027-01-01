from __future__ import annotations
import hashlib, hmac, ipaddress, json, logging, math, re, socket, sys, time
from collections.abc import Callable, Mapping
from contextlib import ExitStack, suppress
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, NamedTuple
import urllib.parse
from .github_client import _control, _unsafe
from .models import WebhookAction
from .queue_store import QueueStore, ReviewJob, ReplyConcurrencyLimitError, REPLY_FINDING_REASON, _positive
from .repo_index import RepoIndex

_LOGGER=logging.getLogger(__name__)
_READ_CHUNK_BYTES = 64 * 1024
_MAX_CHUNK_LINE_BYTES = 8192
_MAX_TRAILER_LINES = 64
_REQUEST_TIMEOUT_S = 30.
_LINGER_MAX_BYTES = 16 << 20
_LINGER_MAX_SECONDS = 2.
DEFAULT_MAX_WEBHOOK_BODY_BYTES=1048576
TRIGGER_PR_ACTIONS = frozenset(('opened', 'synchronize', 'reopened', 'ready_for_review'))
_thread='pull_request_review_comment'
_number='pull_request/issue number'

def validate_bind_host(bind_host: str, *, allow_non_loopback: bool=False) -> str:
    if not isinstance(bind_host,str) or not bind_host.strip():
        raise ValueError('bind_host must be a non-empty IP address string')
    address=bind_host.strip()
    if _unsafe(address):
        raise ValueError('bind_host must not contain whitespace or control characters')
    if not allow_non_loopback:
        try:
            local=ipaddress.ip_address(address).is_loopback
        except ValueError as exc:
            raise ValueError(f'bind_host {address!r} must be a loopback IP address (127.0.0.1 or ::1) unless allow_non_loopback=True') from exc
        if not local:
            raise ValueError(f'bind_host {address!r} is non-loopback; use 127.0.0.1/::1 or set allow_non_loopback=True')
    return address

def _port(value,name='bind_port'):
    if isinstance(value,bool) or not isinstance(value,int):
        raise ValueError(f'{name} must be an integer, not {type(value).__name__}')
    if not 0<=value<=65535:
        raise ValueError(f'{name} must be between 0 and 65535, got {value}')
    return value

def _validate_public_base_url(public_base_url: str | None) -> str | None:
    if public_base_url is None:
        return None
    if not isinstance(public_base_url,str):
        raise ValueError('public_base_url must be a string or None')
    url=public_base_url.strip()
    if not url:
        return None
    if _unsafe(url):
        raise ValueError('public_base_url must not contain whitespace or control characters')
    parts=urllib.parse.urlsplit(url)
    if not parts.hostname or parts.scheme not in ('https','http'):
        raise ValueError('public_base_url must be a valid http:// or https:// URL')
    if '@' in parts.netloc:
        raise ValueError('public_base_url must not contain userinfo credentials')
    if parts.fragment or parts.query:
        raise ValueError('public_base_url must not contain query or fragment components')
    return url.rstrip('/')

@dataclass(slots=True)
class GitHubAppConfig:
    app_id: str
    webhook_secret: str
    bot_mention: str='@anvil-review'
    opt_out_tag: str='#anvil-review:ignore'
    bind_host: str='127.0.0.1'
    bind_port: int=8787
    cases_bind_port: int | None=None
    public_base_url: str | None=None
    cases_dir: Path | None=None
    debounce_seconds: float=15.0
    max_webhook_body_bytes: int=DEFAULT_MAX_WEBHOOK_BODY_BYTES
    private_key_pem: str | None=None
    harness: str='claude'
    allow_non_loopback: bool=False

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        self.bind_host=validate_bind_host(self.bind_host,allow_non_loopback=self.allow_non_loopback)
        _port(self.bind_port)
        if self.cases_bind_port is not None and _port(self.cases_bind_port,'cases_bind_port') and self.bind_port==self.cases_bind_port:
            raise ValueError('cases_bind_port must differ from bind_port')
        if self.cases_dir is not None and not isinstance(self.cases_dir,Path):
            path=str(self.cases_dir).strip()
            if not path:
                raise ValueError('cases_dir must not be empty when provided')
            self.cases_dir=Path(path)
        self.public_base_url=_validate_public_base_url(self.public_base_url)
        delay=self.debounce_seconds
        if isinstance(delay,bool) or not isinstance(delay,(float,int)):
            raise ValueError('debounce_seconds must be a finite non-negative number')
        if delay<0 or not math.isfinite(delay):
            raise ValueError('debounce_seconds must be finite and >= 0')
        self.debounce_seconds=float(delay)
        _positive('max_webhook_body_bytes',self.max_webhook_body_bytes)

@dataclass(slots=True)
class WebhookPRMetadata:
    installation_id: int | None
    repo: str
    pr_number: int
    base_ref: str
    base_sha: str | None
    head_ref: str | None
    head_sha: str
    title: str
    action: str
    is_fork: bool
    requester: str | None=None

@dataclass(slots=True)
class WebhookReviewCommentMetadata:
    installation_id: int | None
    repo: str
    pr_number: int
    comment_id: int
    body: str
    in_reply_to_id: int | None=None
    finding_fingerprint: str | None=None
    head_sha: str | None=None
    base_ref: str | None=None
    is_fork: bool=False
    requester: str | None=None
    is_bot: bool=False

def _obj(value):
    return value if isinstance(value,Mapping) else {}

def _string(value):
    return value if isinstance(value,str) else None

def _trim(value):
    return (_string(value) or '').strip() or None

def _check(payload):
    if not isinstance(payload,Mapping):
        raise ValueError('Webhook payload must be a JSON object')

def _required(container,key,prefix='',suffix=''):
    value=container.get(key)
    if not isinstance(value,Mapping):
        raise ValueError(f"Missing required '{prefix}{key}' object{suffix}")
    return value

def _name(repo):
    if not isinstance(repo,str) or not repo:
        raise ValueError("repository.full_name must be a non-empty 'owner/repo' string")
    if _unsafe(repo):
        raise ValueError(f'Invalid repository.full_name: {repo!r}')
    if repo.count('/')!=1:
        raise ValueError(f"Expected 'owner/repo' repository name, got {repo!r}")
    if any(part in ('.','..') or not re.fullmatch('[a-zA-Z0-9_.-]+',part) for part in repo.split('/')):
        raise ValueError(f'Invalid repository segment in {repo!r}')
    return repo

def _integer(value):
    return isinstance(value,int) and not isinstance(value,bool)

def _field(name,value):
    if not _integer(value) or value<1:
        raise ValueError(f'{name} must be a positive integer, got {value!r}')
    return value

def _installation(payload):
    value=_obj(payload.get('installation')).get('id')
    return None if value is None else _field('installation.id',value)

def _identity(payload):
    _check(payload)
    repo=_name(_required(payload,'repository').get('full_name'))
    pr=_required(payload,'pull_request')
    return repo,pr,_field(_number,pr.get('number'))

def _fork(pr,repo):
    head=_obj(pr.get('head'))
    if 'repo' in head and head['repo'] is None:
        return True
    source=_obj(head.get('repo'))
    target=_obj(_obj(pr.get('base')).get('repo'))
    names=source.get('full_name'),target.get('full_name') or repo
    def comparable(pair):
        return all(_string(name) for name in pair)
    def owner(info,name):
        if isinstance(info.get('owner'),Mapping):
            return info['owner'].get('login')
        if _string(name) and '/' in name:
            return name.partition('/')[0]
    if comparable(names):
        return names[0].casefold()!=names[1].casefold()
    authors=owner(source,names[0]),owner(target,names[1])
    return bool(comparable(authors) and authors[0].casefold()!=authors[1].casefold() or source.get('fork') and not target.get('fork'))

def extract_pr_metadata(payload: Mapping[str, Any]) -> WebhookPRMetadata:
    repo,pr,number=_identity(payload)
    def read(side,key):
        branch=_required(pr,side,'pull_request.')
        value=_trim(branch.get(key))
        if not value:
            raise ValueError(f"Missing required 'pull_request.{side}.{key}'")
        return branch,value
    head,sha=read('head','sha')
    base,ref=read('base','ref')
    login=_string(_obj(pr.get('user')).get('login')) or _string(_obj(payload.get('sender')).get('login'))
    return WebhookPRMetadata(_installation(payload),repo,number,ref,_string(base.get('sha')) or None,_string(head.get('ref')) or None,
                             sha,str(pr.get('title') or ''),str(payload.get('action') or ''),_fork(pr,repo),login or None)

def extract_finding_fingerprint(text: Any) -> str | None:
    matches=re.findall(r'<!--\s*anvil-review:finding=([^<>\s]+?)\s*-->',_string(text) or '')
    return next((token for token in matches if '--' not in token),None)

def is_trusted_bot_comment_author(comment_obj: Any, *, bot_mention: str='@anvil-review') -> bool:
    user=_obj(_obj(comment_obj).get('user'))
    name=(bot_mention or '').lstrip('@').strip().lower() or 'anvil-review'
    return str(user.get('type')).strip().lower()=='bot' and str(user.get('login') or '').strip().lower() in (name,name+'[bot]')

def _actors(payload):
    sender=_obj(payload.get('sender'))
    user=_obj(_obj(payload.get('comment')).get('user'))
    return sender,user,_string(sender.get('login') or user.get('login')) or None

def extract_review_comment_metadata(payload: Mapping[str, Any], *, bot_mention: str='@anvil-review') -> WebhookReviewCommentMetadata:
    repo,pr,number=_identity(payload)
    comment=_required(payload,'comment',suffix=' for '+_thread)
    cid=_field('comment.id',comment.get('id'))
    parent_id=comment.get('in_reply_to_id')
    fingerprint=None
    if parent_id is not None:
        _field('comment.in_reply_to_id',parent_id)
        parent=payload.get('parent_comment')
        if is_trusted_bot_comment_author(parent,bot_mention=bot_mention):
            fingerprint=extract_finding_fingerprint(parent.get('body'))
    sender,user,login=_actors(payload)
    bot=any(str(actor.get('type')).strip().lower()=='bot' or (_trim(actor.get('login')) or '').lower().endswith('[bot]') for actor in (sender,user))
    sha=_trim(_obj(pr.get('head')).get('sha')) or _trim(comment.get('commit_id'))
    ref=_trim(_obj(pr.get('base')).get('ref'))
    return WebhookReviewCommentMetadata(_installation(payload),repo,number,cid,str(comment.get('body') or ''),parent_id,
                                        fingerprint,sha,ref,_fork(pr,repo),login,bot)

def verify_webhook_signature(secret: str, payload_bytes: bytes, signature_header: str | None) -> bool:
    if not (secret and isinstance(signature_header,str) and signature_header.isascii() and signature_header.startswith('sha256=')):
        return False
    signature = signature_header.removeprefix('sha256=').encode('ascii')
    digest = hmac.new(secret.encode(), payload_bytes, hashlib.sha256)
    return hmac.compare_digest(signature, digest.hexdigest().encode('ascii'))

def route_github_event(event_name: str, payload: dict[str, Any], *, bot_mention: str='@anvil-review', opt_out_tag: str='#anvil-review:ignore') -> WebhookAction:
    _check(payload)
    repo=_string(_obj(payload.get('repository')).get('full_name'))
    if event_name not in ('pull_request','issue_comment',_thread):
        return WebhookAction('ignore',f'unsupported event {event_name!r}',repo)
    action=str((payload.get('action') or '') if event_name==_thread else payload.get('action',''))
    skip=f'{event_name} action {action!r} is non-trigger'
    opted=f'opt-out marker {opt_out_tag} present'
    pr=_obj(payload.get('pull_request'))
    sender,user,login=_actors(payload)
    if event_name=='issue_comment':
        issue=_required(payload,'issue',suffix=' for issue_comment')
        number=issue.get('number')
        def issue_result(reason,kind='ignore'):
            return WebhookAction(kind,reason,repo,number if _integer(number) else None,requester=login)
        if action!='created':
            return issue_result(skip)
        if not isinstance(issue.get('pull_request'),Mapping):
            return issue_result('comment is on an issue, not a pull request')
        _name(repo)
        _field(_number,number)
        if str(sender.get('type') or user.get('type')).lower()=='bot' or login and login.endswith('[bot]'):
            return issue_result('ignoring bot-authored comment')
        body=str(_obj(payload.get('comment')).get('body') or '')
        if opt_out_tag in body:
            return issue_result(opted)
        if bot_mention.lower() not in body.lower():
            return issue_result(f'comment does not mention {bot_mention}')
        test=re.search(r'(?<!\S)'+re.escape(bot_mention)+r'\s+test-plan(?=$|[\s.,:;!?])',body,re.I)
        return issue_result('issue_comment.test_plan' if test else 'issue_comment.mention','trigger_review')
    review=event_name=='pull_request'
    if action not in (TRIGGER_PR_ACTIONS if review else ('created',)):
        n=pr.get('number')
        return WebhookAction('ignore',skip,repo,n if _integer(n) and (review or n>0) else None,
                             _string(_obj(pr.get('head')).get('sha')),_string(_obj(pr.get('base')).get('ref')),
                             (_string(_obj(pr.get('user')).get('login')) or None) if review else login)
    info=extract_pr_metadata(payload) if review else extract_review_comment_metadata(payload,bot_mention=bot_mention)
    def result(reason,kind='ignore'):
        return WebhookAction(kind,reason,info.repo,info.pr_number,info.head_sha,info.base_ref,info.requester)
    if review:
        if pr.get('draft'):
            return result('pull request is marked draft')
        if opt_out_tag in str(pr.get('body') or ''):
            return result(opted)
        return result('pull_request.'+action,'trigger_review')
    if info.is_bot:
        return result('ignoring bot-authored review comment')
    if opt_out_tag and opt_out_tag in info.body:
        return result(opted)
    if info.in_reply_to_id is None:
        return result('review comment is not a reply inside an anvil-review thread')
    if not (info.finding_fingerprint or bot_mention and bot_mention.lower() in info.body.lower()):
        return result('review comment does not reference an anvil-review finding')
    return result(REPLY_FINDING_REASON,'reply_finding')

def _schedule(config,store,event,action,payload):
    pull_request = event == 'pull_request'
    reply = not pull_request and (event == _thread or action.action == 'reply_finding')
    if pull_request or reply:
        source = (extract_pr_metadata(payload) if pull_request else
                  extract_review_comment_metadata(payload, bot_mention=config.bot_mention))
        repo, fork = source.repo, source.is_fork
    else:
        source = action
        repo, fork = action.repo_full_name, False
    sha, base = source.head_sha, source.base_ref
    if not pull_request and (not sha or reply and not base):
        history=store.list_jobs(repo_full_name=repo,pr_number=source.pr_number)
        if history:
            previous=history[-1]
            sha, fork = sha or previous.head_sha, fork or previous.is_fork
            if not reply or not base:
                base = previous.base_ref
    options=dict(base_ref=base or 'main',action_reason=action.reason,requester=source.requester,is_fork=fork,
                 payload=payload,allow_rerun=not pull_request,debounce_seconds=0. if reply else config.debounce_seconds)
    if reply:
        options['allow_concurrent']=True
    return store.enqueue_job(repo,source.pr_number,sha or 'HEAD',**options)

def _index(store,payload,decision):
    transition=str(payload.get('action') or '').lower().strip()
    if transition not in ('closed','reopened'):
        return
    pr=_obj(payload.get('pull_request'))
    state='open' if transition=='reopened' else ('merged' if pr.get('merged') is True else 'closed')
    try:
        RepoIndex(store).update_pr_state(decision.repo_full_name,decision.pr_number,state=state,title=_trim(pr.get('title')),
                                         head_sha=_trim(_obj(pr.get('head')).get('sha')))
    except Exception as exc:
        _LOGGER.warning('Failed to update %s PR state in repo index: %s',transition,type(exc).__name__)

def _error(code,message):
    return code,dict(ok=False,error=message)

def handle_webhook_request(config: GitHubAppConfig, headers: Mapping[str, str], body_bytes: bytes, *, queue_store: QueueStore | None=None,
                           on_action: Callable[[WebhookAction, dict[str, Any]], None] | None=None,
                           on_job_enqueued: Callable[[ReviewJob], None] | None=None) -> tuple[int, dict[str, Any]]:
    if len(body_bytes)>config.max_webhook_body_bytes:
        return _error(413,'Payload exceeds maximum webhook body size')
    def header(name):
        if headers.get(name) is not None:
            return headers[name]
        return next((v for k,v in headers.items() if k.lower()==name.lower()),None)
    if not verify_webhook_signature(config.webhook_secret,body_bytes,header('X-Hub-Signature-256')):
        return _error(401,'Invalid signature')
    event=_trim(header('X-GitHub-Event'))
    if not event:
        return _error(400,'Missing X-GitHub-Event header')
    try:
        payload=json.loads(body_bytes.decode())
    except (UnicodeDecodeError,json.JSONDecodeError):
        return _error(400,'Malformed JSON payload')
    if not isinstance(payload,dict):
        return _error(400,'Webhook JSON payload must be an object')
    try:
        decision=route_github_event(event,payload,bot_mention=config.bot_mention,opt_out_tag=config.opt_out_tag)
    except ValueError as exc:
        return _error(400,str(exc))
    delivery=_trim(header('X-GitHub-Delivery'))
    try:
        if delivery and queue_store is not None and not queue_store.record_delivery_if_new(delivery,event):
            return 200,dict(ok=True,duplicate=True,delivery_id=delivery,action='ignore',reason='duplicate delivery')
        answer=dict(ok=True,duplicate=False,**decision.to_dict())
        if delivery:
            answer['delivery_id']=delivery
        if queue_store is not None and event=='pull_request' and decision.pr_number is not None:
            _index(queue_store,payload,decision)
        if decision.action not in ('reply_finding','trigger_review'):
            return 200,answer
        if queue_store is not None:
            try:
                job,stale=_schedule(config,queue_store,event,decision,payload)
            except ReplyConcurrencyLimitError as exc:
                if delivery:
                    queue_store.release_delivery(delivery)
                answer.update(action='ignore',reason=str(exc),superseded_job_ids=[])
                return 200,answer
            answer.update(job_id=job.job_id,job_status=job.status,is_fork=job.is_fork,superseded_job_ids=stale)
            if decision.action=='trigger_review' and on_job_enqueued is not None:
                try:
                    on_job_enqueued(job)
                except Exception:
                    _LOGGER.warning('on_job_enqueued callback failed for job %s',job.job_id)
        if on_action is not None:
            on_action(decision,payload)
        return 202,answer
    except Exception as exc:
        _LOGGER.warning('Unhandled webhook processing error: %s',type(exc).__name__)
        return _error(500,'Internal server error')

class _BadBody(ValueError): pass
class _Oversize(_BadBody): pass

def _read_body(headers,stream,version,limit):
    sizes=headers.get_all('Content-Length',[])
    transfers=headers.get_all('Transfer-Encoding',[])
    if len(sizes)>1:
        raise _BadBody('Multiple Content-Length headers are not allowed')
    if sizes and transfers:
        raise _BadBody('Conflicting Content-Length and Transfer-Encoding headers')
    data=bytearray()
    def take(count):
        while count:
            part=stream.read(min(count,_READ_CHUNK_BYTES))
            if not part:
                raise _BadBody('Incomplete request body')
            data.extend(part)
            count-=len(part)
    if transfers:
        if [part.strip().lower() for part in ','.join(transfers).split(',') if part.strip()]!=['chunked']:
            raise _BadBody('Unsupported Transfer-Encoding')
        while True:
            line=stream.readline(1+_MAX_CHUNK_LINE_BYTES)
            if len(line)>_MAX_CHUNK_LINE_BYTES or not line.endswith(b'\n'):
                raise _BadBody('Malformed chunked encoding size line')
            raw=line.rstrip(b'\r\n').partition(b';')[0].strip(b' \t')
            if not re.fullmatch(b'[a-fA-F0-9]+',raw):
                raise _BadBody('Invalid chunk size')
            count=int(raw,16)
            if count==0:
                break
            if count>limit-len(data):
                raise _Oversize('Chunked webhook body exceeds maximum size')
            take(count)
            if stream.read(2)!=b'\r\n':
                raise _BadBody('Missing CRLF after chunk payload')
        for _ in range(_MAX_TRAILER_LINES):
            line=stream.readline(1+_MAX_CHUNK_LINE_BYTES)
            if not line:
                raise _BadBody('Unterminated chunked trailers')
            if len(line)>_MAX_CHUNK_LINE_BYTES or not line.endswith(b'\n'):
                raise _BadBody('Oversized or unterminated chunked trailer line')
            if line in (b'\n',b'\r\n'):
                return bytes(data)
        raise _BadBody('Too many chunked trailer lines')
    if sizes:
        raw=sizes[0].strip()
        if not re.fullmatch('[0-9]+',raw):
            raise _BadBody('Invalid Content-Length header')
        if int(raw)>limit:
            raise _Oversize('Content-Length exceeds maximum webhook body size')
        take(int(raw))
    elif version=='HTTP/1.0' or headers.get('Connection','').lower()=='close':
        while part:=stream.read(min(_READ_CHUNK_BYTES,1+limit-len(data))):
            data.extend(part)
            if len(data)>limit:
                raise _Oversize('Streamed webhook body exceeds maximum size')
    return bytes(data)

def _case(root,target,path):
    if _control(target) or '\\' in target or re.search('%(00|5c|2f)',path,re.I):
        return 403,None
    if path in ('/cases','/cases/'):
        return 404,None
    parts=path[7:].split('/')
    if len(parts)==2 and not parts[1]:
        parts[1]='case.html'
    for index,segment in enumerate(parts):
        decoded=parts[index]=urllib.parse.unquote(segment)
        if any(s.startswith('.') or _control(s) or '/' in s or '\\' in s for s in (decoded,urllib.parse.unquote(decoded))):
            return 403,None
        if not decoded:
            return 404,None
    root=root.resolve()
    if not root.is_dir():
        return 404,None
    case=(root/parts[0]).resolve()
    if root not in case.parents:
        return 403,None
    if not case.is_dir():
        return 404,None
    if len(parts)==1:
        page=case/'case.html'
        if page.is_symlink() and (not page.resolve().is_relative_to(case) or page.resolve().name.startswith('.')):
            return 403,None
        return (302,'/cases/'+urllib.parse.quote(parts[0],safe='')+'/case.html') if page.is_file() else (404,None)
    candidate=case
    for name in parts[1:]:
        candidate=candidate/name
        if candidate.is_symlink() and not candidate.resolve().is_relative_to(case):
            return 403,None
    file=candidate.resolve()
    if case not in file.parents or any(p.startswith('.') for p in file.relative_to(case).parts):
        return 403,None
    return (200,file) if file.is_file() else (404,None)

class _Server(ThreadingHTTPServer):
    allow_reuse_address=True
    daemon_threads=True

    def handle_error(self,request,client_address):
        exc=sys.exc_info()[1]
        if not isinstance(exc,OSError):
            peer=client_address[0] if isinstance(client_address,tuple) and client_address else 'unknown'
            _LOGGER.warning('Unhandled HTTP server error for client %s: %s',peer,type(exc).__name__ if exc else 'unknown')

class _IPv6(_Server):
    address_family=socket.AF_INET6

_types={'.html':'text/html','.htm':'text/html','.css':'text/css','.md':'text/plain','.txt':'text/plain','.json':'application/json'}
_csp="default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'"

class _Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def setup(self):
        self.timeout = _REQUEST_TIMEOUT_S
        super().setup()

    def log_message(self,*args):
        pass

    def respond(self,status,data,*,mime='application/json; charset=utf-8',close=False,extra=None):
        static=isinstance(data,bytes)
        body=data if static else json.dumps(data).encode()
        self.send_response(status)
        if mime:
            self.send_header('Content-Type',mime)
        self.send_header('Content-Length',str(len(body)))
        if static:
            self.send_header('Content-Security-Policy',_csp)
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Cache-Control','private, no-store')
        self.send_header('X-Frame-Options','DENY')
        if extra:
            self.send_header(*extra)
        if close:
            self.close_connection=True
            self.send_header('Connection','close')
        self.end_headers()
        if getattr(self,'command',None)!='HEAD':
            self.wfile.write(body)

    def send_error(self,code,message=None,explain=None):
        if not message:
            message=HTTPStatus(code).phrase if code in HTTPStatus._value2member_map_ else 'Error'
        with suppress(OSError):
            self.respond(*_error(code,message),close=True)

    def reject(self,status,message):
        self.send_error(status,message)
        if self.command=='POST':
            with suppress(OSError):
                self.wfile.flush()
                self.request.shutdown(socket.SHUT_WR)
                until=time.monotonic()+_LINGER_MAX_SECONDS
                left=_LINGER_MAX_BYTES
                while left>0:
                    remaining=until-time.monotonic()
                    if remaining<=0:
                        return
                    self.request.settimeout(remaining)
                    chunk=self.request.recv(_READ_CHUNK_BYTES)
                    if not chunk:
                        return
                    left-=len(chunk)

    def serve_file(self,path):
        status,file=_case(self.server.root,self.path,path)
        if status==302:
            return self.respond(302,b'',mime=None,extra=('Location',file))
        if status!=200:
            return self.respond(*_error(status,'Forbidden' if status==403 else 'Not found'))
        try:
            body=file.read_bytes()
        except OSError:
            return self.respond(*_error(404,'Case file not found'))
        mime=_types.get(file.suffix.lower())
        self.respond(200,body,mime=mime+'; charset=utf-8' if mime else 'application/octet-stream')

    def dispatch(self):
        server=self.server
        post=self.command=='POST'
        try:
            try:
                path=urllib.parse.urlsplit(self.path).path
            except ValueError:
                return self.reject(400,'Malformed request URI')
            if post:
                if server.mode=='cases' or path!='/webhook':
                    return self.reject(404,'Not found')
                try:
                    body=_read_body(self.headers,self.rfile,self.request_version,server.config.max_webhook_body_bytes)
                except _BadBody as exc:
                    return self.reject(413 if isinstance(exc,_Oversize) else 400,str(exc))
                return self.respond(*handle_webhook_request(server.config,self.headers,body,**server.options))
            if path=='/healthz':
                return self.respond(200,dict(ok=True,mode=server.mode))
            if server.root is not None and (path=='/cases' or path.startswith('/cases/')):
                return self.serve_file(path)
            self.respond(*_error(404,'Not found'))
        except Exception as exc:
            _LOGGER.warning('Unhandled %s error: %s','POST' if post else 'GET/HEAD',type(exc).__name__)
            self.send_error(500,'Internal server error')

    def unsupported(self):
        allowed='GET, HEAD'
        with suppress(ValueError):
            path=urllib.parse.urlsplit(self.path).path
            if self.server.mode!='cases':
                if path=='/webhook':
                    allowed='POST'
                elif path!='/healthz' and not (self.server.root is not None and (path=='/cases' or path.startswith('/cases/'))):
                    allowed+=', POST'
        self.respond(*_error(405,'Method not allowed'),close=True,extra=('Allow',allowed))

    do_GET=do_HEAD=do_POST=dispatch
    do_PATCH=do_PUT=do_DELETE=unsupported

class AppServers(NamedTuple):
    webhook_server: ThreadingHTTPServer
    cases_server: ThreadingHTTPServer | None=None

    def shutdown_all(self) -> None:
        with ExitStack() as cleanup:
            for server in reversed(self):
                if server is not None:
                    cleanup.callback(server.server_close)
                    cleanup.callback(server.shutdown)

def _server(config,port,mode,root,**options):
    cls=_IPv6 if ':' in config.bind_host else _Server
    server=cls((config.bind_host,port),_Handler)
    server.mode,server.config,server.options=mode,config,options
    server.root=None if mode=='webhook' else root
    return server

def create_webhook_server(config: GitHubAppConfig, on_action: Callable[[WebhookAction, dict[str, Any]], None] | None=None,
                          *, queue_store: QueueStore | None=None, on_job_enqueued: Callable[[ReviewJob], None] | None=None,
                          cases_dir: Path | str | None=None) -> ThreadingHTTPServer:
    config.validate()
    mode = 'combined' if config.cases_bind_port is None else 'webhook'
    directory = config.cases_dir if cases_dir is None else cases_dir
    root = None if directory is None else Path(directory)
    return _server(config, config.bind_port, mode, root, queue_store=queue_store,
                   on_action=on_action, on_job_enqueued=on_job_enqueued)

def create_cases_server(config: GitHubAppConfig, *, cases_dir: Path | str | None=None, bind_port: int | None=None) -> ThreadingHTTPServer:
    config.validate()
    root=config.cases_dir if cases_dir is None else cases_dir
    if root is None or not str(root).strip():
        raise ValueError('cases_dir must be configured to create the Case File server')
    directory = Path(root)
    return _server(config,(config.cases_bind_port or 0) if bind_port is None else _port(bind_port),'cases',directory)

def create_app_servers(config: GitHubAppConfig, on_action: Callable[[WebhookAction, dict[str, Any]], None] | None=None,
                       *, queue_store: QueueStore | None=None, on_job_enqueued: Callable[[ReviewJob], None] | None=None,
                       cases_dir: Path | str | None=None) -> AppServers:
    config.validate()
    server = create_webhook_server(config, on_action=on_action, queue_store=queue_store,
                                   on_job_enqueued=on_job_enqueued, cases_dir=cases_dir)
    cases = None
    if config.cases_bind_port is not None:
        try:
            cases = create_cases_server(config, cases_dir=cases_dir, bind_port=config.cases_bind_port)
        except BaseException:
            server.server_close()
            raise
    return AppServers(webhook_server=server, cases_server=cases)
