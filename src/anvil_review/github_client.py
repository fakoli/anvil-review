from __future__ import annotations
import base64, http.client, json, logging, re, threading, time
import urllib.request
from collections.abc import Sequence
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib import parse, error
from .queue_store import _positive

_USER_AGENT = 'anvil-review/0.2.5b1'
_control = re.compile(r'[\0-\x1f\x7f]').search
_unsafe = re.compile(r'[\s\0-\x1f\x7f]').search

def _clean(text, secrets=()):
    text=re.sub(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----','[REDACTED_PEM]',text,flags=re.S)
    text=re.sub(r"""(?i)(Bearer\s+)[^\s"']+""",r'\1[REDACTED]',text)
    text=re.sub(r'\b(gh[pousr]_|github_pat_)[a-zA-Z_0-9]+\b','[REDACTED_TOKEN]',text)
    text=re.sub(r'\beyJ[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+){2}\b','[REDACTED_JWT]',text)
    for value in secrets:
        if value:
            text=text.replace(value,'[REDACTED]')
    return text

class GitHubAPIError(RuntimeError):
    def __init__(self,status_code: int,message: str) -> None:
        self.status_code,self.message=status_code,_clean(message)
        super().__init__('GitHub API error %s: %s'%(status_code,self.message))

class GitHubAuthError(RuntimeError): pass

@dataclass(slots=True)
class HTTPResponse:
    status: int
    headers: dict[str,str]
    body: bytes

@dataclass(slots=True)
class _CachedToken:
    token: str
    expires_at: float

TransportFn=Callable[[str,str,dict[str,str],bytes | None],HTTPResponse | tuple[int,dict[str,str],bytes]]

def load_private_key_pem(path: str | Path) -> str:
    try:
        data=Path(path).read_text('utf8')
    except (UnicodeDecodeError,OSError) as exc:
        raise GitHubAuthError(f'Unable to read GitHub App private key file: {Path(path)}') from exc
    if data.strip():
        return data
    raise GitHubAuthError(f'GitHub App private key file is empty: {Path(path)}')

def _sign_rs256(signing_input: bytes, private_key_pem: str) -> bytes:
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
        from cryptography.hazmat.primitives.hashes import SHA256
    except ImportError as exc:
        raise GitHubAuthError("GitHub App RS256 JWT signing requires the optional 'cryptography' package; install optional extra: pip install 'anvil-review[github]'") from exc
    try:
        key=load_pem_private_key(private_key_pem.encode(),None)
    except Exception as exc:
        raise GitHubAuthError('Failed to parse GitHub App RSA private key PEM') from exc
    if not hasattr(key,'sign'):
        raise GitHubAuthError('Loaded GitHub App key does not support signing')
    try:
        return key.sign(signing_input,PKCS1v15(),SHA256())
    except Exception as exc:
        raise GitHubAuthError('Failed to sign GitHub App JWT with RSA private key') from exc

def _json(obj):
    return json.dumps(obj,separators=(',',':')).encode()

def _segment(data):
    return base64.urlsafe_b64encode(data).decode().rstrip('=')

def generate_app_jwt(app_id: str, private_key_pem: str, *, now: int | None=None, ttl_s: int=540) -> str:
    issuer=str(app_id).strip()
    if not issuer:
        raise GitHubAuthError('GitHub App app_id must not be empty')
    if not (private_key_pem and private_key_pem.strip()):
        raise GitHubAuthError('GitHub App private_key_pem must not be empty')
    if isinstance(ttl_s,bool) or ttl_s<=0:
        raise GitHubAuthError('GitHub App JWT ttl_s must be positive')
    clock=int(time.time() if now is None else now)
    parts=[dict(alg='RS256',typ='JWT'),dict(iat=clock-60,exp=clock+min(540,int(ttl_s)),iss=issuer)]
    message='.'.join(_segment(_json(part)) for part in parts)
    return message+'.'+_segment(_sign_rs256(message.encode(),private_key_pem))

def _endpoint(url):
    if not (isinstance(url,str) and url):
        raise ValueError('api_base_url must be a non-empty URL')
    if _unsafe(url):
        raise ValueError('api_base_url must not contain whitespace or control characters')
    if re.search('[?#]',url):
        raise ValueError('api_base_url must not contain query or fragment components')
    parsed=parse.urlsplit(url)
    if parsed.scheme not in ('http','https'):
        raise ValueError(f'Unsupported api_base_url scheme {parsed.scheme!r}; expected https')
    if '@' in parsed.netloc:
        raise ValueError('api_base_url must not contain userinfo credentials')
    if not parsed.hostname:
        raise ValueError('api_base_url must include a valid hostname')
    if parsed.scheme=='http' and parsed.hostname not in ('::1','127.0.0.1'):
        raise ValueError('api_base_url with http scheme is permitted only for loopback 127.0.0.1 or ::1')
    return url.rstrip('/')

def _relative(path):
    if not (isinstance(path,str) and path):
        raise ValueError('Request path must be a non-empty string')
    if '#' in path or _unsafe(path):
        raise ValueError('Request path must not contain control chars, whitespace, or fragments')
    if path.startswith('//'):
        raise ValueError("Request path must not start with '//'")
    if '..' in map(parse.unquote,path.partition('?')[0].split('/')):
        raise ValueError("Request path must not contain '..' traversal segments")
    return '/'+path.lstrip('/')

def _repo(name):
    if not (isinstance(name,str) and name):
        raise ValueError("repo_full_name must be a non-empty 'owner/repo' string")
    if _unsafe(name) or re.search('[?#%]',name):
        raise ValueError(f'Invalid characters in repo_full_name: {name!r}')
    if name.count('/')!=1:
        raise ValueError(f"Expected 'owner/repo' repository name, got {name!r}")
    if any(part in ('.','..') or not re.fullmatch('[a-zA-Z0-9_.-]+',part) for part in name.split('/')):
        raise ValueError(f'Invalid repository path segment in {name!r}')
    return '/repos/'+name

def _ticket(repo,number,pull=False):
    path=_repo(repo)
    if pull:
        return path+'/pulls/'+str(_positive('pull_number',number))
    return path+'/issues/'+str(_positive('issue_number',number))

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        raise error.HTTPError(req.full_url,code,f'HTTP {code} redirect rejected by GitHubAppClient',headers,fp)

def _parse_expires_at(value: Any, *, fallback_now: float) -> float:
    if isinstance(value,str) and value.strip():
        iso = value.strip()
        stamp = datetime.fromisoformat(iso.removesuffix('Z') + '+00:00' if iso.endswith('Z') else iso)
        return (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).timestamp()
    return float(value) if isinstance(value, (int,float)) and not isinstance(value,bool) else fallback_now+3600

def _failure(response,secrets):
    message=f'HTTP {response.status}'
    try:
        parsed=json.loads(response.body.decode())
    except Exception:
        message=response.body.decode(errors='replace').strip() or message
    else:
        if isinstance(parsed,dict) and parsed.get('message'):
            message=str(parsed['message'])
    return GitHubAPIError(response.status,_clean(message,secrets))

class GitHubAppClient:
    def __init__(self, app_id: str, private_key_pem: str, *, api_base_url: str='https://api.github.com',
                 transport: TransportFn | None=None, time_fn: Callable[[], float] | None=None,
                 sleep_fn: Callable[[float], None] | None=None, max_retries: int=3,
                 backoff_base_s: float=0.5, max_retry_after_s: float=5.0, timeout_s: float=30.0) -> None:
        self.app_id,self._pem=str(app_id).strip(),private_key_pem
        self.api_base_url=_endpoint(api_base_url)
        self._transport = self._default_transport if transport is None else transport
        self._opener = urllib.request.build_opener(_NoRedirect())
        self._clock=time.time if time_fn is None else time_fn
        self._sleep=time.sleep if sleep_fn is None else sleep_fn
        self._max_retries=max(0,int(max_retries))
        self._base,self._cap,self._timeout=max(0.,float(backoff_base_s)),max(0.,float(max_retry_after_s)),max(1.,float(timeout_s))
        self._mutex,self._locks=threading.Lock(),{}
        self._tokens: dict[int, _CachedToken] = {}

    @property
    def numeric_app_id(self) -> int | None:
        if re.fullmatch('[0-9]+',self.app_id):
            return int(self.app_id) or None

    def __repr__(self) -> str:
        with self._mutex:
            return f'GitHubAppClient(app_id={self.app_id!r}, api_base_url={self.api_base_url!r}, cached_installations={len(self._tokens)})'

    def _default_transport(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> HTTPResponse:
        outgoing = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with self._opener.open(outgoing,timeout=self._timeout) as response:
                return HTTPResponse(int(response.status),dict(response.headers.items()),response.read())
        except error.HTTPError as exc:
            with closing(exc):
                data=exc.read()
            if not data and exc.reason:
                data = json.dumps(dict(message=str(exc.reason))).encode()
            return HTTPResponse(int(exc.code),dict(exc.headers.items()) if exc.headers else {},data)
        except (OSError,http.client.HTTPException) as exc:
            raise GitHubAPIError(0,f"Network error contacting GitHub API: {getattr(exc,'reason',exc)}") from None

    def get_installation_token(self, installation_id: int, *, force_refresh: bool=False) -> str:
        key=_positive('installation_id',installation_id)
        def cached(now):
            with self._mutex:
                grant=self._tokens.get(key)
                if not force_refresh and grant is not None and now < grant.expires_at - 60:
                    return grant.token
        token=cached(float(self._clock()))
        if token is not None:
            return token
        with self._mutex:
            lock=self._locks.setdefault(key,threading.Lock())
        with lock:
            now=float(self._clock())
            token=cached(now)
            if token is not None:
                return token
            result=self.request('POST',f'/app/installations/{key}/access_tokens',idempotent=True,use_jwt=True)
            if not (isinstance(result,dict) and result.get('token')):
                raise GitHubAuthError(f"GitHub installation token response missing 'token' for installation {key}")
            token=str(result['token'])
            if _unsafe(token) or not token:
                raise GitHubAuthError('GitHub installation token is empty or contains invalid characters')
            grant = _CachedToken(token, _parse_expires_at(result.get('expires_at'), fallback_now=now))
            with self._mutex:
                self._tokens[key] = grant
            return token

    def request(self, method: str, path: str, *, installation_id: int | None=None, json_body: dict[str, Any] | None=None,
                use_jwt: bool=False, idempotent: bool | None=None) -> Any:
        if installation_id is not None:
            _positive('installation_id',installation_id)
        elif not use_jwt:
            raise GitHubAuthError('Either installation_id or use_jwt=True must be provided')
        if not isinstance(method,str) or _unsafe(method):
            raise ValueError('HTTP method must not contain whitespace or control characters')
        verb=method.upper()
        if not re.fullmatch('[A-Z]+',verb):
            raise ValueError(f'Invalid HTTP method: {method!r}')
        path=_relative(path)
        if idempotent is None:
            idempotent=verb in ('GET','PUT','PATCH','DELETE','HEAD','OPTIONS')
        default={'Accept':'application/vnd.github+json','User-Agent':_USER_AGENT,'X-GitHub-Api-Version':'2022-11-28'}
        body=None
        if json_body is not None:
            body=_json(json_body)
            default['Content-Type']='application/json'
        refreshed=False
        retries=0
        hidden={self._pem}
        while True:
            with self._mutex:
                hidden.update(item.token for item in self._tokens.values())
            token=generate_app_jwt(self.app_id,self._pem,now=int(self._clock())) if use_jwt else self.get_installation_token(installation_id)
            hidden.add(token)
            reply=self._transport(verb,self.api_base_url+path,dict(default,Authorization='Bearer '+token),body)
            if isinstance(reply,tuple) and len(reply)==3:
                reply=HTTPResponse(int(reply[0]),dict(reply[1]),bytes(reply[2]))
            if not isinstance(reply,HTTPResponse):
                raise TypeError('transport must return HTTPResponse or (status, headers, body)')
            code=reply.status
            logging.getLogger(__name__).debug('GitHub API %s %s -> %d',verb,path,code)
            if 200<=code<300:
                if code==204 or not reply.body.strip():
                    return None
                try:
                    return json.loads(reply.body.decode())
                except Exception:
                    raise GitHubAPIError(code,'Invalid JSON response returned by GitHub API') from None
            if code==401 and not use_jwt:
                with self._mutex:
                    grant=self._tokens.get(installation_id)
                    if grant is not None and grant.token==token:
                        del self._tokens[installation_id]
                if not refreshed:
                    refreshed=True
                    continue
            if retries>=self._max_retries or not (code==429 or idempotent and code in (500,502,503,504)):
                raise _failure(reply,hidden)
            try:
                delay=float(next(v for k,v in reply.headers.items() if k.lower()=='retry-after'))
            except (StopIteration,ValueError):
                delay=self._base*2**retries
            delay=min(max(0.,delay),self._cap)
            retries+=1
            if delay:
                self._sleep(delay)

    def _write(self,installation,path,verb='POST',required=None,**values):
        payload=required or {}
        payload.update((k,v) for k,v in values.items() if v is not None)
        return self.request(verb,path,installation_id=installation,json_body=payload)

    def create_check_run(self, installation_id: int, repo_full_name: str, *, name: str, head_sha: str, status: str='in_progress',
                         conclusion: str | None=None, details_url: str | None=None, external_id: str | None=None,
                         output: dict[str, Any] | None=None, started_at: str | None=None, completed_at: str | None=None) -> dict[str, Any]:
        return self._write(installation_id,_repo(repo_full_name)+'/check-runs',required=dict(name=name,head_sha=head_sha,status=status),
                           conclusion=conclusion,details_url=details_url,external_id=external_id,output=output,started_at=started_at,completed_at=completed_at)

    def update_check_run(self, installation_id: int, repo_full_name: str, check_run_id: int, *, status: str | None=None,
                         conclusion: str | None=None, details_url: str | None=None, external_id: str | None=None,
                         output: dict[str, Any] | None=None, completed_at: str | None=None) -> dict[str, Any]:
        path=_repo(repo_full_name)+'/check-runs/'+str(_positive('check_run_id',check_run_id))
        return self._write(installation_id,path,'PATCH',status=status,conclusion=conclusion,details_url=details_url,
                           external_id=external_id,output=output,completed_at=completed_at)

    def list_check_runs(self, installation_id: int, repo_full_name: str, head_sha: str, *, check_name: str | None=None,
                        app_id: int | None=None, filter_mode: str='all', per_page: int=100, max_pages: int=10) -> list[dict[str, Any]]:
        root=_repo(repo_full_name)
        if not isinstance(head_sha,str) or not head_sha:
            raise ValueError('head_sha must be a non-empty string')
        if _unsafe(head_sha) or re.search(r'[/\\?#%]',head_sha):
            raise ValueError('Invalid characters in head_sha')
        if head_sha=='.' or '..' in head_sha:
            raise ValueError("head_sha must not contain '..' segments")
        if filter_mode not in ('all','latest'):
            raise ValueError("filter_mode must be 'all' or 'latest'")
        if _positive('per_page',per_page)>100:
            raise ValueError('per_page must be <= 100')
        _positive('max_pages',max_pages)
        if app_id is not None:
            _positive('app_id',app_id)
        if check_name is not None and (not isinstance(check_name,str) or not check_name.strip() or _control(check_name)):
            raise ValueError('check_name must be a non-empty string without control characters')
        params=dict(check_name=check_name,app_id=app_id,filter=filter_mode,per_page=per_page)
        query=parse.urlencode({k:v for k,v in params.items() if v is not None},quote_via=parse.quote)
        path=f"{root}/commits/{parse.quote(head_sha,safe='')}/check-runs?{query}"
        runs=[]
        for index in range(max_pages):
            response=self.request('GET',f'{path}&page={index+1}',installation_id=installation_id)
            if not isinstance(response,dict):
                raise GitHubAPIError(502,'GitHub check-runs response must be a JSON object')
            batch=response.get('check_runs')
            if not isinstance(batch,list):
                raise GitHubAPIError(502,"GitHub check-runs response field 'check_runs' must be a list")
            if not all(isinstance(entry,dict) for entry in batch):
                raise GitHubAPIError(502,'GitHub check-runs response entries must be JSON objects')
            runs.extend(batch)
            if len(batch)<per_page:
                break
        return runs

    def create_issue_comment(self, installation_id: int, repo_full_name: str, issue_number: int, *, body: str) -> dict[str, Any]:
        return self._write(installation_id,_ticket(repo_full_name,issue_number)+'/comments',required=dict(body=body))

    def update_issue_comment(self, installation_id: int, repo_full_name: str, comment_id: int, *, body: str) -> dict[str, Any]:
        return self._write(installation_id,_repo(repo_full_name)+'/issues/comments/'+str(_positive('comment_id',comment_id)),'PATCH',dict(body=body))

    def add_issue_labels(self, installation_id: int, repo_full_name: str, issue_number: int, *, labels: Sequence[str]) -> list[dict[str, Any]]:
        path=_ticket(repo_full_name,issue_number)+'/labels'
        if not isinstance(labels,Sequence) or isinstance(labels,(bytes,str)):
            raise ValueError('labels must be a non-empty sequence of strings')
        names={}
        for label in labels:
            if not isinstance(label,str) or _control(label):
                raise ValueError('labels entries must be strings without control characters')
            if not 1<=len(label.strip())<=50:
                raise ValueError('labels entries must be non-empty strings of length <= 50')
            names[label.strip()]=None
        if not names:
            raise ValueError('labels must be a non-empty sequence of valid label strings')
        result=self._write(installation_id,path,labels=list(names))
        return result[:] if isinstance(result,list) else []

    def list_issue_comments(self, installation_id: int, repo_full_name: str, issue_number: int, *, per_page: int=100, page: int=1) -> list[dict[str, Any]]:
        path=_ticket(repo_full_name,issue_number)+f"/comments?per_page={_positive('per_page',per_page)}&page={_positive('page',page)}"
        return self.request('GET',path,installation_id=installation_id)

    def create_pull_request_review(self, installation_id: int, repo_full_name: str, pull_number: int, *, commit_id: str | None=None,
                                   body: str | None=None, event: str='COMMENT', comments: list[dict[str, Any]] | None=None) -> dict[str, Any]:
        return self._write(installation_id,_ticket(repo_full_name,pull_number,True)+'/reviews',required=dict(event=event),commit_id=commit_id,body=body,comments=comments)

    def create_pull_request_review_comment_reply(self, installation_id: int, repo_full_name: str, pull_number: int, comment_id: int, *, body: str) -> dict[str, Any]:
        path=_ticket(repo_full_name,pull_number,True)+f"/comments/{_positive('comment_id',comment_id)}/replies"
        if not (isinstance(body,str) and body.strip()):
            raise ValueError('body must be a non-empty string')
        return self._write(installation_id,path,body=body)

    def get_pull_request_review_comment(self, installation_id: int, repo_full_name: str, comment_id: int) -> dict[str, Any]:
        path=_repo(repo_full_name)+'/pulls/comments/'+str(_positive('comment_id',comment_id))
        return self.request('GET',path,installation_id=installation_id)
