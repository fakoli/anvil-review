from collections.abc import Mapping
import re
from typing import Any

_DEFAULT_MAX_DEPTH = 64
_environment = 'aws_session_token aws_secret_access_key github_token gh_token openai_api_key anthropic_api_key'.split()
_sensitive = set(_environment + (
    'authorization proxy_authorization private_key webhook_secret client_secret access_token '
    'installation_token x_access_token api_key secret_key session_token'
).split())
_marker = re.compile(r'-----(BEGIN|END) [A-Z\d -]{0,40}PRIVATE KEY-----', re.ASCII)
_env = r'(?i)\b(' + '|'.join(_environment) + ')'
_word = r'[A-Za-z0-9_-]'
_skip = r'(?!\[REDACTED\b)'
_patterns = [
    (r"""(?i)\b((?:git|ssh|https?)://)""" + _skip + r"""[^\s/@'"<>`]+@""", r'\1[REDACTED]@'),
    (r"""(?i)((?:Proxy-)?Authorization['"]?[ \t]*[=:][ \t]*['"]?(?:Token|Bearer|Basic)[ \t]+)"""
     + _skip + r"""[^\s"',;}\]\\]+""", r'\1[REDACTED]'),
    (r'(?i)(\bBearer[ \t]+)' + _skip +
     r'(?:[a-z0-9_-]+(?:\.[a-z0-9_-]+)+|[a-z.~-]*[0-9][a-z0-9._~+/=-]*|'
     r'(?:[.~-]*[a-z][a-z.~-]*[_+/=]|[_+/=]+[a-z0-9])[a-z0-9._~+/=-]*|'
     r'[a-z0-9][a-z0-9._~+/=-]{15,})', r'\1[REDACTED]'),
    (r'\b(?:github_pat|gh[pruos])_[a-zA-Z_0-9]{6,}\b', '[REDACTED:GITHUB_TOKEN]'),
    (r'\bA(?:SIA|KIA)[A-Z0-9]{16}\b', '[REDACTED:AWS_ACCESS_KEY]'),
    (rf'\b(?:sk-(?:ant|proj)-{_word}{{8,}}|(?:sk-|AIza){_word}{{20,}})\b', '[REDACTED:API_KEY]'),
    (r'\beyJ' + r'\.'.join([_word + '{6,}'] * 3) + r'\b', '[REDACTED:JWT]'),
    (_env + r"""(["']?[ \t]*[=:](?!=)[ \t]*)(['"])(?!\$)""" + _skip +
     r"""[^'"\r\n]{3,}\3""", r'\1\2\3[REDACTED]\3'),
    (_env + r'([ \t]*[=:](?!=)[ \t]*)' + _skip +
     r"""(?!\$|\b(?:int|str|None|bool|float|Any|null|false|true)\b)[^\s"',;}\[\]\\()]{3,}(?=$|[\s,;}\]#])""",
     r'\1\2[REDACTED]')
]
_filters = [(re.compile(pattern), replacement) for pattern, replacement in _patterns]


def redact_text(text: str) -> str:
    if not isinstance(text, str):
        raise TypeError(f'redact_text expects str, got {type(text).__name__}')
    if 'PRIVATE KEY-----' in text:
        start = None
        pieces = []
        offset = 0
        for marker in _marker.finditer(text):
            if marker[1] == 'BEGIN':
                start = marker.start()
            elif start is not None:
                pieces.extend([text[offset:start], '[REDACTED:PEM_PRIVATE_KEY]'])
                offset, start = marker.end(), None
        text = ''.join([*pieces, text[offset:]])
    for pattern, replacement in _filters:
        text = pattern.sub(replacement, text)
    return text


def redact_data(obj: Any, *, max_depth: int = _DEFAULT_MAX_DEPTH) -> Any:
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth <= 0:
        raise ValueError('max_depth must be a positive integer')
    ancestors = set()

    def visit(value, key=None):
        if isinstance(value, str):
            if (isinstance(key, str) and key.strip().replace('-', '_').lower() in _sensitive
                    and value.strip() and not value.strip().startswith(('$', '[REDACTED'))):
                return '[REDACTED]'
            return redact_text(value)
        if value is None or isinstance(value, (int, float)):
            return value
        if len(ancestors) >= max_depth:
            return '[REDACTED:DEPTH_LIMIT]'
        identity = id(value)
        if identity in ancestors:
            return '[REDACTED:CIRCULAR_REF]'
        ancestors.add(identity)
        try:
            if isinstance(value, Mapping):
                return {redact_text(k) if isinstance(k, str) else k: visit(v, k) for k, v in value.items()}
            if isinstance(value, (tuple, list)):
                return (tuple if isinstance(value, tuple) else list)(map(visit, value))
            return value
        finally:
            ancestors.remove(identity)
    return visit(obj)
