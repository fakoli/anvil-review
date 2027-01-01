from __future__ import annotations

import re
from html import escape, unescape
from urllib.parse import unquote, urlsplit
from .redact import redact_text


def safe_url(value, *, public=False):
    if not isinstance(value,str):
        return
    url = value.strip()
    if not public and url.startswith('<') and url.endswith('>'):
        url = url[1:-1].strip()
        if re.search('[<>]',url):
            return
    if not url or re.search(r'[\\\s\x00-\x1f\x7f]',url):
        return
    decoded = unescape(unquote(url))
    compact = re.sub(r'[\s\x00-\x1f\x7f]','',decoded)
    if not compact:
        return
    if public or ':' in re.split(r'[/#?]',compact,maxsplit=1)[0]:
        parts = urlsplit(url)
        if parts.scheme not in ('http','https') or not parts.hostname:
            return
        if public:
            if ')' in url or parts.username is not None or parts.query or parts.fragment:
                return
            return parts.scheme+'://'+parts.netloc+parts.path.rstrip('/')
    elif not url.startswith('#'):
        path = re.split('[?#]',url,maxsplit=1)[0]
        for candidate in (path,unescape(unquote(path))):
            if re.search(r'[\\\x00-\x1f\x7f]',candidate) or {'','..'}.intersection(candidate.split('/')):
                return
    return redact_text(url)


def _pairs(text):
    ticks,brackets,parens = {},[],[]
    positions = {}
    for run in reversed(list(re.finditer(r'`+',text))):
        token = run[0]
        ticks[run.start()] = (run.end(),positions.get(token))
        positions[token] = run.start()
    pairs = {}
    if '](' in text:
        skip = 0
        for match in re.finditer(r'\\.|`+|[\n\r()\[\]]',text):
            index = match.start()
            if index < skip:
                continue
            token = match[0]
            if token.startswith('`'):
                end = ticks.get(index,(None,None))[1]
                if end is not None:
                    skip = end+len(token)
            elif token == '[':
                brackets.append(index)
            elif token == ']' and brackets:
                pairs[brackets.pop()] = index
            elif token == '(':
                parens.append(index)
            elif token == ')' and parens:
                pairs[parens.pop()] = index
            elif token in '\n\r':
                parens.clear()
    return ticks,pairs


def _anchor(url,label):
    if not url:
        return label
    rel = ' rel="noopener noreferrer"' if url.lower().startswith(('https://','http://')) else ''
    return f'<a href="{escape(url)}"{rel}>{label}</a>'


def inline(text,depth=0):
    if depth >= 8 or not re.search(r'[*_`\\<\[]',text):
        return escape(text)
    ticks,pairs = _pairs(text)
    output = []
    exhausted = set()
    offset = 0
    length = len(text)

    def word(index):
        return 0<=index<length and (text[index].isalnum() or text[index]=='_')

    def closing(start,marker):
        width = len(marker)
        pos = start
        while pos<length:
            if text[pos]=='\\':
                pos += 2
            elif pos in ticks:
                inner,end = ticks[pos]
                pos = inner if end is None else end+inner-pos
            elif text.startswith(marker,pos):
                if pos == start:
                    break
                if marker == '*' and text.startswith('**',pos):
                    pos += 2
                elif marker[0]=='_' and word(pos+width):
                    pos += width
                else:
                    return pos
            else:
                pos += 1

    while offset<length:
        char = text[offset]
        after = offset+1
        fragment = escape(char)
        if char=='\\' and text[after:after+1] and text[after] in '\\`*_{}[]()<>#+-.!|~':
            fragment = escape(text[after])
            after += 1
        elif char=='`':
            inner,end = ticks.get(offset,(after,None))
            if end is None:
                fragment,after = text[offset:inner],inner
            else:
                code = text[inner:end]
                if code.startswith(' ') and code.endswith(' ') and code.strip():
                    code = code[1:-1]
                fragment,after = '<code>'+escape(code)+'</code>',end+inner-offset
        elif char=='[' and offset in pairs and pairs[offset]+1 in pairs and text[pairs[offset]+1]=='(':
            split = pairs[offset]
            end = pairs[split+1]
            fragment = _anchor(safe_url(text[split+2:end]),inline(text[after:split],depth+1))
            after = end+1
        elif char=='<' and text[after:after+8].lower().startswith(('https://','http://')):
            end = text.find('>',after,offset+2049)
            if end>=0 and '<' not in text[after:end] and (url := safe_url(text[after:end])):
                fragment,after = _anchor(url,escape(url)),end+1
        elif char in '*_' and (char=='*' or not word(offset-1)):
            marker = char*2 if text.startswith(char,after) else char
            if marker not in exhausted:
                inner = offset+len(marker)
                end = closing(inner,marker)
                if end is None:
                    exhausted.add(marker)
                else:
                    tag = 'em' if len(marker)==1 else 'strong'
                    fragment = f'<{tag}>{inline(text[inner:end],depth+1)}</{tag}>'
                    after = end+len(marker)
        output.append(fragment)
        offset = after
    return ''.join(output)


def _cells(line):
    parts = []
    current = []
    fence = ''
    body = line.strip().removeprefix('|')
    if body.endswith('|') and (len(body)-1-len(body[:-1].rstrip('\\')))%2==0:
        body = body[:-1]
    for piece in re.findall(r'\\[\\|]|`+|[^\\`|]+|.',body):
        if piece=='|' and not fence:
            parts.append(''.join(current).strip())
            current.clear()
        else:
            if piece.startswith('`'):
                fence = '' if fence==piece else fence or piece
            current.append('|' if piece=='\\|' else piece)
    return parts+[''.join(current).strip()]


def _columns(separator):
    if '|' in separator:
        cells = _cells(separator)
        if all(re.fullmatch(':?-+:?',cell) for cell in cells):
            return ['left' if cell[-1]!=':' else 'center' if cell[0]==':' else 'right' for cell in cells]


def _row(tag,values,columns):
    cells = ''.join(f'<{tag} class="align-{alignment}">{inline(value)}</{tag}>'
                    for alignment,value in zip(columns,values+['']*len(columns)))
    return '<tr>'+cells+'</tr>'


_fence = re.compile(r' {0,3}(`{3,}|~{3,})(.*)')
_heading = re.compile(r' {0,3}(#{1,6})\s+(.*)')


def _blocks(lines,depth=0):
    if depth>=8:
        code = escape('\n'.join(lines))
        return '<pre><code>'+code+'</code></pre>' if code else ''
    output,stack,paragraph = [],[],[]

    def finish_item():
        if output[-1].startswith('<li>'):
            output[-1] += '</li>'
        else:
            output.append('</li>')

    def flush(indent=-1,tag=None):
        if paragraph:
            output.append('<p>'+inline(' '.join(paragraph))+'</p>')
            paragraph.clear()
        while stack and stack[-1][0]>=indent:
            finish_item()
            if stack[-1]==(indent,tag):
                break
            output.append('</'+stack.pop()[1]+'>')

    index = 0
    while index<len(lines):
        line = lines[index]
        stripped = line.strip()
        index += 1
        if not stripped:
            flush()
        elif opening := _fence.match(line):
            flush()
            marker = opening[1]
            language = (opening[2].split() or [''])[0]
            attr = f' class="language-{language}"' if re.fullmatch('[-+a-zA-Z0-9_]{1,32}',language) else ''
            start = index
            while index<len(lines):
                close = lines[index].strip()
                if len(close)>=len(marker) and not close.strip(marker[0]):
                    break
                index += 1
            output.append(f'<pre><code{attr}>'+escape('\n'.join(lines[start:index]))+'</code></pre>')
            index += 1
        elif stripped.startswith('>'):
            flush()
            group = []
            index -= 1
            while index<len(lines) and lines[index].lstrip().startswith('>'):
                group.append(lines[index].lstrip()[1:].removeprefix(' '))
                index += 1
            output.append('<blockquote>'+_blocks(group,depth+1)+'</blockquote>')
        elif '|' in line and index<len(lines) and (columns := _columns(lines[index])):
            flush()
            headers = _cells(line)
            columns += ['left']*(len(headers)-len(columns))
            index += 1
            rows = []
            while index<len(lines):
                row = lines[index]
                if '|' not in row or _fence.match(row) or _heading.match(row) or row.lstrip().startswith('>'):
                    break
                rows.append(_row('td',_cells(row),columns))
                index += 1
            output.append('<div class="table-scroll" tabindex="0" role="region" aria-label="Report table">'
                          '<table><thead>'+_row('th',headers,columns)+'</thead><tbody>'+''.join(rows)+'</tbody></table></div>')
        elif title := _heading.match(line):
            flush()
            level = len(title[1])
            output.append(f'<h{level}>{inline(title[2].strip())}</h{level}>')
        elif re.fullmatch(r'([*_-])\1{2,}',stripped.replace(' ','').replace('\t','')):
            flush()
            output.append('<hr>')
        elif item := re.match(r'( *)([-+*]|\d{1,9}\.)\s+(.*)',line):
            indent,tag = len(item[1]),'ol' if item[2].endswith('.') else 'ul'
            flush(indent,tag)
            if not stack or stack[-1][0]<indent:
                stack.append((indent,tag))
                output.append('<'+tag+'>')
            output.append('<li>'+inline(item[3]))
        else:
            if stack:
                flush()
            paragraph.append(stripped)
    flush()
    return '\n'.join(output)


def markdown_to_html(md_text: str) -> str:
    if isinstance(md_text,str):
        return _blocks(md_text.splitlines())
    raise TypeError('markdown_to_html expects str, got '+type(md_text).__name__)
