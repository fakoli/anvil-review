from __future__ import annotations

from collections.abc import Iterator, Mapping
from html.parser import HTMLParser
import logging
import pathlib
import re
import shutil
from urllib.parse import urlsplit, unquote

_LOG = logging.getLogger('mkdocs.hooks')
_REPO_BLOB_BASE = 'https://github.com/fakoli/anvil-review/blob/main/'
_LINK = re.compile(r'\]\(\.\./([^\s#)]+(?:#[^\s)]*)?)\)')
_ESCAPED = re.compile(r'^(\s*(?:>\s*)*)(?:\\[*+-]|\d+\\\.)(?=\s|$)')
_ESCAPED_MARKER_PLACEHOLDER = 'ANVIL_ESCAPED_LIST_MARKER'
_VOID = set('area base br col embed hr img input link meta param source track wbr'.split())


def _iter_lines_with_fence_state(text: str) -> Iterator[tuple[str, bool]]:
    lines = text.splitlines(True)
    expanded = [line.rstrip('\n\r').expandtabs(4) for line in lines]
    until = -1
    for index, line in enumerate(lines):
        if index > until and (opening := re.match(r'^( *)(`{3,}|~{3,})(.*)$', expanded[index])):
            indent, delimiter, options = opening.groups()
            plain = re.sub(r""""[^"]*"|'[^']*'""", '', options)
            if delimiter.startswith('~') or '`' not in plain:
                for end in range(index + 1, len(lines)):
                    candidate = expanded[end]
                    if candidate.strip(' ') and not candidate.startswith(indent):
                        break
                    if candidate.rstrip() == indent + delimiter:
                        until = end
                        break
        yield line, index <= until


def on_page_markdown(markdown: str, **kwargs: object) -> str:
    replacement = '](' + _REPO_BLOB_BASE + r'\1)'
    return ''.join(raw if fenced else _LINK.sub(replacement, raw)
                   for raw, fenced in _iter_lines_with_fence_state(markdown))


def _replace_escaped_list_markers(page_markdown: str) -> tuple[str, bool]:
    replacement = r'\1' + _ESCAPED_MARKER_PLACEHOLDER
    sanitized = ''.join(raw if fenced else _ESCAPED.sub(replacement, raw)
                        for raw, fenced in _iter_lines_with_fence_state(page_markdown))
    return sanitized, sanitized != page_markdown


class _RenderedHtmlAuditor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.relative_imgs, self.collapsed_lists, self.stack = [], [], []

    @classmethod
    def parse(cls, html):
        parser = cls()
        parser.feed(html)
        parser.close()
        return parser

    def close(self):
        super().close()
        while self.stack:
            self.handle_endtag('p')

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag == 'img':
            self.relative_imgs.append((dict(attrs).get('src') or '').strip())
        if tag == 'p':
            self.stack.append([[], 0])
        elif self.stack:
            if tag in _VOID:
                self.handle_entityref(tag)
            else:
                self.stack[-1][1] += 1

    def handle_endtag(self, tag):
        if not self.stack:
            return
        tag = tag.lower()
        if tag == 'p':
            paragraph = ''.join(self.stack.pop()[0])
            if any(re.match(r'\s*(?:[+*-]|\d+\.) ', line) for line in paragraph.splitlines()[1:]):
                self.collapsed_lists.append(' '.join(paragraph.split())[:120])
        elif tag not in _VOID and self.stack[-1][1]:
            self.stack[-1][1] -= 1

    def handle_entityref(self, name):
        if self.stack:
            self.stack[-1][0].append('x')

    handle_charref = handle_entityref

    def handle_data(self, data):
        if self.stack and data:
            parts, depth = self.stack[-1]
            parts.append('\n'.join(['x'] * (data.count('\n')+1)) if depth else data)


def audit_page_collapsed_lists(html: str, *, page_markdown: str | None = None, page_label: str = '<page>',
                               config: Mapping[str, object] | None = None) -> list[str]:
    issues = _RenderedHtmlAuditor.parse(html).collapsed_lists
    if issues and page_markdown is not None:
        neutral, changed = _replace_escaped_list_markers(page_markdown)
        if changed:
            try:
                import markdown
            except ImportError as error:
                raise RuntimeError("Python-Markdown ('markdown') is required to audit pages containing escaped list markers.") from error
            options = {}
            if config and config.get('markdown_extensions') is not None:
                options.update(extensions=list(config['markdown_extensions']), extension_configs=dict(config.get('mdx_configs') or {}))
            rendered = markdown.Markdown(**options).convert(neutral)
            issues = _RenderedHtmlAuditor.parse(rendered).collapsed_lists
    return [f'{page_label}: collapsed Markdown list inside <p>: {item!r}' for item in issues]


def audit_rendered_html_images(html: str, *, html_path: pathlib.Path, site_dir: pathlib.Path) -> list[str]:
    images = _RenderedHtmlAuditor.parse(html).relative_imgs
    root, page = site_dir.resolve(), html_path.resolve()
    label = page.relative_to(root)
    problems = []
    for value in images:
        url = urlsplit(value)
        if url.scheme or url.netloc or url.path.startswith('/'):
            continue
        if url.path:
            target = (page.parent / unquote(url.path)).resolve()
            if target.is_relative_to(root) and target.is_file():
                continue
        problems.append(f'{label}: broken relative image src={value!r}')
    return problems


def audit_rendered_site_images(site_dir: pathlib.Path) -> list[str]:
    return [issue for path in sorted(site_dir.rglob('*.html'))
            for issue in audit_rendered_html_images(path.read_text('utf-8'), html_path=path, site_dir=site_dir)]


def _warn(problems):
    for problem in problems:
        _LOG.warning('Docs hygiene check failed: %s', problem)


def on_page_content(html: str, *, page: object, config: Mapping[str, object], **kwargs: object) -> str:
    source = getattr(page, 'markdown', None)
    label = getattr(getattr(page, 'file', None), 'src_uri', None)
    _warn(audit_page_collapsed_lists(html, page_label=str(label or '<page>'), config=config,
                                     page_markdown=source if isinstance(source, str) else None))
    return html


def on_post_build(config: Mapping[str, object], **kwargs: object) -> None:
    destination = pathlib.Path(str(config['site_dir']))
    cases = pathlib.Path(__file__).resolve().parent.parent / 'published-cases'
    shutil.copytree(cases, destination / 'cases', dirs_exist_ok=True)
    _warn(audit_rendered_site_images(destination))
