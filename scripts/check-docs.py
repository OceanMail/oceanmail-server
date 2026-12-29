#!/usr/bin/env python3
"""Check tracked JSON, simple inline Markdown file links, and that the route tables in
docs/ARCHITECTURE.md match the routes the code serves; no network access."""
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit


def check(root: Path, paths: list[str]) -> list[str]:
    errors = []
    for name in paths:
        path = root / name
        if path.suffix == '.json':
            try:
                json.loads(path.read_text(encoding='utf-8'))
            except (ValueError, UnicodeError) as exc:
                errors.append(f'{name}: invalid JSON: {exc}')
        if path.suffix != '.md':
            continue
        # This checks inline targets, not heading anchors, reference-style links
        # or remote URLs. Do not present it as a complete Markdown validator.
        for target in re.findall(r'\]\(([^\s)]+)\)', path.read_text(encoding='utf-8')):
            parsed = urlsplit(target)
            if parsed.scheme or parsed.netloc or not parsed.path:
                continue
            destination = path.parent / unquote(parsed.path)
            if not destination.exists():
                errors.append(f'{name}: missing local link target: {target}')
    return errors


ARCHITECTURE = 'docs/ARCHITECTURE.md'
METHODS = ('GET', 'POST', 'PUT', 'DELETE', 'PATCH')
ROUTE_CALL = re.compile(r'\.route\(')
# A route table row starts with a cell such as `GET /v0/me` or `POST`, `DELETE /v0/x`.
ROW = re.compile(r'^\|\s*`(?:GET|POST|PUT|DELETE|PATCH)\b[^|]*\|')
DOC_TOKEN = re.compile(r'`([^`]*)`')
DOC_ITEM = re.compile(r'^(?:(GET|POST|PUT|DELETE|PATCH)(?: (/\S*))?|(/\S*))$')
# A method router at the top level of the handler argument: `get(`, or `.post(`.
METHOD_CALL = re.compile(r'(?:^|\.)\s*(get|post|put|delete|patch)\s*\(')


def _call_args(text: str, open_paren: int) -> tuple[list[str], int]:
    """The top-level arguments of the call whose `(` is at `open_paren`.

    Skips string literals and nested brackets; returns the arguments and the
    index just past the closing `)`.
    """
    args, depth, start, i = [], 0, open_paren + 1, open_paren
    while i < len(text):
        c = text[i]
        if c == '"':
            i += 1
            while i < len(text) and text[i] != '"':
                i += 2 if text[i] == '\\' else 1
        elif c in '([{':
            depth += 1
        elif c in ')]}':
            depth -= 1
            if depth == 0:
                args.append(text[start:i])
                # A trailing comma leaves an empty last argument.
                return [a for a in args if a.strip()], i + 1
        elif c == ',' and depth == 1:
            args.append(text[start:i])
            start = i + 1
        i += 1
    return args, len(text)


def _top_level_methods(handler: str) -> list[str]:
    """The methods of a method router such as `post(a).delete(b)`, read only at
    the top level, so a method name inside a handler's own arguments is not one."""
    flat, depth, i = [], 0, 0
    while i < len(handler):
        c = handler[i]
        if c == '"':
            i += 1
            while i < len(handler) and handler[i] != '"':
                i += 2 if handler[i] == '\\' else 1
            flat.append(' ')
        elif c in '([{':
            flat.append(c if depth == 0 else ' ')
            depth += 1
        elif c in ')]}':
            depth -= 1
            flat.append(c if depth == 0 else ' ')
        else:
            flat.append(c if depth == 0 else ' ')
        i += 1
    return [m.upper() for m in METHOD_CALL.findall(''.join(flat).strip())]


def served_routes(root: Path, paths: list[str]) -> tuple[dict[tuple[str, str], str], list[str]]:
    """Each (method, path) given to `.route(...)` in crate sources, with a file
    that serves it, and an error for each route whose methods cannot be read
    (a method router built elsewhere, or `on`/`any`).

    Test code is left out: everything from a file's first `#[cfg(test)]` on.
    """
    routes, errors = {}, []
    for name in paths:
        if not (name.startswith('crates/') and '/src/' in name and name.endswith('.rs')):
            continue
        text = (root / name).read_text(encoding='utf-8').split('#[cfg(test)]', 1)[0]
        for call in ROUTE_CALL.finditer(text):
            args, _ = _call_args(text, call.end() - 1)
            path = re.fullmatch(r'\s*"(/[^"]*)"\s*', args[0]) if args else None
            if not path:
                continue
            methods = _top_level_methods(args[1]) if len(args) == 2 else []
            if not methods:
                errors.append(
                    f'{name}: cannot read the methods served at {path.group(1)}; '
                    'use get(...), post(...) and the like inside .route(...)'
                )
            for method in methods:
                routes.setdefault((method, path.group(1)), name)
    return routes, errors


def documented_routes(text: str) -> tuple[dict[tuple[str, str], int], list[str]]:
    """Each (method, path) in the first cell of a route table row, with its line
    number. A method alone (`POST`, `DELETE /x`) applies to the next path."""
    routes, errors = {}, []
    for number, line in enumerate(text.splitlines(), 1):
        row = ROW.match(line)
        if not row:
            continue
        pending = []
        for token in DOC_TOKEN.findall(row.group(0)):
            item = DOC_ITEM.match(token)
            if not item:
                continue
            method, path, bare = item.groups()
            if method:
                pending.append(method)
            path = path or bare
            if not path:
                continue
            if not pending:
                errors.append(f'{ARCHITECTURE}:{number}: {path} has no method')
            for m in pending:
                routes.setdefault((m, path), number)
            pending = []
        if pending:
            errors.append(f'{ARCHITECTURE}:{number}: {", ".join(pending)} without a path')
    return routes, errors


def check_routes(
    served: dict[tuple[str, str], str], documented: dict[tuple[str, str], int]
) -> list[str]:
    """Both ways: every served (method, path) is in a table, and every (method,
    path) in a table is served.

    Paths compare as written, so a parameter such as `{id}` matches by name.
    """
    def methods_at(pairs, path):
        return '/'.join(sorted(m for m, p in pairs if p == path)) or 'nothing'

    errors = []
    for (method, path), source in sorted(served.items(), key=lambda x: (x[0][1], x[0][0])):
        if (method, path) not in documented:
            errors.append(
                f'{ARCHITECTURE}: no route table lists {method} {path} (served in {source}; '
                f'the tables list {methods_at(documented, path)})'
            )
    for (method, path), number in sorted(documented.items(), key=lambda x: (x[0][1], x[0][0])):
        if (method, path) not in served:
            errors.append(
                f'{ARCHITECTURE}:{number}: {method} {path} is in a route table but not served '
                f'(served: {methods_at(served, path)})'
            )
    return errors


if __name__ == '__main__':
    root = Path(__file__).resolve().parent.parent
    names = subprocess.check_output(['git', 'ls-files', '-z'], cwd=root).decode().split('\0')
    names = [name for name in names if name]
    errors = check(root, names)
    served, unreadable = served_routes(root, names)
    documented, malformed = documented_routes((root / ARCHITECTURE).read_text(encoding='utf-8'))
    errors += unreadable + malformed + check_routes(served, documented)
    for error in errors:
        print(error, file=sys.stderr)
    print(f'Document checks: {len(errors)} error(s)')
    raise SystemExit(bool(errors))
