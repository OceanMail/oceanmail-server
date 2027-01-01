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
METHODS = ('GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD')
ROUTE_CALL = re.compile(r'\.route\(')
# A route table row starts with a cell such as `GET /v0/me` or `POST`, `DELETE /v0/x`.
ROW = re.compile(r'^\|\s*`(?:GET|POST|PUT|DELETE|PATCH|HEAD)\b[^|]*\|')
DOC_TOKEN = re.compile(r'`([^`]*)`')
DOC_ITEM = re.compile(r'^(?:(GET|POST|PUT|DELETE|PATCH|HEAD)(?: (/\S*))?|(/\S*))$')
# A method router at the top level of the handler argument: `get(`, `.post(`
# or `axum::routing::get(`.
METHOD_CALL = re.compile(r'(?:^|\.|::)\s*(get|post|put|delete|patch|head)\s*\(')
# A char literal such as `'"'` or `'\''`, so its quote does not open a string.
CHAR_LIT = re.compile(r"'(?:[^'\\\n]|\\.[^']*)'")


# The start of a raw string, `r"`, `r#"` or `br##"`; its end is `"` and the same `#`s.
RAW_STRING_START = re.compile(r'b?r(#*)"')
# A method-adding call that is not read: `on(...)`, `any(...)`, `get_service(...)`.
OTHER_METHOD_CALL = re.compile(r'(?:^|\.|::)\s*(on|any|\w+_service)\s*\(')


def _literal_end(text: str, i: int) -> int | None:
    """The index just past the string, raw string or char literal starting at
    `i`, or None."""
    if text[i] in 'br' and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == '_')):
        if raw := RAW_STRING_START.match(text, i):
            end = text.find('"' + raw.group(1), raw.end())
            return len(text) if end < 0 else end + 1 + len(raw.group(1))
    if text[i] == '"':
        j = i + 1
        while j < len(text) and text[j] != '"':
            j += 2 if text[j] == '\\' else 1
        return j + 1
    if text[i] == "'" and (m := CHAR_LIT.match(text, i)):
        return m.end()
    return None


def _strip_comments(text: str, blank_literals: bool = False) -> str:
    """`text` with Rust `//` and `/* */` comments blanked out (newlines kept),
    so a commented-out `.route(...)` is not counted as served. Block comments
    nest, as in Rust. String and char literals are kept as they are, or with
    their contents blanked when `blank_literals` is set, so that a string such
    as `"use .route(path, handler)"` is not taken for a route."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if (end := _literal_end(text, i)) is not None:
            lit = text[i:end]
            out.append(lit[0] + re.sub(r'[^\n]', ' ', lit[1:]) if blank_literals else lit)
            i = end
        elif text.startswith('//', i):
            j = text.find('\n', i)
            j = n if j < 0 else j
            out.append(' ' * (j - i))
            i = j
        elif text.startswith('/*', i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith('/*', j):
                    depth, j = depth + 1, j + 2
                elif text.startswith('*/', j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out.append(re.sub(r'[^\n]', ' ', text[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return ''.join(out)


def _call_args(text: str, open_paren: int) -> tuple[list[str], int]:
    """The top-level arguments of the call whose `(` is at `open_paren`.

    Skips string literals and nested brackets; returns the arguments and the
    index just past the closing `)`.
    """
    args, depth, start, i = [], 0, open_paren + 1, open_paren
    while i < len(text):
        c = text[i]
        if (end := _literal_end(text, i)) is not None:
            i = end
            continue
        if c in '([{':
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
    the top level, so a method name inside a handler's own arguments is not one.
    Empty when the chain also adds methods it does not read (`on`, `any`,
    `get_service` ...), so the route is reported rather than read in part."""
    flat, depth, i = [], 0, 0
    while i < len(handler):
        c = handler[i]
        if (end := _literal_end(handler, i)) is not None:
            flat.append(' ')
            i = end
            continue
        if c in '([{':
            flat.append(c if depth == 0 else ' ')
            depth += 1
        elif c in ')]}':
            depth -= 1
            flat.append(c if depth == 0 else ' ')
        else:
            flat.append(c if depth == 0 else ' ')
        i += 1
    top = ''.join(flat).strip()
    if OTHER_METHOD_CALL.search(top):
        return []  # some methods are added in a way this script does not read
    return [m.upper() for m in METHOD_CALL.findall(top)]


def served_routes(root: Path, paths: list[str]) -> tuple[dict[tuple[str, str], str], list[str]]:
    """Each (method, path) given to `.route(...)` in crate sources, with a file
    that serves it, and an error for each route whose path is not a string
    literal or whose methods cannot be read (a method router built elsewhere,
    or `on`/`any`).

    Test code is left out: everything from a file's first `#[cfg(test)]` on.
    So are comments.
    """
    routes, errors = {}, []
    for name in paths:
        if not (name.startswith('crates/') and '/src/' in name and name.endswith('.rs')):
            continue
        text = (root / name).read_text(encoding='utf-8').split('#[cfg(test)]', 1)[0]
        # Route calls are found where strings are blanked, and read where
        # they are kept; both have the same offsets.
        code = _strip_comments(text, blank_literals=True)
        text = _strip_comments(text)
        for call in ROUTE_CALL.finditer(code):
            args, _ = _call_args(text, call.end() - 1)
            path = re.fullmatch(r'\s*"(/[^"]*)"\s*', args[0]) if args else None
            if not path:
                line = text.count('\n', 0, call.start()) + 1
                errors.append(
                    f'{name}:{line}: cannot read the path of a .route(...) call; '
                    'give the path as a string literal'
                )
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
