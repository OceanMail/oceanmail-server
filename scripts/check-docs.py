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
# `.route("/path", ...)`, also with the path on the next line.
ROUTE = re.compile(r'\.route\(\s*"(/[^"]*)"')
# A route table row starts with a cell such as `GET /v0/me` or `POST`, `DELETE /v0/x`.
ROW = re.compile(r'^\|\s*`(?:GET|POST|PUT|DELETE|PATCH)\b[^|]*\|')
DOC_PATH = re.compile(r'`(?:(?:GET|POST|PUT|DELETE|PATCH) )?(/[^`\s]*)`')


def served_routes(root: Path, paths: list[str]) -> dict[str, str]:
    """Each path given to `.route(...)` in crate sources, with a file that serves it.

    Test code is left out: everything from a file's first `#[cfg(test)]` on.
    """
    routes = {}
    for name in paths:
        if not (name.startswith('crates/') and '/src/' in name and name.endswith('.rs')):
            continue
        text = (root / name).read_text(encoding='utf-8').split('#[cfg(test)]', 1)[0]
        for route in ROUTE.findall(text):
            routes.setdefault(route, name)
    return routes


def documented_routes(text: str) -> dict[str, int]:
    """Each path in the first cell of a route table row, with its line number."""
    routes = {}
    for number, line in enumerate(text.splitlines(), 1):
        row = ROW.match(line)
        if row:
            for route in DOC_PATH.findall(row.group(0)):
                routes.setdefault(route, number)
    return routes


def check_routes(served: dict[str, str], documented: dict[str, int]) -> list[str]:
    """Both ways: every served path is in a table, and every path in a table is served.

    Paths compare as written, so a parameter such as `{id}` matches by name.
    """
    errors = []
    for route, source in sorted(served.items()):
        if route not in documented:
            errors.append(f'{ARCHITECTURE}: no route table lists {route} (served in {source})')
    for route, number in sorted(documented.items()):
        if route not in served:
            errors.append(f'{ARCHITECTURE}:{number}: {route} is in a route table but not served')
    return errors


if __name__ == '__main__':
    root = Path(__file__).resolve().parent.parent
    names = subprocess.check_output(['git', 'ls-files', '-z'], cwd=root).decode().split('\0')
    names = [name for name in names if name]
    errors = check(root, names)
    errors += check_routes(
        served_routes(root, names),
        documented_routes((root / ARCHITECTURE).read_text(encoding='utf-8')),
    )
    for error in errors:
        print(error, file=sys.stderr)
    print(f'Document checks: {len(errors)} error(s)')
    raise SystemExit(bool(errors))
