#!/usr/bin/env python3
"""ADR-028 rule 2: every direct dependency is declared at an exact version.

Reads `cargo metadata --no-deps` for the workspace (no network, no build) and
fails on a dependency of a workspace package whose requirement is not
`=x.y.z` (a pre-release suffix is allowed). Normal, dev, build and
target-specific dependencies are all checked. Path dependencies are exempt:
they are workspace code, not third-party code.
"""
import json
import re
import subprocess
import sys

EXACT = re.compile(r'^=\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$')


def check(metadata: dict) -> list[str]:
    errors = []
    for package in metadata['packages']:
        for dep in package['dependencies']:
            if dep.get('path'):
                continue
            if not EXACT.match(dep['req']):
                kind = dep['kind'] or 'normal'
                target = f", target {dep['target']}" if dep.get('target') else ''
                errors.append(
                    f"{package['name']}: {dep['name']} = \"{dep['req']}\" "
                    f'({kind}{target}): declare it as "=x.y.z" (ADR-028 rule 2)'
                )
    return errors


if __name__ == '__main__':
    out = subprocess.check_output(
        ['cargo', 'metadata', '--no-deps', '--locked', '--format-version', '1'])
    errors = check(json.loads(out))
    for error in errors:
        print(error, file=sys.stderr)
    print(f'Exact dependency versions: {len(errors)} error(s)')
    raise SystemExit(bool(errors))
