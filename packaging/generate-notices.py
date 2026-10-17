#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Deterministic notices for the locked Linux runtime/build dependency closure."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
manifest = str(root / 'prototype/Cargo.toml')
base = ['--manifest-path', manifest, '--locked', '--offline']
metadata = json.loads(subprocess.check_output(['cargo', 'metadata', *base,
    '--format-version', '1', '--filter-platform', 'x86_64-unknown-linux-gnu']))
tree = subprocess.check_output(['cargo', 'tree', *base, '--workspace', '--target',
    'x86_64-unknown-linux-gnu', '--edges', 'normal,build', '--prefix', 'none',
    '--format', '{p}', '--no-dedupe'], text=True)
selected = set(re.findall(r'^([\w-]+) v([^\s]+)', tree, re.M))
output = ['THIRD-PARTY NOTICES\n\nLocked x86_64 Linux normal/build closure; includes build tools and proc macros\nconservatively, excludes dev-only and unrelated platform dependencies.\nFull source versions and checksums are recorded in prototype/Cargo.lock.\n']
for package in sorted(metadata['packages'], key=lambda p: (p['name'], p['version'])):
    if not package['source'] or (package['name'], package['version']) not in selected:
        continue
    directory = Path(package['manifest_path']).parent
    notices = {p for p in directory.iterdir() if p.is_file() and
               p.name.upper().startswith(('LICENSE', 'LICENCE', 'COPYING', 'NOTICE', 'COPYRIGHT'))}
    if package.get('license_file'):
        notices.add(directory / package['license_file'])
    if not notices or any(not p.is_file() for p in notices):
        raise SystemExit(f"Missing notices: {package['name']} {package['version']}")
    output.append(f"\n{'=' * 72}\n{package['name']} {package['version']}\nSPDX: {package['license']}\nRepository: {package.get('repository') or '(see crate source)'}\n")
    for path in sorted(notices):
        data = path.read_bytes()
        output.append(f"\n--- {path.relative_to(directory)} (SHA256 {hashlib.sha256(data).hexdigest()}) ---\n")
        output.append(data.decode('utf-8') + '\n')
text = ''.join(output)
path = root / 'THIRD-PARTY-NOTICES'
if '--check' in sys.argv:
    assert path.read_bytes() == text.encode('utf-8'), 'Regenerate THIRD-PARTY-NOTICES'
else:
    path.write_text(text)
print(f'{len(output)} notice sections; {len(text.encode())} bytes')
