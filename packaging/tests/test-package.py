#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Inspect a local pacman archive without installing or executing its payload."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET

project = Path(__file__).resolve().parents[2]
archive = Path(sys.argv[1]).resolve()
release = Path(os.environ.get('CARGO_TARGET_DIR', project / 'target')) / 'release'
if archive.suffix != '.zst' or not archive.is_file():
    raise SystemExit('Expected a local pkg.tar.zst archive')
expected = {
    'usr/share/licenses/egis-fingerprint/LICENSE.hyprland-lock-notify': (project / 'prototype/crates/daemon/protocols/LICENSE.hyprland-lock-notify', 0o644),
    'usr/bin/egis-daemon': (release / 'egis-daemon', 0o755),
    'usr/bin/egisctl': (release / 'egisctl', 0o755),
    'usr/lib/security/pam_fprintd.so': (release / 'libpam_egis.so', 0o755),
    'usr/lib/systemd/system/egis-crl-refresh.service': (project / 'packaging/files/egis-crl-refresh.service', 0o644),
    'usr/lib/systemd/system/egis-crl-refresh.timer': (project / 'packaging/files/egis-crl-refresh.timer', 0o644),
    'usr/lib/systemd/system/fprintd.service': (project / 'packaging/files/fprintd.service', 0o644),
    'usr/share/dbus-1/system-services/net.reactivated.Fprint.service': (project / 'packaging/files/net.reactivated.Fprint.service', 0o644),
    'usr/share/dbus-1/system.d/net.reactivated.Fprint.conf': (project / 'packaging/files/net.reactivated.Fprint.conf', 0o644),
    'usr/share/polkit-1/actions/net.reactivated.fprint.device.policy': (project / 'packaging/files/net.reactivated.fprint.device.policy', 0o644),
    'etc/egis-fingerprint/trusted-origins.json': (project / 'policy/trusted-origins.json', 0o644),
    'etc/egis-fingerprint/policy.json': (project / 'policy/policy.json', 0o644),
    'usr/share/licenses/egis-fingerprint/COPYING.GPL-2.0': (project / 'COPYING.GPL-2.0', 0o644),
    'usr/share/licenses/egis-fingerprint/THIRD-PARTY-NOTICES': (project / 'THIRD-PARTY-NOTICES', 0o644),
    'usr/share/licenses/egis-fingerprint/COPYING': (project / 'prototype/COPYING', 0o644),
    'usr/share/licenses/egis-fingerprint/LICENSE.microsoft-sdcp': (project / 'prototype/LICENSE.microsoft-sdcp', 0o644),
    'usr/share/doc/egis-fingerprint/PROVENANCE': (project / 'packaging/files/PROVENANCE', 0o644),
    'usr/share/doc/egis-fingerprint/download-provenance.json': (project / 'policy/microsoft/download-provenance.json', 0o644),
}
for file in sorted((project / 'policy/microsoft').glob('*')):
    if file.suffix in {'.crt', '.crl'}:
        expected['etc/egis-fingerprint/microsoft/' + file.name] = (file, 0o644)
metadata = {'.PKGINFO', '.BUILDINFO', '.MTREE'}
expected_links = {'usr/bin/fprintd-list': 'egisctl'}
expected_directories = {str(parent) for name in expected | expected_links for parent in PurePosixPath(name).parents if str(parent) != '.'}
links = {}
payload = {}
seen = set()
with subprocess.Popen(['zstd', '-d', '-c', '--', str(archive)], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as decompressor:
    with tarfile.open(fileobj=decompressor.stdout, mode='r|') as tar:
        for member in tar:
            name = member.name.removeprefix('./').rstrip('/')
            assert name and '..' not in PurePosixPath(name).parts and not name.startswith('/'), name
            assert name not in seen, name
            seen.add(name)
            assert len(seen) <= len(expected) + len(metadata) + len(expected_links) + len(expected_directories), 'too many archive entries'
            assert member.uid == 0 and member.gid == 0, (name, member.uid, member.gid)
            if member.isdir():
                assert name in expected_directories, ('unexpected directory', name)
                assert member.mode == 0o755, (name, member.mode)
                continue
            if member.issym():
                assert name in expected_links and member.linkname == expected_links[name], ('unexpected symlink', name, member.linkname)
                assert member.mode == 0o777, (name, member.mode)
                links[name] = member.linkname
                continue
            assert member.isfile(), ('link or special file', name)
            assert member.size <= 30_000_000, name
            assert name in expected or name in metadata, ('unexpected payload', name)
            data = tar.extractfile(member).read()
            payload[name] = data
            if name in expected:
                source, mode = expected[name]
                assert member.mode == mode, (name, member.mode, mode)
                assert data == source.read_bytes(), ('stale or altered artifact', name)
    assert decompressor.wait() == 0, decompressor.stderr.read().decode()
assert set(payload) == set(expected) | metadata, (set(payload) - set(expected) - metadata, set(expected) - set(payload))
assert links == expected_links, links
info = payload['.PKGINFO'].decode()
recipe = (project / 'packaging/PKGBUILD').read_text()
version = '-'.join(re.search(r'^' + field + r'=(\S+)$', recipe, re.M).group(1) for field in ['pkgver', 'pkgrel'])
for entry in ['pkgname = egis-fingerprint', 'pkgver = ' + version, 'arch = x86_64',
              'provides = fprintd=1.94.5', 'conflict = fprintd', 'backup = etc/egis-fingerprint/policy.json']:
    assert entry in info.splitlines(), entry
assert not any('libfprint' in line or 'openssl' in line or 'libusb' in line for line in info.splitlines() if line.startswith('depend = '))
assert 'backup = etc/egis-fingerprint/trusted-origins.json' in info
assert json.loads(payload['etc/egis-fingerprint/trusted-origins.json']) == {'schema': 1, 'origins': []}
policy = json.loads(payload['etc/egis-fingerprint/policy.json'])
assert policy['approved_firmware'] == []
assert policy['zero_nonce_firmware_fallback'] is None
exception = policy['model_expiry_exception']
assert len(exception['certificate_sha256']) == 64 and exception['reason']
assert exception['certificate_sha256'] in policy['approved_models']
for source in policy['roots'] + policy['intermediates']:
    data = payload['etc/egis-fingerprint/' + source['file']]
    assert hashlib.sha256(data).hexdigest() == source['sha256'], source['file']
for source in policy['crls']:
    assert 'sha256' not in source
    assert source['issuer_certificate_sha256'] in {s['sha256'] for s in policy['roots'] + policy['intermediates']}
    assert int(source['minimum_crl_number'], 16) > 0
    assert 'backup = etc/egis-fingerprint/' + source['file'] in info
unit = payload['usr/lib/systemd/system/fprintd.service'].decode()
activation = payload['usr/share/dbus-1/system-services/net.reactivated.Fprint.service'].decode()
assert 'ExecStart=/usr/bin/egis-daemon --system' in unit and '[Install]' not in unit
assert 'StateDirectoryMode=0700' in unit
assert not any(re.match(r'^\s*User\s*=', line) for line in unit.splitlines()), 'explicit User= loses CAP_SETUID with NNP on systemd 261'
assert 'Restart=on-failure' in unit and 'WatchdogSec=30s' in unit and 'NotifyAccess=main' in unit
assert 'StartLimitIntervalSec=60s' in unit and 'StartLimitBurst=3' in unit
for setting in ['ProtectHome=tmpfs', 'BindReadOnlyPaths=/run/user', 'PrivateTmp=true',
                'ProtectSystem=strict', 'NoNewPrivileges=true', 'DevicePolicy=closed',
                'CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_KILL CAP_SYS_PTRACE CAP_DAC_OVERRIDE',
                'RestrictNamespaces=true', 'LockPersonality=true', 'RestrictSUIDSGID=true', 'ProtectHostname=true']:
    assert setting in unit.splitlines(), setting
assert 'ProtectHome=true' not in unit.splitlines()
refresh = payload['usr/lib/systemd/system/egis-crl-refresh.service'].decode()
timer = payload['usr/lib/systemd/system/egis-crl-refresh.timer'].decode()
assert 'ExecStart=/usr/bin/egisctl refresh-crls' in refresh
assert 'User=root' in refresh and 'ReadWritePaths=/etc/egis-fingerprint/microsoft' in refresh
assert 'TimeoutStartSec=30s' in refresh
for setting in ['Restart=on-failure', 'RestartSec=10min', 'CapabilityBoundingSet=', 'SystemCallFilter=@system-service', 'SystemCallArchitectures=native', 'RestrictNamespaces=true', 'LockPersonality=true', 'ProtectKernelLogs=true', 'ProtectHostname=true', 'ProtectProc=invisible', 'RestrictSUIDSGID=true', 'InaccessiblePaths=/run/dbus', 'IPAddressDeny=localhost link-local multicast', 'IPAddressAllow=127.0.0.53/32', 'LimitCORE=0']:
    assert setting in refresh, setting
assert 'ReadWritePaths=/etc/egis-fingerprint\n' not in refresh
assert 'SystemCallFilter=@system-service' in unit and 'ProtectKernelLogs=true' in unit and 'LimitCORE=0' in unit
assert 'Persistent=true' in timer and 'OnCalendar=hourly' in timer
assert '[Install]' in timer and 'WantedBy=timers.target' in timer
assert 'SystemdService=fprintd.service' in activation and 'Name=net.reactivated.Fprint' in activation
for name in ['usr/share/dbus-1/system.d/net.reactivated.Fprint.conf',
             'usr/share/polkit-1/actions/net.reactivated.fprint.device.policy']:
    assert b'SPDX-License-Identifier: GPL-2.0-or-later' in payload[name], name
    assert b'LGPL-2.1-or-later' not in payload[name], name
bus = ET.fromstring(payload['usr/share/dbus-1/system.d/net.reactivated.Fprint.conf'])
assert bus.find("./policy[@user='root']/allow[@own='net.reactivated.Fprint']") is not None
polkit = ET.fromstring(payload['usr/share/polkit-1/actions/net.reactivated.fprint.device.policy'])
assert {a.attrib['id'] for a in polkit.findall('action')} == {
    'net.reactivated.fprint.device.verify', 'net.reactivated.fprint.device.enroll', 'net.reactivated.fprint.device.setusername'}
linkage = {}
with tempfile.TemporaryDirectory(prefix='egis-package-audit-') as directory:
    for name in ['usr/bin/egis-daemon', 'usr/bin/egisctl', 'usr/lib/security/pam_fprintd.so']:
        data = payload[name]
        assert data.startswith(b'\x7fELF'), name
        path = Path(directory) / PurePosixPath(name).name
        path.write_bytes(data)
        dynamic = subprocess.run(['readelf', '-d', str(path)], text=True, capture_output=True, check=True).stdout
        needed = re.findall(r'NEEDED.*\[(.*?)\]', dynamic)
        assert not any(any(word in lib.lower() for word in ['ssl', 'crypto', 'usb', 'fprint']) for lib in needed), (name, needed)
        linkage[name] = needed
        if name.endswith('.so'):
            symbols = subprocess.run(['nm', '-D', '--defined-only', str(path)], text=True, capture_output=True, check=True).stdout
            assert ' pam_sm_authenticate' in symbols and ' pam_sm_setcred' in symbols
print(json.dumps({'archive': str(archive), 'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
                  'payload_files': len(expected), 'checks': ['exact artifact bytes', 'root ownership and modes', 'bounded allowlisted payload',
                  'package conflicts/dependencies', 'no hooks, existing PAM edits, removed agents, or test captures', 'activation/polkit', 'fail-closed firmware and fresh nonce defaults',
                  'policy source hashes', 'Rust fprintd-list compatibility symlink', 'ELF linkage and PAM ABI symbols'],
                  'symlinks': links, 'linkage': linkage, 'status': 'PASS'}, indent=2))
