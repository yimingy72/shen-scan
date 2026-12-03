#!/usr/bin/env python3
"""Record tool/binary provenance and verify this task's local services stopped."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
from urllib.parse import urlsplit

out = Path(__file__).resolve().parent
tools = {
    'root_go': ['/tmp/shen-go-toolchain/go/bin/go', 'version'],
    'helper_go': ['/var/lib/orca/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/bin/go', 'version'],
    'node': ['/var/lib/orca/.local/share/pi-node/node-v22.23.5-linux-x64/bin/node', '--version'],
    'postgres': ['/tmp/pglib/pgserver/pginstall/bin/pg_ctl', '--version'],
}
versions = {k: subprocess.check_output(v, env={**os.environ, 'GOTOOLCHAIN': 'local'}, text=True).strip()
            for k, v in tools.items()}
binaries = []
for name in ['before-web-probe-worker', 'web-probe-worker', 'final-web-probe-worker']:
    path = Path('/tmp/service-tail-round3') / name
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    binaries.append({'path': str(path), 'bytes': path.stat().st_size, 'sha256': digest.hexdigest()})
ports = {15448}
for directory in ['before-real', 'after-real', 'final-real', 'before-durable', 'durable-real', 'final-durable']:
    for path in (out / directory).glob('*-raw.json'):
        p = json.loads(path.read_text())
        for response in p['attempts']:
            u = urlsplit(response['url'])
            assert u.hostname == '127.0.0.1', path
            ports.add(u.port)
for name in ['after-helper-contracts.log', 'final-helper-contracts.log', 'before-blocked-resource-guard.log']:
    ports.update(map(int, re.findall(r'127\.0\.0\.1:(\d+)', (out / name).read_text())))
for port in sorted(ports):
    with socket.socket() as sock:
        sock.settimeout(0.2)
        assert sock.connect_ex(('127.0.0.1', port)) != 0, port
assert not Path('/tmp/service-tail-validation/pg/postmaster.pid').exists()
remaining = []
for process in Path('/proc').glob('[0-9]*'):
    try:
        executable = os.readlink(process / 'exe')
    except OSError:
        continue
    if executable.startswith('/tmp/service-tail-round3/'):
        remaining.append({'pid': process.name, 'executable': executable})
assert not remaining, remaining
record = {'tools': versions, 'binaries': binaries, 'closed_recorded_loopback_ports': sorted(ports),
          'pg_postmaster_pid_absent': True, 'remaining_task_helpers': remaining,
          'fixture_and_admission_cleanup': 'Test defers closed fixtures/admission and stopped helper processes; recorded ports independently checked.',
          'pg_data_retained': '/tmp/service-tail-validation/pg'}
(out / 'runtime-cleanup.json').write_text(json.dumps(record, indent=2) + '\n')
print(json.dumps({'tools': versions, 'closed_recorded_ports': len(ports), 'remaining_helpers': remaining}))
