#!/usr/bin/env python3
"""Bounded, offline validation; run only in the coordinator's heavy window.

Uses the existing Go cache, PostgreSQL and Nmap. Own processes/data only.
The flock FD is close-on-exec; neither PostgreSQL nor test tools inherit it.
"""
import datetime
import fcntl
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(os.environ.get('SERVICE_THROUGHPUT_VALIDATION_OUT',
                         str(Path(__file__).resolve().parent / 'evidence'))).resolve()
CACHE = ROOT / '.cache/service-throughput'
GO = '/var/lib/orca/.local/go/bin/go'
PG = '/tmp/pglib/pgserver/pginstall/bin/'
PORT = 25517
if len(sys.argv) != 3 or sys.argv[1] != '--window-granted':
    sys.exit('usage: verify.py --window-granted <first|final>')
mode = sys.argv[2]
if mode.split('-')[0] not in ('first', 'final'):
    sys.exit('unknown validation mode')
OUT.mkdir(parents=True, exist_ok=True)
CACHE.mkdir(parents=True, exist_ok=True)
lock = open('/tmp/shen-scan-heavy-build.lock', 'a')
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit('heavy window is occupied; do not poll')
free = shutil.disk_usage(ROOT).free
print(json.dumps(dict(mode=mode, free_bytes=free, lock='held', pid=os.getpid())), flush=True)
if free < 2 * 1024**3:
    sys.exit('less than 2GiB free; return window for coordination')
pgdata = CACHE / ('pg-' + mode)
sock = Path('/tmp') / ('shen-service-pg-' + str(os.getpid()))
tmp = CACHE / ('tmp-' + mode)
for path in (pgdata, sock, tmp):
    if path.exists():
        sys.exit('refuse to overwrite own prior directory: ' + str(path))
with socket.socket() as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', PORT))
sock.mkdir()
tmp.mkdir()
env = os.environ.copy()
env.update(GOTOOLCHAIN='local', GOMAXPROCS='2', GOFLAGS='-p=1', GOMEMLIMIT='1500MiB',
           GOPROXY='off', GOSUMDB='off', GOTMPDIR=str(tmp),
           CONTROL_TEST_DATABASE_URL=f'postgres://orca@127.0.0.1:{PORT}/postgres?sslmode=disable',
           SERVICE_THROUGHPUT_EVIDENCE=str(OUT),
           SERVICE_THROUGHPUT_NMAP_BINARY='/tmp/service-tail-validation/nmap/root/usr/bin/nmap',
           NMAPDIR='/tmp/service-tail-validation/nmap/root/usr/share/nmap',
           LD_LIBRARY_PATH='/tmp/service-tail-validation/nmap/root/usr/lib/x86_64-linux-gnu/blas:/tmp/service-tail-validation/nmap/root/usr/lib/x86_64-linux-gnu:/tmp/service-tail-validation/nmap/root/lib/x86_64-linux-gnu',
           PATH='/var/lib/orca/.local/go/bin:' + env.get('PATH', ''))


def run(name, args, timeout=240, expect=0):
    name = mode + '-' + name
    log = OUT / (name + '.log')
    if log.exists():
        raise RuntimeError('refuse to overwrite evidence ' + str(log))
    started = time.time()
    with log.open('wb') as f:
        try:
            r = subprocess.run(args, cwd=ROOT, env=env, stdout=f, stderr=subprocess.STDOUT, timeout=timeout)
            code = r.returncode
        except subprocess.TimeoutExpired:
            code = 124
    record = dict(name=name, argv=args, utc=datetime.datetime.fromtimestamp(started, datetime.timezone.utc).isoformat(),
                  seconds=time.time() - started, exit_code=code, free_bytes=shutil.disk_usage(ROOT).free)
    with (OUT / 'commands.jsonl').open('a') as f:
        f.write(json.dumps(record) + '\n')
    print(json.dumps(record), flush=True)
    if expect is not None and code != expect:
        raise RuntimeError(f'{name} exit={code}, expected={expect}; inspect retained evidence')
    return code


try:
    run('go-version', [GO, 'version'])
    run('pg-init', [PG+'initdb', '-D', str(pgdata), '-A', 'trust', '-U', 'orca', '--no-locale', '-E', 'UTF8', '--no-sync'])
    run('pg-start', [PG+'pg_ctl', '-D', str(pgdata), '-l', str(OUT / (mode+'-postgres.log')), '-o',
                     f'-h 127.0.0.1 -p {PORT} -k {sock} -c shared_buffers=24MB -c max_connections=40', '-w', 'start'])
    if mode.split('-')[0] == 'first':
        # Read baseline objects into this workspace only; never check out an old
        # branch or modify the original independent investigation.
        baseline = CACHE / 'baseline'
        baseline.mkdir(exist_ok=True)
        replacements = {}
        for rel in ('internal/control/agent.go', 'internal/control/adaptive.go',
                    'internal/control/early_port.go', 'internal/control/migrations.go'):
            saved = baseline / Path(rel).name
            saved.write_bytes(subprocess.check_output(['git', 'show', 'e9b08f2abd503bbb41724206e497540ba6e86e2a:'+rel], cwd=ROOT))
            replacements[str(ROOT / rel)] = str(saved)
        empty = baseline / 'empty.go'
        empty.write_text('package control\n')
        replacements[str(ROOT / 'internal/control/service_batch.go')] = str(empty)
        overlay = baseline / 'overlay.json'
        overlay.write_text(json.dumps({'Replace': replacements}, indent=2) + '\n')
        prior_baseline = any('--- FAIL: TestServiceThroughputPhaseCursor' in p.read_text()
                             and 'quota-full B must not hide eligible A' in p.read_text()
                             for p in OUT.glob('*-old-regressions.log'))
        if not prior_baseline:
            code = run('old-regressions', [GO, 'test', '-overlay='+str(overlay), './internal/control', '-run',
                '^TestServiceThroughput(PhaseCursor|QuotaFallback|TargetBatchDispatch|LegacyBatchSplit|GrowthNeedsFullBatches)$', '-count=1', '-v', '-timeout=120s'], expect=None)
            if code == 0 or '--- FAIL: TestServiceThroughputPhaseCursor' not in (OUT / (mode+'-old-regressions.log')).read_text():
                raise RuntimeError('old baseline did not fail the real regression assertions')
        run('new-regressions', [GO, 'test', './internal/control', '-run', '^TestServiceThroughput', '-count=1', '-v', '-timeout=120s'])
        run('real-nmap', [GO, 'test', './internal/agent', '-run', '^TestServiceThroughputRealNmapCoverage$', '-count=1', '-v', '-timeout=150s'], timeout=240)
        env['SERVICE_THROUGHPUT_NMAP_RESULTS'] = str(OUT / 'loopback.json')
        run('real-acceptance', [GO, 'test', './internal/control', '-run', '^TestServiceThroughputAcceptRealNmap$', '-count=1', '-v', '-timeout=60s'])
    else:
        run('contracts', [GO, 'test', './internal/control', '-run', '^(TestServiceThroughput|TestAdaptive|TestEarlyPort|TestOpenFlood|TestServiceBatch|TestEarlyQueuedService|TestQueuedService|TestServiceTail|TestSchedulerStatus|TestPostgresSchedulingInvariants|TestP0ExpiredStartupReservation)', '-count=1', '-v', '-timeout=180s'])
        run('agent-contracts', [GO, 'test', './internal/agent', '-run', '^(TestNmapStream|TestNmapProtocol|TestNmapBatchRetains|TestNmapTailDeadlineAndCancellation)', '-count=1', '-v', '-timeout=60s'])
        # Each named round keeps its own raw stdout, including partial XML.
        real_dir = OUT / (mode+'-loopback')
        env['SERVICE_THROUGHPUT_EVIDENCE'] = str(real_dir)
        run('real-nmap', [GO, 'test', './internal/agent', '-run', '^TestServiceThroughputRealNmapCoverage$', '-count=1', '-v', '-timeout=150s'], timeout=240)
        env['SERVICE_THROUGHPUT_NMAP_RESULTS'] = str(real_dir / 'loopback.json')
        run('real-acceptance', [GO, 'test', './internal/control', '-run', '^TestServiceThroughputAcceptRealNmap$', '-count=1', '-v', '-timeout=60s'])
        run('race', [GO, 'test', '-race', './internal/control', '-run', '^TestServiceThroughput(ConcurrentClaim|LegacyBatchSplit|RetryAndFence)$', '-count=1', '-v', '-timeout=120s'], timeout=360)
        run('build', [GO, 'build', '-o', str(CACHE) + '/', './cmd/server', './cmd/agent'], timeout=240)
finally:
    # pg_ctl's daemon does not inherit the coordinator lock. Stop even if startup
    # partially failed; retain its log, remove only this invocation's own data.
    if (pgdata / 'postmaster.pid').exists():
        run('pg-stop', [PG+'pg_ctl', '-D', str(pgdata), '-m', 'fast', '-w', 'stop'])
    for path in (pgdata, sock, tmp):
        if path.exists():
            shutil.rmtree(path)
    for name in ('server', 'agent'):
        (CACHE / name).unlink(missing_ok=True)
    lock.close()
    cleanup = dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), mode=mode,
                   free_bytes=shutil.disk_usage(ROOT).free, lock='released', pg_pidfile=(pgdata/'postmaster.pid').exists())
    (OUT / (mode+'-cleanup.json')).write_text(json.dumps(cleanup, indent=2) + '\n')
    print(json.dumps(cleanup), flush=True)
