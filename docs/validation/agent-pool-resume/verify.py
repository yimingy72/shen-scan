#!/usr/bin/env python3
"""Offline, bounded Agent pause checks; owns only a temporary PG and artifacts."""
import argparse
import datetime
import fcntl
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(os.environ.get('POOL_RESUME_EVIDENCE', str(Path(__file__).parent / 'evidence'))).resolve()
GO = '/var/lib/orca/.local/go/bin/go'
PG = '/tmp/pglib/pgserver/pginstall/bin/'
BASE = 'bfc23c5688d3e61ff04a927b8d9010c13e9cbf5b'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--candidate-only', action='store_true', help='reuse already retained baseline failure evidence')
args = parser.parse_args()
OUT.mkdir(parents=True, exist_ok=True)
if (OUT / 'commands.jsonl').exists():
    raise SystemExit('use a fresh POOL_RESUME_EVIDENCE directory; existing evidence is not overwritten')
lock = open('/tmp/shen-scan-heavy-build.lock', 'a')
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    raise SystemExit('heavy build lock is occupied; no work started')
if shutil.disk_usage(ROOT).free < 256 * 1024**2:
    raise SystemExit('less than 256MiB free; no build/PG started')
tmp = Path(tempfile.mkdtemp(prefix='pool-resume-'))
pgdata, sock, gotmp = tmp / 'pg', tmp / 'sock', tmp / 'go'
sock.mkdir()
gotmp.mkdir()
with socket.socket() as probe:
    probe.bind(('127.0.0.1', 0))
    port = probe.getsockname()[1]
env = os.environ.copy()
env.update(GOTOOLCHAIN='local', GOMAXPROCS='2', GOFLAGS='-p=1', GOMEMLIMIT='1500MiB',
           GOPROXY='off', GOSUMDB='off', GOTMPDIR=str(gotmp),
           CONTROL_TEST_DATABASE_URL=f'postgres://orca@127.0.0.1:{port}/postgres?sslmode=disable',
           PATH='/var/lib/orca/.local/go/bin:' + env.get('PATH', ''))


def run(name, args, expected=0):
    started = time.time()
    with (OUT / (name + '.txt')).open('wb') as log:
        try:
            code = subprocess.run(args, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT,
                                  timeout=180, close_fds=True).returncode
        except subprocess.TimeoutExpired:
            code = 124
    record = dict(name=name, argv=args, utc=datetime.datetime.fromtimestamp(started, datetime.timezone.utc).isoformat(),
                  seconds=time.time() - started, exit_code=code, free_bytes=shutil.disk_usage(ROOT).free)
    with (OUT / 'commands.jsonl').open('a') as log:
        log.write(json.dumps(record) + '\n')
    print(json.dumps(record), flush=True)
    if code != expected:
        raise RuntimeError(f'{name}: exit={code} expected={expected}; inspect retained evidence')


try:
    run('go-version', [GO, 'version'])
    run('pg-init', [PG+'initdb', '-D', str(pgdata), '-A', 'trust', '-U', 'orca', '--no-locale', '-E', 'UTF8', '--no-sync'])
    run('pg-start', [PG+'pg_ctl', '-D', str(pgdata), '-l', str(OUT / 'postgres.txt'), '-o',
                     f'-h 127.0.0.1 -p {port} -k {sock} -c shared_buffers=16MB -c max_connections=20 -c fsync=off', '-w', 'start'])
    if not args.candidate_only:
        baseline = tmp / 'baseline.go'
        baseline.write_bytes(subprocess.check_output(['git', 'show', BASE+':internal/agent/agent.go'], cwd=ROOT))
        overlay = tmp / 'overlay.json'
        overlay.write_text(json.dumps({'Replace': {str(ROOT / 'internal/agent/agent.go'): str(baseline)}}))
        run('old', [GO, 'test', '-overlay='+str(overlay), './internal/agent', '-run',
                    '^TestAgentPoolPause(Resume|ControlResume)$', '-count=1', '-v', '-timeout=30s'], expected=1)
        old = (OUT / 'old.txt').read_text()
        for expected in ('--- FAIL: TestAgentPoolPauseResume', 'continue did not resume pool-paused Agent',
                         '--- FAIL: TestAgentPoolPauseControlResume', "timed out waiting for same Agent's ready heartbeat after continue"):
            if expected not in old:
                raise RuntimeError('baseline failed for an unexpected reason: missing ' + expected)
    run('focused', [GO, 'test', './internal/agent', '-run', '^TestAgentPoolPause', '-count=1', '-v', '-timeout=30s'])
    run('race', [GO, 'test', '-race', './internal/agent', '-run', '^TestAgentPoolPause', '-count=1', '-v', '-timeout=30s'])
    run('build-agent', [GO, 'build', '-o', str(tmp / 'agent'), './cmd/agent'])
finally:
    try:
        if (pgdata / 'postmaster.pid').exists():
            run('pg-stop', [PG+'pg_ctl', '-D', str(pgdata), '-m', 'fast', '-w', 'stop'])
    finally:
        if (pgdata / 'postmaster.pid').exists():
            raise RuntimeError('own PG still running; retain directory ' + str(tmp))
        shutil.rmtree(tmp)
        lock.close()
        cleanup = dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), temporary_directory=str(tmp),
                       temporary_directory_removed=not tmp.exists(), port=port, lock='released', free_bytes=shutil.disk_usage(ROOT).free)
        (OUT / 'cleanup.json').write_text(json.dumps(cleanup, indent=2) + '\n')
        print(json.dumps(cleanup), flush=True)
