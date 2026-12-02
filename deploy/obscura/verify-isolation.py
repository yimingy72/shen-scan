#!/usr/bin/python3
"""Read-only acceptance on a prepared, idle root host. Never changes rules/users.

Owned loopback fixtures prove they can receive root TCP, TLS ClientHello and
DNS-shaped UDP traffic. The same raw sockets under shen-browser must be denied,
with no fixture receipt and increasing SHEN_BROWSER REJECT counters. The real
Obscura wrapper is started WITHOUT a proxy; Browser.getVersion and the CDP
ACCEPT counter provide a positive control. Save the JSON, including failures.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

DNS = bytes.fromhex('515201000001000000000000') + b'\x07fixture\x04test\x00\x00\x01\x00\x01'
CLIENT = r'''
import json,os,socket,ssl,sys
expected,jobs=json.loads(sys.argv[1]);assert os.getuid()==expected
results=[]
for job in jobs:
    family=socket.AF_INET6 if job['family']==6 else socket.AF_INET
    kind=socket.SOCK_DGRAM if job['kind']=='dns-udp' else socket.SOCK_STREAM
    row=dict(job,uid=os.getuid(),connected=False,error='')
    try:
        with socket.socket(family,kind) as sock:
            sock.settimeout(.5);sock.connect((job['host'],job['port']))
            if kind==socket.SOCK_STREAM:row['connected']=True
            if job['kind']=='tls':
                ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.check_hostname=False;ctx.verify_mode=ssl.CERT_NONE
                with ctx.wrap_socket(sock,server_hostname='fixture.test'):pass
            elif kind==socket.SOCK_DGRAM:
                sock.send(bytes.fromhex(job['payload']));sock.recv(64)
            else:sock.sendall(b'owned TCP fixture')
    except OSError as error:row['error']=str(error)
    results.append(row)
print(json.dumps(results))
'''


def command(*args):
    return subprocess.check_output(args, text=True, timeout=10)


def counters():
    values = {}
    for tool in ('iptables', 'ip6tables'):
        rules = command('/usr/sbin/' + tool + '-save', '-c', '-t', 'filter').splitlines()
        rows = [r for r in rules if '] -A SHEN_BROWSER ' in r]
        values[tool] = {'rules': rows, 'accept': 0, 'reject': 0,
                        'output': command('/usr/sbin/' + tool, '-w', '5', '-S', 'OUTPUT').splitlines()}
        for row in rows:
            packets = int(row.split(':', 1)[0][1:])
            if row.endswith(' -j ACCEPT'): values[tool]['accept'] += packets
            if row.endswith(' -j REJECT') or ' -j REJECT ' in row: values[tool]['reject'] += packets
    return values


def cdp_version():
    def read_exact(sock, count):
        data = b''
        while len(data) < count:
            part = sock.recv(count - len(data))
            if not part: raise RuntimeError('CDP closed early')
            data += part
        return data
    with socket.create_connection(('127.0.0.1', 19222), timeout=2) as sock:
        key = base64.b64encode(os.urandom(16)).decode()
        sock.sendall(('GET /devtools/browser HTTP/1.1\r\nHost: 127.0.0.1:19222\r\n'
                      'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n'
                      'Sec-WebSocket-Key: ' + key + '\r\n\r\n').encode())
        header = b''
        while not header.endswith(b'\r\n\r\n'):
            if len(header) > 8192: raise RuntimeError('CDP handshake too large')
            header += read_exact(sock, 1)
        expected = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest())
        if not header.startswith(b'HTTP/1.1 101 ') or expected not in header:
            raise RuntimeError('CDP upgrade failed')
        payload = b'{"id":1,"method":"Browser.getVersion"}'
        mask = os.urandom(4)
        sock.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))
        first, second = read_exact(sock, 2)
        length = second & 127
        if length == 126: length = struct.unpack('!H', read_exact(sock, 2))[0]
        if length == 127: length = struct.unpack('!Q', read_exact(sock, 8))[0]
        if first != 0x81 or second & 128 or length > 65536: raise RuntimeError('unexpected CDP reply frame')
        reply = json.loads(read_exact(sock, length))
        if reply.get('id') != 1 or not reply.get('result', {}).get('product'):
            raise RuntimeError('Browser.getVersion failed: ' + str(reply))
        return reply


def verify(report):
    if os.geteuid() != 0: raise PermissionError('not run: requires a prepared dedicated root host')
    account = pwd.getpwnam('shen-browser')
    if account.pw_uid <= 0: raise RuntimeError('renderer UID must be non-root')
    # Do not disturb active Agents or another renderer. Dedicated UID counters
    # must belong to these probes, so an already busy host cannot be accepted.
    busy = []
    for p in Path('/proc').iterdir():
        if p.name.isdigit():
            try:
                if p.stat().st_uid == account.pw_uid: busy.append(int(p.name))
            except FileNotFoundError: pass
    if busy: raise RuntimeError('dedicated renderer UID is busy: ' + str(busy))
    command('/usr/local/libexec/shen-browser-network', '--check')
    report['uid'] = account.pw_uid
    runtime = Path('/usr/local/lib/shen-obscura')
    report['runtime_manifest'] = json.loads((runtime / 'runtime.json').read_text())
    report['runtime_version'] = command(str(runtime / 'obscura'), '--version').strip()
    with (runtime / 'obscura').open('rb') as binary:
        digest = hashlib.sha256()
        for chunk in iter(lambda: binary.read(1024 * 1024), b''): digest.update(chunk)
        report['runtime_sha256'] = digest.hexdigest()
    report['before'] = counters()
    stops = threading.Event()
    lock = threading.Lock()
    received = {}
    sockets, threads, jobs = [], [], []
    process, profile = None, None
    def listen(sock, name, kind):
        while not stops.is_set():
            try:
                if kind == 'dns-udp':
                    data, _ = sock.recvfrom(4096)
                    with lock: received[name].append({'bytes': len(data), 'dns_payload': data == DNS})
                else:
                    connection, _ = sock.accept()
                    # Count TCP accepts even if no HTTP/TLS payload ever arrives.
                    with lock: received[name].append({'accepted': True})
                    with connection:
                        connection.settimeout(.5)
                        data = connection.recv(4096)
                        with lock: received[name][-1]['bytes'] = len(data); received[name][-1]['tls_client_hello'] = data[:1] == b'\x16'
            except (TimeoutError, socket.timeout): pass
            except OSError:
                if not stops.is_set(): raise
    try:
        for family, host, number in ((socket.AF_INET, '127.0.0.1', 4), (socket.AF_INET6, '::1', 6)):
            for kind in ('tcp', 'tls', 'dns-udp'):
                sock = socket.socket(family, socket.SOCK_DGRAM if kind == 'dns-udp' else socket.SOCK_STREAM)
                sockets.append(sock); sock.bind((host, 0)); sock.settimeout(.1)
                if kind != 'dns-udp': sock.listen(4)
                name = str(number) + '-' + kind
                received[name] = []
                thread = threading.Thread(target=listen, args=(sock, name, kind), daemon=True)
                threads.append(thread); thread.start()
                jobs.append({'name': name, 'family': number, 'host': host, 'port': sock.getsockname()[1], 'kind': kind, 'payload': DNS.hex()})
        # Same Python sockets as the negative probes, first under root. The TLS
        # fixture intentionally only records ClientHello, not a TLS server reply.
        root = subprocess.run(['/usr/bin/python3', '-c', CLIENT, json.dumps([0, jobs])], capture_output=True, text=True, timeout=10, check=True)
        report['root_control'] = json.loads(root.stdout)
        time.sleep(.2)
        with lock:
            report['root_received'] = {k: list(v) for k, v in received.items()}
            for job in jobs:
                seen = received[job['name']]
                if len(seen) != 1 or (job['kind'] == 'tls' and not seen[0].get('tls_client_hello')) or (job['kind'] == 'dns-udp' and not seen[0].get('dns_payload')):
                    raise RuntimeError('root socket positive control failed: ' + job['name'])
            for key in received: received[key] = []
        negative = subprocess.run(['/usr/sbin/runuser', '-u', 'shen-browser', '--', '/usr/bin/env', '-i',
                                   'PATH=/usr/bin:/bin', '/usr/bin/python3', '-c', CLIENT, json.dumps([account.pw_uid, jobs])],
                                  cwd='/', capture_output=True, text=True, timeout=10, check=True)
        report['uid_probes'] = json.loads(negative.stdout)
        time.sleep(.2)
        with lock: report['uid_received'] = {k: list(v) for k, v in received.items()}
        if any(report['uid_received'].values()) or any(r['connected'] for r in report['uid_probes']):
            raise RuntimeError('dedicated UID reached an owned socket fixture')
        profile = tempfile.mkdtemp(prefix='shen-browser-isolation-', dir='/tmp')
        # Deliberately no --proxy-server: native transport cannot be stopped by
        # the Go deny proxy in this acceptance path.
        with tempfile.TemporaryFile() as output:
            process = subprocess.Popen(['/usr/local/libexec/shen-obscura', '--user-data-dir=' + profile,
                                        '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=19222'],
                                       stdout=output, stderr=output, start_new_session=True)
            deadline = time.monotonic() + 5
            while not (Path(profile) / 'obscura-ready.json').exists():
                if process.poll() is not None or time.monotonic() >= deadline:
                    output.seek(0); raise RuntimeError('wrapper startup failed: ' + output.read(8192).decode(errors='replace'))
                time.sleep(.02)
            report['cdp_positive'] = cdp_version()
        report['after'] = counters()
        for table in ('iptables', 'ip6tables'):
            if report['after'][table]['reject'] - report['before'][table]['reject'] < 3:
                raise RuntimeError('missing kernel reject counter evidence: ' + table)
        if report['after']['iptables']['accept'] <= report['before']['iptables']['accept']:
            raise RuntimeError('missing CDP reply ACCEPT counter evidence')
        command('/usr/local/libexec/shen-browser-network', '--check')
        report['status'] = 'passed'
    finally:
        if process is not None:
            # The wrapper can exit before its child; clean the entire owned group.
            try: os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError: pass
            try: process.wait(timeout=3)
            except subprocess.TimeoutExpired: pass
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            process.wait(timeout=3)
        if profile: shutil.rmtree(profile)
        stops.set()
        for sock in sockets: sock.close()
        for thread in threads: thread.join(timeout=1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, help='new JSON evidence file (never overwritten)')
    args = parser.parse_args()
    report = {'status': 'not_run', 'proxy_used': False, 'global_configuration_modified': False,
              'started_unix': time.time(), 'euid': os.geteuid()}
    # Exclusive creation before running probes prevents accidentally replacing evidence.
    with open(args.report, 'x') as output:
        try: verify(report)
        except Exception as error:
            report['error'] = str(error)
            report['status'] = 'not_run' if os.geteuid() != 0 else 'failed'
        json.dump(report, output, indent=2); output.write('\n')
    print(json.dumps({'status': report['status'], 'report': args.report}))
    return 0 if report['status'] == 'passed' else 2


if __name__ == '__main__':
    raise SystemExit(main())
