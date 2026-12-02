#!/usr/bin/python3
"""Adapt the existing Rod owned-process launcher to pinned Obscura serve.

Production calls this only through the root-owned, firewall-verifying wrapper.
No target URL or user-supplied command is passed to this process.
"""
import os
from pathlib import Path
import subprocess
import sys
import time


def main():
    flags = dict(arg[2:].split('=', 1) for arg in sys.argv[1:] if arg.startswith('--') and '=' in arg)
    profile = Path(flags['user-data-dir'])
    if flags.get('remote-debugging-port') != '19222' or flags.get('remote-debugging-address') != '127.0.0.1':
        raise ValueError('Obscura requires fixed loopback CDP port 19222')
    ready = profile / 'obscura-ready.json'
    if ready.exists():
        raise ValueError('Obscura ready file must not exist before launch')
    # Do not persist cookies/storage across entries. CDP contexts isolate each job.
    binary = Path(__file__).resolve().parent / 'obscura'
    command = [str(binary), '--v8-flags=--max-old-space-size=128', 'serve',
               '--host', '127.0.0.1', '--port', '19222', '--workers', '1',
               '--max-connections', '1', '--allow-private-network', '--quiet',
               '--ready-file', str(ready)]
    if flags.get('proxy-server'):
        command += ['--proxy', flags['proxy-server']]
    # Dynamic CSS can finish after navigation's resource warmup. Drain ready
    # images/fonts before capture, under the same Fetch gate and entry deadline.
    # This is a bounded wait for pending work, not a fixed one-second sleep.
    child_env = dict(os.environ, OBSCURA_RENDER_RESOURCE_DEADLINE_MS='1000')
    with subprocess.Popen(command, stdout=subprocess.DEVNULL, env=child_env) as child:
        try:
            deadline = time.monotonic() + 3
            while not ready.exists():
                if child.poll() is not None:
                    raise RuntimeError('Obscura exited before readiness')
                if time.monotonic() >= deadline:
                    raise TimeoutError('Obscura startup timed out')
                time.sleep(.01)
            print('DevTools listening on ws://127.0.0.1:19222/devtools/browser', flush=True)
            return child.wait()
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
            ready.unlink(missing_ok=True)


if __name__ == '__main__':
    sys.exit(main())
