import os
from pathlib import Path
import select
import subprocess
import sys

root = Path.cwd()
server = subprocess.Popen(["node", ".cache/waf-json-source/ui/fixture.mjs"],
    env=os.environ.copy(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
status = 1
try:
    ready, _, _ = select.select([server.stdout], [], [], 30)
    if not ready:
        raise RuntimeError("local one-record fixture did not become ready")
    line = server.stdout.readline().strip()
    print("OWNED_FIXTURE=" + line, flush=True)
    if not line.startswith("http://127.0.0.1:"):
        raise RuntimeError("local fixture failed: " + line)
    result = subprocess.run(["node", "docs/validation/waf-json-source/repro/ui-check.mjs"])
    status = result.returncode
    print("UI_CHECK_EXIT=" + str(status), flush=True)
finally:
    server.terminate()
    try:
        server.wait(timeout=10)
    except subprocess.TimeoutExpired:
        server.kill()
        server.wait()
    print("OWNED_FIXTURE_EXIT=" + str(server.returncode), flush=True)
sys.exit(status)
