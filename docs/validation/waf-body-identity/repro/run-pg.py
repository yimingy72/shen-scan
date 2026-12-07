"""Run only the WAF response identity checks in a private loopback database.

Invoke under the shared flock. PG_BIN and the Go toolchain come from the caller.
"""
import os
import json
from pathlib import Path
import socket
import subprocess
import sys

root = Path.cwd()
out = root / ".cache/waf-body-identity"
out.mkdir(parents=True, exist_ok=True)
mode = sys.argv[1]
assert mode in {"before", "after"}
(out / mode).mkdir(parents=True, exist_ok=True)
overlay = {str(root / "internal/control/review_hash_only_test.go"):
           str(root / "docs/validation/waf-body-identity/repro/hash-only-review_test.go.txt")}
if mode == "before":
    for name in ["internal/webevidence/waf.go", "internal/webevidence/waf_test.go",
                 "cmd/web-probe-worker/browser.go", "internal/agent/web_waf_body_test.go",
                 "internal/control/web_waf_body_test.go"]:
        original = subprocess.run(["git", "show", "2d7f0ca0c9ad4a8acc192dc0f2dfe83fd8246a33:" + name], capture_output=True)
        if original.returncode:
            overlay[str(root / name)] = ""
        else:
            frozen = out / "frozen" / name
            frozen.parent.mkdir(parents=True, exist_ok=True)
            frozen.write_bytes(original.stdout)
            overlay[str(root / name)] = str(frozen)
(out / "review-overlay.json").write_text(json.dumps({"Replace": overlay}))
data = out / (mode + "-pgdata")
pgbin = Path(os.environ["PG_BIN"])
print("VALIDATION_LOCK_ACQUIRED mode=" + mode, flush=True)
env = os.environ.copy()
env.update(GOMAXPROCS="1", WAF_PARENT_FIXTURES=str(out / "after/parents.json"),
           WAF_BODY_RESULT_DIR=str(out / "after"))
if mode == "after":
    shared = ["go", "test", "-p=1", "-race", "-count=1", "-v",
              "./internal/webevidence", "./internal/agent", "-run",
              "^Test(WAF.*|CompactProbeDoesNotDiscardMatcherInput)$"]
    print("SHARED_COMMAND=" + " ".join(shared), flush=True)
    result = subprocess.run(shared, env=env)
    print("SHARED_TEST_EXIT=" + str(result.returncode), flush=True)
    if result.returncode:
        sys.exit(result.returncode)
if not (data / "PG_VERSION").exists():
    subprocess.run([str(pgbin / "initdb"), "-D", str(data), "--auth=trust",
                    "--no-locale", "-E", "UTF8", "-U", "waf_body_test"], check=True)
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
subprocess.run([str(pgbin / "pg_ctl"), "-D", str(data), "-l", str(out / (mode + "-pg.log")),
                "-o", f"-h 127.0.0.1 -p {port} -k {out} -c shared_buffers=16MB -c max_connections=24",
                "-w", "start"], check=True)
env.update(CONTROL_TEST_DATABASE_URL=f"postgresql://waf_body_test@127.0.0.1:{port}/postgres?sslmode=disable",
           GOMAXPROCS="1")
tests = "^TestReviewNonHTMLHashOnlyEvidence$" if mode == "before" else "^Test(ReviewNonHTMLHashOnlyEvidence|PostgresWAF(NonHTMLDispatchEvidence|CompactedBodyIdentity))$"
command = ["go", "test", "-p=1", "-race", "-count=1", "-v", "-overlay",
           str(out / "review-overlay.json"), "./internal/control", "-run", tests]
status = 1
try:
    print("GO_COMMAND=" + " ".join(command).replace(str(root), "$REPO"), flush=True)
    result = subprocess.run(command, env=env)
    status = result.returncode
    print("GO_TEST_EXIT=" + str(status), flush=True)
finally:
    stopped = subprocess.run([str(pgbin / "pg_ctl"), "-D", str(data), "-m", "fast", "-w", "stop"])
    print("PRIVATE_PG_STOP_EXIT=" + str(stopped.returncode), flush=True)
sys.exit(status)
