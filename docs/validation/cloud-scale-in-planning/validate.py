#!/usr/bin/env python3
"""Run only in an explicitly assigned heavy-build window; local fake ECS only.

The caller must pass --window-approved. The shared lock is nonblocking, so this
runner cannot queue for or steal another task's build window. Each run preserves
its own commands, logs, overlays and cleanup record in a new evidence directory.
"""
import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[2]
GO = "/var/lib/orca/.local/go/bin/go"
PG = Path("/tmp/pglib/pgserver/pginstall/bin")
LOCK = "/tmp/shen-scan-heavy-build.lock"


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--window-approved", action="store_true", required=True)
    args = parser.parse_args()
    assert args.window_approved
    with open(LOCK, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return validate()


def validate():
    assert shutil.disk_usage(ROOT).free >= 1200 * 1024**2, "need >=1200MiB free before PG/build"
    run_id = datetime.datetime.now(datetime.timezone.utc).strftime("run-%Y%m%dT%H%M%S")
    evidence = OUT / "evidence" / run_id
    evidence.mkdir(exist_ok=False)
    cache = ROOT / ".cache" / ("cloud-scale-in-" + run_id)
    cache.mkdir(exist_ok=False)
    data, build = cache / "pgdata", cache / "build"
    sock = Path("/tmp") / ("shen-scale-in-" + run_id)
    sock.mkdir(mode=0o700)
    build.mkdir()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = dict(os.environ, GOMAXPROCS="2", GOFLAGS="-p=1", GOMEMLIMIT="1500MiB",
               GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off", GOTMPDIR=str(build),
               TMPDIR=str(cache), CONTROL_TEST_DATABASE_URL=f"postgres://orca@127.0.0.1:{port}/postgres?sslmode=disable")
    records = []
    pg_started = False
    result = 1
    identity = {"started_utc": utc(), "port": port, "data": str(data), "socket": str(sock),
                "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                "tree": subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True).strip(),
                "input_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                                 for p in [ROOT / "internal/cloud/aliyun.go", *sorted((ROOT / "internal/cloud").glob("*scale_in*test.go")),
                                           ROOT / "internal/cloud/quota_recovery_integration_test.go"]},
                "available_before": shutil.disk_usage(ROOT).free,
                "bounded_env": {k: env[k] for k in ["GOMAXPROCS", "GOFLAGS", "GOMEMLIMIT", "GOTOOLCHAIN", "GOPROXY", "GOSUMDB", "GOTMPDIR", "TMPDIR"]}}
    write(evidence / "identity.json", identity)

    def run(name, cmd, expected=0, timeout=240):
        if name in ["old-regression", "new-regression", "safety", "race", "build"]:
            assert shutil.disk_usage(ROOT).free >= 400 * 1024**2, "stop heavy writes below 400MiB"
        record = {"name": name, "command": list(map(str, cmd)), "started_utc": utc(),
                  "expected_exit": expected, "available_before": shutil.disk_usage(ROOT).free}
        with (evidence / (name + ".txt")).open("w") as log:
            # close_fds prevents postmaster, compilers and fixtures inheriting
            # the Python parent's flock. Every fixture uses this dedicated PG.
            p = subprocess.Popen(record["command"], cwd=ROOT, env=env, stdout=log,
                                 stderr=subprocess.STDOUT, close_fds=True, start_new_session=True)
            record["pid"] = p.pid
            try:
                record["exit"] = p.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                record["timeout"] = True
                os.killpg(p.pid, signal.SIGTERM)
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid, signal.SIGKILL)
                    p.wait()
                record["exit"] = p.returncode
        record.update(finished_utc=utc(), available_after=shutil.disk_usage(ROOT).free)
        write(evidence / (name + ".command.json"), record)
        records.append(record)
        print(name, "exit", record["exit"], flush=True)
        if record["exit"] != expected:
            raise RuntimeError(f"{name} exited {record['exit']}, expected {expected}; see preserved log")
        return (evidence / (name + ".txt")).read_text()

    try:
        version = subprocess.check_output([GO, "version"], env=env, text=True).strip()
        assert "go1.25.3 " in version, version
        write(evidence / "toolchain.json", {"go": GO, "version": version})
        run("pg-init", [PG / "initdb", "-D", data, "-A", "trust", "-U", "orca", "--no-locale", "-E", "UTF8"])
        run("pg-start", [PG / "pg_ctl", "-D", data, "-l", evidence / "postgres.txt", "-o",
                         f"-h 127.0.0.1 -p {port} -k {sock} -c shared_buffers=32MB -c max_connections=30 -c max_wal_size=128MB", "-w", "start"])
        pg_started = True
        identity["postmaster_pid"] = int((data / "postmaster.pid").read_text().splitlines()[0])
        identity["postmaster_inherited_heavy_lock"] = any(
            os.path.realpath(fd) == LOCK for fd in Path(f"/proc/{identity['postmaster_pid']}/fd").iterdir())
        assert not identity["postmaster_inherited_heavy_lock"], "PG must not inherit heavy-build lock"
        write(evidence / "identity.json", identity)
        old_overlay = evidence / "e9-product.overlay.json"
        write(old_overlay, {"Replace": {str(ROOT / "internal/cloud/aliyun.go"): str(OUT / "evidence/e9-aliyun.go.txt")}})
        old = run("old-regression", [GO, "test", "-overlay", old_overlay, "./internal/cloud", "-run",
                                    "^TestPoolTarget7ConvergesWithoutExtraDrain$", "-count=1", "-v", "-timeout=120s"], expected=1)
        assert old.count("--- FAIL: TestPoolTarget7ConvergesWithoutExtraDrain/") == 3, "old failure must be the three executed invariants"
        assert "build failed" not in old and "--- SKIP:" not in old
        run("new-regression", [GO, "test", "./internal/cloud", "-run", "^TestPool", "-count=1", "-v", "-timeout=120s"])
        safety_overlay = evidence / "safety.overlay.json"
        write(safety_overlay, {"Replace": {
            str(ROOT / "internal/agent/review47_incident_test.go"): str(OUT / "evidence/prior-investigation/review47_agent_test.go.txt"),
            str(ROOT / "internal/cloud/review47_incident_test.go"): str(OUT / "evidence/prior-investigation/review47_cloud_test.go.txt")}})
        safety = "^Test(Review47|AgentHeartbeatControlContract$|AgentHeartbeatKeepsCloudWorkerHealthy$|RegistrationTimeoutReconcile$|CreateRetryWarningsDoNotExposeSDKResponses$|P0CorePipelineAndQuotaRecovery$|WorkerMaintenanceAndConfirmedStopCompatibility$|UnknownQuotaSurvivesRunDeletion$)"
        run("safety", [GO, "test", "-overlay", safety_overlay, "./internal/agent", "./internal/cloud", "./internal/control",
                       "-run", safety, "-count=1", "-v", "-timeout=180s"])
        race_pattern = safety.replace("^Test(", "^Test(Pool|")
        run("race", [GO, "test", "-race", "-overlay", safety_overlay, "./internal/agent", "./internal/cloud", "./internal/control",
                     "-run", race_pattern, "-count=1", "-v", "-timeout=180s"], timeout=360)
        run("build", [GO, "build", "./cmd/server", "./cmd/agent"])
        for name in ["new-regression", "safety", "race"]:
            content = (evidence / (name + ".txt")).read_text()
            assert "--- SKIP:" not in content and "WARNING: DATA RACE" not in content and "build failed" not in content, name
        result = 0
    except Exception as exc:
        write(evidence / "failure.json", {"utc": utc(), "error": str(exc)})
        print(type(exc).__name__, str(exc), file=sys.stderr, flush=True)
    finally:
        cleanup = {"utc": utc(), "port": port, "postmaster_pid": identity.get("postmaster_pid")}
        try:
            if pg_started:
                query = "SELECT nspname FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','public','pg_toast') AND nspname NOT LIKE 'pg_temp%' AND nspname NOT LIKE 'pg_toast_temp%';"
                schemas = run("pg-check", [PG / "psql", "-h", "127.0.0.1", "-p", str(port), "-U", "orca", "-d", "postgres", "-Atc", query])
                cleanup["remaining_schemas"] = schemas.splitlines()
                if schemas.strip():
                    result = 1
        except Exception as exc:
            cleanup["schema_check_error"] = str(exc)
            result = 1
        finally:
            if data.exists():
                try:
                    status = subprocess.run([str(PG / "pg_ctl"), "-D", str(data), "status"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
                    if status.returncode == 0:
                        run("pg-stop", [PG / "pg_ctl", "-D", data, "-m", "fast", "-w", "stop"])
                except Exception as exc:
                    cleanup["stop_error"] = str(exc)
                    result = 1
            with socket.socket() as s:
                cleanup["listener_present"] = s.connect_ex(("127.0.0.1", port)) == 0
            pid = identity.get("postmaster_pid")
            cleanup["postmaster_alive"] = bool(pid and Path(f"/proc/{pid}").exists())
            if not cleanup["listener_present"] and not cleanup["postmaster_alive"]:
                shutil.rmtree(cache)
                shutil.rmtree(sock)
            else:
                result = 1
            cleanup.update(own_cache_removed=not cache.exists(), own_socket_removed=not sock.exists(), available_bytes=shutil.disk_usage(ROOT).free)
            write(evidence / "cleanup.json", cleanup)
            write(evidence / "summary.json", {"utc": utc(), "exit": result, "commands": records, "cleanup": cleanup})
            print("evidence", evidence, "exit", result, flush=True)
    return result


if __name__ == "__main__":
    sys.exit(main())
