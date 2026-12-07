#!/usr/bin/env python3
"""Serial, offline validation of saved passive imports; no performance claims."""
import argparse
import json
import os
import pathlib
import shlex
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=pathlib.Path)
    parser.add_argument("--wapp", type=pathlib.Path)
    parser.add_argument("--wapp-revision")
    parser.add_argument("--out", required=True, type=pathlib.Path)
    parser.add_argument("--lock-file", type=pathlib.Path, default=os.environ.get("HTTP_IR_VALIDATION_LOCK"))
    parser.add_argument("--legacy-snapshot", type=pathlib.Path)
    parser.add_argument("--legacy-cache", type=pathlib.Path)
    args = parser.parse_args()
    if bool(args.wapp) != bool(args.wapp_revision):
        parser.error("--wapp requires --wapp-revision")
    if not args.lock_file:
        parser.error("--lock-file or HTTP_IR_VALIDATION_LOCK is required")
    if bool(args.legacy_snapshot) != bool(args.legacy_cache):
        parser.error("--legacy-snapshot and --legacy-cache must be provided together")
    root = pathlib.Path(__file__).resolve().parents[1]
    out = args.out.resolve()
    if out.is_relative_to(root):
        parser.error("use an evidence directory outside the repository")
    out.mkdir(parents=True, exist_ok=False)
    go = shutil.which("go")
    if not go:
        parser.error("Go must be discoverable on PATH")
    flock = shutil.which("flock")
    if not flock:
        parser.error("system flock must be discoverable on PATH")
    env = dict(os.environ, GOMAXPROCS="2")
    for name in ("HTTP_IR_INCREMENTAL_BUNDLE", "HTTP_IR_INCREMENTAL_REPORT_DIR", "HTTP_IR_INCREMENTAL_WAPP", "HTTP_IR_INCREMENTAL_WAPP_REVISION"):
        env.pop(name, None)
    checks = []

    def run(name, command, extra_env=None, expected=0):
        command = [flock, "--exclusive", str(pathlib.Path(args.lock_file).resolve())] + command
        (out / (name + ".command")).write_text(shlex.join(command) + "\n")
        with (out / (name + ".stdout")).open("wb") as stdout, (out / (name + ".stderr")).open("wb") as stderr:
            code = subprocess.run(command, cwd=root, env=dict(env, **(extra_env or {})), stdout=stdout, stderr=stderr).returncode
        (out / (name + ".exit")).write_text(str(code) + "\n")
        checks.append({"check": name, "exit_code": code, "expected_exit_code": expected})
        (out / "checks.json").write_text(json.dumps(checks, indent=2) + "\n")
        print(name, "exit", code, flush=True)
        if code != expected:
            raise SystemExit(f"{name} failed; inspect its stdout/stderr")

    # Race covers the small state matrix and CLI; the larger saved corpus runs
    # separately without race to keep this shared-host correctness check light.
    run("targeted-race", [go, "test", "-race", "-p", "1", "-count=1", "-v", "./internal/httpfpir", "./cmd/http-fp-incremental"])
    corpus_env = {
        "HTTP_IR_INCREMENTAL_BUNDLE": str(args.bundle.resolve()),
        "HTTP_IR_INCREMENTAL_REPORT_DIR": str(out),
    }
    run("saved-corpus", [go, "test", "-p", "1", "-count=1", "-timeout", "45m", "-run", "^TestPassiveIncrementalSavedCorpus$", "-v", "./internal/httpfpir"], corpus_env)
    oracle_env = dict(corpus_env, HTTP_IR_INCREMENTAL_REPORT_DIR=str(out / "oracle"))
    if args.wapp:
        oracle_env.update(HTTP_IR_INCREMENTAL_WAPP=str(args.wapp.resolve()), HTTP_IR_INCREMENTAL_WAPP_REVISION=args.wapp_revision)
    run("full-oracle", [go, "test", "-p", "1", "-count=1", "-timeout", "45m", "-run", "^TestPassiveIncrementalSavedFullOracle$", "-v", "./internal/httpfpir"], oracle_env)
    binary = out / "http-fp-incremental"
    run("build", [go, "build", "-p", "1", "-o", str(binary), "./cmd/http-fp-incremental"])
    common = [str(binary), "--bundle", str(args.bundle.resolve()), "--cache", str(out / "cache"), "--verify-full", "--write-stage"]
    if args.wapp:
        common += ["--wapp", str(args.wapp.resolve()), "--wapp-revision", args.wapp_revision]
    if args.legacy_cache:
        run("seed-legacy-cache", [sys.executable, "-c", "import shutil,sys; shutil.copytree(sys.argv[1],sys.argv[2])", str(args.legacy_cache.resolve()), str(out / "cache")])
        run("reject-legacy-snapshot", common + ["--previous", str(args.legacy_snapshot.resolve()), "--out", str(out / "legacy-rejected")], expected=1)
        if "incompatible offline incremental contract" not in (out / "reject-legacy-snapshot.stderr").read_text():
            raise SystemExit("legacy snapshot was not explicitly rejected for its contract version")
        if (out / "legacy-rejected" / "snapshot.json").exists():
            raise SystemExit("incompatible legacy snapshot was materialized")
    run("first-import", common + ["--out", str(out / "first")])
    run("second-import", common + ["--previous", str(out / "first" / "snapshot.json"), "--out", str(out / "second")])
    audit_command = [sys.executable, str(root / "tools/http_ir_incremental_audit.py"), "--expected", str(out / "oracle/stage.json"), "--first", str(out / "first"), "--second", str(out / "second"), "--cache", str(out / "cache"), "--out", str(out / "artifact-audit.json")]
    if args.legacy_cache:
        audit_command += ["--legacy-snapshot", str(args.legacy_snapshot.resolve()), "--legacy-cache", str(args.legacy_cache.resolve())]
    run("artifact-audit", audit_command)
    first = json.loads((out / "first" / "summary.json").read_text())
    second = json.loads((out / "second" / "summary.json").read_text())
    if second["stats"]["AdapterCalls"] != 0:
        raise SystemExit("unchanged saved import called the converter")
    from http_ir_incremental_audit import digest
    summary = {
        "base_commit": "5a946900a09ee2f5caa9db64c191d052e45bb4c0",
        "base_tree": "da617b038c5b31831562017fa339c72a42e14fba",
        "legacy_candidate_commit": "1a0ea49c89117ecf7a6ed22c492a49272acc8f62",
        "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        "tree": subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=root, text=True).strip(),
        "worktree_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True).strip()),
        "go_version": subprocess.check_output([go, "version"], cwd=root, text=True).strip(),
        "bundle_sha256": digest(args.bundle),
        "wapp_sha256": digest(args.wapp) if args.wapp else None,
        "checks": checks,
        "system_flock_used_for_every_check": True,
        "artifact_audit": json.loads((out / "artifact-audit.json").read_text()),
        "first": first,
        "second": second,
        "scenarios": json.loads((out / "corpus-scenarios.json").read_text()),
        "snapshot_sha256": {name: digest(out / name / "snapshot.json") for name in ("first", "second")},
        "binary_sha256": digest(binary),
        "not_run": ["full root and independent-module race suites", "bench/run_benchmark.sh and bench/diff_baseline.go", "PG integration/publication/CAS/rollback", "browsers and isolation", "external tools, active templates, PoC, target scanning, cloud resources"],
        "performance": "Unmeasured; conversion/reuse counts are correctness observations. Cached portable IR still undergoes digest, version and regex validation; runtime compilation/index build is not cached here.",
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
