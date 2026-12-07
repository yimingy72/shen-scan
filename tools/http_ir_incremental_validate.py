#!/usr/bin/env python3
"""Serial, offline validation of saved passive imports; no performance claims."""
import argparse
import hashlib
import json
import os
import pathlib
import shlex
import shutil
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=pathlib.Path)
    parser.add_argument("--wapp", type=pathlib.Path)
    parser.add_argument("--wapp-revision")
    parser.add_argument("--out", type=pathlib.Path, default=pathlib.Path("verification/http-ir-incremental"))
    args = parser.parse_args()
    if bool(args.wapp) != bool(args.wapp_revision):
        parser.error("--wapp requires --wapp-revision")
    root = pathlib.Path(__file__).resolve().parents[1]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    go = shutil.which("go")
    if not go:
        parser.error("Go must be discoverable on PATH")
    env = dict(os.environ, GOMAXPROCS="2")
    env.pop("HTTP_IR_INCREMENTAL_BUNDLE", None)
    env.pop("HTTP_IR_INCREMENTAL_REPORT_DIR", None)
    checks = []

    def run(name, command, extra_env=None):
        (out / (name + ".command")).write_text(shlex.join(command) + "\n")
        with (out / (name + ".stdout")).open("wb") as stdout, (out / (name + ".stderr")).open("wb") as stderr:
            code = subprocess.run(command, cwd=root, env=dict(env, **(extra_env or {})), stdout=stdout, stderr=stderr).returncode
        (out / (name + ".exit")).write_text(str(code) + "\n")
        checks.append({"check": name, "exit_code": code})
        (out / "checks.json").write_text(json.dumps(checks, indent=2) + "\n")
        print(name, "exit", code, flush=True)
        if code:
            raise SystemExit(f"{name} failed; inspect its stdout/stderr")

    # Race covers the small state matrix and CLI; the larger saved corpus runs
    # separately without race to keep this shared-host correctness check light.
    run("targeted-race", [go, "test", "-race", "-p", "1", "-count=1", "-v", "./internal/httpfpir", "./cmd/http-fp-incremental"])
    run("saved-corpus", [go, "test", "-p", "1", "-count=1", "-timeout", "30m", "-run", "^TestPassiveIncrementalSavedCorpus$", "-v", "./internal/httpfpir"], {
        "HTTP_IR_INCREMENTAL_BUNDLE": str(args.bundle.resolve()),
        "HTTP_IR_INCREMENTAL_REPORT_DIR": str(out),
    })
    binary = out / "http-fp-incremental"
    run("build", [go, "build", "-p", "1", "-o", str(binary), "./cmd/http-fp-incremental"])
    common = [str(binary), "--bundle", str(args.bundle.resolve()), "--cache", str(out / "cache"), "--verify-full"]
    if args.wapp:
        common += ["--wapp", str(args.wapp.resolve()), "--wapp-revision", args.wapp_revision]
    run("first-import", common + ["--out", str(out / "first")])
    run("second-import", common + ["--previous", str(out / "first" / "snapshot.json"), "--out", str(out / "second")])
    first = json.loads((out / "first" / "summary.json").read_text())
    second = json.loads((out / "second" / "summary.json").read_text())
    if second["stats"]["AdapterCalls"] != 0:
        raise SystemExit("unchanged saved import called the converter")
    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    summary = {
        "base_commit": "ac3dc49a84a5fcdb1738065e97f9467b248b60bd",
        "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        "tree": subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=root, text=True).strip(),
        "worktree_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True).strip()),
        "go_version": subprocess.check_output([go, "version"], cwd=root, text=True).strip(),
        "bundle_sha256": digest(args.bundle),
        "wapp_sha256": digest(args.wapp) if args.wapp else None,
        "checks": checks,
        "first": first,
        "second": second,
        "scenarios": json.loads((out / "corpus-scenarios.json").read_text()),
        "snapshot_sha256": {name: digest(out / name / "snapshot.json") for name in ("first", "second")},
        "not_run": ["full root and independent-module race suites", "bench/run_benchmark.sh and bench/diff_baseline.go", "PG integration/publication/CAS/rollback", "browsers and isolation", "external tools, active templates, PoC, target scanning, cloud resources"],
        "performance": "Unmeasured; conversion/reuse counts are correctness observations. Cached portable IR still undergoes digest, version and regex validation; runtime compilation/index build is not cached here.",
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
