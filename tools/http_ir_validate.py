#!/usr/bin/env python3
"""Run the phase-one offline checks serially; keep large artifacts untracked."""
import argparse
import json
import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wapp", required=True, type=pathlib.Path)
    parser.add_argument("--nuclei-root", required=True, type=pathlib.Path)
    parser.add_argument("--nuclei-revision", default="unverified-local-directory")
    parser.add_argument("--export", type=pathlib.Path)
    parser.add_argument("--out", type=pathlib.Path, default=pathlib.Path("verification/http-ir-offline"))
    args = parser.parse_args()
    root = pathlib.Path(__file__).resolve().parents[1]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    go = shutil.which("go")
    if not go:
        parser.error("Go must be discoverable on PATH")
    env = dict(os.environ, HTTP_IR_REPORT_DIR=str(out))
    env.pop("HTTP_IR_STAGE", None)
    results = []

    def run(name, command, cwd=root):
        started = time.monotonic()
        (out / (name + ".command")).write_text(shlex.join(command) + "\n")
        with (out / (name + ".stdout")).open("wb") as stdout, (out / (name + ".stderr")).open("wb") as stderr:
            code = subprocess.run(command, cwd=cwd, env=env, stdout=stdout, stderr=stderr).returncode
        (out / (name + ".exit")).write_text(str(code) + "\n")
        results.append({"check": name, "exit_code": code, "wall_seconds_shared_host": round(time.monotonic() - started, 3)})
        print(name, "exit", code, flush=True)
        (out / "checks.json").write_text(json.dumps(results, indent=2) + "\n")
        if code:
            raise SystemExit(f"{name} failed; inspect its stdout/stderr in the output directory")

    run("root-race", [go, "test", "-race", "-p", "1", "-count=1", "./internal/httpfpir", "./cmd/http-fp-offline"])
    run("prepare", [go, "test", "-p", "1", "-count=1", "-run", "^TestHTTPIRPrepare$", "-v", "."], root / "cmd/fingerprint-worker")
    run("convert", [go, "run", "./cmd/http-fp-offline", "--bundle", str(out / "bundle.json"), "--wapp", str(args.wapp.resolve()), "--nuclei-root", str(args.nuclei_root.resolve()), "--nuclei-revision", args.nuclei_revision, "--out", str(out)])
    env["HTTP_IR_STAGE"] = str(out / "stage.json")
    worker_pattern = "^(TestHTTPIR(CorpusParity|NucleiParity|NucleiViewParity|NucleiMultiPathRemainsLegacy|ReviewRegressionParity|RegressionParity)|TestFullPublicHTTPBundle|TestPassivePreservesRequestScopeCaseAndNegative|TestEHoleRegexEscapeAndNativeIconPath|TestStrictSourceValidationReportsDroppedFields|TestGobyCandidatesPreserveBooleanSemantics|TestGobyEmbeddedRDPIsCandidateWithoutChangingMatches)$"
    run("worker-race", [go, "test", "-race", "-p", "1", "-count=1", "-timeout", "45m", "-run", worker_pattern, "-v", "."], root / "cmd/fingerprint-worker")
    run("browserfp-race", [go, "test", "-race", "-p", "1", "-count=1", "-v", "./browserfp"], root / "cmd/web-probe-worker")
    if args.export:
        sys.dont_write_bytecode = True
        from http_ir_export_gap import summarize
        (out / "export-gaps.json").write_text(json.dumps(summarize(args.export), indent=2) + "\n")
    summary = {
        "baseline": "9338281fc501eb1b3e0d796dcec04da0afcf3c85",
        "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        "worktree_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True).strip()),
        "checks": results,
        "root_go_version": subprocess.check_output([go, "version"], cwd=root, text=True).strip(),
        "web_module_go_version": subprocess.check_output([go, "version"], cwd=root / "cmd/web-probe-worker", text=True).strip(),
        "coverage": json.loads((out / "coverage.json").read_text()),
        "parity": {name: json.loads((out / name).read_text()) for name in ["worker-parity.json", "nuclei-parity.json", "wapp-parity.json"]},
        "not_run": ["full root and independent-module race suites", "bench/run_benchmark.sh and bench/diff_baseline.go", "PG integration", "actual browser/Chrome/Obscura collection and isolation", "external tools", "active HTTP scheduling and real target scans"],
        "performance": "Shared-host check wall time only; matcher speedup, RSS/PSS/peak, full-pipeline memory and operating-system benefits remain unmeasured.",
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
