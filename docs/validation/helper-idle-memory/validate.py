#!/usr/bin/env python3
"""Local-only, one short shared lock per build/test command. No production calls."""
import datetime
import hashlib
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[3]
out = Path(os.environ.get("HELPER_VALIDATION_OUTPUT", root / ".cache/helper-idle-memory-r2")).resolve()
out.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, GOMAXPROCS="2", GOFLAGS="-p=1", GOMEMLIMIT="1500MiB",
           GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local")
env["TEST_WEB_PROBE_BINARY"] = str(out / "bin/web-probe-worker")
env["TEST_FINGERPRINT_BINARY"] = str(out / "bin/fingerprint-worker")
mode = sys.argv[1]
go = os.environ.get("VALIDATION_HELPER_GO" if mode == "build" else "VALIDATION_GO") or shutil.which("go")
if not go:
    raise SystemExit("set VALIDATION_GO and VALIDATION_HELPER_GO to installed /bin/go executables")
go = Path(go).resolve()
env["PATH"] = str(go.parent) + os.pathsep + env.get("PATH", "")
go_version = subprocess.check_output([str(go), "version"], env=env, text=True).strip()
if mode == "build":
    env["WEB_HELPERS_OUTPUT_DIR"] = str(out / "bin")
    command = ["sh", "deploy/build-web-helpers.sh"]
elif mode == "build-agent":
    command = ["go", "build", "-trimpath", "-o", str(out / "bin/scan-agent"), "./cmd/agent"]
elif mode in ("before", "focused", "race", "regression", "transactions", "switches", "fence", "review-fence", "targeted"):
    command = ["go", "test"]
    if mode == "before":
        baseline = out / "baseline"
        baseline.mkdir(exist_ok=True)
        replacements = {}
        for name in ("agent.go", "web_probe.go", "web_browser.go", "resource_linux.go", "resource_other.go"):
            path = "internal/agent/" + name
            (baseline / name).write_bytes(subprocess.check_output([
                "git", "show", "df098a8af8f23f93a8c8d40a7d08a9efb4d2df87:" + path], cwd=root))
            replacements[str(root / path)] = str(baseline / name)
        replacements[str(root / "internal/agent/helper_lifecycle.go")] = ""
        replacements[str(root / "internal/agent/helper_memory_sample_test.go")] = ""
        # Keep the original regression fixture with the original sampler protocol.
        for name in ("helper_idle_memory_test.go", "helper_lifecycle_test.go"):
            path = "internal/agent/" + name
            (baseline / name).write_bytes(subprocess.check_output([
                "git", "show", "4582ed9c02609e9c9672912debdb72d1942ea474:" + path], cwd=root))
            replacements[str(root / path)] = str(baseline / name)
        overlay = baseline / "overlay.json"
        overlay.write_text(json.dumps({"Replace": replacements}))
        command += ["-overlay", str(overlay)]
    if mode == "review-fence":
        overlay = out / "review-overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(root / "internal/agent/review_adapted_test.go"): str(root / "docs/validation/helper-idle-memory/revision-2/independent_review_adapted_test.go.txt")
        }}))
        command += ["-overlay", str(overlay)]
    if mode == "race":
        command += ["-race"]
    if mode == "switches":
        env["HTTP_FROZEN_RULES_OUTPUT"] = str(root / "docs/validation/http-nuclei-integration/artifacts/frozen-http-rules.json")
    pattern = {
        "before": "^TestHelperMemoryPressureRealWarmCycles$",
        "focused": "^TestHelperMemoryPressure",
        "race": "^Test(HelperMemoryPressure(Busy|Threshold)|HelperFreshSample|MemorySamplerReal|WebProbePool|ProcessGroup|ToolTracker|Linux)",
        "regression": "^Test(Fingerprint|HTTPFingerprints|ServiceFingerprints|RealWebProbeHelpers|WebProbe|P2|FullWebRealNavigation|HTTPPermit|HTTPSProxy|HTTPResponse|NormalizedWebResponse|HTTPX|RuleSet|Browser|Runtime|Chrome|Obscura|LegacyHelper|Screenshot|Resource|ProcessGroup|ToolTracker|Linux|HTTPConnection|ServicePreference|HeartbeatService)",
        "transactions": "^Test(BatchRetry|ReportingPermanent|BufferedResults|TaskExecutionTimeout|ClientCustomCA|TargetPolicy|HTTPRedirect|HTTPProtocolFallback|HTTPObservation|FetchHTTPOnce|HTTPAdmissionQueue|WebAdmission|ExecutionGuards)",
        "switches": "^Test(FrozenNucleiRealHelperSwitches|FullWeb(Admission|Identity|Controlled)|CandidateTechnology)",
        "fence": "^Test(HelperFreshSample|MemorySamplerReal)",
        "review-fence": "^TestReviewFreshSampleFence$",
        "targeted": "^Test(HTTPConnection|ServicePreference|HeartbeatService|BrowserSlot|ResourceParsers|AgentConcurrency|ExecutionGuards)",
    }[mode]
    command += ["./internal/agent", "-run", pattern, "-count=1", "-v", "-timeout=300s"]
else:
    raise SystemExit("usage: validate.py build|build-agent|before|focused|race|regression|transactions|switches|fence|review-fence|targeted")
started = datetime.datetime.now(datetime.timezone.utc).isoformat()
with (out / (mode + ".txt")).open("w") as log:
    result = subprocess.run(["flock", "/tmp/shen-scan-heavy-build.lock"] + command,
                            cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)
(out / (mode + ".exit")).write_text(str(result.returncode) + "\n")
artifacts = {}
for name in ("web-probe-worker", "fingerprint-worker", "scan-agent"):
    binary = out / "bin" / name
    if binary.is_file():
        info = subprocess.check_output([str(go), "version", "-m", str(binary)], env=env, text=True)
        artifacts[name] = {"sha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "buildinfo": info}
(out / (mode + ".command.json")).write_text(json.dumps({
    "started_utc": started, "finished_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "command": command, "exit_code": result.returncode,
    "test_cff_file": env.get("TEST_WEB_CFF_FILE", "single small fixture CFF"),
    "lock": "/tmp/shen-scan-heavy-build.lock", "GOMAXPROCS": 2, "GOFLAGS": "-p=1",
    "GOMEMLIMIT": "1500MiB", "GOPROXY": "off", "GOSUMDB": "off",
    "GOTOOLCHAIN": "local", "go_executable": str(go), "go_version": go_version,
    "PATH": env["PATH"], "artifacts": artifacts,
}, indent=2) + "\n")
print(f"{mode}: exit={result.returncode}; evidence={out / (mode + '.txt')}")
raise SystemExit(result.returncode)
