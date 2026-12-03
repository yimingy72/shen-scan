#!/usr/bin/env python3
"""Local-only, one short shared lock per build/test command. No production calls."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[3]
out = root / ".cache/helper-idle-memory"
out.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, GOMAXPROCS="2", GOFLAGS="-p=1", GOMEMLIMIT="1500MiB",
           GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local")
env["TEST_WEB_PROBE_BINARY"] = str(out / "bin/web-probe-worker")
env["TEST_FINGERPRINT_BINARY"] = str(out / "bin/fingerprint-worker")
mode = sys.argv[1]
if mode == "build":
    env["WEB_HELPERS_OUTPUT_DIR"] = str(out / "bin")
    command = ["sh", "deploy/build-web-helpers.sh"]
elif mode == "build-agent":
    command = ["go", "build", "-trimpath", "-o", str(out / "bin/scan-agent"), "./cmd/agent"]
elif mode in ("before", "focused", "race", "regression", "transactions", "switches"):
    command = ["go", "test"]
    if mode == "before":
        baseline = out / "baseline"
        baseline.mkdir(exist_ok=True)
        replacements = {}
        for name in ("agent.go", "web_probe.go", "web_browser.go"):
            path = "internal/agent/" + name
            (baseline / name).write_bytes(subprocess.check_output([
                "git", "show", "df098a8af8f23f93a8c8d40a7d08a9efb4d2df87:" + path], cwd=root))
            replacements[str(root / path)] = str(baseline / name)
        replacements[str(root / "internal/agent/helper_lifecycle.go")] = ""
        overlay = baseline / "overlay.json"
        overlay.write_text(json.dumps({"Replace": replacements}))
        command += ["-overlay", str(overlay)]
    if mode == "race":
        command += ["-race"]
    if mode == "switches":
        env["HTTP_FROZEN_RULES_OUTPUT"] = str(root / "docs/validation/http-nuclei-integration/artifacts/frozen-http-rules.json")
    pattern = {
        "before": "^TestHelperMemoryPressureRealWarmCycles$",
        "focused": "^TestHelperMemoryPressure",
        "race": "^Test(HelperMemoryPressure(Busy|Threshold)|WebProbePool|ProcessGroup|ToolTracker|Linux)",
        "regression": "^Test(Fingerprint|HTTPFingerprints|ServiceFingerprints|RealWebProbeHelpers|WebProbe|P2|FullWebRealNavigation|HTTPPermit|HTTPSProxy|HTTPResponse|NormalizedWebResponse|HTTPX|RuleSet|Browser|Runtime|Chrome|Obscura|LegacyHelper|Screenshot|Resource|ProcessGroup|ToolTracker|Linux|HTTPConnection|ServicePreference|HeartbeatService)",
        "transactions": "^Test(BatchRetry|ReportingPermanent|BufferedResults|TaskExecutionTimeout|ClientCustomCA|TargetPolicy|HTTPRedirect|HTTPProtocolFallback|HTTPObservation|FetchHTTPOnce|HTTPAdmissionQueue|WebAdmission|ExecutionGuards)",
        "switches": "^Test(FrozenNucleiRealHelperSwitches|FullWeb(Admission|Identity|Controlled)|CandidateTechnology)",
    }[mode]
    command += ["./internal/agent", "-run", pattern, "-count=1", "-v", "-timeout=300s"]
else:
    raise SystemExit("usage: validate.py build|build-agent|before|focused|race|regression|transactions|switches")
started = datetime.datetime.now(datetime.timezone.utc).isoformat()
with (out / (mode + ".txt")).open("w") as log:
    result = subprocess.run(["flock", "/tmp/shen-scan-heavy-build.lock"] + command,
                            cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)
(out / (mode + ".exit")).write_text(str(result.returncode) + "\n")
(out / (mode + ".command.json")).write_text(json.dumps({
    "started_utc": started, "finished_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "command": command, "exit_code": result.returncode,
    "test_cff_file": env.get("TEST_WEB_CFF_FILE", "single small fixture CFF"),
    "lock": "/tmp/shen-scan-heavy-build.lock", "GOMAXPROCS": 2, "GOFLAGS": "-p=1",
    "GOMEMLIMIT": "1500MiB", "GOPROXY": "off", "GOSUMDB": "off",
}, indent=2) + "\n")
print(f"{mode}: exit={result.returncode}; evidence={out / (mode + '.txt')}")
raise SystemExit(result.returncode)
