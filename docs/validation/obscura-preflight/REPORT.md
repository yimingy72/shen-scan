# Obscura preflight timeout repair — 2026-12-03

## Scope and baseline

- Clean starting HEAD: `b62c5540b29f9015517295048fb7be8b1f87d902`.
- Starting tree: `d45deff34e8f9eb088c076733a1d1ac955ab7d83`.
- Independent branch: `yimingy72/obscura-preflight-fix`; no applicable `AGENTS.md` found in the workspace or its ancestors. Delivery HEAD is supplied with the worker handoff (`git rev-parse HEAD`).
- Only Go preflight/capability budgets, subprocess cleanup, targeted tests and this evidence change. No runtime pin, Rust, patch, installer, wrapper, firewall, renderer launch logic, screenshot deadline, dependency or Chrome budget changes.
- No renderer was run by this worker. Production access was limited to reading the deployment worker's named evidence JSON files; no service, host configuration, or deployment was changed. No push/PR/merge.

## Production evidence and diagnosis

[production-summary.json](production-summary.json) preserves selected fields from the deployment worker's `capabilities-obscura.json`, `initial-browser-fixtures-summary.json`, `browser-fixtures-summary.json`, `obscura-preflight-timing.json` and `obscura-isolation.json`. The initial capabilities and both Obscura screenshot cases failed with `browser egress isolation verification failed: signal: killed`; screenshots made zero requests and produced no PNG.

The deployment worker reported a standalone successful wrapper check of **real 1.330s / user 1.208s** in its tool output (not in the JSON timing file). The later persisted checks took **0.802 / 0.838 / 0.825s**, all successful. With unchanged production code, later normal screenshots succeeded (9,777-byte PNG), and unsupported CSS redirects correctly produced partial screenshots (9,114-byte PNG). This is a load-sensitive deadline defect, not a permanently failing installation; occasional success does not remove the narrow 1s margin.

The wrapper hashes the approximately 119MB installed native binary on **both** preflight and subsequent launch. Native SHA `bf95dbbc3e102415b7441074cdbb888499c2861e3bed7d003e2f1847701034c5` was cross-checked against the committed `docs/validation/obscura/revision-2/obscura.sha256` and the deployment worker's actual isolation report. That report records `0.2.8-shen.2`, independent UID 997 and passed non-proxy kernel-isolation checks. The unchanged patch SHA is `46b9681c44f5efdd4385110625915e155b44b2fe307db199f35f11ae2e2e489c`. Local synthetic tests below are not a new production SHA or firewall verification.

## Complete budget chain

| Layer | Before | After / rationale |
| --- | --- | --- |
| `browserIsolatedLauncherFor` → wrapper check | 1s | Obscura **3s**; Chrome stays 1s. About 2.25× the observed 1.330s, bounded and sufficient for a 2.2s regression probe. |
| `rendererCapabilityStatus` | 2s per runtime | Obscura **4s**, including check and cleanup; Chrome stays 2s. |
| `browserCapabilityStatus` | Sequential Chrome, then selected screenshot runtime | Still sequential; Obscura selection allows 2s + 4s. Default Chrome is checked only once. |
| Agent `browserAvailability` subprocess | 3s | Obscura selection **7s** = 2s + 4s + 1s helper/JSON margin; default/Chrome/invalid selection stays 3s. Existing process-group cancellation and lifetime cache retained. |
| CLI `--capabilities` | Background parent; per-runtime bounds | No hidden enclosing CLI deadline. Agent's 7s budget encloses the combined checks. |
| Renderer startup after preflight | 4s | Unchanged launch select / WebSocket handshake / version context; includes wrapper's second SHA verification. Native `launch.py` also has a 3s ready-file wait inside this 4s window. |
| `probeBrowser` / `runBrowser` screenshot | 10s | Unchanged. Planned preflight + launch budgets are 3s + 4s, leaving roughly 3s for page/capture; earlier parent or entry deadline still wins. This is not a guarantee that all cold starts/pages finish. |
| Agent screenshot admission / IPC | 10s / 11s | Unchanged, including IPC overhead. JS-only remains 5s / 6s. |
| Control cumulative browser budget | 30s from first start | Unchanged across attempts; no retries or budget resets added. |

The native 3s ready-file wait starts **after** the second SHA; it is not another 3s added to the helper's 4s launch context. The unchanged Rod `engine.Connect()` discovery acknowledgement uses the runtime's background context rather than that launch context; a stalled acknowledgement relies on the Agent's outer 11s IPC process-group stop. Therefore 3s + 4s describes the planned cold-start budgets, not a new hard bound on every existing CDP call. This preflight repair does not change that existing renderer/CDP lifecycle behavior.

Other `--capabilities` calls in `internal/agent/web_probe.go` (`webProbeProcess.start`, `discoverWebCapabilitiesFull`, `discoverFullExecutionProfile`) intentionally pass only `NO_COLOR=1`, without `WEB_SCREENSHOT_ENGINE`; those helpers inspect default Chrome only and retain their existing 3s limits. Fingerprint-only capability queries are unrelated. Agent registration queries browser availability **before** its HTTP request; heartbeat uses the cached result before starting its HTTP deadline, so the 5s HTTP-client timeout does not truncate the new 7s discovery budget.

## Failure semantics and implementation

`browserIsolationCheck` extracts the existing command/proof block for direct regression coverage. Production still checks the absolute, root-owned, executable, non-group/world-writable wrapper first, and still requires root helper, verified `uid-firewall-v1` proof, nonzero renderer UID, fixed CDP port, and successful profile ownership transfer. The original size/final-line proof validation and wrapper exit-status requirement remain. Installation marker/manifest, SHA verification, independent UID and both firewall chains stay in the unchanged deployment scripts.

Obscura cancellation now stops each trusted preflight parent before enumerating/killing its descendants and kills/waits for the direct wrapper. This uses the existing gopsutil dependency, keeps the inherited Agent process group (so outer helper termination still covers the check), and caps inherited-pipe draining with `WaitDelay=100ms`. The 3s is the execution deadline; process teardown has a small additional cost (about 46ms in the final local boundary test). The 4s/7s capability envelopes include cleanup margin. The finite root-owned check tree is not a renderer lifecycle mechanism. Parent cancellation/deadline is preserved via `context.Cause`; no retries, bypass, digest cache or new configuration exists.

`rendererCapabilityStatusWithLauncher` exposes the existing capability body to tests; production always reaches it through the unchanged Linux/root guards and uses the real isolated launcher. No runtime test override was added.

## Local evidence

Tests/builds used Go **1.26.0**, `GOMAXPROCS=2`, `-p=1`, with each heavy section held under `flock /tmp/shen-scan-heavy-build.lock` and released on completion. Initial/final outputs and command exit codes are in [evidence](evidence); additional intermediate logs and the full read-only production JSON copy are in ignored `.cache/obscura-preflight/` in the author workspace.

| Check | Result |
| --- | --- |
| Before: 2.2s wrapper, otherwise valid proof, original 1s command budget | **Exit 1**; `signal: killed`, UID 0. Return took 2.204s because the orphaned sleep still held the output pipe. Only the original command/proof block had been mechanically extracted at this point; budgets/command cancellation were unchanged. [Log](evidence/before.txt) |
| After: identical slow proof | **Pass**, UID 997, 2.203s. |
| Real capability body with actual slow subprocess/proof, only ownership/chown replaced by fixture | **Pass**, ready=true, 2.203s; temporary profile removed. |
| 30s nested wrapper/check child/grandchild | **Rejected** at 3.046s; all three recorded PIDs disappeared (not merely signalled). |
| 250ms external deadline / explicit cancellation after child startup | **Rejected** in 289ms / 50ms; all recorded PIDs disappeared. |
| Missing wrapper, checksum mismatch, nonzero exit after valid proof, malformed/unverified/root-UID/wrong-port/wrong-isolation proof | **Rejected**, no UID accepted. |
| Real `webProbeCapabilities` and `probeBrowser` screenshot initialization in private user/mount namespaces | **Pass**: 2.2s then exit 23 remains the failure in both consumers instead of premature timeout. Screenshot remains `browser-unavailable`, failed, zero requests; profiles/proxy/runtime cleaned. No renderer/native execution. |
| Agent helper fixture taking 3.3s for combined readiness | **Pass**, ready and cached; demonstrates the old outer 3s limit is gone for Obscura. |
| Agent helper hanging for 30s | **Rejected** at 7.001s, both runtime statuses unavailable. |
| Chrome selection, independent readiness, legacy status, registered/heartbeat status, screenshot configuration, queued cancellation and process-group tests | **Pass**. |
| Helper and Agent builds; `git diff --check` | **Exit 0**. |

Full helper/final checks: [final-checks.txt](evidence/final-checks.txt), exit **0**. Agent checks: [agent-after.txt](evidence/agent-after.txt), exit **0**. Final locally built binary hashes (validation artifacts, not a deployed release):

- helper: `4f2209021b9f6ac6fd48db3b01418d5b6fce3878e7659049a3fdedba79debc7e`
- Agent: `ef686e0e62073171291c4b91548b544305ea2d8b0490b392fe0530295bac39f2`

Re-run from the repository root with Go 1.26.0 on `PATH`:

```sh
mkdir -p .cache/obscura-preflight
flock /tmp/shen-scan-heavy-build.lock sh -ec '
  export GOMAXPROCS=2
  cd cmd/web-probe-worker
  go test -p=1 -count=1 -run "^(TestObscuraPreflight|TestObscuraCapability|TestRendererCapabilityMatrix|TestWebProbeCapabilitiesWithoutBrowser|TestScreenshotConfigurationFailsClosed|TestScreenshotQueuedCancellation|TestBrowserIsolationUnavailable)" -v .
  go build -p=1 -o ../../.cache/obscura-preflight/web-probe-worker .
'
flock /tmp/shen-scan-heavy-build.lock sh -ec '
  export GOMAXPROCS=2
  go test -p=1 -count=1 -run "^(TestObscuraCapabilityQuery|TestScreenshotEngineReachesHelperAndCapabilityQuery|TestRuntimeCapability|TestBrowser|TestProcessGroup|TestChromeTasksUpdateTheSharedChromeRuntime|TestLegacyHelperDoesNotProveBothRuntimes)" -v ./internal/agent ./internal/webevidence
  go build -p=1 -o .cache/obscura-preflight/agent ./cmd/agent
'
git diff --check
```

The namespace consumer test skips explicitly if Linux user/mount namespaces are unavailable; it **ran and passed here**. The positive proof fixture does not exercise root ownership or a real installed runtime, while the namespace negative consumers exercise the actual fixed-path/root-owned wrapper checks. The production positive test remains a deployment responsibility.

## Handoff and remaining deployment checks

After independent review and coordinator publication of a fixed main HEAD, the existing deployment worker should build/update **both helper and Agent** (the enclosing Agent budget changed), then verify the actual installed 119MB checksum/preflight under representative load, `--capabilities` with Obscura selected, Agent-advertised per-runtime readiness, and normal/redirect screenshot fixtures. Preserve the initial failures and same-build successes above as comparison. Confirm failed checks/cancellation leave no processes and confirm default Chrome remains selected/healthy. A positive production run must use the unchanged pinned `0.2.8-shen.2` native SHA and existing UID/firewall isolation. Do not infer production success from the local delayed fixtures or deploy the author's unreviewed binaries.
