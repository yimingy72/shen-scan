# Obscura screenshot runtime

The optional renderer is [Obscura v0.2.8](https://github.com/h4ckf0r0day/obscura/releases/tag/v0.2.8), commit `2a79d28c6cca58949a96f54c859be32d075ee3e2`, plus the small `fetch-stylesheets.patch` shipped here. The resulting version is **0.2.8-shen.2**. `runtime.json` pins the source, patch digest, Rust toolchain and build features; Cargo's upstream lockfile is used unchanged. `LICENSE.obscura` is upstream's Apache-2.0 license.

Obscura is a Rust browser engine: V8 executes JavaScript, while its own CSS layout and CPU rasterizer capture the page. It does **not** launch Chromium or need Node.js. Our build enables `render`, without stealth or the optional WebGL helper. Browser compatibility is not equivalent to Chrome; fonts, CSS layout, canvas, media and Web APIs can differ.

The current pipeline uses native lossless WebP for this explicit backend; Chrome and headless-shell use WebP quality 75. Obscura's encoder rejects a quality parameter, so it is omitted for this backend without retrying another engine. See the [Stage A report](../browser/10x-stage-a.md) for current measurements and test boundaries. The older validation report below describes its original PNG pipeline. An available upstream binary does not establish validation of the pinned derivative or production isolation.

## Why a patched build

The official v0.2.8 binary's native stylesheet loader calls its HTTP client without CDP Fetch interception. A local fixture observed an unadmitted `/style.css` request. Reporting failure after that request would not establish isolation. This integration instead reuses upstream's existing intercepted script fetch for parser-discovered stylesheets and recursive `@import`, before opening a native socket. Dynamic links already use the intercepted JavaScript loader. The derivative also gates root ES modules, static dependencies and dynamic `import()` through that same request/oneshot mechanism in `module_loader.rs`. Fulfill consumes the controlled bytes; Fail, a missing/dropped consumer or resolver, and canceled futures cannot fall through to native transport. Continue overrides are explicitly unsupported. Regression tests use owned listeners and assert the module's JS/DOM initialization, not just PNG decoding.

Rod's Fetch subscription is enabled before event-listener registration and stays enabled until the isolated context is destroyed. This prevents event cleanup from sending Fetch.disable while modules remain paused. The upstream patch also fails a paused request when its last Fetch guard is removed, instead of synthesizing Continue. Resource failures and script load/unhandled execution errors make JS/DOM and screenshots partial. Go never issues Continue.

The production UID/firewall boundary remains mandatory for **all** renderer networking, including untested engine APIs. The patch does not replace it. The unmodified official binary is rejected by the installer and release builder. `download-upstream.sh` downloads a hash-verified baseline only for reproducing the original issue; it is not an installation path.

See the [local validation report](../../docs/validation/obscura/REPORT.md) for the exact tested coverage, screenshots, failures, commands and cold/reused timings. Keep **Chrome as the general-purpose default**: the Fetch fixes do not establish full browser conformance. Obscura can be explicitly enabled for workloads within the tested subset, after production isolation validation on the deployment host.

## Build, install and enable

Build on Linux amd64 with Rust **1.100.1**, Cargo, a C/C++ compiler/linker, git, Python 3 and standard shell tools. A first build downloads V8 and Cargo dependencies and takes substantial time/disk; build with one job on this 4 GB validation machine. Reuse the build directory for subsequent runs. No system settings need to change.

```sh
# Rust 1.100.1 must be selected on PATH; build.sh checks it.
flock /tmp/shen-scan-heavy-build.lock sh deploy/obscura/build.sh \
  /tmp/shen-obscura-build bin/obscura
sh deploy/obscura/verify.sh bin/obscura
```

Supported runtime installation: Linux amd64, Ubuntu 22.04+ or Debian 12+, glibc 2.35+, root, systemd, iptables/ip6tables and Python 3. The installer adds DejaVu system fonts. Chrome is not required for screenshot-bearing Obscura work; **JS/DOM-only tasks retain Chrome and require its separate installation**. Install both for mixed workloads.

```sh
sudo sh deploy/obscura/install.sh deploy/obscura bin/obscura
# From a release archive containing the built runtime:
# sudo sh ./obscura/install.sh ./obscura
```

Use only trusted local build output or an authenticated release bundle. Keep `obscura`, `obscura.sha256` and `runtime.json` together. The checksum detects changed bytes; it is not independent provenance. The installer checks the exact source/patch manifest, binary checksum and derivative version, then saves a root-owned checksum for every runtime preflight. It creates the readiness marker only after firewall verification succeeds. It never downloads an unpatched substitute or compiles code as root.

`deploy/build-release.sh` always packages the scripts, patch, source pin and license. When `bin/obscura/obscura` exists, or `OBSCURA_BINARY` points to a file named `obscura` beside its manifest/checksum, it verifies and includes that runtime. Otherwise installation requires a separately built runtime. The existing Agent bootstrap does not silently install or enable Obscura.

Set the environment **on the Agent**, then restart it so the capability cache and reusable helper refresh:

```ini
# /etc/systemd/system/scan-agent.service.d/screenshot.conf
[Service]
Environment=WEB_SCREENSHOT_ENGINE=obscura
```

```sh
sudo systemctl daemon-reload
sudo systemctl restart scan-agent
sudo env WEB_SCREENSHOT_ENGINE=obscura /path/to/web-probe-worker --capabilities
```

The capability response, Agent registration spec and heartbeat carry optional `js_dom_runtime` and `screenshot_runtime` objects with `engine`, `ready`, `version` and `unavailable_reason`. JS/DOM-only always describes Chrome; the screenshot field describes the selected engine, including combined work. A task refreshes only the engine it actually used. Legacy `browser_ready` is conservative: both selected workloads must be ready. Missing per-runtime information stays unknown; old Agents remain accepted. These diagnostics do not change task claiming or execution permits. This revision does not change Workers.tsx.

Use the existing screenshot checkbox. Control APIs, database schema, task derivation and frontend image routes remain compatible. `WEB_SCREENSHOT_ENGINE=chrome` or an unset value selects Chrome. Unknown values fail explicitly. With both JS/DOM and screenshot selected, both use the same Obscura page and evidence identifies the actual engine. There is no second hidden navigation or alternate-engine task.

To roll back, set `chrome`, restart the Agent and explicitly run a new authorized scan if needed. Existing failed/partial observations remain visible; no automatic fallback rewrites them or creates duplicate children. The comparison report includes the measured local cost of an explicit Obscura failure followed by a Chrome attempt.

## Bounds and failure behavior

- One resident renderer process, one CDP connection and a fresh incognito context per entry. Obscura remains serial; Chrome context concurrency is bounded to 1–4 by available memory and explicit configuration. Same-origin GET/HEAD requests use the existing Go transport with pinned IP/Host/SNI and admission. Request/body budgets remain enforced, so larger assets can make either engine partial.
- The dedicated `shen-browser` UID cannot initiate network connections. Only replies on loopback CDP port 19222 are allowed. Chrome and Obscura wrappers call the same IPv4/IPv6 firewall verifier. Missing permissions, readiness or rules fail closed before target HTTP. `--allow-private-network` lets the intercepted renderer represent authorized local targets; it grants no OS egress.
- Entry deadlines are bounded to 10 seconds for JS/DOM and 20 seconds when a screenshot is selected; a shorter requested deadline wins. Viewport is fixed at 1280×720 and screenshot size is at most 768 KiB. The launcher sets upstream `OBSCURA_RENDER_RESOURCE_DEADLINE_MS=1000` to drain pending render resources before capture, keeping Fetch admission active. Sampling uses DOMContentLoaded and a bounded settle window, capped at 2.5 seconds. Self-contained static documents use a 75 ms minimum; other pages use 400 ms. This is a first-screen observation, not an assertion that all future asynchronous content has loaded.
- Valid partial screenshots can be stored with explicit incomplete state. Invalid, truncated, wrong-sized or oversized PNG/WebP containers cannot be successful screenshots. Control revalidates pixels, dimensions, digest and dHash, creates a PNG thumbnail and serves the actual image MIME through the existing authenticated routes. Upload references require an acknowledged image in the same run; each screenshot retains its own ordinary task/attempt/parent fence and byte storage.
- The fixed-document lane rejects a document redirect. The HTTP parent normally resolves redirects first. **Obscura's fulfilled subresource redirects are unsupported**: their admitted first hop is recorded and the resource is failed explicitly before any destination fetch, including dynamically loaded CSS. Chrome can follow same-origin resource redirects within the existing request budget. Outside-origin resources, frames, workers, dialogs and budget exhaustion remain partial coverage.
- Cancellation recycles the renderer; helper cancellation kills its owned process group. Owned temporary profiles are removed on errors, close and idle recycling. The default page-count limit is 64 and RSS watermark is 768 MiB; restart waits for active leases to drain, while hard entry timeouts kill the process immediately. Idle expiry defaults to 15 seconds. The V8 heap flag is 128 MiB. These checks are **not a hard in-flight limit on native renderer memory**.
- Obscura's CDP version impersonates `Chrome/145`; evidence records the installed derivative's real version instead. It has no Chrome renderer sandbox: the dedicated UID and OS network boundary remain required. File access, stealth, persistent profile storage and the optional WebGL helper are not enabled.

## Validation boundaries

The opt-in local fixture suite launches owned renderers without the production UID/firewall setup. It can check engine compatibility, admitted HTTP, rendering and cancellation, but cannot certify kernel isolation. The earlier navigation test used a deny proxy and checked HTTP receipts. It is now named `TestObscuraProductionProxyBoundary`; passing it proves that proxy/wrapper path only, **not raw socket or kernel isolation**.

On an idle dedicated root host where the production installers have already configured the UID/firewall, run the separate read-only acceptance script first. It refuses a busy renderer UID, checks the installed rules and first OUTPUT jump, records counters before/after, and never installs users or changes rules. IPv4 and IPv6 fixtures first accept root TCP, TLS ClientHello and DNS-shaped UDP traffic; identical raw-socket probes under `shen-browser`, without any proxy, must receive no TCP accepts/datagrams and increment kernel REJECT counters. Starting the real wrapper **without a proxy** and receiving Browser.getVersion plus CDP ACCEPT counter growth is the positive control. The JSON includes the installed runtime manifest/version/hash. Use a new report path; failures are retained.

```sh
sudo python3 /usr/local/lib/shen-obscura/verify-isolation.py \
  --report /var/tmp/obscura-isolation-$(date +%s).json

# Separate proxy-path check; this is not a substitute for the script above.
cd cmd/web-probe-worker
sudo env PATH="$PATH" GOMAXPROCS=2 OBSCURA_PRODUCTION_TEST=1 \
  flock /tmp/shen-scan-heavy-build.lock go test -p=1 \
  -run '^TestObscuraProductionProxyBoundary$' -count=1 -v
```

This repository's local host has no root permission: UID socket/TLS/DNS/IPv6 denial, kernel counter growth, real wrapper CDP and root install/restart remain **unverified**. Do not enable Obscura in production until the dedicated-host acceptance passes and its evidence is reviewed. The UDP probe sends a DNS packet to an owned loopback port; it does not certify every resolver, browser API, container/network namespace or external route. A TLS ClientHello receipt is the positive fixture, not a completed TLS handshake. Run the engine fixtures under the production wrapper separately; user-space module/CSS tests cannot certify kernel enforcement. Chrome remains the default.

## Source references

At the pinned revision: [`fetch_stylesheets` and parser scripts](https://github.com/h4ckf0r0day/obscura/blob/2a79d28c6cca58949a96f54c859be32d075ee3e2/crates/obscura-browser/src/page.rs), [ES module loader](https://github.com/h4ckf0r0day/obscura/blob/2a79d28c6cca58949a96f54c859be32d075ee3e2/crates/obscura-js/src/module_loader.rs), [dynamic stylesheet loading](https://github.com/h4ckf0r0day/obscura/blob/2a79d28c6cca58949a96f54c859be32d075ee3e2/crates/obscura-js/js/bootstrap.js), [CDP version](https://github.com/h4ckf0r0day/obscura/blob/2a79d28c6cca58949a96f54c859be32d075ee3e2/crates/obscura-cdp/src/domains/browser.rs) and [dependency lock](https://github.com/h4ckf0r0day/obscura/blob/2a79d28c6cca58949a96f54c859be32d075ee3e2/Cargo.lock). Locked dependencies include V8 150.4.0, deno_core 0.412.0, taffy 0.12.1, tiny-skia 0.12.0, cosmic-text 0.14.2, reqwest 0.12.28, rustls 0.23.46 and tokio 1.53.3. No additional Go library is introduced.
