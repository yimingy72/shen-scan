# Obscura screenshot runtime

The optional renderer is [Obscura v0.2.8](https://github.com/h4ckf0r0day/obscura/releases/tag/v0.2.8), commit `2a79d28c6cca58949a96f54c859be32d075ee3e2`, plus the small `fetch-stylesheets.patch` shipped here. The resulting version is **0.2.8-shen.1**. `runtime.json` pins the source, patch digest, Rust toolchain and build features; Cargo's upstream lockfile is used unchanged. `LICENSE.obscura` is upstream's Apache-2.0 license.

Obscura is a Rust browser engine: V8 executes JavaScript, while its own CSS layout and CPU rasterizer produce PNG. It does **not** launch Chromium or need Node.js. Our build enables `render`, without stealth or the optional WebGL helper. Browser compatibility is not equivalent to Chrome; fonts, CSS layout, canvas, media and Web APIs can differ.

## Why a patched build

The official v0.2.8 binary's native stylesheet loader calls its HTTP client without CDP Fetch interception. A local fixture observed an unadmitted `/style.css` request. Reporting failure after that request would not establish isolation. This integration instead reuses upstream's existing intercepted script fetch for parser-discovered stylesheets and recursive `@import`, before opening a native socket. Dynamic links already use the intercepted JavaScript loader. The patch includes a regression test proving that fulfilled and rejected stylesheet requests do not reach an owned listener.

The production UID/firewall boundary remains mandatory for **all** renderer networking, including untested engine APIs. The patch does not replace it. The unmodified official binary is rejected by the installer and release builder. `download-upstream.sh` downloads a hash-verified baseline only for reproducing the original issue; it is not an installation path.

See the [local validation report](../../docs/validation/obscura/REPORT.md) for the exact tested coverage, screenshots, failures, commands and cold/reused timings. Keep **Chrome as the general-purpose default**: this patch addresses stylesheet interception, not full browser conformance. Obscura can be explicitly enabled for workloads within the tested subset, after production isolation validation on the deployment host.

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

Use the existing screenshot checkbox. Control APIs, database schema, task derivation and frontend image routes remain compatible. `WEB_SCREENSHOT_ENGINE=chrome` or an unset value selects Chrome. Unknown values fail explicitly. With both JS/DOM and screenshot selected, both use the same Obscura page and evidence identifies the actual engine. There is no second hidden navigation or alternate-engine task.

To roll back, set `chrome`, restart the Agent and explicitly run a new authorized scan if needed. Existing failed/partial observations remain visible; no automatic fallback rewrites them or creates duplicate children. The comparison report includes the measured local cost of an explicit Obscura failure followed by a Chrome attempt.

## Bounds and failure behavior

- One browser task per Agent and one renderer process, one CDP connection, fresh incognito context per entry. Same-origin GET/HEAD requests use the existing Go transport with pinned IP/Host/SNI, admission, at most 32 requests and four resource requests in flight. The existing 32 KiB resource/body bound remains, so larger assets can make either engine partial.
- The dedicated `shen-browser` UID cannot initiate network connections. Only replies on loopback CDP port 19222 are allowed. Chrome and Obscura wrappers call the same IPv4/IPv6 firewall verifier. Missing permissions, readiness or rules fail closed before target HTTP. `--allow-private-network` lets the intercepted renderer represent authorized local targets; it grants no OS egress.
- Entry deadline is at most 10 seconds, viewport is fixed at 1280×720 and PNG size is at most 768 KiB. The launcher sets upstream `OBSCURA_RENDER_RESOURCE_DEADLINE_MS=1000` to drain pending render resources before capture; this fixes the tested dynamic CSS background case, keeps Fetch admission active and is included in measured time. It does not add a fixed sleep. Capture waits for load and `requestIdleCallback` with a one-second deadline; combined JS/DOM work also samples DOMContentLoaded and +400 ms. This is a first-screen observation, not an assertion that all future asynchronous content has loaded.
- Valid partial PNGs can be stored with explicit incomplete state. Invalid, truncated, wrong-sized or oversized PNGs cannot be successful screenshots. Control revalidates pixels, dimensions and digest, creates a thumbnail and serves both through the existing authenticated image routes.
- The fixed-document lane rejects a document redirect. The HTTP parent normally resolves redirects first. **Obscura's fulfilled subresource redirects are unsupported**: their admitted first hop is recorded and the resource is failed explicitly before any destination fetch, including dynamically loaded CSS. Chrome can follow same-origin resource redirects within the existing request budget. Outside-origin resources, frames, workers, dialogs and budget exhaustion remain partial coverage.
- Cancellation recycles the renderer; helper cancellation kills its owned process group. Profiles under `/tmp/shen-browser-*` are removed on errors, close and idle recycling. Reuse is capped at 64 entries, checked against 768 MiB aggregate RSS between entries, and expires after one idle minute. The V8 heap flag is 128 MiB. These checks are **not a hard in-flight limit on native renderer memory**.
- Obscura's CDP version impersonates `Chrome/145`; evidence records the installed derivative's real version instead. It has no Chrome renderer sandbox: the dedicated UID and OS network boundary remain required. File access, stealth, persistent profile storage and the optional WebGL helper are not enabled.

## Validation boundaries

The opt-in local fixture suite launches owned renderers without the production UID/firewall setup. It can check engine compatibility, admitted HTTP, rendering and cancellation, but cannot certify kernel isolation. On a prepared root host, run the separate gate without weakening the wrapper:

```sh
cd cmd/web-probe-worker
sudo env PATH="$PATH" GOMAXPROCS=2 OBSCURA_PRODUCTION_TEST=1 \
  flock /tmp/shen-scan-heavy-build.lock go test -p=1 \
  -run '^TestObscuraProductionIsolation$' -count=1 -v
```

## Source references

At the pinned revision: [`fetch_stylesheets` and parser scripts](https://github.com/h4ckf0r0day/obscura/blob/2a79d28c6cca58949a96f54c859be32d075ee3e2/crates/obscura-browser/src/page.rs), [dynamic stylesheet loading](https://github.com/h4ckf0r0day/obscura/blob/2a79d28c6cca58949a96f54c859be32d075ee3e2/crates/obscura-js/js/bootstrap.js), [CDP version](https://github.com/h4ckf0r0day/obscura/blob/2a79d28c6cca58949a96f54c859be32d075ee3e2/crates/obscura-cdp/src/domains/browser.rs) and [dependency lock](https://github.com/h4ckf0r0day/obscura/blob/2a79d28c6cca58949a96f54c859be32d075ee3e2/Cargo.lock). Locked dependencies include V8 150.4.0, deno_core 0.412.0, taffy 0.12.1, tiny-skia 0.12.0, cosmic-text 0.14.2, reqwest 0.12.28, rustls 0.23.46 and tokio 1.53.3. No additional Go library is introduced.
