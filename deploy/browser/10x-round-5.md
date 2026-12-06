# Track 2 Round-5: protected WebP full-size screenshots

Reviewed base: 847301806343da0463213489ab63a8b1a7982eb5,
tree 5a5db21e6193c1e58c3158a8ee50966cccc238fe.
Round-4 found that the full-size image consumer rejected native WebP while PNG
thumbnails concealed the incompatibility. Independent Round-5 review is pending.

## Production repair and consumer audit

ProtectedImage now normalizes only the MIME essence (before semicolon parameters,
trimmed and lowercased) and compares it exactly with image/png and image/webp.
SVG, HTML, empty types, octet-stream, JPEG and prefix lookalikes remain rejected
with the existing screenshot-format error. The authenticated ApiClient.blob,
cancellation fence, object URL creation and revocation remain unchanged. The
Blob is not rewrapped or relabeled.

This is the only production code change. Both HTTP list and evidence drawer use
HTTPScreenshot. No other screenshot MIME gate, screenshot download suffix or
extension-dependent display consumer was found in web/. TaskTools and library
downloads export task summaries/rule data rather than screenshot images. The
surrounding Go reader uses the stored media_type and validates PNG/WebP bytes;
the legacy SQL/IPC png field name does not determine the response format.
Thumbnail generation and serving remain PNG. Full-size WebP retains image/webp,
X-Content-Type-Options: nosniff and Cache-Control: private, no-store.

cmd/server reads SCAN_STATIC_DIR (default web/dist) at runtime; it does not embed
frontend assets. deploy-platform stages that same directory. A fresh frontend
build and gzip generation succeeded, with no Go asset regeneration or source
change needed.

## Frontend regression

The existing npm test / Node test runner automatically discovers the new test.
It uses the same Playwright Core driver already used by repository UI validation
scripts, pinned as a development-only dependency. It launches google-chrome from
PATH or explicit CHROME_BIN; it downloads no browser and imports no test driver
into production code. Existing lockfile versions/platform metadata are retained.

The owned Vite fixture mounts the real HTTPScreenshot, Ant Design modal and
ApiClient. Only HTTP responses are controlled fixtures. Canvas generates real
two-pixel PNG/WebP bytes in memory; no image binary is added. The tests click the
actual modal trigger and require native image decoding, not just an img element.

The ten real-browser cases cover:

- WebP full-size modal, legacy PNG full-size modal and PNG thumbnail.
- WebP with MIME parameters, preserving the fetched Blob type/object URL.
- Rejection of SVG, HTML, octet-stream, empty MIME, JPEG and image/webp-extra.

Every screenshot fetch must carry the expected fixture Authorization header and
cancellation signal, and use the encoded protected thumbnail/original routes.
Accepted images must render through URL.createObjectURL and decode at the
expected dimensions. Rejected types must expose the exact existing format error
through the retry tooltip, without creating an object URL for the rejected Blob.
Unmount must revoke every created object URL. The browser must emit no pageerror.

An initial Chrome CLI prototype used virtual time and exposed a native thumbnail
decode scheduling race. It was removed in favor of the real-clock driver above;
no production behavior or assertion was weakened to hide that harness failure.

## Actual validation

Tools used: Node 22.23.5, npm 10.9.9, Chrome 158.0.8127.107, TypeScript 7.0.2,
Vite 8.3.4 and Playwright Core 1.57.0. Go checks use the existing root Go 1.25.3
with GOMAXPROCS=1 and -p 1. Frontend build worker concurrency was bounded with
RAYON_NUM_THREADS=1.

- The final real-browser tests against the reviewed component fail precisely on
  WebP and parameterized WebP: 17 pass, three failed actions (two children and
  their parent), zero skips, 13.623 seconds. PNG controls and rejected MIME cases
  pass. The reviewed component was restored only for that check and then replaced
  by the fixed source before final validation.
- Fixed-source complete npm test: 20 pass, zero fail/cancel/skip/todo, 5.667
  seconds. This includes the existing nine API/auth/session tests plus all ten
  new browser cases and their parent.
- Strict TypeScript for the test fixture and imported real components: PASS,
  including the repository's existing src/vite-env.d.ts CSS declarations.
- Complete npm run build: PASS, including application tsc --noEmit, Vite
  production output and gzip sidecars. Vite transformed 3,106 modules and built
  in 1.69 seconds. Its 500 kB chunk advisory remains visible in the full output;
  the ui chunk is 743.09 kB before gzip. No warning threshold was changed.
- Related Go race against an actual private native PostgreSQL: PASS, nine
  passing actions, zero failures/skips; Control 6.121 seconds and server 1.051
  seconds. It exercises real PNG/WebP storage and protected serving, legacy
  renderer artifacts and compressed static-asset revalidation. PostgreSQL is
  stopped after the check.

[Complete test/type/build/Go output](10x-round-5-tests.txt) retains both the final
driver's red run and the fixed-source green run. The workspace prefix in red
failure stack traces is replaced with <repo>, and trailing whitespace is removed
for patch hygiene; each included command's output is otherwise unchanged.

Reproduction (use a Node version supported by the locked Vite toolchain):

    cd web
    npm ci --no-audit --no-fund
    npm test
    node node_modules/typescript/bin/tsc --noEmit --target ES2022 \
      --module ESNext --moduleResolution Bundler --skipLibCheck --strict \
      --jsx react-jsx --esModuleInterop --lib ES2022,DOM,DOM.Iterable \
      src/vite-env.d.ts tests/fixtures/http-screenshot.tsx
    RAYON_NUM_THREADS=1 npm run build
    cd ..
    CONTROL_TEST_DATABASE_URL="$TEST_DB_URL" GOMAXPROCS=1 \
      "$ROOT_GO_BIN" test -race -p 1 -count=1 \
      -run 'TestScreenshotRendererArtifacts|TestPostgresScreenshotArtifactServing|TestSPACompressedAssetsAndRevalidation' \
      -v ./internal/control ./cmd/server

If Chrome is unavailable, the browser test reports an explicit prerequisite skip;
there were no skips in this machine's frontend or related Go checks. This is a
trusted local UI fixture, not production renderer OS-isolation certification.
No renderer/helper source changed or helper suite reran in this repair; earlier
privileged-launcher failures remain qualified in the previous reports. No
official benchmark ran, and no new performance acceptance is claimed.

## Scope and hygiene

AGENTS.md, IMPOSSIBLE.md, bench/ and all Go/other-track sources are unchanged.
No server MIME/header, image storage validation, PNG thumbnail behavior or
production security boundary is loosened. New tracked files contain no host
absolute path, credential or unexpected binary. Owned test/browser/PostgreSQL
and build scratch is cleaned before delivery; no push or PR.
