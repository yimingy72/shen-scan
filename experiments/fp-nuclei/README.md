# Stage A checkpoint: validation pending

The coordinator explicitly requested this local source checkpoint while Phase 0
holds the host CPU window. It is **not** the Stage A performance acceptance or a
completed prototype PK. No speedup, memory, recall, race-cleanliness or Keep Gate
claim is made from unexecuted tests.

Implemented source and checks:

- FPHub compiles literal non-root BaseURL/RootURL GETs into the existing response
  matcher index. Shared URL groups run with bounded concurrency; identical native
  requests continue through the existing request-identity cache/singleflight.
  EHole and Goby have passive matchers rather than active request definitions.
- Active units are retained after helper initialization. Fast/exhaustive policies
  travel in the existing frozen `web_scan_options.fingerprint_mode` object;
  missing mode preserves historical policy. The default options helper selects
  `fast-v1`; explicit older option objects retain their existing semantics.
  Passive product hints prioritize active work without treating absence as proof.
- Two random missing paths establish exact-body Soft-404 evidence. Matching
  non-root products become candidates and cannot trigger PoC derivation. Dynamic
  or incomplete controls fail open; all rules retain explicit execution outcomes.
- A canonical product directory and per-snapshot inverse index bind products and
  explicit `info.metadata.affected-versions` ranges. Numeric known safe versions
  can prune templates; unknown versions, invalid ranges and conflicting evidence
  retain them. Existing purpose/capability policy still excludes expensive
  headless/code/fuzz execution by default.
- Agent response microcache: 15-second TTL, 64 entries, 4 MiB aggregate payload
  and headers, 64 KiB bodies. Exact GET URL/header/IP and source task/attempt,
  run, worker/session identity are required. Cookies, authorization, custom state
  headers, conditional requests, private/no-store responses, truncated bodies and
  decoded compressed wire evidence are excluded. Cache hits repeat target guards
  and consume no HTTP permit because they send no packet. Different request
  headers intentionally miss; universal zero-repeat HTTP is not claimed.
- The experimental CLI clustered profile keeps up to 32 original single-request
  templates in one scoped process, groups by product binding, and fans out real
  exchange receipts to separately attributed template events. A capability gate
  prevents older Agents from claiming this profile. Legacy four-template batches
  keep their profile and receipt consumption rules. Scope proxies enforce the
  frozen request count before any network attempt.
- Prototype 1A is isolated in `cmd/poc-worker`; no SDK dependency enters the root
  Agent module. It is a local fixture worker only, pending measurement and either
  removal or production integration.

`compare.py` runs the same 32 read-only templates against one vulnerable and one
safe local endpoint through a shared 10-RPS scope proxy. It records per-epoch wall
time, matcher counts, actual requests and peak RSS; its parent starts/reaps process
groups and sanitizes child environments. The baseline uses the existing four-template unclustered CLI
batches; 1B launches the whole product bucket; 1A reuses its compiled SDK engine
for three epochs. Cold and warm costs must be reported separately.

After an explicit CPU-window release:

```sh
export GOTOOLCHAIN=local GOMAXPROCS=1
go test -race ./...
(cd cmd/fingerprint-worker && go test -race ./...)
(cd cmd/poc-worker && go test -race ./...)
(cd cmd/poc-worker && go build -p 1 -o ../../work/poc-worker .)
export POC_WORKER_BINARY="$PWD/work/poc-worker"
export NUCLEI_BINARY="$(command -v nuclei)"
python3 experiments/fp-nuclei/compare.py --out work/pk-results
NUCLEI_TEST_BINARY="$NUCLEI_BINARY" go test -race ./internal/agent -run 'TestRealNucleiCluster|TestRealNucleiBatch'
(cd cmd/fingerprint-worker && STAGE_A_FINGERPRINT_METRICS=1 go test -run '^TestStageAFingerprintMicrobenchmark$' -v)
```

Run the identical opt-in microbenchmark test source on the baseline tree too;
do not compare against invented per-rule network costs: the baseline already
deduplicates identical non-root requests in its transport.

An earlier non-race helper test run found a serial-group concurrency regression
in the first draft. The source was corrected to use four bounded group workers,
but that fix and all subsequent changes remain uncompiled/unverified at this
checkpoint. Root rulelib/evidence tests were started before the pause; they do
not constitute the required all-module race run. SDK dependency resolution
finished; its build was terminated as soon as the CPU reservation arrived.

Pending: actual 1A/1B matrix, winner selection and loser deletion, baseline/variant
request/time/RSS/recall measurements, complete race results, any fixes those
checks reveal, final Stage A commit/tree evidence and scratch cleanup.

待 Phase 0 合入 `main` 后接入官方 `bench/diff_baseline.go` 验收；Stage B must run
`bench/run_benchmark.sh` and the official diff before a separate Kill Gate.
