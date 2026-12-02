Pinned SDK overrides

The modules are source copies of github.com/chainreactors/fingers
v1.2.2-0.20260927063431-e870395e8984 and github.com/chainreactors/neutron
v0.1.1-0.20260714062907-716c6b167cb6. Upstream tests, testdata, examples,
docs and the two neutron verification executables are omitted. Embedded
resources and the available subcomponent license notices remain. This copied
tree has no fingers or neutron root LICENSE: the MIT notices under
fingers/wappalyzer and neutron/common/dsl do not license all aggregated
fingerprint data. See internal/rulesource/fingers.go (FingersNotice) and
docs/HTTP_FINGERPRINT_REVIEW.md for the recorded provenance and gaps. go.mod
replaces only these pinned modules.

Local changes preserve original fingerprint and neutron template execution:
- strict FingerprintHub loader errors instead of silently skipping records;
- associated icon evidence for native fingers and FingerprintHub AND/OR rules;
- real HTML title extraction for EHole title rules;
- neutron regex fallback to the already pinned regexp2 dependency for extended
  PCRE constructs unsupported by Go regexp;
- whole-template IDs, controlled transport/context entry point and cancellation;
- remove unsafe URL.Path-only FingerprintHub transport cache (no shared cache);
- bounded response decoding before active evidence reaches matcher execution;
- passive method/path/request-chain boundaries and original per-matcher casing;
- native nested favicon/path support and source-record hashes before compilation;
- EHole regex case folding without rewriting escape classes;
- Neutron header blocks retain HTTP field names (only DSL variable names normalize).

To reconstruct the exact upstream baseline, use `go mod download -json` with
those versions, copy the resulting Dir to a writable directory, omit the same
nonruntime files, and compare against this directory. No module-cache file is
modified. The source/resource versions above remain pinned for reproducibility.
