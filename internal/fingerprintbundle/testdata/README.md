# Baseline package fixtures

These exact v1/v2 JSON packages and identity receipts were produced by the independent HTTP reviewer using the complete `4f1095af61fd0be47aa883111b8f8f2c216a6749` baseline preparers (`prepareLegacyBundle` / `prepareBundle`). They contain a single local `old-token` native rule. They were copied unchanged from `http-review/review-evidence/fixtures/old-v{1,2}{,-identity}.json`; no current compiler regenerated them.

The much larger original public v2 package is retained in the independent review material, not duplicated here. Set `BASELINE_PUBLIC_BUNDLE` to that `old-public-v2.json` to run its real helper rejection and PostgreSQL reimport/recovery test. Its actual baseline digest/manifest are also recorded in `docs/validation/http-fingerprints/review-fixes/baseline-public-identity.json` (recomputed with the baseline's own package code). All execution fixtures are loopback or zero-network response replay.
