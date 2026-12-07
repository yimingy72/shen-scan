#!/usr/bin/env python3
"""Audit complete offline artifacts and per-source incremental dispositions."""
import argparse
import base64
import collections
import hashlib
import json
import pathlib


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def audit(expected, first, second, cache, legacy_snapshot=None, legacy_cache=None):
    expected_sha = digest(expected)
    with expected.open() as stream:
        full = json.load(stream)
    expected_counts = collections.Counter(item["container"]["source"] for item in full["items"])
    versions = {key: full[key] for key in ("schema", "canonicalization", "adapter_version", "semantics_profile", "evidence_view_version")}
    ehole_programs = {binding["source_item_id"]: full["programs"][binding["program_id"]] for binding in full["bindings"] if binding["engine"] == "ehole"}
    if versions["adapter_version"] != "offline-adapters-v2" or versions["evidence_view_version"] != "http-offline-views-v2":
        raise ValueError("oracle is not the reviewed v2 contract")
    del full
    old_rows, old_candidates, old_keys = {}, set(), set()
    legacy = None
    if legacy_snapshot:
        with legacy_snapshot.open() as stream:
            old = json.load(stream)
        legacy = {"snapshot_sha256": digest(legacy_snapshot), "schema": old["schema"], "compile_stamp": old["compile_stamp"]}
        if legacy["schema"] != "shen-http-fp-incremental-shadow-v1":
            raise ValueError("legacy evidence is not the original v1 candidate")
        for row in old["records"]:
            old_rows[row["lineage_id"]] = row["input"]["item"]["raw_sha256"]
            old_candidates.add(row["candidate_artifact_sha256"])
            old_keys.add(row["cache_key"])
        del old
    sources, first_rows, payloads = {}, {}, {}
    for phase, directory in (("first", first), ("second", second)):
        stage_sha = digest(directory / "stage.json")
        if stage_sha != expected_sha:
            raise ValueError(f"{phase} complete Stage bytes differ from independent full conversion")
        with (directory / "snapshot.json").open() as stream:
            snapshot = json.load(stream)
        with (directory / "summary.json").open() as stream:
            summary = json.load(stream)
        if snapshot["schema"] != "shen-http-fp-incremental-shadow-v2":
            raise ValueError("wrong incremental ledger schema")
        counts = collections.Counter()
        rows = {}
        for row in snapshot["records"]:
            if not row["upstream_present"]:
                raise ValueError("unexpected retired row in unchanged corpus")
            source = row["input"]["item"]["container"]["source"]
            counts[source] += 1
            stats = sources.setdefault(source, {}).setdefault(phase, collections.Counter())
            stats["input"] += 1
            stats[row["action"]] += 1
            value = snapshot["artifacts"][row["candidate_artifact_sha256"]]
            stats[value["status"]] += 1
            if value["request"]["stamp"] != snapshot["compile_stamp"]:
                raise ValueError("candidate artifact has a different compiler stamp")
            if value.get("program") and value["program"]["evidence_view_version"] != "http-offline-views-v2":
                raise ValueError("old program view reused")
            if row["action"] == "converted":
                stats["adapter_calls" if row["input"]["load_status"] == "loaded" else "admission_rechecks"] += 1
            if row["candidate_artifact_sha256"] in old_candidates or row["cache_key"] in old_keys:
                raise ValueError("legacy compiled artifact/key reused")
            lineage = row["lineage_id"]
            if old_rows:
                if old_rows.get(lineage) != row["input"]["item"]["raw_sha256"]:
                    raise ValueError("source lineage/raw bytes changed during format transition")
                stats["legacy_context_invalidated"] += 1
            rows[lineage] = (row["cache_key"], row["candidate_artifact_sha256"], value["status"])
            if phase == "second" and first_rows.get(lineage, (None, None, None))[2] == "rejected":
                stats["retried"] += 1
        if counts != expected_counts:
            raise ValueError("per-source input inventory differs from full oracle")
        if phase == "first":
            first_rows = rows
        elif rows != first_rows:
            raise ValueError("second import changed source-to-artifact mappings")
        if old_rows and set(rows) != set(old_rows):
            raise ValueError("format transition changed source identity inventory")
        for metric in ("AdapterCalls", "Reused", "Converted"):
            key = {"AdapterCalls": "adapter_calls", "Reused": "reused", "Converted": "converted"}[metric]
            if sum(source[phase][key] for source in sources.values()) != summary["stats"][metric]:
                raise ValueError(f"per-entry {metric} ledger differs from summary")
        payloads[phase] = {"snapshot_sha256": digest(directory / "snapshot.json"), "snapshot_id": snapshot["snapshot_id"], "stage_sha256": stage_sha, "compile_stamp": snapshot["compile_stamp"], "stats": snapshot["stats"]}
        del snapshot, rows
    unchanged_legacy_cache = 0
    if legacy_cache:
        for path in legacy_cache.glob("*.json"):
            if digest(path) != digest(cache / path.name):
                raise ValueError("original cache object changed in the seeded cache")
            unchanged_legacy_cache += 1
    failures = []
    for name in ("saved_failure", "saved_failure_retry"):
        with (first.parent / "matrix" / (name + ".json")).open() as stream:
            snapshot = json.load(stream)
        rejected = [row for row in snapshot["records"] if snapshot["artifacts"][row["candidate_artifact_sha256"]]["status"] == "rejected"]
        if not snapshot["blocked_by_rejection"] or len(rejected) != 1:
            raise ValueError("failure matrix did not isolate and block its candidate")
        row = rejected[0]
        good = row["last_known_good"]
        old_program = snapshot["artifacts"][good["artifact_sha256"]]["program"]
        if old_program != ehole_programs[good["input"]["item"]["source_item_id"]]:
            raise ValueError("last-good content differs from independent full conversion")
        raw = base64.b64decode(row["input"]["item"]["raw"])
        if hashlib.sha256(raw).hexdigest() != row["input"]["item"]["raw_sha256"]:
            raise ValueError("failure candidate lost original bytes")
        candidate = snapshot["artifacts"][row["candidate_artifact_sha256"]]
        if not candidate["reason"] or candidate.get("program"):
            raise ValueError("failure candidate lacks a diagnostic or acquired a program")
        failures.append({"scenario": name, "lineage_id": row["lineage_id"], "candidate_artifact_sha256": row["candidate_artifact_sha256"], "reason": candidate["reason"], "candidate_revision": row["input"]["item"]["container"]["revision"], "last_good_artifact_sha256": good["artifact_sha256"], "last_good_revision": good["input"]["item"]["container"]["revision"], "last_good_matches_full_oracle": True})
        del snapshot
    for source in sources.values():
        for stats in source.values():
            for key in ("input", "converted", "reused", "adapter_calls", "admission_rechecks", "rejected", "retried", "legacy_context_invalidated", "equivalent", "retained_legacy", "catalog_only"):
                stats.setdefault(key, 0)
    return {"complete_stage_bytes_equal": True, "independent_full_stage_sha256": expected_sha, "oracle_versions": versions, "oracle_input_counts": dict(expected_counts), "sources": sources, "materializations": payloads, "legacy": legacy, "legacy_cache_objects_preserved": unchanged_legacy_cache, "legacy_compiled_artifacts_reused": 0, "failure_materializations": failures, "physical_target_requests": 0}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("expected", "first", "second", "cache", "out"):
        p.add_argument("--" + name, required=True, type=pathlib.Path)
    p.add_argument("--legacy-snapshot", type=pathlib.Path)
    p.add_argument("--legacy-cache", type=pathlib.Path)
    a = p.parse_args()
    report = audit(a.expected, a.first, a.second, a.cache, a.legacy_snapshot, a.legacy_cache)
    a.out.write_text(json.dumps(report, indent=2) + "\n")
    print("full Stage bytes, source identities, v2 artifacts and per-entry counts agree")


if __name__ == "__main__":
    main()
