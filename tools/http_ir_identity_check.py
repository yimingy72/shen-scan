#!/usr/bin/env python3
"""Normal-CLI assertions for ambiguous passive member state ownership."""
import argparse
import base64
import copy
import gzip
import hashlib
import json
import pathlib
import shlex
import subprocess


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=pathlib.Path)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    parser.add_argument("--legacy-review-dir", type=pathlib.Path)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    root = pathlib.Path(__file__).resolve().parents[1]
    template = json.loads((root / "internal/fingerprintbundle/testdata/baseline-v2.json").read_text())
    cache, results = out / "cache", {}
    encode = lambda b: base64.b64encode(b).decode()

    def rule(name, word):
        return {"cms": name, "method": "keyword", "location": "body", "keyword": [word]}

    def bundle(name, values):
        p = copy.deepcopy(template)
        raw = json.dumps({"fingerprint": values}, separators=(",", ":")).encode()
        packed = gzip.compress(raw, mtime=0)
        sha = lambda b: hashlib.sha256(b).hexdigest()
        p["source"]["revision"] = hashlib.sha1(name.encode()).hexdigest()  # Synthetic fixture, not an upstream commit.
        p["files"]["resources/ehole.json.gz"] = {"raw": encode(packed), "raw_sha256": sha(packed), "decoded_sha256": sha(raw), "decoded_bytes": len(raw), "effective": encode(raw), "effective_sha256": sha(raw)}
        p["validation"]["ehole"].update(total=len(values), loaded=len(values))
        path = out / (name + ".bundle.json")
        path.write_text(json.dumps(p, separators=(",", ":")))
        return path

    def rows(snapshot):
        return [r for r in snapshot["records"] if r["input"]["item"]["container"]["source"] == "ehole"]

    def raw(row):
        return json.loads(base64.b64decode(row["input"]["item"]["raw"]))

    def actual(snapshot):
        result = []
        for r in rows(snapshot):
            a = snapshot["artifacts"][r["candidate_artifact_sha256"]]
            result.append({"lineage": r["lineage_id"], "upstream": raw(r)["keyword"][0], "enabled": r["offline_enabled"], "deleted": r["overlay"].get("deleted", False), "program_words": a["program"]["ordered_rules"][0]["atom"]["values"] if a.get("program") else None, "ambiguous": r["ambiguous_edit"]})
        return result

    def run(name, pack, previous=None, overlays=None, expected=0):
        dest = out / name
        command = [str(args.binary.resolve()), "--bundle", str(pack), "--cache", str(cache), "--out", str(dest), "--verify-full"]
        if previous:
            command += ["--previous", str(previous)]
        if overlays is not None:
            path = out / (name + ".overlays.json")
            path.write_text(json.dumps(overlays))
            command += ["--overlays", str(path)]
        (out / (name + ".command")).write_text(shlex.join(command) + "\n")
        with (out / (name + ".stdout")).open("wb") as stdout, (out / (name + ".stderr")).open("wb") as stderr:
            code = subprocess.run(command, stdout=stdout, stderr=stderr).returncode
        (out / (name + ".exit")).write_text(str(code) + "\n")
        assert code == expected, (name, code, (out / (name + ".stderr")).read_text())
        if expected:
            reason = (out / (name + ".stderr")).read_text()
            assert "ambiguous passive source identity" in reason and "trusted pre-ambiguity snapshot" in reason
            assert not (dest / "snapshot.json").exists() and not (dest / "summary.json").exists()
            return dest, None, reason
        return dest, json.loads((dest / "snapshot.json").read_text()), None

    original = bundle("original", [rule("Same", "member-A"), rule("Same", "member-B"), rule("Other", "other")])
    changed = bundle("both-edited-swapped", [rule("Same", "member-B-v2"), rule("Same", "member-A-v2"), rule("Other", "other")])
    unique = bundle("unique-match", [rule("Same", "member-B"), rule("Same", "member-A-v2"), rule("Other", "other")])
    first_dir, first, _ = run("first", original)
    aid, other = rows(first)[0]["lineage_id"], rows(first)[2]["lineage_id"]
    unrelated = {"content": encode(json.dumps(rule("Other", "OTHER-LOCAL")).encode()), "enabled": False}
    states = {"content": {"content": encode(json.dumps(rule("Same", "LOCAL-A")).encode()), "enabled": False}, "switch": {"enabled": False}, "deleted": {"deleted": True}}
    for kind, state in states.items():
        local_dir, local, _ = run(kind + "-local", original, first_dir / "snapshot.json", {aid: state, other: unrelated})
        previous = local_dir / "snapshot.json"
        before = digest(previous)
        cache_before = {p.name: digest(p) for p in cache.glob("*.json")}
        reasons = []
        for attempt in range(2):
            _, _, reason = run(kind + "-conflict-" + str(attempt), changed, previous, expected=1)
            reasons.append(reason)
        assert digest(previous) == before and cache_before == {p.name: digest(p) for p in cache.glob("*.json")}
        assert next(r for r in actual(local) if r["lineage"] == aid)["upstream"] == "member-A"
        resolved_dir, resolved, _ = run(kind + "-resolved", unique, previous)
        owner = next(r for r in rows(resolved) if r["lineage_id"] == aid)
        assert raw(owner)["keyword"] == ["member-A-v2"] and not owner["ambiguous_edit"] and owner["overlay"] == rows(local)[0]["overlay"]
        assert next(r for r in rows(resolved) if r["lineage_id"] == other)["overlay"] == rows(local)[2]["overlay"]
        _, repeated, _ = run(kind + "-resolved-repeat", unique, resolved_dir / "snapshot.json")
        assert repeated["stats"]["AdapterCalls"] == 0 and actual(repeated) == actual(resolved)
        # Clearing only A's overlay is also safe; unrelated custom/disabled
        # state remains, and unresolved pairing does not become silently clear.
        cleared_dir, cleared, _ = run(kind + "-clear-affected", changed, previous, {other: unrelated})
        assert all(r["overlay"]["content"] is None and r["overlay"].get("enabled") is None and not r["overlay"].get("deleted", False) for r in rows(cleared)[:2])
        assert rows(cleared)[2]["overlay"] == rows(local)[2]["overlay"]
        _, cleared_repeat, _ = run(kind + "-clear-repeat", changed, cleared_dir / "snapshot.json")
        assert all(r["ambiguous_edit"] for r in rows(cleared_repeat)[:2])
        results[kind] = {"original_owner": aid, "incoming": ["member-B-v2", "member-A-v2"], "conflict_exit_codes": [1, 1], "conflict_reasons": reasons, "trusted_previous_sha256": before, "previous_and_cache_unchanged": True, "retained_actual_state": actual(local), "resolved_actual_state": actual(resolved), "resolved_repeat_stats": repeated["stats"], "targeted_clear_preserved_unrelated_state": True}

    # No local edit is required for the old valid artifact to need protection.
    invalid = rule("Same", "member-B-v2")
    invalid["unknown"] = True
    bad = bundle("ambiguous-failure", [invalid, rule("Same", "member-A-v2"), rule("Other", "other")])
    _, _, reason = run("last-good-conflict", bad, first_dir / "snapshot.json", expected=1)
    results["last_good"] = {"exit_code": 1, "reason": reason, "no_candidate_snapshot": True}

    if args.legacy_review_dir:
        review = args.legacy_review_dir.resolve()
        legacy = []
        for kind in ("content", "switch"):
            visible = review / ("same-reordered-edited-" + kind) / "snapshot.json"
            original_owner = review / ("same-local-" + kind) / "snapshot.json"
            before = digest(visible)
            for attempt in range(2):
                run("legacy-visible-" + kind + "-" + str(attempt), review / "same-swap-edit.bundle.json", visible, expected=1)
            assert digest(visible) == before
            legacy_unique = bundle("legacy-unique-" + kind, [rule("Same", "member-B"), rule("Same", "member-A-v2")])
            _, restored, _ = run("legacy-trusted-restore-" + kind, legacy_unique, original_owner)
            owner_id = json.loads(original_owner.read_text())["records"][0]["lineage_id"]
            assert raw(next(r for r in rows(restored) if r["lineage_id"] == owner_id))["keyword"] == ["member-A-v2"]
            lost = review / ("same-repeat-after-ambiguity-" + kind) / "snapshot.json"
            lost_data = json.loads(lost.read_text())
            assert not any(r["ambiguous_edit"] for r in rows(lost_data))
            legacy.append({"variant": kind, "visible_ambiguity_rejected_twice": True, "visible_snapshot_sha256": before, "trusted_restore_snapshot": str(original_owner), "trusted_restore_sha256": digest(original_owner), "lost_marker_snapshot_sha256": digest(lost), "lost_marker_recovery": "Not trusted or automatically repaired; restore the pre-ambiguity local snapshot above, not the already-misbound repeat."})
        results["legacy_v2"] = legacy
    (out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print("normal CLI: ambiguous content/switch/deleted/last-good blocked; retries preserve state; unique matches and scoped clearing work")


if __name__ == "__main__":
    main()
