#!/usr/bin/env python3
"""Check paired trace counts, exact input hashes, source references and outputs."""
import argparse
import hashlib
import json
import pathlib


def compact(text):
    result, quoted, escaped = [], False, False
    for char in text:
        if quoted or not char.isspace():
            result.append(char)
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
    return "".join(result).encode()


def fields(text, start):
    decoder = json.JSONDecoder()
    index = start + 1
    while True:
        while text[index].isspace() or text[index] == ",":
            index += 1
        if text[index] == "}":
            return
        key, index = decoder.raw_decode(text, index)
        while text[index].isspace() or text[index] == ":":
            index += 1
        _, end = decoder.raw_decode(text, index)
        yield key, index, end
        index = end


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=pathlib.Path)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()
    stage = json.loads((args.artifacts / "stage.json").read_bytes())
    bindings = {b["binding_id"]: b for b in stage["bindings"]}
    items = {i["source_item_id"]: i for i in stage["items"]}
    reports = {}
    for name in ["nuclei-parity.json", "wapp-parity.json"]:
        path = args.artifacts / name
        text = path.read_text()
        report = json.loads(text)
        _, begin, _ = next(row for row in fields(text, text.index("{")) if row[0] == "records")
        index = begin + 1
        seen, positives = set(), 0
        for record in report["records"]:
            while text[index].isspace() or text[index] == ",":
                index += 1
            row, end = json.JSONDecoder().raw_decode(text, index)
            _, start, stop = next(f for f in fields(text, index) if f[0] == "input")
            assert hashlib.sha256(compact(text[start:stop])).hexdigest() == record["input_sha256"]
            assert row == record
            index = end
            binding = bindings[record["binding_id"]]
            item = items[record["source_item_id"]]
            assert binding["source_item_id"] == item["source_item_id"]
            assert record["source_raw_sha256"] == item["raw_sha256"]
            assert record["program_id"] == binding["program_id"]
            assert record["legacy_result_id"] == binding["legacy_result_id"]
            identity = (record["binding_id"], record["case_id"])
            assert identity not in seen
            seen.add(identity)
            old, new = record["legacy"], record["ir"]
            assert old["matches"] == new["matches"]
            matched = bool(old["matches"])
            assert new["outcome"]["state"] == ("matched" if matched else "not_matched")
            positives += matched
            if name == "wapp-parity.json":
                for key in ["metadata", "confidence", "version"]:
                    assert old[key] == new[key]
            else:
                assert old["frame"] == new["frame"] and not old["error"]
            assert record["equal"]
        assert len(seen) == report["paired_decisions"]
        assert report["single_sided_assertions"] == 0 and report["differences"] == 0
        reports[name] = {"records": len(seen), "paired_decisions": report["paired_decisions"],
                         "positive_decisions": positives, "single_sided_assertions": 0,
                         "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "errors": []}
    args.out.write_text(json.dumps(reports, indent=2) + "\n")
    print(json.dumps(reports, indent=2))


if __name__ == "__main__":
    main()
