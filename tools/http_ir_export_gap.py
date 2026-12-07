#!/usr/bin/env python3
"""Summarize completeness gaps without exporting targets or original records."""
import hashlib
import json
import pathlib
import sys


def summarize(path):
    raw = pathlib.Path(path).read_bytes()
    items = json.loads(raw)["items"]
    complete = sum(
        isinstance(item.get("headers"), dict)
        and "body" in item
        and bool(item.get("request_raw"))
        and bool(item.get("status_code"))
        and item.get("completeness") == "full"
        for item in items
    )
    return {
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "real_export_records": len(items),
        "records_with_error": sum(bool(item.get("error")) for item in items),
        "complete_response_records": complete,
        "sample_gaps": len(items) - complete,
        "replayed_real_records": 0,
        "boundary": "Metadata summaries are not response messages; no target requests or online replay performed.",
    }


if __name__ == "__main__":
    print(json.dumps(summarize(sys.argv[1]), indent=2))
