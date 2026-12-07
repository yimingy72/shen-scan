#!/usr/bin/env python3
"""Materialize the rejected experiment using the baseline's existing denylist."""

import argparse
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="bench/.cache/phase6-architecture-kill.patch")
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[2]
    baseline = "f90eb11b0031f5c22e8baedeb00ec1c8d0a66356"
    source = subprocess.check_output(
        ["git", "show", baseline + ":internal/control/http_ownership.go"],
        cwd=repo, text=True,
    )
    match = re.search(r'ip == netip.MustParseAddr\("([^\"]+)"\)', source)
    if match is None:
        raise SystemExit("baseline metadata denylist expression not found")
    template = (Path(__file__).parent / "architecture-kill.patch").read_text()
    marker = "__BASE_HTTP_METADATA_DENY_ADDRESS__"
    if marker not in template:
        raise SystemExit("patch template has no denylist placeholder")
    output = repo / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(template.replace(marker, match.group(1)))
    print("Rejected experiment patch materialized; production sources were not changed.")


if __name__ == "__main__":
    main()
