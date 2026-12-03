"""Adapt only the declared IP in the archived, offline all-grants probe.

Run from the repository root. The reviewer original remains byte-for-byte intact.
The output is a local Go overlay; no endpoint is contacted by this script.
"""

import hashlib
import json
from pathlib import Path

root = Path.cwd()
source = root / "docs/validation/service-tail/round3/reviewer-originals/round2/reviewer_granted_test.go.txt"
original = source.read_bytes()
assert hashlib.sha256(original).hexdigest() == "795eaad17f5bcecd83283ff07a9e6e909a0721ac7c90fce32be65035389655ca"
destination = root / ".cache/target-address-guard"
destination.mkdir(parents=True, exist_ok=True)
probe = destination / "reviewer_granted_test.go"
probe.write_bytes(original.replace(b"192.0.2.199", b"93.184.216.199"))
overlay = destination / "review-overlay.json"
overlay.write_text(json.dumps({"Replace": {str(root / "internal/control/reviewer_granted_test.go"): str(probe)}}, indent=2) + "\n")
print(overlay)
