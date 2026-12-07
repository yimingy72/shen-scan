"""Run immutable independent-review probes against the original candidate.

All source replacements are materialized by full repository-relative path to
avoid agent/control filename collisions. No candidate or review file is edited.
"""
import json
import subprocess
from pathlib import Path

root = Path.cwd()
candidate = "4660d29c4f17bef051b49f4a2900e9fcf5b23624"
output = root / ".cache/browser-evidence-fixes/frozen"
output.mkdir(parents=True, exist_ok=True)
changed = subprocess.check_output(
    ["git", "diff", "--name-only", candidate, "--", "*.go"], text=True
).splitlines()
new = subprocess.check_output(
    ["git", "ls-files", "--others", "--exclude-standard", "--", "*.go"], text=True
).splitlines()
mapping = {}
for name in sorted(set(changed + new)):
    original = subprocess.run(["git", "show", f"{candidate}:{name}"], capture_output=True)
    if original.returncode:
        mapping[str(root / name)] = ""
        continue
    target = output / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(original.stdout)
    mapping[str(root / name)] = str(target)

repro = root / "docs/validation/browser-https-waf-review/repro"
for kind, package, source in [
    ("agent", "internal/agent", "admission-review_test.go.txt"),
    ("control", "internal/control", "control-review_test.go.txt"),
    ("browser", "cmd/web-probe-worker", "document-review_test.go.txt"),
]:
    replacements = dict(mapping)
    replacements[str(root / package / "review_browser_test.go")] = str(repro / source)
    (output / (kind + "-overlay.json")).write_text(json.dumps({"Replace": replacements}))
print("Frozen candidate overlays ready under .cache/browser-evidence-fixes/frozen")
