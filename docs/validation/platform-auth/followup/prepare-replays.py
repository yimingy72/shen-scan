"""Copy evidence scripts; only local ports, output paths and module paths change."""
import hashlib
import json
from pathlib import Path
import sys

phase = sys.argv[1]
assert phase in ("before", "after")
root = Path("docs/validation/platform-auth/followup")
target = Path(".cache/platform-auth-followup")
target.mkdir(parents=True, exist_ok=True)
recipes = {
    "repro-confirmation.mjs": (root / "reviewer/repro-confirmation.mjs", {
        "18186": "18166", "25483": "25463",
        "review-evidence/confirmation-repro": str(root / phase / "confirmation-repro"),
    }),
    "independent-browser.mjs": (root / "reviewer/independent-browser.mjs", {
        "18184": "18167", "18185": "18168", "25483": "25463",
        "review-evidence/independent": str(root / phase / "independent"),
        "../web/node_modules/vite/dist/node/index.js": "../../web/node_modules/vite/dist/node/index.js",
    }),
    "browser-replay.mjs": (Path("docs/validation/platform-auth/browser-check.mjs"), {
        "docs/validation/platform-auth": str(root / phase / "replay"),
    }),
}
manifest = []
for name, (source, replacements) in recipes.items():
    original = source.read_text()
    content = original
    for old, new in replacements.items():
        assert old in content
        content = content.replace(old, new)
    (target / name).write_text(content)
    manifest.append({"source": str(source), "target": str(target / name),
                     "source_sha256": hashlib.sha256(original.encode()).hexdigest(),
                     "target_sha256": hashlib.sha256(content.encode()).hexdigest(),
                     "replacements": replacements})
(root / phase).mkdir(parents=True, exist_ok=True)
(root / phase / "replay-adjustments.json").write_text(json.dumps(manifest, indent=2) + "\n")
