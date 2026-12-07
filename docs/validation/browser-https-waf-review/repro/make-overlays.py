"""Expose review-only Go probes without writing a candidate source file."""
import json
from pathlib import Path

root = Path.cwd()
source = root / 'docs/validation/browser-https-waf-review/repro'
output = root / '.cache/browser-review'
output.mkdir(parents=True, exist_ok=True)
for package, filename in {
    'agent': 'admission-review_test.go.txt',
    'control': 'control-review_test.go.txt',
    'browser': 'document-review_test.go.txt',
}.items():
    directory = 'cmd/web-probe-worker' if package == 'browser' else 'internal/' + package
    overlay = {'Replace': {str(root / directory / 'review_browser_test.go'): str(source / filename)}}
    (output / (package + '-overlay.json')).write_text(json.dumps(overlay))
print('Review overlays prepared in .cache/browser-review; candidate files unchanged.')
