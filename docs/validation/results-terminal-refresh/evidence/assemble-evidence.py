import base64
import datetime
import hashlib
import json
import pathlib
import re
import shutil
import struct
import subprocess
import zlib

root = pathlib.Path.cwd()
cache = root / '.cache/results-terminal-refresh'
readonly = root / '.cache/parent-browser-coverage'
destination = root / 'docs/validation/results-terminal-refresh/evidence'
sha = lambda data: hashlib.sha256(data).hexdigest()
git = lambda *args: subprocess.check_output(['git', *args], text=True).strip()
baseline = 'e9b08f2abd503bbb41724206e497540ba6e86e2a'

preserved = []
for entry in json.loads((readonly / 'READONLY-PHASE-PRESERVED.json').read_text()):
    actual = sha(pathlib.Path(entry['path']).read_bytes())
    assert actual == entry['sha256'], entry['path']
    preserved.append({**entry, 'unchanged': True})
for entry in json.loads((readonly / 'INPUTS.json').read_text())['files']:
    actual = sha(pathlib.Path(entry['path']).read_bytes())
    assert actual == entry['sha256'], entry['path']
    preserved.append({**entry, 'unchanged': True})

unchanged = {}
for path in ['web/src/ui.tsx', 'web/src/App.tsx', 'web/src/api.ts',
             'web/src/HTTPScreenshot.tsx', 'web/src/WebCollectionEvidence.tsx',
             'web/package.json', 'web/package-lock.json']:
    data = pathlib.Path(path).read_bytes()
    assert data == subprocess.check_output(['git', 'show', f'{baseline}:{path}'])
    unchanged[path] = sha(data)
for path in git('ls-files', 'web/tests').splitlines():
    data = pathlib.Path(path).read_bytes()
    assert data == subprocess.check_output(['git', 'show', f'{baseline}:{path}'])
    unchanged[path] = sha(data)
assert not git('diff', '--name-only', baseline, '--', 'internal', 'cmd')
assert git('rev-parse', 'yimingy72/service-tail-dispatch-fix') == '4eb44010275ba3219f59b80c34da9fe462567426'

dist = json.loads((cache / 'final-dist-before-matrix.json').read_text())
for path, digest in dist.items():
    assert sha(pathlib.Path(path).read_bytes()) == digest, path
product_hash = sha(pathlib.Path('web/src/Results.tsx').read_bytes())
passed_cases = []
for version in ['regressions-v2', 'regressions-v3']:
    provenance = json.loads((cache / version / 'provenance.json').read_text())
    assert provenance['sources']['web/src/Results.tsx'] == product_hash
    data = json.loads((cache / version / 'results.json').read_text())
    assert data['browser_closed']
    for case in data['cases']:
        if case['passed']:
            assert all(case['cleanup'].values()) and not case['page_errors']
            passed_cases.append({'source': version, **case})
assert len(passed_cases) == len({x['name'] for x in passed_cases}) == 14
for version in ['after-v2-final', 'after-v3-final', 'after-v4-final']:
    data = json.loads((cache / version / 'results.json').read_text())
    assert data['exit_code'] == 0 and not data['errors']
    assert all(json.loads((cache / version / 'cleanup.json').read_text()).values())
    provenance = json.loads((cache / version / 'provenance.json').read_text())
    assert provenance['sources']['web/src/Results.tsx'] == product_hash
    for name, digest in provenance['assets'].items():
        assert dist['web/dist/assets/' + name] == digest

fixture = pathlib.Path('docs/validation/results-terminal-refresh/fixture.mjs').read_text()
png = base64.b64decode(re.search("Buffer.from\\('([^']+)', 'base64'\\)", fixture)[1])
chunks = []
offset = 8
while offset < len(png):
    length = struct.unpack('>I', png[offset:offset+4])[0]
    kind = png[offset+4:offset+8]
    raw = png[offset+4:offset+8+length]
    expected = struct.unpack('>I', png[offset+8+length:offset+12+length])[0]
    assert zlib.crc32(raw) == expected
    chunks.append(kind.decode())
    offset += 12+length

verification = {
    'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'baseline': baseline, 'baseline_tree': git('rev-parse', baseline + '^{tree}'),
    'product_commit': git('rev-parse', 'HEAD'), 'product_tree': git('rev-parse', 'HEAD^{tree}'),
    'product_parent': git('rev-parse', 'HEAD^'), 'product_file_sha256': product_hash,
    'preserved': preserved, 'unchanged_paths': unchanged,
    'backend_diff_empty': True, 'dist_unchanged': True,
    'passed_browser_cases': passed_cases,
    'png_crc_chunks': chunks,
    'boundary': 'Offline integrity audit of already executed browser/build/client evidence; no new browser, PG, production or scan execution.',
}
(cache / 'verified-evidence.json').write_text(json.dumps(verification, ensure_ascii=False, indent=2) + '\n')
destination.mkdir(exist_ok=False)
for path in cache.iterdir():
    if path.name == 'before-dist':
        continue
    target = destination / path.name
    if path.is_dir():
        shutil.copytree(path, target)
    else:
        shutil.copy2(path, target)
shutil.copytree(readonly, destination / 'readonly-investigation')
manifest = []
for path in sorted(destination.rglob('*')):
    if path.is_file():
        manifest.append({'path': str(path.relative_to(destination)), 'bytes': path.stat().st_size,
                         'sha256': sha(path.read_bytes())})
(destination / 'MANIFEST.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n')
print(json.dumps({'passed_browser_cases': len(passed_cases), 'preserved_inputs': len(preserved),
                  'evidence_files': len(manifest), 'evidence_bytes': sum(x['bytes'] for x in manifest),
                  'destination': str(destination)}, ensure_ascii=False))
