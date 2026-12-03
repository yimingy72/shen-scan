#!/usr/bin/env python3
"""Check the fixed merge inputs and preserve their validation provenance."""
import hashlib
import json
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[4]
output = Path(__file__).resolve().parent
base = '49d1d8779c144e63f0ad2f6a33d855f2a4268654'
candidate = 'd4efd57456652e9b9df4e54f18961e9a30a6127e'
fix = 'a16aba72b03078b739b9dad3f83d3e507125f530'
auth = 'bd1dabfe572d41995d492ac943cf40b0f4977207'
merged = '310553af6a8b7514beb3456974254eaa6d575790'

def git(*args):
    return subprocess.check_output(['git', *args], cwd=root)

def blob(revision, name):
    return git('show', revision + ':' + name)

def sha(data):
    return hashlib.sha256(data).hexdigest()

auth_paths = set(git('diff', '--name-only', base, auth).decode().splitlines())
author_paths = set(git('diff', '--name-only', base, fix).decode().splitlines())
assert auth_paths & author_paths == {'web/src/api.ts'}
checked = []
for revision, paths in [(auth, auth_paths), (fix, author_paths)]:
    for name in sorted(paths - {'web/src/api.ts'}):
        expected = blob(revision, name)
        assert expected == blob(merged, name) == (root / name).read_bytes(), name
        checked.append({'path': name, 'source_commit': revision, 'sha256': sha(expected)})
api = (root / 'web/src/api.ts').read_bytes()
extras = b'  service_state?: string\n  service_reason?: string\n'
assert api.count(extras) == 1 and api.replace(extras, b'') == blob(auth, 'web/src/api.ts')
client = api[api.index(b'export class ApiClient'):]
original = blob(auth, 'web/src/api.ts')
assert client == original[original.index(b'export class ApiClient'):]
parents = git('show', '-s', '--format=%P', merged).decode().strip().split()
assert parents == [fix, auth], parents
for source in json.loads((output / 'reviewer-sources.json').read_text()):
    assert sha(Path(source['source']).read_bytes()) == source['sha256'], source['source']
    assert sha((root / source['copy']).read_bytes()) == source['sha256'], source['copy']
old_artifacts = json.loads(blob(candidate, 'docs/validation/service-tail/evidence/manifest.json'))['artifacts']
for artifact in old_artifacts:
    data = (root / 'docs/validation/service-tail/evidence' / artifact['path']).read_bytes()
    assert sha(data) == artifact['sha256'], artifact['path']
record = {'inputs': [], 'merged_parents': parents, 'shared_path': 'web/src/api.ts',
          'only_api_additions': extras.decode().splitlines(), 'api_client_suffix_sha256': sha(client),
          'unchanged_source_files': checked, 'old_artifacts_preserved': len(old_artifacts),
          'reviewer_sources_unchanged': True}
for revision in [candidate, fix, auth, merged]:
    identity = git('show', '-s', '--format=%H%n%T%n%P%n%s', revision).decode().splitlines()
    record['inputs'].append(dict(zip(['commit', 'tree', 'parents', 'subject'], identity)))
(output / 'merge-fidelity.json').write_text(json.dumps(record, indent=2) + '\n')
(output / 'FIX_FILES_FROM_D4.txt').write_bytes(git('diff', '--name-only', candidate, fix))
(output / 'FIX_FROM_D4.patch').write_bytes(git('diff', candidate, fix))
print(json.dumps({'checked_unshared_paths': len(checked), 'shared_paths': ['web/src/api.ts'],
                  'api_client_suffix_sha256': sha(client), 'old_artifacts_preserved': len(old_artifacts),
                  'parents': parents}))
