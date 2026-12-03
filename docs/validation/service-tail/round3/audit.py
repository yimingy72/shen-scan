#!/usr/bin/env python3
"""Verify fixed inputs, preserved evidence, and actual response ownership."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess

out = Path(__file__).resolve().parent
root = out.parents[3]
baseline = '44ae2ac8334a41055c32fe014669e6b9c49d5b18'
auth = 'bd1dabfe572d41995d492ac943cf40b0f4977207'
common = '49d1d8779c144e63f0ad2f6a33d855f2a4268654'


def git(*args):
    return subprocess.check_output(['git', *args], cwd=root)


def blob(rev, path):
    return git('show', rev + ':' + path)


def sha(data):
    return hashlib.sha256(data).hexdigest()


sources = json.loads((out / 'build-inputs.json').read_text())
for item in sources:
    assert sha((root / item['path']).read_bytes()) == item['sha256'], item
changed = {p for p in git('diff', '--name-only', baseline).decode().splitlines()
           if not p.startswith('docs/validation/service-tail/round3/')}
assert changed - {x['path'] for x in sources} == set(), changed
assert not git('diff', baseline, '--', 'web', 'internal/control/http_full.go')
auth_paths = git('diff', '--name-only', common, auth).decode().splitlines()
auth_checks = []
for name in auth_paths:
    current = (root / name).read_bytes()
    assert current == blob(baseline, name), name
    if name == 'web/src/api.ts':
        additions = b'  service_state?: string\n  service_reason?: string\n'
        assert current.count(additions) == 1
        assert current.replace(additions, b'') == blob(auth, name)
    else:
        assert current == blob(auth, name), name
    auth_checks.append({'path': name, 'sha256': sha(current)})
for rev in [baseline, auth, 'd4efd57456652e9b9df4e54f18961e9a30a6127e']:
    subprocess.run(['git', 'merge-base', '--is-ancestor', rev, 'HEAD'], cwd=root, check=True)
previous = json.loads((out / 'previous-evidence.json').read_text())
for item in previous:
    assert sha((root / item['path']).read_bytes()) == item['sha256'], item
reviewer = json.loads((out / 'reviewer-originals.json').read_text())
for item in reviewer:
    assert sha(Path(item['source']).read_bytes()) == item['sha256'], item
    assert sha((root / item['copy']).read_bytes()) == item['sha256'], item

ownership = []
for directory in ['before-real', 'final-real', 'before-durable', 'final-durable']:
    for path in sorted((out / directory).glob('*-raw.json')):
        p = json.loads(path.read_text())
        matches = lambda response: [i for i, attempt in enumerate(p['attempts']) if response == attempt]
        record = {'source': directory, 'variant': path.name.removesuffix('-raw.json'),
                  'requests': p['requests'], 'primary_transaction': matches(p['response']),
                  'icon_transactions': [matches(icon) for icon in p['icons']]}
        assert len(p['attempts']) == p['requests']
        for response in p['attempts'] + [p['response']] + p['icons']:
            body = base64.b64decode(response.get('body', ''))
            assert sha(body) == response['body_sha256'], path
        if directory.startswith('final-'):
            assert len(record['primary_transaction']) == 1, record
            assert all(len(m) == 1 for m in record['icon_transactions']), record
            observation = json.loads(path.with_name(record['variant'] + '.json').read_text())
            stored = json.loads(observation['evidence'])['probe']
            for raw, compact in [(p['response'], stored['response']), *zip(p['icons'], stored['icons'])]:
                expected = {k: v for k, v in raw.items() if k != 'body'}
                expected['body_storage'] = 'hash_only'
                assert compact == expected, path
            assert 'TransportResponse' not in p['sdk_result'] and 'FaviconResponse' not in p['sdk_result']
            before = json.loads((out / directory.replace('final-', 'before-') / path.name).read_text())
            assert before['requests'] == p['requests'], path
            assert before['response']['body'] == p['response']['body'], path
            assert [a['body_sha256'] for a in before['attempts']] == [a['body_sha256'] for a in p['attempts']], path
        ownership.append(record)

logs = []
for command in map(json.loads, (out / 'commands.jsonl').read_text().splitlines()):
    log = (out / (command['name'] + '.log')).read_text()
    if command['name'].startswith('final-') or command['name'] == 'after-control-contracts':
        assert command['exit_code'] == 0, command
        assert '--- SKIP:' not in log, command
    logs.append({'name': command['name'], 'exit_code': command['exit_code'],
                 'go_passes_including_subtests': log.count('--- PASS:'), 'go_skips': log.count('--- SKIP:')})

record = {'baseline': baseline, 'baseline_tree': git('rev-parse', baseline + '^{tree}').decode().strip(),
          'auth': auth, 'head_at_audit': git('rev-parse', 'HEAD').decode().strip(),
          'product_and_test_files': sources, 'auth_paths_unchanged': auth_checks,
          'all_web_files_equal_baseline': True, 'control_validator_equal_baseline': True,
          'previous_evidence_preserved': len(previous), 'reviewer_copies_and_originals_preserved': len(reviewer),
          'response_ownership': ownership, 'command_results': logs}
(out / 'fidelity.json').write_text(json.dumps(record, indent=2) + '\n')
print(json.dumps({'source_files': len(sources), 'auth_paths': len(auth_checks),
                  'previous_evidence': len(previous), 'reviewer_originals': len(reviewer),
                  'actual_fixture_outputs': len(ownership), 'commands': len(logs)}))
