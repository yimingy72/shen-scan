#!/usr/bin/env python3
"""Reproduce only the browser/Obscura staging block from build-release.sh."""
import ast, hashlib, json, os, pathlib, shutil, subprocess, tarfile, tempfile
root = pathlib.Path.cwd()
out = pathlib.Path(os.environ.get('VALIDATION_OUTPUT_DIR',str(root / 'docs/validation/obscura-integration')))
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
for p in [root/'deploy/build-release.sh', *sorted((root/'deploy/browser').glob('*.sh')), *sorted((root/'deploy/obscura').glob('*.sh'))]:
    subprocess.run(['sh', '-n', str(p)], check=True)
for p in (root/'deploy/obscura').glob('*.py'):
    ast.parse(p.read_text(), filename=str(p))
subprocess.run(['sh', 'deploy/obscura/verify.sh', 'bin/obscura'], check=True)
assert sha(root/'bin/obscura/obscura') == 'bf95dbbc3e102415b7441074cdbb888499c2861e3bed7d003e2f1847701034c5'
assert sha(root/'deploy/obscura/fetch-stylesheets.patch') == '46b9681c44f5efdd4385110625915e155b44b2fe307db199f35f11ae2e2e489c'
assert (root/'bin/obscura/launch.py').read_bytes() == (root/'deploy/obscura/launch.py').read_bytes()
source = (root/'deploy/build-release.sh').read_text()
block = source[source.index('mkdir -p "$staging_dir/browser"'):source.index('cp "$masscan_binary" "$staging_dir/masscan"')]
report = {'source_block_sha256':hashlib.sha256(block.encode()).hexdigest(), 'full_release_executed':False, 'variants':{}}
with tempfile.TemporaryDirectory(prefix='shen-obscura-resources.') as folder:
    folder = pathlib.Path(folder)
    for included in (False, True):
        stage = folder/str(included); stage.mkdir()
        env = dict(os.environ, project_dir=str(root), staging_dir=str(stage), OBSCURA_BINARY=str(root/'bin/obscura/obscura') if included else str(folder/'absent/obscura'))
        subprocess.run(['sh','-eu','-c',block], env=env, check=True)
        for name in ('agent','web-probe-worker','fingerprint-worker'):
            shutil.copy2(root/'bin'/name,stage/('scan-agent' if name=='agent' else name))
        assert (stage/'obscura/obscura').exists() == included
        for path in stage.rglob('*.sh'): assert path.stat().st_mode & 0o777 == 0o755
        for path in (stage/'obscura').iterdir():
            original = root/'deploy/obscura'/path.name
            if path.name in ('obscura','obscura.sha256'): original=root/'bin/obscura'/path.name
            assert sha(path) == sha(original)
        archive = folder/(str(included)+'.tar.gz')
        with tarfile.open(archive,'w:gz') as tar:
            tar.add(stage,arcname='.')
        with tarfile.open(archive) as tar:
            actual = {m.name[2:]:m for m in tar.getmembers() if m.isfile()}
            expected = {str(p.relative_to(stage)):p for p in stage.rglob('*') if p.is_file()}
            assert actual.keys() == expected.keys()
            for name,p in expected.items():
                assert tar.extractfile(actual[name]).read() == p.read_bytes()
                assert actual[name].mode == p.stat().st_mode & 0o777
        report['variants'][str(included)] = {name:{'sha256':sha(p),'mode':oct(p.stat().st_mode & 0o777),'bytes':p.stat().st_size} for name,p in sorted(expected.items())}
(out/'resource-package.json').write_text(json.dumps(report,indent=2)+'\n')
print('PASS syntax, native pins, optional absent/present staging, archive bytes/modes, current Agent + two helpers; no full release or installation')
