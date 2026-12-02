#!/usr/bin/env python3
import hashlib,json,subprocess,os
from pathlib import Path
root=Path.cwd();out=Path(os.environ.get('VALIDATION_OUTPUT_DIR',str(root/'docs/validation/obscura-integration')))
def git(*args):return subprocess.check_output(['git',*args])
def tree(ref):
    result={}
    for line in git('ls-tree','-rz',ref).split(b'\0'):
        if line:
            meta,path=line.split(b'\t');mode,kind,oid=meta.decode().split();result[path.decode()]=(mode,oid)
    return result
base='4f1095af61fd0be47aa883111b8f8f2c216a6749';obscura='dac907d358bc257844a9cecb5c853157168bf159';main='1674420060e01fd071c30ac70f444e2850f3fa53';merge='e483cc04dd85ddb63449377a888ca9afa80384a0'
b,o,m,c=map(tree,(base,obscura,main,merge))
shared=[];retained=[]
for p in sorted(b.keys()|o.keys()|m.keys()):
    bv,ov,mv=b.get(p),o.get(p),m.get(p)
    if ov==mv:assert c.get(p)==ov,p
    elif ov==bv:assert c.get(p)==mv,p
    elif mv==bv:assert c.get(p)==ov,p
    else:shared.append(p)
    if p.startswith('docs/validation/'):
        assert c.get(p) in (ov,mv),p
        retained.append(p)
assert shared==['README.md','internal/control/agent.go','internal/webevidence/protocol.go','web/src/Workers.tsx'],shared
workers=git('show',main+':web/src/Workers.tsx').decode()
workers=workers.replace('Chrome / 页面采集','浏览器 / 页面采集').replace('工具 RSS 合计，Chrome 包含子进程','工具 RSS 合计，浏览器包含子进程').replace("label: '系统 Chrome'","label: '页面渲染器'")
assert (root/'web/src/Workers.tsx').read_text()==workers
for p,v in m.items():
    if p.startswith('internal/cloud/') or p.startswith('internal/pocpolicy/') or p.startswith('cmd/fingerprint-worker/') or p.startswith('internal/rulelib/') or p.startswith('internal/rulesource/'):
        assert c[p]==v,p
for p,v in o.items():
    if p.startswith('cmd/web-probe-worker/') or p.startswith('deploy/browser/') or p.startswith('deploy/obscura/') or p in ('internal/agent/agent.go','internal/agent/browser_capability.go','internal/agent/web_browser.go','deploy/build-release.sh','deploy/WEB_HELPERS.md'):
        assert c[p]==v,p
product_diff=git('diff','--name-only',merge,'--','cmd','internal','deploy','web/src').decode().splitlines()
product_diff=[p for p in product_diff if not p.endswith("_test.go")]
assert not product_diff,product_diff
report={'base':base,'obscura':obscura,'main':main,'merge':merge,'merge_tree':git('rev-parse',merge+'^{tree}').decode().strip(),'merge_parents':git('show','-s','--format=%P',merge).decode().split(),'shared_paths':shared,'preserved_validation_files':retained,'workers_only_three_text_changes':True,'unchanged_product_subtrees_verified':True}
(out/'source-audit.json').write_text(json.dumps(report,indent=2)+'\n')
(out/'shared-vs-main.diff').write_bytes(git('diff',main,merge,'--',*shared,'internal/agent/agent.go','internal/agent/browser_capability.go','internal/agent/web_browser.go','deploy/build-release.sh','deploy/WEB_HELPERS.md'))
(out/'merge-graph.txt').write_bytes(git('log','--graph','--oneline','--max-count=25',merge))
print('PASS automatic merge, all single-sided paths/modes, cloud and policy preservation, exact Workers text-only delta, old reports retained')
