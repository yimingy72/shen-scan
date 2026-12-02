#!/usr/bin/env python3
import json, os
from pathlib import Path
root=Path(os.environ.get('INTEGRATION_EVIDENCE_DIR','docs/validation/obscura-integration/artifacts'))
summary={}
for name in ('real-control-automatic-false','real-control-automatic-true','no-product-no-dispatch'):
    data=json.loads((root/(name+'.json')).read_text())
    expected={'/':1,'/favicon.ico':1,'/login':1}
    if name!='no-product-no-dispatch':expected.update({'/positive':1,'/negative':1})
    assert data['hits']==expected,(name,data['hits'])
    summary[name]={'hits':data['hits'],'status':data['status']}
    if name=='real-control-automatic-true':
        (root/'frozen-http-rules.json').write_text(json.dumps(data['http_snapshot'],ensure_ascii=False,indent=2)+'\n')
(root.parent/'chain-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print('PASS exact path counts; exported current actual HTTP snapshot for Agent switches')
