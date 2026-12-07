"""Prepare the unchanged review pair, existing PG flow, and one-record UI adapter."""
from pathlib import Path
import json

root = Path.cwd()
out = root / ".cache/waf-json-source"
out.mkdir(parents=True, exist_ok=True)
(out / "ui").mkdir(exist_ok=True)
review = root / "docs/validation/waf-json-source/repro/source-contract_test.go.txt"
(out / "source-overlay.json").write_text(json.dumps({"Replace": {
    str(root / "internal/webevidence/review_source_contract_test.go"): str(review)}}))

control = (root / "internal/control/web_waf_body_test.go").read_text()
needle = 'if dir := os.Getenv("WAF_BODY_RESULT_DIR"); dir != "" {'
assert control.count(needle) == 1
control = control.replace(needle, needle + '\n rawDetail,_:=json.MarshalIndent(detail,"","  "); if err:=os.WriteFile(filepath.Join(dir,tc.name+"-detail.json"),rawDetail,0600);err!=nil {t.Fatal(err)}\n')
(out / "control_export_test.go").write_text(control)
runner = (root / "docs/validation/waf-body-identity/repro/run-pg.py").read_text()
runner = runner.replace(".cache/waf-body-identity", ".cache/waf-json-source")
needle = 'if mode == "before":'
assert runner.count(needle) == 1
runner = runner.replace(needle,
    'overlay[str(root / "internal/control/web_waf_body_test.go")] = str(out / "control_export_test.go")\n' +
    'overlay[str(root / "internal/webevidence/review_source_contract_test.go")] = str(root / "docs/validation/waf-json-source/repro/source-contract_test.go.txt")\n' + needle)
needle = '"./internal/webevidence", "./internal/agent", "-run",'
assert runner.count(needle) == 1
runner = runner.replace(needle, '"-overlay", str(out / "review-overlay.json"), ' + needle)
runner = runner.replace('^Test(WAF.*|CompactProbeDoesNotDiscardMatcherInput)$',
    '^Test(WAF.*|CompactProbeDoesNotDiscardMatcherInput|Review(JSONBodyIsNotHTMLDOM|HTMLBodyKeepsResponseAndStaticDOM))$')
(out / "run-pg.py").write_text(runner)

fixture = (root / "docs/validation/browser-evidence-fixes/repro/ui-fixture.mjs").read_text()
start = fixture.index("const items = [")
end = fixture.index("for (const id of ['tls-selfsigned'", start)
fixture = fixture[:start] + "const actual=JSON.parse(await readFile('.cache/waf-json-source/after/small-json-detail.json','utf8'))\nconst items=[{...actual,id:'small-json',run_id:'review',title:'Actual stored JSON WAF response',source_target:'fixture.test',observed_at:'2026-12-07T00:00:00Z'}]\nlet documentImage\n" + fixture[end:]
start = fixture.index("for (const id of ['tls-selfsigned'")
end = fixture.index("const run =", start)
fixture = fixture[:start] + fixture[end:]
fixture = fixture.replace(".cache/browser-evidence-fixes/after", ".cache/waf-json-source/ui")
(out / "ui/fixture.mjs").write_text(fixture)
print("Prepared source pair, read-only PG detail export and one-record UI adapter.")
