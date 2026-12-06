package main

import (
	"strings"
	"testing"
	"time"
)

func TestStaticDocumentFormatAndEncodingProof(t *testing.T) {
	body := `<html><head><title>Ready</title></head><body><p id="ready">Ready</p></body></html>`
	for _, tc := range []struct {
		name, media, body string
		want              bool
	}{
		{"utf8", "text/html; charset=utf-8", body, true},
		{"utf8-quoted", `Text/HTML; Charset="UTF-8"`, body, true},
		{"utf8-meta", "text/html; charset=utf-8", `<meta charset="UTF-8">` + body, true},
		{"utf8-bom", "text/html", browserUTF8BOM + body, true},
		{"utf8-bom-and-header", "text/html; charset=utf-8", browserUTF8BOM + body, true},
		{"utf8-nonascii", "text/html; charset=utf-8", body + "你好", true},
		{"utf8-bom-conflicting-header", "text/html; charset=GBK", browserUTF8BOM + body, false},
		{"xhtml", "application/xhtml+xml; charset=utf-8", body, false},
		{"xml", "application/xml; charset=utf-8", body, false},
		{"text-xml", "text/xml; charset=utf-8", body, false},
		{"svg", "image/svg+xml; charset=utf-8", body, false},
		{"plain", "text/plain; charset=utf-8", body, false},
		{"missing-mime", "", body, false},
		{"missing-mime-with-bom", "", browserUTF8BOM + body, false},
		{"missing-charset", "text/html", body, false},
		{"meta-only-not-http-proof", "text/html", `<meta charset="utf-8">` + body, false},
		{"late-meta", "text/html", strings.Repeat(" ", 1024) + `<meta charset="utf-8">` + body, false},
		{"utf16", "text/html; charset=UTF-16", body, false},
		{"utf16le-bom", "text/html; charset=utf-8", "\xff\xfe" + body, false},
		{"utf16be-bom", "text/html; charset=utf-8", "\xfe\xff" + body, false},
		{"utf32le-bom", "text/html; charset=utf-8", "\xff\xfe\x00\x00" + body, false},
		{"utf32be-bom", "text/html; charset=utf-8", "\x00\x00\xfe\xff" + body, false},
		{"utf7-bom", "text/html; charset=utf-8", "+/v8-" + body, false},
		{"utf16-without-bom", "text/html; charset=utf-8", "<\x00h\x00t\x00m\x00l\x00>", false},
		{"gbk", "text/html; charset=GBK", body, false},
		{"shift-jis", "text/html; charset=Shift_JIS", body, false},
		{"unknown", "text/html; charset=unknown-fixture", body, false},
		{"empty-charset", `text/html; charset=""`, body, false},
		{"extended-charset", "text/html; charset*=UTF-8''utf-8", body, false},
		{"conflicting-http-charsets", "text/html; charset=utf-8; charset=gbk", body, false},
		{"invalid-utf8", "text/html; charset=utf-8", body + "\xff", false},
		{"overlong-utf8", "text/html; charset=utf-8", "\xc0\xbc" + body, false},
		{"meta-gbk", "text/html; charset=utf-8", `<meta charset="GBK">` + body, false},
		{"meta-utf16", "text/html; charset=utf-8", `<meta charset="UTF-16">` + body, false},
		{"meta-unknown", "text/html; charset=utf-8", `<meta charset="unknown-fixture">` + body, false},
		{"meta-entity", "text/html; charset=utf-8", `<meta charset="&#103;bk">` + body, false},
		{"meta-conflicting", "text/html; charset=utf-8", `<meta charset="utf-8"><meta charset="shift_jis">` + body, false},
		{"meta-duplicate-attribute", "text/html; charset=utf-8", `<meta charset="utf-8" charset="gbk">` + body, false},
		{"meta-http-equiv", "text/html; charset=utf-8", `<meta http-equiv="Content-Type" content="text/html; charset=GBK">` + body, false},
		{"meta-http-equiv-conservative", "text/html; charset=utf-8", `<meta http-equiv="Content-Type" content="text/html; charset=UTF-8">` + body, false},
		{"meta-pragma-reordered", "text/html; charset=utf-8", `<META CONTENT="text/html; charset=Shift_JIS" HTTP-EQUIV="content-type">` + body, false},
		{"foreign-namespace", "text/html; charset=utf-8", `<html xmlns:h="http://www.w3.org/1999/xhtml"><h:script>1</h:script></html>`, false},
		{"mathml", "text/html; charset=utf-8", `<math><mtext>Ready</mtext></math>`, false},
		{"select-rawtext-context", "text/html; charset=utf-8", `<select><style><script>document.body.dataset.ready=location.hostname</script></style></select>`, false},
		{"frameset-context", "text/html; charset=utf-8", `<frameset><style>body{color:red}</style></frameset>`, false},
		{"template-context", "text/html; charset=utf-8", `<template><style>p{color:red}</style><p>Ready</p></template>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := clusterFixture()
			seed := staticSeedFixture([]byte(tc.body), tc.media)
			input.Seed = &seed
			_, proved := staticStructure(seed)
			key, _ := renderClusterKey(input, true)
			wantWait := browserSettleMinWait
			if tc.want {
				wantWait = 75 * time.Millisecond
			}
			if proved != tc.want || (key != "") != tc.want || browserSettleMinimum(seed) != wantWait {
				t.Fatalf("static=%v cache=%v settle=%s want proof=%v settle=%s", proved, key != "", browserSettleMinimum(seed), tc.want, wantWait)
			}
		})
	}
	for _, kind := range []string{"duplicate-fields", "mixed-case-fields", "unproven-body", "partial-body"} {
		t.Run(kind, func(t *testing.T) {
			input := clusterFixture()
			switch kind {
			case "duplicate-fields":
				input.Seed.Headers.Add("Content-Type", "text/html; charset=gbk")
			case "mixed-case-fields":
				input.Seed.Headers["content-type"] = []string{"text/html; charset=gbk"}
			case "unproven-body":
				input.Seed.BodySHA256 = "missing"
			case "partial-body":
				input.Seed.Completeness = "partial"
			}
			if _, proved := staticStructure(*input.Seed); proved {
				t.Fatal("ambiguous response admitted to static proof")
			}
			if key, _ := renderClusterKey(input, true); key != "" || browserSettleMinimum(*input.Seed) != browserSettleMinWait {
				t.Fatal("ambiguous response entered a static shortcut")
			}
		})
	}
}
