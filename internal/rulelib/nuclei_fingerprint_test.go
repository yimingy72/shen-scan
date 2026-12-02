package rulelib

import (
	"os"
	"strings"
	"testing"
)

const identityTemplate = `id: acme-detect
info:
  name: Acme detector
  author: fixture
  severity: high
  tags: tech
  metadata:
    product: acme
http:
  - method: GET
    path: ["{{BaseURL}}/login"]
    matchers-condition: and
    matchers:
      - type: word
        words: ["Acme Portal"]
      - type: status
        status: [200]
`

func TestNucleiPurposeMetadataIsNotVulnerabilityEvidence(t *testing.T) {
	data, err := os.ReadFile("testdata/nuclei-metadata-only.yaml")
	if err != nil {
		t.Fatal(err)
	}
	metadataOnly := string(data)
	exposure := strings.Replace(metadataOnly, "Acme Portal", "root:x:0:0:root:/root:/bin/bash", 1)
	for _, tt := range []struct{ name, text, path, want string }{
		{"reviewer CVE tag only", metadataOnly, "", "unknown"},
		{"no tags", strings.Replace(metadataOnly, "tags: cve-2026-12345", "tags: []", 1), "", "unknown"},
		{"CVE directory only", strings.Replace(metadataOnly, "tags: cve-2026-12345", "tags: []", 1), "http/cves/2026/CVE-2026-12345.yaml", "unknown"},
		{"CVE name only", strings.Replace(strings.Replace(metadataOnly, "tags: cve-2026-12345", "tags: []", 1), "Acme issue", "CVE-2026-12345", 1), "", "unknown"},
		{"exploit path and product only", strings.Replace(metadataOnly, "/login", "/../../etc/passwd", 1), "", "unknown"},
		{"exposure with CVE", exposure, "", "vulnerability"},
		{"exposure without tags", strings.Replace(exposure, "tags: cve-2026-12345", "tags: []", 1), "", "vulnerability"},
		{"exposure regex", strings.Replace(metadataOnly, "type: word\n        part: body\n        words: [\"Acme Portal\"]", "type: regex\n        part: body\n        regex: ['root:.*:0:0:']", 1), "", "vulnerability"},
		{"negative exposure", strings.Replace(exposure, "type: word", "type: word\n        negative: true", 1), "", "unknown"},
		{"OR status bypass", strings.Replace(exposure, "matchers-condition: and", "matchers-condition: or", 1), "", "unknown"},
		{"OR word bypass", strings.Replace(exposure, "root:x:0:0:root:/root:/bin/bash\"]", "root:x:0:0:root:/root:/bin/bash\", \"Acme Portal\"]", 1), "", "unknown"},
		{"optional exposure regex", strings.Replace(metadataOnly, "type: word\n        part: body\n        words: [\"Acme Portal\"]", "type: regex\n        part: body\n        regex: ['root:.*:0:0:|Acme Portal']", 1), "", "unknown"},
		{"product and exposure", strings.Replace(identityTemplate, "words: [\"Acme Portal\"]", "condition: and\n        words: [\"Acme Portal\", \"root:x:0:0:\"]", 1), "", "mixed"},
		{"pure fingerprint without tags", strings.Replace(identityTemplate, "tags: tech", "tags: []", 1), "", "fingerprint"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ClassifyNucleiPurpose(tt.path, []byte(tt.text))
			t.Logf("%+v", got)
			if err != nil || got.Class != tt.want || len(got.Reasons) == 0 {
				t.Fatalf("want %s: %+v %v", tt.want, got, err)
			}
		})
	}
}

func TestNucleiPurposeUsesBehaviorAndEveryMatchBranch(t *testing.T) {
	for _, tt := range []struct{ name, text, path, want string }{
		{"severity is not purpose", identityTemplate, "http/technologies/acme.yaml", "fingerprint"},
		{"info exposure", strings.Replace(identityTemplate, "Acme Portal", "root:x:0:0", 1), "http/technologies/acme.yaml", "vulnerability"},
		{"OR status bypass", strings.Replace(identityTemplate, "matchers-condition: and", "matchers-condition: or", 1), "http/technologies/acme.yaml", "unknown"},
		{"negative only", strings.Replace(identityTemplate, "words:", "negative: true\n        words:", 1), "http/technologies/acme.yaml", "unknown"},
		{"generic CVE tag", strings.Replace(identityTemplate, "tags: tech", "tags: tech,cve", 1), "http/technologies/acme.yaml", "mixed"},
		{"mixed CVE", strings.Replace(identityTemplate, "tags: tech", "tags: tech,cve-2026-12345", 1), "http/technologies/acme.yaml", "mixed"},
		{"POST login", strings.Replace(identityTemplate, "method: GET", "method: POST", 1), "http/exposed-panels/acme.yaml", "unknown"},
		{"unknown is not vuln", strings.Replace(identityTemplate, "Acme Portal", "Welcome", 1), "http/technologies/acme.yaml", "unknown"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ClassifyNucleiPurpose(tt.path, []byte(tt.text))
			if err != nil || got.Class != tt.want || len(got.Reasons) == 0 {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
	if a, e := AnalyzeNucleiFingerprint([]byte(identityTemplate)); e != nil || a.Metadata.ExecutionProfile != NucleiExecutionProfileFingerprint {
		t.Fatalf("%+v %v", a, e)
	}
	unsupported := strings.Replace(identityTemplate, "method: GET", "method: GET\n    future-option: true", 1)
	if _, e := AnalyzeNucleiFingerprint([]byte(unsupported)); e == nil || !strings.Contains(e.Error(), "future-option") {
		t.Fatalf("lost unsupported field: %v", e)
	}
}

func TestNucleiFingerprintRegexUsesOriginalField(t *testing.T) {
	template := strings.Replace(identityTemplate, "type: word\n        words: [\"Acme Portal\"]", "type: regex\n        regex: ['Acme [A-Z]+']", 1)
	rule, err := ParseNucleiFingerprint(template)
	if err != nil || rule.Kind != "http" || rule.Enabled || rule.Template != template {
		t.Fatalf("%+v %v", rule, err)
	}
}

func TestNucleiPurposeRejectsOptionalRegexProduct(t *testing.T) {
	for _, pattern := range []string{"Acme|.*", "(?:Acme)?", "(?:Acme)*", "(?:Acme){0,3}"} {
		template := strings.Replace(identityTemplate, "type: word\n        words: [\"Acme Portal\"]", "type: regex\n        regex: ['"+pattern+"']", 1)
		a, err := ClassifyNucleiPurpose("http/technologies/acme.yaml", []byte(template))
		if err != nil || a.Class != "unknown" {
			t.Fatalf("%s: %+v %v", pattern, a, err)
		}
	}
}
