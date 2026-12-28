package rulelib

import (
	"strings"
	"testing"
)

func TestAnalyzeNucleiOriginalSSLValidTemplates(t *testing.T) {
	expiredSSL := `id: expired-ssl-cert
info:
  name: Expired SSL Certificate
  author: security-team
  severity: low
  tags: ssl,tls
ssl:
  - address: "{{Host}}:{{Port}}"
    matchers:
      - type: word
        part: expired
        words:
          - "true"
`
	analysis, err := AnalyzeNucleiOriginal([]byte(expiredSSL))
	if err != nil {
		t.Fatalf("AnalyzeNucleiOriginal(ssl) failed: %v", err)
	}
	if analysis.Metadata.ExecutionProfile != NucleiExecutionProfileSSLBasicV1 {
		t.Fatalf("ExecutionProfile = %q, want %q", analysis.Metadata.ExecutionProfile, NucleiExecutionProfileSSLBasicV1)
	}
	if analysis.Plan.Protocol != "ssl" || len(analysis.Plan.SSLRequests) != 1 {
		t.Fatalf("unexpected SSL plan: %+v", analysis.Plan)
	}
	if analysis.Metadata.RequestCount == nil || *analysis.Metadata.RequestCount != 1 {
		t.Fatalf("RequestCount = %v, want 1", analysis.Metadata.RequestCount)
	}

	parsed, err := ParseNucleiOriginal(expiredSSL)
	if err != nil {
		t.Fatalf("ParseNucleiOriginal(ssl) failed: %v", err)
	}
	if err := Validate(parsed); err != nil {
		t.Fatalf("Validate(ssl rule) failed: %v", err)
	}
	if cls, err := ClassifyNucleiPurpose("ssl/expired-ssl.yaml", []byte(expiredSSL)); err != nil || cls.Class != "vulnerability" {
		t.Fatalf("ClassifyNucleiPurpose = %+v, err=%v, want vulnerability", cls, err)
	}

	weakTLS := `id: weak-tls-version
info:
  name: Deprecated TLS Version
  author: security-team
  severity: medium
  tags: ssl,tls
ssl:
  - address: "{{Hostname}}"
    min_version: tls10
    max_version: tls11
    tls_version_enum: true
    matchers:
      - type: word
        part: tls_version
        words:
          - "tls10"
          - "tls11"
        condition: or
`
	weakAnalysis, err := AnalyzeNucleiOriginal([]byte(weakTLS))
	if err != nil {
		t.Fatalf("AnalyzeNucleiOriginal(weakTLS) failed: %v", err)
	}
	if weakAnalysis.Metadata.ExecutionProfile != NucleiExecutionProfileSSLBasicV1 {
		t.Fatalf("weakTLS ExecutionProfile = %q, want %q", weakAnalysis.Metadata.ExecutionProfile, NucleiExecutionProfileSSLBasicV1)
	}
}

func TestAnalyzeNucleiOriginalSSLRejectsUnsafeTemplates(t *testing.T) {
	cases := []struct {
		name     string
		template string
		want     string
	}{
		{
			name: "bare Host placeholder rejected",
			template: `id: ssl-bare-host
info:
  name: BareHost
  author: test
  severity: info
ssl:
  - address: "{{Host}}"
    matchers:
      - type: word
        words: ["true"]
`,
			want: "placeholder",
		},
		{
			name: "Hostname with Port placeholder rejected",
			template: `id: ssl-hostname-port
info:
  name: HostnamePort
  author: test
  severity: info
ssl:
  - address: "{{Hostname}}:{{Port}}"
    matchers:
      - type: word
        words: ["true"]
`,
			want: "placeholder",
		},
		{
			name: "hardcoded port rejected",
			template: `id: ssl-hardcoded-port
info:
  name: HardcodedPort
  author: test
  severity: info
ssl:
  - address: "{{Host}}:443"
    matchers:
      - type: word
        words: ["true"]
`,
			want: "placeholder",
		},
		{
			name: "external domain rejected",
			template: `id: ssl-external
info:
  name: External
  author: test
  severity: info
ssl:
  - address: "evil.example.com:443"
    matchers:
      - type: word
        words: ["true"]
`,
			want: "placeholder",
		},
		{
			name: "mixed ssl and http rejected",
			template: `id: ssl-http-mix
info:
  name: Mixed
  author: test
  severity: info
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
ssl:
  - address: "{{Host}}:{{Port}}"
    matchers:
      - type: word
        words: ["true"]
`,
			want: "mix",
		},
		{
			name: "payloads rejected",
			template: `id: ssl-payloads
info:
  name: Payloads
  author: test
  severity: info
ssl:
  - address: "{{Hostname}}"
    payloads:
      x: ["a"]
    matchers:
      - type: word
        words: ["true"]
`,
			want: "payloads",
		},
		{
			name: "attack rejected",
			template: `id: ssl-attack
info:
  name: Attack
  author: test
  severity: info
ssl:
  - address: "{{Hostname}}"
    attack: sniper
    matchers:
      - type: word
        words: ["true"]
`,
			want: "attack",
		},
		{
			name: "fuzzing rejected",
			template: `id: ssl-fuzzing
info:
  name: Fuzzing
  author: test
  severity: info
ssl:
  - address: "{{Hostname}}"
    fuzzing: []
    matchers:
      - type: word
        words: ["true"]
`,
			want: "fuzzing",
		},
		{
			name: "unsafe rejected",
			template: `id: ssl-unsafe
info:
  name: Unsafe
  author: test
  severity: info
ssl:
  - address: "{{Hostname}}"
    unsafe: true
    matchers:
      - type: word
        words: ["true"]
`,
			want: "unsafe",
		},
		{
			name: "dynamic variables rejected",
			template: `id: ssl-vars
info:
  name: Vars
  author: test
  severity: info
variables:
  foo: bar
ssl:
  - address: "{{Hostname}}"
    matchers:
      - type: word
        words: ["true"]
`,
			want: "variables",
		},
		{
			name: "self-contained rejected",
			template: `id: ssl-self-contained
info:
  name: SelfContained
  author: test
  severity: info
self-contained: true
ssl:
  - address: "{{Hostname}}"
    matchers:
      - type: word
        words: ["true"]
`,
			want: "self-contained",
		},
		{
			name: "exceeds maxRequests 2",
			template: `id: ssl-too-many
info:
  name: TooMany
  author: test
  severity: info
ssl:
  - address: "{{Hostname}}"
    matchers:
      - type: word
        words: ["a"]
  - address: "{{Host}}:{{Port}}"
    matchers:
      - type: word
        words: ["b"]
  - address: "{{Hostname}}"
    matchers:
      - type: word
        words: ["c"]
`,
			want: "exceeds 2 ssl",
		},
		{
			name: "missing matchers rejected",
			template: `id: ssl-no-matchers
info:
  name: NoMatchers
  author: test
  severity: info
ssl:
  - address: "{{Hostname}}"
`,
			want: "matcher",
		},
		{
			name: "interactsh matcher rejected",
			template: `id: ssl-interactsh
info:
  name: Interactsh
  author: test
  severity: info
ssl:
  - address: "{{Hostname}}"
    matchers:
      - type: word
        words: ["{{interactsh-url}}"]
`,
			want: "external-callback",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := AnalyzeNucleiOriginal([]byte(tc.template)); err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.want) {
				t.Fatalf("AnalyzeNucleiOriginal(%s) err = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestAnalyzeNucleiOriginalDNSValidTemplates(t *testing.T) {
	dmarcTemplate := `id: dmarc-record-detect
info:
  name: DMARC Record Detect
  author: security-team
  severity: info
  tags: dns,dmarc
dns:
  - name: "_dmarc.{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        part: answer
        words:
          - "v=DMARC1"
`
	analysis, err := AnalyzeNucleiOriginal([]byte(dmarcTemplate))
	if err != nil {
		t.Fatalf("AnalyzeNucleiOriginal(dns) failed: %v", err)
	}
	if analysis.Metadata.ExecutionProfile != NucleiExecutionProfileDNSBasicV1 {
		t.Fatalf("ExecutionProfile = %q, want %q", analysis.Metadata.ExecutionProfile, NucleiExecutionProfileDNSBasicV1)
	}
	if analysis.Plan.Protocol != "dns" || len(analysis.Plan.DNSRequests) != 1 || analysis.Plan.DNSRequests[0].Type != "TXT" {
		t.Fatalf("unexpected DNS plan: %+v", analysis.Plan)
	}

	parsed, err := ParseNucleiOriginal(dmarcTemplate)
	if err != nil {
		t.Fatalf("ParseNucleiOriginal(dns) failed: %v", err)
	}
	if err := Validate(parsed); err != nil {
		t.Fatalf("Validate(dns rule) failed: %v", err)
	}
	if cls, err := ClassifyNucleiPurpose("dns/dmarc-detect.yaml", []byte(dmarcTemplate)); err != nil || cls.Class != "vulnerability" {
		t.Fatalf("ClassifyNucleiPurpose = %+v, err=%v, want vulnerability", cls, err)
	}

	multiDNS := `id: dns-multi-readonly
info:
  name: Multi DNS Read-Only Check
  author: security-team
  severity: low
  tags: dns,caa,mx
dns:
  - name: "{{FQDN}}"
    type: CAA
    matchers:
      - type: word
        words: ["issue"]
  - name: "_mta-sts.{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        words: ["v=STSv1"]
  - name: "{{Host}}"
    type: A
    matchers:
      - type: regex
        regex: ["^[0-9.]+"]
`
	if a, err := AnalyzeNucleiOriginal([]byte(multiDNS)); err != nil || a.Metadata.RequestCount == nil || *a.Metadata.RequestCount != 3 {
		t.Fatalf("multiDNS failed: a=%+v err=%v", a, err)
	}
}

func TestAnalyzeNucleiOriginalDNSRejectsUnsafeTemplates(t *testing.T) {
	cases := []struct {
		name     string
		template string
		want     string
	}{
		{
			name: "ANY record type rejected",
			template: `id: dns-any
info:
  name: DNS ANY
  author: test
  severity: high
dns:
  - name: "{{FQDN}}"
    type: ANY
    matchers:
      - type: word
        words: ["IN"]
`,
			want: "record type",
		},
		{
			name: "AXFR zone transfer rejected",
			template: `id: dns-axfr
info:
  name: DNS AXFR
  author: test
  severity: high
dns:
  - name: "{{FQDN}}"
    type: AXFR
    matchers:
      - type: word
        words: ["SOA"]
`,
			want: "record type",
		},
		{
			name: "IXFR rejected",
			template: `id: dns-ixfr
info:
  name: DNS IXFR
  author: test
  severity: high
dns:
  - name: "{{FQDN}}"
    type: IXFR
    matchers:
      - type: word
        words: ["SOA"]
`,
			want: "record type",
		},
		{
			name: "custom resolvers rejected",
			template: `id: dns-resolvers
info:
  name: DNS Custom Resolvers
  author: test
  severity: high
dns:
  - name: "{{FQDN}}"
    type: A
    resolvers:
      - 8.8.8.8
    matchers:
      - type: word
        words: ["IN"]
`,
			want: "resolvers",
		},
		{
			name: "external hardcoded domain rejected",
			template: `id: dns-external-domain
info:
  name: DNS External
  author: test
  severity: high
dns:
  - name: "{{FQDN}}.evil.example.com"
    type: A
    matchers:
      - type: word
        words: ["IN"]
`,
			want: "{{fqdn}}",
		},
		{
			name: "variable exfiltration prefix rejected",
			template: `id: dns-var-exfil
info:
  name: DNS Exfil
  author: test
  severity: high
dns:
  - name: "{{secret}}.{{FQDN}}"
    type: A
    matchers:
      - type: word
        words: ["IN"]
`,
			want: "{{fqdn}}",
		},
		{
			name: "interactsh name rejected",
			template: `id: dns-interactsh
info:
  name: DNS Interactsh
  author: test
  severity: high
dns:
  - name: "{{interactsh-url}}"
    type: A
    matchers:
      - type: word
        words: ["IN"]
`,
			want: "{{fqdn}}",
		},
		{
			name: "exceeds maxRequests 3",
			template: `id: dns-too-many
info:
  name: DNS Too Many
  author: test
  severity: info
dns:
  - name: ["{{FQDN}}", "_dmarc.{{FQDN}}", "_mta-sts.{{FQDN}}", "www.{{FQDN}}"]
    type: TXT
    matchers:
      - type: word
        words: ["v="]
`,
			want: "1..3",
		},
		{
			name: "mixed dns and tcp rejected",
			template: `id: dns-tcp-mix
info:
  name: Mixed
  author: test
  severity: info
dns:
  - name: "{{FQDN}}"
    type: A
    matchers:
      - type: word
        words: ["IN"]
tcp:
  - host: ["{{Hostname}}"]
    matchers:
      - type: word
        words: ["OK"]
`,
			want: "mix",
		},
		{
			name: "missing matchers rejected",
			template: `id: dns-no-matchers
info:
  name: NoMatchers
  author: test
  severity: info
dns:
  - name: "{{FQDN}}"
    type: A
`,
			want: "matcher",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := AnalyzeNucleiOriginal([]byte(tc.template)); err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.want) {
				t.Fatalf("AnalyzeNucleiOriginal(%s) err = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}
