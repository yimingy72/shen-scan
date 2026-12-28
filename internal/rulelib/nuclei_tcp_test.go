package rulelib

import (
	"strings"
	"testing"
)

func TestAnalyzeNucleiOriginalTCPValidTemplates(t *testing.T) {
	sshTemplate := `id: cve-2023-ssh-banner-check
info:
  name: OpenSSH Mock Banner Check
  author: security-team
  severity: medium
  tags: cve,ssh,network
  metadata:
    product: OpenSSH
tcp:
  - host:
      - "{{Hostname}}"
    read-size: 1024
    matchers:
      - type: word
        words:
          - "SSH-2.0-OpenSSH_7.4"
`
	analysis, err := AnalyzeNucleiOriginal([]byte(sshTemplate))
	if err != nil {
		t.Fatalf("AnalyzeNucleiOriginal(ssh) failed: %v", err)
	}
	if analysis.Metadata.ExecutionProfile != NucleiExecutionProfileTCPBasicV1 {
		t.Fatalf("ExecutionProfile = %q, want %q", analysis.Metadata.ExecutionProfile, NucleiExecutionProfileTCPBasicV1)
	}
	if analysis.Plan.Protocol != "tcp" || len(analysis.Plan.TCPRequests) != 1 {
		t.Fatalf("unexpected TCP plan: %+v", analysis.Plan)
	}
	if analysis.Metadata.RequestCount == nil || *analysis.Metadata.RequestCount != 1 {
		t.Fatalf("RequestCount = %v, want 1", analysis.Metadata.RequestCount)
	}

	parsed, err := ParseNucleiOriginalWithProducts(sshTemplate, []string{"OpenSSH"})
	if err != nil {
		t.Fatalf("ParseNucleiOriginalWithProducts failed: %v", err)
	}
	if err := Validate(parsed); err != nil {
		t.Fatalf("Validate(tcp rule) failed: %v", err)
	}
	if parsed.Purpose != "check" {
		t.Fatalf("Purpose=%q, want check", parsed.Purpose)
	}
	if cls, err := ClassifyNucleiPurpose("network/ssh/cve-2023-ssh-banner-check.yaml", []byte(sshTemplate)); err != nil || cls.Class != "vulnerability" {
		t.Fatalf("ClassifyNucleiPurpose = %+v, err=%v, want vulnerability", cls, err)
	}

	redisTemplate := `id: redis-unauth-ping
info:
  name: Redis Unauthenticated Ping
  author: security-team
  severity: high
  tags: redis,network
  metadata:
    product: Redis
network:
  - host:
      - "tls://{{Host}}:{{Port}}"
    inputs:
      - data: "PING\r\n"
    read-size: 512
    stop-at-first-match: true
    matchers:
      - type: word
        words:
          - "+PONG"
`
	redisAnalysis, err := AnalyzeNucleiOriginal([]byte(redisTemplate))
	if err != nil {
		t.Fatalf("AnalyzeNucleiOriginal(redis) failed: %v", err)
	}
	if redisAnalysis.Metadata.ExecutionProfile != NucleiExecutionProfileTCPBasicV1 {
		t.Fatalf("redis ExecutionProfile = %q, want %q", redisAnalysis.Metadata.ExecutionProfile, NucleiExecutionProfileTCPBasicV1)
	}
}

func TestAnalyzeNucleiOriginalTCPRejectsUnsafeTemplates(t *testing.T) {
	cases := []struct {
		name     string
		template string
		want     string
	}{
		{
			name: "payloads brute force",
			template: `id: tcp-brute
info:
  name: Brute
  author: test
  severity: high
tcp:
  - host: ["{{Hostname}}"]
    payloads:
      pass: ["admin", "1234"]
    inputs:
      - data: "{{pass}}\r\n"
    matchers:
      - type: word
        words: ["OK"]
`,
			want: "payloads",
		},
		{
			name: "attack clusterbomb",
			template: `id: tcp-attack
info:
  name: Attack
  author: test
  severity: high
tcp:
  - host: ["{{Hostname}}"]
    attack: clusterbomb
    inputs:
      - data: "PING\r\n"
    matchers:
      - type: word
        words: ["+PONG"]
`,
			want: "attack",
		},
		{
			name: "unsafe flag",
			template: `id: tcp-unsafe
info:
  name: Unsafe
  author: test
  severity: high
tcp:
  - host: ["{{Hostname}}"]
    unsafe: true
    matchers:
      - type: word
        words: ["OK"]
`,
			want: "unsafe",
		},
		{
			name: "interactsh oob",
			template: `id: tcp-oob
info:
  name: OOB
  author: test
  severity: high
tcp:
  - host: ["{{Hostname}}"]
    inputs:
      - data: "{{interactsh-url}}\r\n"
    matchers:
      - type: word
        words: ["interactsh"]
`,
			want: "dynamic or external-callback",
		},
		{
			name: "hardcoded external host",
			template: `id: tcp-external-host
info:
  name: ExternalHost
  author: test
  severity: high
tcp:
  - host: ["evil.example.com:6379"]
    matchers:
      - type: word
        words: ["+PONG"]
`,
			want: "placeholder",
		},
		{
			name: "mixed http and tcp",
			template: `id: tcp-http-mixed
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
tcp:
  - host: ["{{Hostname}}"]
    matchers:
      - type: word
        words: ["OK"]
`,
			want: "cannot mix http and tcp/network",
		},
		{
			name: "code protocol",
			template: `id: code-exec
info:
  name: Code
  author: test
  severity: high
code:
  - engine: ["sh"]
    source: "id"
    matchers:
      - type: word
        words: ["uid="]
`,
			want: "unsupported",
		},
		{
			name: "headless protocol",
			template: `id: headless-test
info:
  name: Headless
  author: test
  severity: info
headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}"
    matchers:
      - type: word
        words: ["ok"]
`,
			want: "unsupported",
		},
		{
			name: "missing matchers",
			template: `id: tcp-no-matcher
info:
  name: NoMatcher
  author: test
  severity: info
tcp:
  - host: ["{{Hostname}}"]
    inputs:
      - data: "INFO\r\n"
`,
			want: "matcher",
		},
		{
			name: "oversized read-size",
			template: `id: tcp-huge-read
info:
  name: HugeRead
  author: test
  severity: info
tcp:
  - host: ["{{Hostname}}"]
    read-size: 9999999
    matchers:
      - type: word
        words: ["OK"]
`,
			want: "read-size",
		},
		{
			name: "destructive input command",
			template: `id: tcp-destructive
info:
  name: Destructive
  author: test
  severity: critical
tcp:
  - host: ["{{Hostname}}"]
    inputs:
      - data: "FLUSHALL\r\n"
    matchers:
      - type: word
        words: ["+OK"]
`,
			want: "destructive command",
		},
		{
			name: "bare Host placeholder rejected",
			template: `id: tcp-bare-host
info:
  name: BareHost
  author: test
  severity: info
tcp:
  - host: ["{{Host}}"]
    matchers:
      - type: word
        words: ["OK"]
`,
			want: "placeholder",
		},
		{
			name: "tls bare Host placeholder rejected",
			template: `id: tcp-tls-bare-host
info:
  name: TLSBareHost
  author: test
  severity: info
tcp:
  - host: ["tls://{{Host}}"]
    matchers:
      - type: word
        words: ["OK"]
`,
			want: "placeholder",
		},
		{
			name: "Hostname with Port placeholder rejected",
			template: `id: tcp-hostname-port
info:
  name: HostnamePort
  author: test
  severity: info
tcp:
  - host: ["{{Hostname}}:{{Port}}"]
    matchers:
      - type: word
        words: ["OK"]
`,
			want: "placeholder",
		},
		{
			name: "tls Hostname with Port placeholder rejected",
			template: `id: tcp-tls-hostname-port
info:
  name: TLSHostnamePort
  author: test
  severity: info
tcp:
  - host: ["tls://{{Hostname}}:{{Port}}"]
    matchers:
      - type: word
        words: ["OK"]
`,
			want: "placeholder",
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
