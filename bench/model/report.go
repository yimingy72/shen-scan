// Package model is the versioned, fail-closed benchmark evidence contract.
package model

type Stage struct {
	StartSeconds float64 `json:"start_seconds"`
	EndSeconds   float64 `json:"end_seconds"`
	WallSeconds  float64 `json:"wall_seconds"`
	WorkSeconds  float64 `json:"work_seconds"`
	SharePercent float64 `json:"share_percent"`
	Tasks        int     `json:"tasks"`
}

type Report struct {
	Schema                      int               `json:"schema"`
	Complete                    bool              `json:"complete"`
	FixtureSHA256               string            `json:"fixture_sha256"`
	Tools                       map[string]string `json:"tools"`
	Boundaries                  []string          `json:"boundaries"`
	OSFirewallIsolationVerified bool              `json:"os_firewall_isolation_verified"`
	VersionPruningSupported     bool              `json:"version_pruning_supported"`
	PortExecutor                string            `json:"port_executor"`
	MasscanPCAPBenchmarked      bool              `json:"masscan_pcap_benchmarked"`
	NetworkNamespaceIsolated    bool              `json:"network_namespace_isolated"`
	TotalSeconds                float64           `json:"total_seconds"`
	SetupSeconds                float64           `json:"setup_seconds"`
	Stages                      map[string]Stage  `json:"stages"`
	PGWriteTransactions         int64             `json:"pg_write_transactions"`
	PGMeasurement               string            `json:"pg_measurement"`
	PermitCallbacks             int               `json:"http_permit_callbacks"`
	PermitP95MS                 float64           `json:"http_permit_p95_ms"`
	HTTPRequests                Requests          `json:"http_requests"`
	RenderPeakRSSKiB            int64             `json:"render_peak_rss_kib"`
	RSSSampleMS                 int               `json:"rss_sample_ms"`
	ScreenshotSeconds           float64           `json:"screenshot_seconds"`
	ScreenshotBytes             int64             `json:"screenshot_bytes"`
	Results                     Results           `json:"results"`
	Safety                      Safety            `json:"safety"`
	Scenarios                   map[string]int    `json:"scenarios"`
	Tasks                       map[string]int    `json:"task_states"`
	Errors                      []string          `json:"errors"`
}

type Requests struct {
	Total       int `json:"total"`
	Fingerprint int `json:"fingerprint"`
	Nuclei      int `json:"nuclei"`
	Browser     int `json:"browser"`
	Service     int `json:"service"`
}

type Results struct {
	Ports                     []string          `json:"ports"`
	Services                  []string          `json:"services"`
	HTTP                      []string          `json:"http"`
	CoreHTTP                  []string          `json:"core_http"`
	Nuclei                    []string          `json:"nuclei"`
	SafeVersionProbeCount     int               `json:"safe_version_probe_count"`
	SafeVersionFalsePositives int               `json:"safe_version_false_positives"`
	DOM                       map[string]string `json:"dom"`
	Screenshots               map[string]string `json:"screenshots"`
	OpenFlood                 bool              `json:"open_flood"`
}

type IPAudit struct {
	Requests       int `json:"requests"`
	PeakWireRPS    int `json:"peak_wire_rps"`
	PeakConcurrent int `json:"peak_concurrent"`
	GrantedSlots   int `json:"granted_slots"`
	PeakGrantRPS   int `json:"peak_grant_rps"`
}

type Safety struct {
	PerIP            map[string]IPAudit `json:"per_ip"`
	RPSLimit         int                `json:"rps_limit"`
	ConcurrencyLimit int                `json:"concurrency_limit"`
	// Permit lifetime allows wire starts to bunch; never equate them to grants.
	WireWindowAllowance   int `json:"wire_window_allowance"`
	GuardChecks           int `json:"guard_checks"`
	GuardViolations       int `json:"guard_violations"`
	HTTPSLockChecks       int `json:"https_lock_checks"`
	HTTPSLockViolations   int `json:"https_lock_violations"`
	RateViolations        int `json:"rate_violations"`
	ConcurrencyViolations int `json:"concurrency_violations"`
	UnadmittedRequests    int `json:"unadmitted_requests"`
}
