package agent

import (
	"encoding/json"
	"scanplatform/internal/webevidence"
	"time"

	"scanplatform/internal/rulelib"
)

type RegisterRequest struct {
	InstanceID   string          `json:"instance_id"`
	Hostname     string          `json:"hostname"`
	AgentVersion string          `json:"agent_version"`
	SessionID    string          `json:"session_id"`
	AZ           string          `json:"az,omitempty"`
	Spec         json.RawMessage `json:"spec,omitempty"`
}

type RegisterResponse struct {
	ClaimWaitVersion int    `json:"claim_wait_version,omitempty"`
	PipelineVersion  int    `json:"pipeline_version,omitempty"`
	WorkerID         string `json:"worker_id"`
	WorkerToken      string `json:"worker_token"`
	HeartbeatSeconds int    `json:"heartbeat_seconds"`
}

type NucleiCapability struct {
	Ready   bool   `json:"ready"`
	Version string `json:"version,omitempty"`
}

type HeartbeatRequest struct {
	BrowserStatus *webevidence.BrowserCapability `json:"browser_status,omitempty"`
	NucleiStatus  *NucleiCapability              `json:"nuclei_status,omitempty"`
	WorkerID      string                         `json:"worker_id"`
	SessionID     string                         `json:"session_id"`
	CurrentTaskID string                         `json:"current_task_id,omitempty"`
	Status        string                         `json:"status"`
	TerminationAt *time.Time                     `json:"termination_at,omitempty"`
	Metrics       map[string]any                 `json:"metrics,omitempty"`
}

type HeartbeatResponse struct {
	PreferService        bool       `json:"prefer_service"`
	PreferenceTTLSeconds int        `json:"preference_ttl_seconds"`
	Action               string     `json:"action"`
	ControlGeneration    int64      `json:"control_generation"`
	Reason               string     `json:"reason,omitempty"`
	StopDeadline         *time.Time `json:"stop_deadline,omitempty"`
	StopTaskIDs          []string   `json:"stop_task_ids,omitempty"`
}

type Task struct {
	HTTPOwnershipVersion int             `json:"http_ownership_version,omitempty"`
	HTTPServicePool      bool            `json:"http_service_rate_pool,omitempty"`
	HTTPPassivePool      bool            `json:"http_passive_rate_pool,omitempty"`
	HTTPCreditVersion    int             `json:"http_credit_version,omitempty"`
	HTTPClockVersion     int             `json:"http_clock_version,omitempty"`
	HTTPArrivalVersion   int             `json:"http_arrival_version,omitempty"`
	ID                   string          `json:"id"`
	RunID                string          `json:"run_id"`
	Type                 string          `json:"type"`
	AttemptNo            int             `json:"attempt_no"`
	Payload              json.RawMessage `json:"payload"`
	LeaseUntil           time.Time       `json:"lease_until"`
	RateUntil            time.Time       `json:"rate_until"`
	ServerTime           time.Time       `json:"server_time"`
	ControlGeneration    int64           `json:"control_generation"`
	requestSentAt        time.Time
}

type Endpoint struct {
	WorkKey string `json:"work_key,omitempty"`
	IP      string `json:"ip,omitempty"`
	Port    int    `json:"port,omitempty"`
	Host    string `json:"host,omitempty"`
	URL     string `json:"url,omitempty"`
}

type Technology struct {
	CanonicalProductID string   `json:"canonical_product_id,omitempty"`
	DetectedVersion    string   `json:"detected_version,omitempty"`
	RuleIDs            []string `json:"rule_ids,omitempty"`
	Candidate          bool     `json:"candidate,omitempty"`
	CandidateReason    string   `json:"candidate_reason,omitempty"`
	Name               string   `json:"name"`
	Version            string   `json:"version,omitempty"`
	Evidence           string   `json:"evidence,omitempty"`
	RuleID             string   `json:"rule_id,omitempty"`
	RuleRevision       int      `json:"rule_revision,omitempty"`
}

type Observation struct {
	WebScanOptions  *webevidence.WebScanOptions     `json:"web_scan_options,omitempty"`
	Screenshot      *webevidence.ScreenshotMetadata `json:"screenshot,omitempty"`
	Browser         *webevidence.BrowserStage       `json:"browser,omitempty"`
	HTTPProgress    *webevidence.EntryProgress      `json:"http_progress,omitempty"`
	CanProveNoMatch bool                            `json:"can_prove_no_match,omitempty"`
	EngineVersion   string                          `json:"engine_version,omitempty"`
	EvidenceProfile string                          `json:"evidence_profile,omitempty"`
	WorkKey         string                          `json:"work_key,omitempty"`
	Outcome         string                          `json:"outcome,omitempty"`
	Coverage        string                          `json:"coverage,omitempty"`
	// WebCandidate is tri-state so an explicit protocol rejection survives JSON.
	// nil means the engine made no protocol determination (legacy records and
	// non-Nmap probes) and the endpoint stays a Web candidate. Nmap writes an
	// explicit false only for protocol-confirmed non-HTTP services, which keeps
	// SSH/RDP/database banners out of the HTTP queue.
	WebCandidate      *bool                   `json:"web_candidate,omitempty"`
	ServiceMethod     string                  `json:"service_method,omitempty"`
	ServiceConfidence string                  `json:"service_confidence,omitempty"`
	ServiceTunnel     string                  `json:"service_tunnel,omitempty"`
	Kind              string                  `json:"kind"`
	Target            string                  `json:"target"`
	IP                string                  `json:"ip,omitempty"`
	Port              int                     `json:"port,omitempty"`
	Protocol          string                  `json:"protocol,omitempty"`
	Service           string                  `json:"service,omitempty"`
	Product           string                  `json:"product,omitempty"`
	Version           string                  `json:"version,omitempty"`
	URL               string                  `json:"url,omitempty"`
	StatusCode        int                     `json:"status_code,omitempty"`
	Title             string                  `json:"title,omitempty"`
	Server            string                  `json:"server,omitempty"`
	Technologies      []Technology            `json:"technologies,omitempty"`
	Headers           map[string][]string     `json:"headers,omitempty"`
	BodyExcerpt       string                  `json:"body_excerpt,omitempty"`
	Banner            string                  `json:"banner,omitempty"`
	RequestRaw        string                  `json:"request_raw,omitempty"`
	ResponseRaw       string                  `json:"response_raw,omitempty"`
	Truncated         bool                    `json:"truncated,omitempty"`
	RuleID            string                  `json:"rule_id,omitempty"`
	RuleName          string                  `json:"rule_name,omitempty"`
	RuleRevision      int                     `json:"rule_revision,omitempty"`
	TemplateID        string                  `json:"template_id,omitempty"`
	ExecutionProfile  string                  `json:"execution_profile,omitempty"`
	ContentSHA256     string                  `json:"content_sha256,omitempty"`
	Engine            string                  `json:"engine,omitempty"`
	Severity          string                  `json:"severity,omitempty"`
	FindingStatus     string                  `json:"finding_status,omitempty"`
	MatchedAt         string                  `json:"matched_at,omitempty"`
	Host              string                  `json:"host,omitempty"`
	MatcherName       string                  `json:"matcher_name,omitempty"`
	MatchedProduct    string                  `json:"matched_product,omitempty"`
	MatchedProducts   []string                `json:"matched_products,omitempty"`
	ExtractedResults  []string                `json:"extracted_results,omitempty"`
	CurlCommand       string                  `json:"curl_command,omitempty"`
	Evidence          string                  `json:"evidence,omitempty"`
	Checks            []rulelib.CheckEvidence `json:"checks,omitempty"`
	Error             string                  `json:"error,omitempty"`
	httpBody          string
	httpHeader        string
}

type renewResponse struct {
	Action            string    `json:"action"`
	LeaseUntil        time.Time `json:"lease_until"`
	RateUntil         time.Time `json:"rate_until"`
	ServerTime        time.Time `json:"server_time"`
	ControlGeneration int64     `json:"control_generation"`
	Reason            string    `json:"reason,omitempty"`
}

type TaskError struct {
	Reason       string
	Retryable    bool
	FailureClass string
}

func (e *TaskError) Error() string { return e.Reason }

// webCandidate keeps an explicit decision in JSON: omitempty drops a false bool
// but never drops a non-nil pointer, so rejected endpoints stay rejected.
func webCandidate(value bool) *bool { return &value }
