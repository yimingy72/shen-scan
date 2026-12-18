package control

import (
	"context"
	"encoding/json"
	"scanplatform/internal/webevidence"
	"time"

	"scanplatform/internal/rulelib"
)

type Run struct {
	ScanSpeed                *ScanSpeed                  `json:"scan_speed,omitempty"`
	WebScanOptions           *webevidence.WebScanOptions `json:"web_scan_options,omitempty"`
	ID                       string                      `json:"id"`
	Name                     string                      `json:"name"`
	Targets                  []string                    `json:"targets"`
	Modes                    []string                    `json:"modes"`
	Status                   string                      `json:"status"`
	CreatedAt                time.Time                   `json:"created_at"`
	UpdatedAt                time.Time                   `json:"updated_at"`
	TaskTotal                int64                       `json:"task_total"`
	TaskDone                 int64                       `json:"task_done"`
	TaskFailed               int64                       `json:"task_failed"`
	AssetCount               int64                       `json:"asset_count"`
	TargetCount              int64                       `json:"target_count"`
	TargetDone               int64                       `json:"target_done"`
	OpenPortCount            int64                       `json:"open_port_count"`
	HTTPCount                int64                       `json:"http_count"`
	InputCount               int                         `json:"input_count"`
	POCEnabled               bool                        `json:"poc_enabled"`
	POCDispatchMode          string                      `json:"poc_dispatch_mode,omitempty"`
	POCRulesCount            int64                       `json:"poc_rules_count"`
	FindingCount             int64                       `json:"finding_count"`
	VerificationFindingCount int64                       `json:"verification_finding_count"`
	CheckMatchCount          int64                       `json:"check_match_count"`
	DiscoveryMatchCount      int64                       `json:"discovery_match_count"`
	POCCheckedCount          int64                       `json:"poc_checked_count"`
	Error                    string                      `json:"error"`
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
	WebScanOptions    *webevidence.WebScanOptions     `json:"web_scan_options,omitempty"`
	Screenshot        *webevidence.ScreenshotMetadata `json:"screenshot,omitempty"`
	Browser           *webevidence.BrowserStage       `json:"browser,omitempty"`
	HTTPProgress      *webevidence.EntryProgress      `json:"http_progress,omitempty"`
	Kind              string                          `json:"kind"`
	Target            string                          `json:"target"`
	IP                string                          `json:"ip"`
	Port              int                             `json:"port"`
	Protocol          string                          `json:"protocol"`
	Service           string                          `json:"service,omitempty"`
	Product           string                          `json:"product,omitempty"`
	Version           string                          `json:"version,omitempty"`
	URL               string                          `json:"url,omitempty"`
	StatusCode        int                             `json:"status_code,omitempty"`
	Title             string                          `json:"title,omitempty"`
	Server            string                          `json:"server,omitempty"`
	Technologies      []Technology                    `json:"technologies,omitempty"`
	Headers           map[string][]string             `json:"headers,omitempty"`
	BodyExcerpt       string                          `json:"body_excerpt,omitempty"`
	Banner            string                          `json:"banner,omitempty"`
	RequestRaw        string                          `json:"request_raw,omitempty"`
	ResponseRaw       string                          `json:"response_raw,omitempty"`
	Truncated         bool                            `json:"truncated,omitempty"`
	Error             string                          `json:"error,omitempty"`
	RuleID            string                          `json:"rule_id,omitempty"`
	RuleName          string                          `json:"rule_name,omitempty"`
	RuleRevision      int                             `json:"rule_revision,omitempty"`
	TemplateID        string                          `json:"template_id,omitempty"`
	ExecutionProfile  string                          `json:"execution_profile,omitempty"`
	ContentSHA256     string                          `json:"content_sha256,omitempty"`
	Engine            string                          `json:"engine,omitempty"`
	Severity          string                          `json:"severity,omitempty"`
	FindingStatus     string                          `json:"finding_status,omitempty"`
	MatchedAt         string                          `json:"matched_at,omitempty"`
	Host              string                          `json:"host,omitempty"`
	MatcherName       string                          `json:"matcher_name,omitempty"`
	MatchedProduct    string                          `json:"matched_product,omitempty"`
	MatchedProducts   []string                        `json:"matched_products,omitempty"`
	ExtractedResults  []string                        `json:"extracted_results,omitempty"`
	CurlCommand       string                          `json:"curl_command,omitempty"`
	WorkKey           string                          `json:"work_key,omitempty"`
	ServiceMethod     string                          `json:"service_method,omitempty"`
	ServiceTunnel     string                          `json:"service_tunnel,omitempty"`
	Outcome           string                          `json:"outcome,omitempty"`
	Coverage          string                          `json:"coverage,omitempty"`
	EvidenceState     string                          `json:"evidence_state,omitempty"`
	ServiceConfidence string                          `json:"service_confidence,omitempty"`
	WebCandidate      *bool                           `json:"web_candidate,omitempty"`
	EngineVersion     string                          `json:"engine_version,omitempty"`
	EvidenceProfile   string                          `json:"evidence_profile,omitempty"`
	CanProveNoMatch   bool                            `json:"can_prove_no_match,omitempty"`
	Evidence          string                          `json:"evidence,omitempty"`
	Purpose           string                          `json:"purpose,omitempty"`
	Verification      *rulelib.Verification           `json:"verification,omitempty"`
	Checks            []rulelib.CheckEvidence         `json:"checks,omitempty"`
}

type Asset struct {
	ID         string    `json:"id"`
	RunID      string    `json:"run_id"`
	ObservedAt time.Time `json:"observed_at"`
	Observation
}

type Worker struct {
	Maintenance   bool               `json:"maintenance"`
	SessionID     string             `json:"session_id"`
	ID            string             `json:"id"`
	InstanceID    string             `json:"instance_id"`
	Hostname      string             `json:"hostname"`
	Status        string             `json:"status"`
	AgentVersion  string             `json:"agent_version"`
	LastHeartbeat time.Time          `json:"last_heartbeat"`
	CurrentTaskID string             `json:"current_task_id,omitempty"`
	AZ            string             `json:"az,omitempty"`
	Spec          json.RawMessage    `json:"spec,omitempty"`
	NucleiReady   bool               `json:"nuclei_ready"`
	NucleiVersion string             `json:"nuclei_version,omitempty"`
	Metrics       map[string]float64 `json:"metrics"`
	ActiveTasks   []WorkerTask       `json:"active_tasks"`
}

type WorkerTask struct {
	Targets []string `json:"targets"`
	ID      string   `json:"id"`
	Type    string   `json:"type"`
	Target  string   `json:"target"`
	RunID   string   `json:"run_id"`
	RunName string   `json:"run_name"`
}

type Pool struct {
	DesiredWorkers  int    `json:"desired_workers"`
	Enabled         bool   `json:"enabled"`
	Generation      int64  `json:"generation"`
	HealthyWorkers  int    `json:"healthy_workers"`
	StartingWorkers int    `json:"starting_workers"`
	DrainingWorkers int    `json:"draining_workers"`
	Provider        string `json:"provider"`
	Configured      bool   `json:"configured"`
	Error           string `json:"error"`
}

// PoolReconciler is installed by the cloud package. It must be idempotent for
// a Pool generation because retries are expected after process restarts.
type PoolReconciler func(context.Context, Pool) error
