package httpcredit

// Ownership is independent of a rate lease. Only an explicit quiescent release
// or confirmed worker stop ends it; no timestamp is a stop certificate.
const OwnershipVersion = 1

type OwnershipRequest struct {
	FetchVersion int              `json:"fetch_version,omitempty"`
	Checkpoint   *FetchCheckpoint `json:"fetch_checkpoint,omitempty"`
	WorkerID     string           `json:"worker_id"`
	SessionID    string           `json:"session_id"`
	AttemptNo    int              `json:"attempt_no"`
	IP           string           `json:"actual_ip"`
	Host         string           `json:"host"`
	Port         int              `json:"port"`
	Nonce        string           `json:"issuer_nonce"`
	ID           string           `json:"ownership_id,omitempty"`
	Release      bool             `json:"release,omitempty"`
	Quiescent    bool             `json:"quiescent,omitempty"`
}

type OwnershipResponse struct {
	FetchVersion     int    `json:"fetch_version,omitempty"`
	FetchLanes       []int  `json:"fetch_lanes,omitempty"`
	FetchMaxRequests int    `json:"fetch_max_requests,omitempty"`
	OwnerWorkerID    string `json:"owner_worker_id,omitempty"`
	TaskID           string `json:"task_id,omitempty"`
	AttemptNo        int    `json:"attempt_no,omitempty"`
	Granted          bool   `json:"granted"`
	ID               string `json:"ownership_id,omitempty"`
	Released         bool   `json:"released,omitempty"`
	RetryMS          int    `json:"retry_after_ms,omitempty"`
}

// Cumulative task/IP counters are checkpointed at entry close, not per request.
// Retries can only raise the high water marks for this exact execution.
type FetchCheckpoint struct {
	LogicalAttempts int64  `json:"logical_attempts"`
	ActualSent      int64  `json:"actual_sent"`
	ReusedRequests  *int64 `json:"reused_requests,omitempty"`
}

type OwnershipStatusRequest struct {
	WorkerID  string `json:"worker_id"`
	SessionID string `json:"session_id"`
	Nonce     string `json:"issuer_nonce"`
}

type OwnershipStatus struct {
	Yield []string `json:"yield_ownership_ids"`
}
