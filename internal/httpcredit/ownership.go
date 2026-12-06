package httpcredit

// Ownership is independent of a rate lease. Only an explicit quiescent release
// or confirmed worker stop ends it; no timestamp is a stop certificate.
const OwnershipVersion = 1

type OwnershipRequest struct {
	WorkerID  string `json:"worker_id"`
	SessionID string `json:"session_id"`
	AttemptNo int    `json:"attempt_no"`
	IP        string `json:"actual_ip"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Nonce     string `json:"issuer_nonce"`
	ID        string `json:"ownership_id,omitempty"`
	Release   bool   `json:"release,omitempty"`
	Quiescent bool   `json:"quiescent,omitempty"`
}

type OwnershipResponse struct {
	TaskID    string `json:"task_id,omitempty"`
	AttemptNo int    `json:"attempt_no,omitempty"`
	Granted   bool   `json:"granted"`
	ID        string `json:"ownership_id,omitempty"`
	Released  bool   `json:"released,omitempty"`
	RetryMS   int    `json:"retry_after_ms,omitempty"`
}

type OwnershipStatusRequest struct {
	WorkerID  string `json:"worker_id"`
	SessionID string `json:"session_id"`
	Nonce     string `json:"issuer_nonce"`
}

type OwnershipStatus struct {
	Yield []string `json:"yield_ownership_ids"`
}
