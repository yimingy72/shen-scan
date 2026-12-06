// Package httpcredit defines the Agent/Control credit wire protocol. Helpers
// never receive these messages or the credentials that authorize them.
package httpcredit

import "time"

const (
	Version      = 1
	MaxCount     = 128
	TTL          = 15 * time.Second
	Interval     = 110 * time.Millisecond
	Window       = 90 * time.Millisecond
	Safety       = 5 * time.Millisecond
	ClusterLanes = 25
)

type Request struct {
	IssuerNonce string `json:"issuer_nonce"`
	SessionPool bool   `json:"session_pool,omitempty"`
	Count       int    `json:"count,omitempty"`
	LeaseID     string `json:"lease_id,omitempty"`
	Consumed    int    `json:"grant_count,omitempty"`
}

type Lease struct {
	IssuerNonce string    `json:"issuer_nonce"`
	SessionPool bool      `json:"session_pool,omitempty"`
	ID          string    `json:"lease_id"`
	SeqStart    int64     `json:"seq_start"`
	SeqEnd      int64     `json:"seq_end"`
	Count       int       `json:"grant_count"`
	Start       time.Time `json:"start_at"`
	Until       time.Time `json:"valid_until"`
	IntervalMS  int64     `json:"interval_ms"`
	WindowMS    int64     `json:"window_ms"`
}
