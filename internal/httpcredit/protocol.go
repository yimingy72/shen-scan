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

	// ClockVersion negotiates the read-only PostgreSQL clock sample endpoint.
	// The sample lets a client map a future persisted slot onto its own
	// monotonic clock without charging the grant RPC latency to the slot.
	ClockVersion = 1
	// ClockArrivalVersion negotiates two extra grant-response stamps on the
	// clock-enabled permit path: the PostgreSQL time at request arrival (before
	// any row lock) and the time immediately after the ledger commit. The
	// arrival stamp bounds a clock step hidden in server pre-sampling work; the
	// completion stamp anchors both ends of the slot mapping after all server
	// locks and commit delays. A step after that stamp remains outside every
	// server observation and is the documented client-side residual. Legacy
	// Control omits both fields and legacy Agents ignore them; an Agent that
	// negotiated this version must treat a grant with either stamp missing as a
	// protocol failure and burn the committed lease instead of mapping it.
	ClockArrivalVersion = 1
	// ClockMaxLead is the largest future offset a client may request inside the
	// existing one-second admission bound.
	ClockMaxLead = time.Second
	// ClockMaxAge bounds how long one sample can anchor later slots. It is
	// deliberately above TTL: the final slot of a maximum lease can be consumed
	// after the lease itself was created.
	ClockMaxAge = 20 * time.Second
	// ClockDriftPerSecond is the conservative drift allowance applied on both
	// sides of a mapped window.
	ClockDriftPerSecond = time.Millisecond
)

// Clock is a read-only sample from the same PostgreSQL clock domain that
// persists credit start_at/valid_until. It does not lock a task or write a lease.
type Clock struct {
	Version int       `json:"clock_version"`
	Domain  string    `json:"clock_domain"`
	Server  time.Time `json:"server_time"`
}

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
	// ClockDomain is returned only by Control versions that support the clock
	// sample. Legacy Agents ignore the extra response field.
	ClockDomain string `json:"clock_domain,omitempty"`
}
