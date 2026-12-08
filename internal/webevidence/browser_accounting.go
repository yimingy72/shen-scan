package webevidence

import (
	"fmt"
	"time"
)

// BrowserAccounting keeps logical work, observed HTTP writes and cumulative
// permit charges separate. Nil actual_sent means an older helper did not
// measure it; reservations and expired credits must never masquerade as sends.
type BrowserAccounting struct {
	LogicalAttempts int  `json:"logical_attempts"`
	ActualSent      *int `json:"actual_sent,omitempty"`
	PermitGrants    *int `json:"permit_grants,omitempty"`
	ControlCharged  int  `json:"control_charged"`
	Mismatch        bool `json:"accounting_mismatch,omitempty"`
}

// These additive IPC envelopes leave the frozen BrowserResult/assignment
// contract intact. Only the Agent attests permit charges; helpers report writes.
type BrowserCollection struct {
	BrowserResult
	Accounting *BrowserAccounting `json:"accounting,omitempty"`
}

type BrowserRPCRequest struct {
	BrowserRequest
	Deadline time.Time `json:"deadline,omitempty"`
}

type BrowserCancel struct {
	CancelID string `json:"cancel_id"`
}

func (a *BrowserAccounting) Reconcile(b BrowserResult, charged, maximum int) {
	a.LogicalAttempts, a.PermitGrants, a.ControlCharged = b.Requests, b.PermitGrants, charged
	a.Mismatch = a.Mismatch || b.Requests < 0 || b.Requests > maximum
	if b.PermitGrants != nil {
		a.Mismatch = a.Mismatch || *b.PermitGrants != charged || *b.PermitGrants < 0 || *b.PermitGrants > maximum
	}
	if a.ActualSent != nil {
		a.Mismatch = a.Mismatch || *a.ActualSent < 0 || *a.ActualSent > b.Requests || *a.ActualSent > charged
	}
}

// Identity validation is independent of mutable accounting. Worker/session
// fencing remains with the authenticated lease/batch transaction in Control.
func ValidateBrowserIdentity(b BrowserResult, expected ExecutionIdentity, parent BrowserParentIdentity, cff string) error {
	for _, field := range []struct {
		name string
		ok   bool
	}{
		{"id", b.ID != ""},
		{"protocol", b.Protocol == Protocol},
		{"profile", b.Profile == BrowserProfile},
		{"identity.task_id", b.Identity.TaskID == expected.TaskID},
		{"identity.attempt_no", b.Identity.AttemptNo == expected.AttemptNo},
		{"identity.entry_id", b.Identity.EntryID == expected.EntryID},
		{"identity.entry_url", b.Identity.EntryURL == expected.EntryURL},
		{"identity.segment", b.Identity.Segment == expected.Segment},
		{"identity.rules_ref", b.Identity.RulesRef == expected.RulesRef},
		{"identity.selection_profile_hash", b.Identity.SelectionProfileHash == expected.SelectionProfileHash},
		{"identity.manifest_hash", b.Identity.ManifestHash == expected.ManifestHash},
		{"parent.task_id", b.Parent.TaskID == parent.TaskID},
		{"parent.attempt_no", b.Parent.AttemptNo == parent.AttemptNo},
		{"parent.completion_id", b.Parent.CompletionID == parent.CompletionID},
		{"parent.observation_id", b.Parent.ObservationID == parent.ObservationID},
		{"parent.observation_sha256", b.Parent.ObservationSHA256 == parent.ObservationSHA256},
		{"parent.identity", b.Parent.Identity == parent.Identity},
		{"cff_sha256", b.CFFSHA256 == cff},
	} {
		if !field.ok {
			return fmt.Errorf("browser result %s mismatch", field.name)
		}
	}
	return nil
}
