package httpcredit

import (
	"encoding/json"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

func TestPassiveReservationRequiresBoundedClaimSnapshot(t *testing.T) {
	type payload struct {
		Profile  string                      `json:"web_execution_profile"`
		Phase    string                      `json:"phase"`
		Options  *webevidence.WebScanOptions `json:"web_scan_options"`
		Progress *webevidence.EntryProgress  `json:"http_progress"`
	}
	for _, tc := range []struct {
		name   string
		change func(*payload)
	}{
		{"active", func(p *payload) { p.Options.Active = true }},
		{"browser", func(p *payload) { p.Phase = "browser" }},
		{"implicit options", func(p *payload) { p.Options = nil }},
		{"missing reservation", func(p *payload) { p.Progress.ReservedSegment = 0 }},
		{"exhausted segment", func(p *payload) { p.Progress.SegmentRequestsUsed = 3; p.Progress.RequestsUsed = 3 }},
		{"over budget reservation", func(p *payload) { p.Progress.ReservedRequests = 9 }},
		{"unknown deadline", func(p *payload) { p.Progress.Deadline = time.Time{} }},
		{"inconsistent counts", func(p *payload) { p.Progress.SegmentRequestsUsed = 2; p.Progress.RequestsUsed = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := payload{Profile: webevidence.FullProfile, Options: &webevidence.WebScanOptions{Passive: true}, Progress: &webevidence.EntryProgress{Segment: 1, ReservedSegment: 1, ReservedRequests: 3, SegmentRequestLimit: 3, MaxRequests: 8, MaxSegments: 4, Deadline: time.Now().Add(time.Minute)}}
			raw, _ := json.Marshal(p)
			if r := PassiveReservation(raw); r == nil || r.Remaining != 3 {
				t.Fatal("valid pre-reserved segment rejected", r)
			}
			tc.change(&p)
			raw, _ = json.Marshal(p)
			if PassiveReservation(raw) != nil {
				t.Fatal("unsafe or exhausted snapshot entered shared rate pool")
			}
		})
	}
}
