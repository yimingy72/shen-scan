package httpcredit

import (
	"encoding/json"
	"time"

	"scanplatform/internal/webevidence"
)

type SegmentReservation struct {
	Segment, Remaining, RequestsUsed, SegmentUsed int
	Deadline                                      time.Time
}

// Passive tasks cannot advance segments. Control already reserves their entire
// segment before claim, including unknown consumption after a lost attempt.
// This lets rate credit be shared without sharing the entry's request budget.
func PassiveReservation(payload []byte) *SegmentReservation {
	var p struct {
		Profile  string                      `json:"web_execution_profile"`
		Phase    string                      `json:"phase"`
		Options  *webevidence.WebScanOptions `json:"web_scan_options"`
		Progress *webevidence.EntryProgress  `json:"http_progress"`
	}
	if json.Unmarshal(payload, &p) != nil || p.Profile != webevidence.FullProfile || p.Phase != "" || p.Options == nil || p.Options.Active || p.Progress == nil {
		return nil
	}
	r := p.Progress
	if r.Segment < 1 || r.Segment > r.MaxSegments || r.ReservedSegment != r.Segment || r.SegmentRequestLimit < 1 || r.SegmentRequestLimit > 1024 || r.SegmentRequestsUsed < 0 || r.SegmentRequestsUsed > r.SegmentRequestLimit || r.ReservedRequests < r.SegmentRequestLimit || r.ReservedRequests > r.MaxRequests || r.RequestsUsed < r.SegmentRequestsUsed || r.RequestsUsed >= r.MaxRequests || r.RequestsUsed > r.ReservedRequests || r.Deadline.IsZero() {
		return nil
	}
	remaining := min(r.SegmentRequestLimit-r.SegmentRequestsUsed, r.MaxRequests-r.RequestsUsed)
	if remaining < 1 {
		return nil
	}
	return &SegmentReservation{r.Segment, remaining, r.RequestsUsed, r.SegmentRequestsUsed, r.Deadline}
}
