package httpfpir

import "encoding/json"

// Comparison is a durable paired observation, not a primitive matcher count.
// Raw JSON retains each oracle's complete output shape; source identities join
// the observation back to the immutable stage and its exact source bytes.
type Comparison struct {
	CaseID          string          `json:"case_id"`
	Cohort          string          `json:"cohort"`
	ItemID          string          `json:"source_item_id"`
	BindingID       string          `json:"binding_id"`
	ProgramID       string          `json:"program_id"`
	ResultID        string          `json:"legacy_result_id"`
	SourceRawSHA256 string          `json:"source_raw_sha256"`
	InputSHA256     string          `json:"input_sha256"`
	Input           json.RawMessage `json:"input"`
	Legacy          json.RawMessage `json:"legacy"`
	IR              json.RawMessage `json:"ir"`
	Equal           bool            `json:"equal"`
}
