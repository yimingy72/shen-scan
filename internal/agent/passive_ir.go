package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"scanplatform/internal/webevidence"
)

func (a *Agent) matchProfiledHTTPBundle(ctx context.Context, input webevidence.MatchRequest, schema string, resolve func(context.Context) (string, error)) (webevidence.MatchResult, error) {
	if input.WebScanOptions != nil {
		profile := input.WebScanOptions.PassiveMatcherProfile
		if !webevidence.ValidPassiveMatcherProfile(profile) {
			return webevidence.MatchResult{}, fmt.Errorf("unsupported passive matcher profile")
		}
		if profile != "" && input.WebScanOptions.Passive && (a.client == nil || a.client.passiveMatcherProfile != profile) {
			return webevidence.MatchResult{}, fmt.Errorf("fingerprint helper lacks the frozen passive matcher capability")
		}
	}
	output, err := a.matchHTTPBundle(ctx, input, schema, resolve)
	output, proofErr := acceptPassiveExecution(input, output)
	if err != nil {
		// Decoded error replies may carry partial results. Filter their proof
		// too, while preserving the original helper/transport failure.
		return output, err
	}
	return output, proofErr
}

func acceptPassiveExecution(input webevidence.MatchRequest, output webevidence.MatchResult) (webevidence.MatchResult, error) {
	err := validatePassiveExecution(input, output)
	if err != nil {
		// Callers preserve partial evidence on errors. Unverified old matcher
		// output must never enter that path as new-profile matches/checkpoints.
		output.Matches = nil
		output.Active = nil
	}
	return output, err
}

func discoverPassiveMatcherProfileWith(identity func(string, string) ([]byte, error)) string {
	binary := os.Getenv("FINGERPRINT_WORKER_BINARY")
	if binary == "" {
		binary = "fingerprint-worker"
	}
	raw, err := identity(binary, "--capabilities")
	var cap struct {
		Profile string `json:"passive_matcher_profile"`
	}
	if err == nil && json.Unmarshal(raw, &cap) == nil && cap.Profile == webevidence.PassiveIRProfile {
		return cap.Profile
	}
	return ""
}

func validatePassiveExecution(input webevidence.MatchRequest, output webevidence.MatchResult) error {
	if input.WebScanOptions == nil {
		return nil
	}
	profile := input.WebScanOptions.PassiveMatcherProfile
	if !webevidence.ValidPassiveMatcherProfile(profile) {
		return fmt.Errorf("unsupported passive matcher profile")
	}
	if profile == "" || !input.WebScanOptions.Passive {
		return nil
	}
	if output.Passive == nil || output.Passive.Profile != profile || len(output.Passive.StageID) != 64 || output.Passive.IndexBuilds != 1 || output.Passive.Calls < 1 {
		return fmt.Errorf("fingerprint helper did not execute the frozen passive matcher profile")
	}
	return nil
}
