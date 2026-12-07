package agent

import (
	"context"
	"encoding/json"
)

// An explicit capability is required; older helpers keep the sequential pool.
// This is an IPC execution lane, not permission to send without IP admission.
func (a *Agent) concurrentProbe(ctx context.Context, binary string) bool {
	a.probeRPCOnce.Do(func() {
		raw, err := runHelperCapabilities(ctx, binary, "--capabilities")
		var cap struct {
			Items int `json:"concurrent_probe_items"`
		}
		if err == nil && json.Unmarshal(raw, &cap) == nil && (cap.Items == 8 || cap.Items == 16) {
			a.probeRPCEnabled.Store(true)
		}
	})
	return a.probeRPCEnabled.Load()
}
