package agent

import "scanplatform/internal/rulelib"

func nucleiClusterCapability(supported bool) string {
	if supported {
		return rulelib.NucleiClusteredBatchProfile
	}
	return ""
}

// Clustering broadcasts one immutable HTTP exchange to several matchers. The
// caller still accepts at most one event per dispatched ID/SHA/path manifest;
// this lookup cannot create a receipt for a synthetic proxy error.
func (proxy *scopeProxy) hasUpstreamExchange(request, response string) bool {
	digest, ok := upstreamExchangeDigest(request, response)
	if !ok {
		return false
	}
	proxy.mu.Lock()
	defer proxy.mu.Unlock()
	for _, receipt := range proxy.upstreamExchanges {
		if receipt == digest {
			return true
		}
	}
	return false
}
