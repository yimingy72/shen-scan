package main

import (
	"context"

	"scanplatform/internal/httpadmission"
)

// All transports in this helper share the actual-IP in-flight gate.
var activeIPs httpadmission.IPGate

func acquireActiveIP(ctx context.Context, ip string) (func(), error) {
	return activeIPs.Acquire(ctx, ip)
}
