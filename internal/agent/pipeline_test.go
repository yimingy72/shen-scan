package agent

import (
	"context"
	"testing"
	"time"
)

func TestHTTPActualIPOwnsSingleNetworkSlot(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	ip := httpTargetKey(Endpoint{IP: "127.0.0.2", Host: "one.fixture.test"})
	alias := httpTargetKey(Endpoint{IP: "::ffff:127.0.0.2", Host: "two.fixture.test"})
	if ip != alias {
		t.Fatal("aliases split actual-IP concurrency")
	}
	release, err := a.acquireHTTPTarget(context.Background(), ip)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if second, e := a.acquireHTTPTarget(ctx, alias); e == nil {
		second()
		release()
		t.Fatal("same IP admitted concurrent HTTP execution")
	}
	release()
	second, e := a.acquireHTTPTarget(context.Background(), alias)
	if e != nil {
		t.Fatal(e)
	}
	second()
}
