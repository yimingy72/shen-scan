package runner

import (
	"context"
	"math"
	"testing"
	"time"
)

func TestRunnerLimiterConstructionAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name           string
		minute, second int
		limit          uint
	}{
		{"minute", 2, 3, 2}, // Minute setting retains its existing precedence.
		{"second", 0, 3, 3},
		{"unlimited", 0, 0, math.MaxUint32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r, err := New(&Options{Context: ctx, Threads: 1, Timeout: 1, Silent: true, NoColor: true,
				DisableStdin: true, DisableStdout: true, OutputCDN: "false", HostMaxErrors: -1,
				RateLimitMinute: tc.minute, RateLimit: tc.second})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if got := r.ratelimiter.GetLimit(); got != tc.limit {
				t.Fatalf("limit=%d want=%d", got, tc.limit)
			}
			taken := make(chan struct{})
			go func() { r.ratelimiter.Take(); close(taken) }()
			select {
			case <-taken:
			case <-time.After(time.Second):
				t.Fatal("initial token unavailable")
			}
			cancel() // Close must still stop an initialized limiter after cancellation.
		})
	}
}
