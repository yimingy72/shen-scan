package agent

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestEndpointEmitFailureWaitsForClose(t *testing.T) {
	started, closing, allowClose := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(allowClose) }) }
	defer unblock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sentinel := errors.New("result upload failed")
	done := make(chan error, 1)
	go func() {
		done <- runEndpointsWithLimit(ctx, []Endpoint{{Port: 1}, {Port: 2}}, make(chan struct{}, 2), 2, func(ctx context.Context, ep Endpoint) Observation {
			if ep.Port == 1 {
				<-started
				return Observation{Port: 1}
			}
			close(started)
			<-ctx.Done()
			close(closing)
			// Model a delayed socket/body Close acknowledgement. Cancellation
			// alone must not let the task release its manual ownership scope.
			<-allowClose
			return Observation{Port: 2}
		}, func(Observation) error { return sentinel })
	}()
	select {
	case <-closing:
	case <-time.After(time.Second):
		t.Fatal("upload error did not cancel other endpoints")
	}
	select {
	case err := <-done:
		t.Fatal("task returned before endpoint close", err)
	case <-time.After(40 * time.Millisecond):
	}
	unblock()
	select {
	case err := <-done:
		if !errors.Is(err, sentinel) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("task did not join endpoint after close")
	}
}
