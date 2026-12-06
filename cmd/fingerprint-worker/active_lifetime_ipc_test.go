package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/chainreactors/logs"
	"scanplatform/internal/webevidence"
)

// A race-instrumented helper subprocess for the real Agent/PG regression. Only
// physical Close is instrumented; executor, lifetime proof and wire IPC are real.
func TestActiveLifetimeIPCChild(t *testing.T) {
	args := os.Args
	if len(args) < 4 || args[len(args)-3] != "active-lifetime-child" {
		return
	}
	dir, mode := args[len(args)-2], args[len(args)-1]
	output := os.Stdout
	os.Stdout = os.Stderr
	logs.Log.SetOutput(os.Stderr)
	engine := fixtureEngine(t, `[]`, `[{"id":"lifetime-stall","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["never"]}]}]}]`, `{"fingerprint":[]}`)
	create := func(ctx context.Context, input webevidence.MatchRequest, target *url.URL) (*activeTransport, error) {
		tr, err := newActiveTransport(ctx, input, target)
		if err != nil {
			return nil, err
		}
		dial := tr.dial
		tr.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return activeTestConn{Conn: conn, close: func() error {
				if err := os.WriteFile(filepath.Join(dir, "close-entered"), []byte("entered"), 0600); err != nil {
					return err
				}
				for {
					if _, err := os.Stat(filepath.Join(dir, "release")); err == nil {
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
				err := conn.Close()
				if mode == "close-error" {
					err = errors.Join(err, errors.New("synthetic physical Close failure"))
				}
				return err
			}}, nil
		}
		return tr, nil
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64<<10), webevidence.MaxMessage)
	for scanner.Scan() {
		var input webevidence.MatchRequest
		if err := json.Unmarshal(scanner.Bytes(), &input); err != nil {
			t.Fatal(err)
		}
		result := webevidence.MatchResult{Protocol: input.Protocol, ID: input.ID, Bundle: input.ExpectedBundle, ExecutionProfile: input.ExecutionProfile, Identity: input.Identity}
		var err error
		result.Matches, result.Active, err = executeActivePlanWithProof(engine, input, nil, &result.SocketsClosed, create)
		if err != nil {
			result.Error = err.Error()
		}
		if err = json.NewEncoder(output).Encode(result); err != nil {
			t.Fatal(err)
		}
	}
	os.Exit(0) // Never append the test runner's non-JSON PASS line to helper IPC.
}
