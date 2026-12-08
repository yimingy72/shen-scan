package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"time"

	"scanplatform/internal/webevidence"
)

type browserReply struct {
	raw []byte
	err error
}

func browserConcurrency(availableMiB float64) int {
	limit := max(1, min(4, int((availableMiB-512)/256)))
	if value, err := strconv.Atoi(os.Getenv("WEB_BROWSER_CONTEXTS")); err == nil {
		limit = min(limit, max(1, min(4, value)))
	}
	return limit
}

// Only explicit, bounded renderer options cross this boundary. Control tokens,
// cloud credentials and unrelated inherited environment never enter the helper.
func browserEnvironment() []string {
	var values []string
	for _, key := range []string{"WEB_SCREENSHOT_ENGINE", "WEB_BROWSER_CONTEXTS", "WEB_BROWSER_MAX_PAGES", "WEB_BROWSER_RSS_MIB", "BROWSER_IDLE_SECONDS"} {
		if value := os.Getenv(key); value != "" {
			values = append(values, key+"="+value)
		}
	}
	return values
}

func (p *browserProcess) readReplies(scanner *bufio.Scanner, generation uint64) {
	for scanner.Scan() {
		raw := append([]byte(nil), scanner.Bytes()...)
		var header struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &header) != nil {
			p.failGeneration(generation, errors.New("invalid browser helper JSON"))
			return
		}
		p.mu.Lock()
		if p.generation != generation {
			p.mu.Unlock()
			return
		}
		id := header.ID
		// Legacy helpers may omit an ID only while one caller owns the pipe;
		// runBrowserTask still checks the full lease identity before accepting it.
		if id == "" && len(p.pending) == 1 {
			for key := range p.pending {
				id = key
			}
		}
		ch := p.pending[id]
		if ch == nil {
			p.mu.Unlock()
			// A canceled page may finish after its caller has left. Its ID cannot
			// acquire another page's channel or justify killing that page.
			continue
		}
		delete(p.pending, id)
		ch <- browserReply{raw: raw}
		p.mu.Unlock()
	}
	err := scanner.Err()
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	p.failGeneration(generation, err)
}

func (p *browserProcess) failGeneration(generation uint64, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if generation != p.generation {
		return
	}
	for id, ch := range p.pending {
		ch <- browserReply{err: err}
		delete(p.pending, id)
	}
	p.stopLocked()
}

func (p *browserProcess) runMultiplexed(ctx context.Context, binary string, input webevidence.BrowserRequest, resources *resourceSampler) ([]byte, error) {
	deadline, _ := ctx.Deadline()
	return p.runRPC(ctx, binary, webevidence.BrowserRPCRequest{BrowserRequest: input, Deadline: deadline}, input.ID, resources)
}

// Finish an in-progress pipe write before sending cancellation on that same
// serialized pipe. A blocked IPC write, rather than an individual page timeout,
// is evidence that the helper itself is unresponsive.
func (p *browserProcess) cancelPage(generation uint64, id string, stdin io.WriteCloser, writeDone <-chan error) {
	p.mu.Lock()
	if p.generation != generation {
		p.mu.Unlock()
		return
	}
	delete(p.pending, id)
	p.mu.Unlock()
	go func() {
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		if writeDone != nil {
			select {
			case err := <-writeDone:
				if err != nil {
					p.failGeneration(generation, err)
					return
				}
			case <-timer.C:
				p.failGeneration(generation, errors.New("browser helper IPC unresponsive during request write"))
				return
			}
		}
		done := make(chan error, 1)
		go func() {
			p.writeMu.Lock()
			defer p.writeMu.Unlock()
			done <- json.NewEncoder(stdin).Encode(webevidence.BrowserCancel{CancelID: id})
		}()
		select {
		case err := <-done:
			if err != nil {
				p.failGeneration(generation, err)
			}
		case <-timer.C:
			p.failGeneration(generation, errors.New("browser helper IPC unresponsive during page cancellation"))
		}
	}()
}

func (p *browserProcess) runRPC(ctx context.Context, binary string, input any, id string, resources *resourceSampler) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}
	for !p.mu.TryLock() {
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-time.After(5 * time.Millisecond):
		}
	}
	if ctx.Err() != nil {
		p.mu.Unlock()
		return nil, context.Cause(ctx)
	}
	if p.cmd == nil {
		if err := p.startLocked(binary, resources); err != nil {
			p.mu.Unlock()
			return nil, err
		}
	}
	if _, exists := p.pending[id]; exists {
		p.mu.Unlock()
		return nil, errors.New("duplicate in-flight browser request ID")
	}
	ch := make(chan browserReply, 1)
	p.pending[id] = ch
	generation := p.generation
	// Serialize only writes, never page response waits.
	writeDone := make(chan error, 1)
	stdin := p.stdin
	p.mu.Unlock()
	go func() { p.writeMu.Lock(); defer p.writeMu.Unlock(); writeDone <- json.NewEncoder(stdin).Encode(input) }()
	select {
	case err := <-writeDone:
		if err != nil {
			p.failGeneration(generation, err)
			return nil, err
		}
	case <-ctx.Done():
		if p.probe {
			p.failGeneration(generation, context.Cause(ctx))
		} else {
			p.cancelPage(generation, id, stdin, writeDone)
		}
		return nil, context.Cause(ctx)
	}
	select {
	case r := <-ch:
		if p.probe && r.err == nil {
			p.mu.Lock()
			if p.generation == generation && p.markReady != nil {
				p.markReady()
			}
			p.mu.Unlock()
		}
		return r.raw, r.err
	case <-ctx.Done():
		if p.probe {
			p.failGeneration(generation, context.Cause(ctx))
		} else {
			p.cancelPage(generation, id, stdin, nil)
		}
		return nil, context.Cause(ctx)
	}
}
