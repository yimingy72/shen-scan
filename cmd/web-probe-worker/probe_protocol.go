package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"scanplatform/internal/httpadmission"
	"scanplatform/internal/webevidence"
)

// Requests own their runner, transport, fixed target, admission token and reply
// identity. Only immutable compiled CFF snapshots are shared. A malformed item
// ends the generation; the parent kills/joins it before reusing that pipe.
func serveConcurrentProbes(input io.Reader, output io.Writer) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64<<10), webevidence.MaxMessage)
	encoder := json.NewEncoder(output)
	var workers sync.WaitGroup
	var mu sync.Mutex
	var writeErr error
	slots := make(chan struct{}, 16)
	var peers httpadmission.IPGate
	for scanner.Scan() {
		var request webevidence.ProbeRequest
		if err := json.Unmarshal(scanner.Bytes(), &request); err != nil {
			workers.Wait()
			return err
		}
		slots <- struct{}{}
		workers.Add(1)
		go func(request webevidence.ProbeRequest) {
			defer workers.Done()
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			release, err := peers.Acquire(ctx, request.ConnectIP)
			if err != nil {
				mu.Lock()
				if writeErr == nil {
					writeErr = err
				}
				mu.Unlock()
				return
			}
			defer release()
			result, err := probe(ctx, request)
			if err != nil {
				result.Error = err.Error()
			}
			result.SocketsClosed = true
			mu.Lock()
			defer mu.Unlock()
			if writeErr == nil {
				writeErr = encoder.Encode(result)
			}
		}(request)
	}
	workers.Wait()
	return errors.Join(scanner.Err(), writeErr)
}
