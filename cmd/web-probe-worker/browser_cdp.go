package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/go-rod/rod/lib/cdp"
)

// Rod's small WebSocket reader treats Obscura's empty close frame as JSON and
// panics in its receiver goroutine. Reject non-CDP data before it reaches Rod;
// broken/closed connections become ordinary entry errors, never process panic.
type browserCDPSocket struct{ *cdp.WebSocket }

func (s browserCDPSocket) Read() ([]byte, error) {
	data, err := s.WebSocket.Read()
	if err == nil {
		var response cdp.Response
		if err = json.Unmarshal(data, &response); err == nil && response.ID == 0 {
			var event cdp.Event
			err = json.Unmarshal(data, &event)
		}
	}
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("browser CDP connection: %w", err)
	}
	return data, nil
}

func connectBrowserCDP(ctx context.Context, endpoint string) (*cdp.Client, error) {
	socket := browserCDPSocket{&cdp.WebSocket{}}
	if err := socket.Connect(ctx, endpoint, nil); err != nil {
		return nil, err
	}
	return cdp.New().Start(socket), nil
}
