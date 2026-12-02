package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-rod/rod/lib/cdp"
	"scanplatform/internal/webevidence"
)

func TestBrowserCDPInvalidFrameFailsWithoutPanic(t *testing.T) {
	for _, payload := range []string{"", `{"id":false}`, `{"method":7}`} {
		t.Run(fmt.Sprintf("%q", payload), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, rw, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				digest := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
				fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(digest[:]))
				rw.Write([]byte{0x81, byte(len(payload))})
				rw.WriteString(payload)
				rw.Flush()
			}))
			defer srv.Close()
			socket := browserCDPSocket{&cdp.WebSocket{}}
			if err := socket.Connect(context.Background(), strings.Replace(srv.URL, "http:", "ws:", 1), nil); err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			if _, err := socket.Read(); err == nil {
				t.Fatal("non-CDP frame accepted")
			}
		})
	}
}

func TestCapturedScreenshotBounds(t *testing.T) {
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, image.NewRGBA(image.Rect(0, 0, 1280, 720))); err != nil {
		t.Fatal(err)
	}
	good := buffer.Bytes()
	for _, test := range []struct {
		name     string
		data     []byte
		complete bool
	}{
		{"valid", good, true}, {"empty", nil, false}, {"truncated-pixels", good[:len(good)-16], false},
		{"trailing-bytes", append(append([]byte(nil), good...), 0), false}, {"oversize", make([]byte, webevidence.MaxScreenshot+1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			out := validateCapturedScreenshot(test.data)
			if (out.State == "complete") != test.complete {
				t.Fatalf("unexpected state: %+v", out.WebStage)
			}
			if !test.complete && (len(out.PNG) > 0 || out.Error == "") {
				t.Fatal("invalid image retained or failure hidden")
			}
		})
	}
	buffer.Reset()
	png.Encode(&buffer, image.NewRGBA(image.Rect(0, 0, 1281, 720)))
	if out := validateCapturedScreenshot(buffer.Bytes()); out.State == "complete" {
		t.Fatal("wrong viewport accepted")
	}
}
