package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/chainreactors/fingers/fingerprinthub"
	"scanplatform/internal/webevidence"
)

// A missing mode is the historical frozen policy. Fast and exhaustive both
// execute every rule: passive absence cannot prove a product is absent.
func fingerprintMode(input webevidence.MatchRequest) (string, error) {
	mode := ""
	if input.WebScanOptions != nil {
		mode = input.WebScanOptions.FingerprintMode
	}
	switch mode {
	case "", "fast-v1", "exhaustive-v1":
		return mode, nil
	}
	return "", fmt.Errorf("unsupported frozen fingerprint mode %q", mode)
}

type soft404Circuit struct {
	signature string
	controls  []fingerprinthub.ResponseEvidence
}

// Two independent, unguessable paths avoid mistaking a single real page for a
// wildcard. The body signature only selects possible collisions. Downgrading
// also requires per-template proof over both complete control responses.
func detectSoft404(ctx context.Context, t *activeTransport, paths int) soft404Circuit {
	if paths < 4 || t.input.WebScanOptions == nil || t.input.WebScanOptions.FingerprintMode == "" || min(t.input.Active.MaxRequests-t.input.Active.RequestsUsed, t.input.Active.SegmentMaxRequests) < 6 {
		return soft404Circuit{}
	}
	var signature string
	var controls []fingerprinthub.ResponseEvidence
	for i := 0; i < 2; i++ {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return soft404Circuit{}
		}
		u := *t.target
		u.Path, u.RawPath, u.RawQuery, u.ForceQuery, u.Fragment = "/.shen-missing-"+hex.EncodeToString(nonce[:]), "", "", false, ""
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		response, err := (&activeUnitTransport{activeTransport: t, cacheEnabled: true}).RoundTrip(r)
		if err != nil {
			return soft404Circuit{}
		}
		raw, err := rawSimpleRootResponse(response)
		response.Body.Close()
		if err != nil {
			return soft404Circuit{}
		}
		sig := soft404Signature(raw, u.Path)
		if sig == "" || i > 0 && signature != sig {
			return soft404Circuit{}
		}
		signature = sig
		controls = append(controls, fingerprinthub.ResponseEvidence{URL: u.String(), Raw: raw})
	}
	return soft404Circuit{signature: signature, controls: controls}
}

func soft404Signature(raw []byte, path string) string {
	// Read from the envelope rather than ReadResponse's transfer decoder: bodies
	// were already decoded, while header matchers retain original wire headers.
	header, body, ok := strings.Cut(string(raw), "\r\n\r\n")
	if !ok || len(body) < 16 || !strings.HasPrefix(header, "HTTP/1.1 200 ") && !strings.HasPrefix(header, "HTTP/1.0 200 ") {
		return ""
	}
	body = strings.ReplaceAll(body, path, "<missing-path>")
	return webevidence.SHA256([]byte(body))
}

// Entry responses, including non-root entries, are never wildcard candidates.
// This is a prefilter, not proof of equivalent product evidence.
func (c soft404Circuit) possible(raw []byte, responseURL, entryURL string) bool {
	response, err := url.Parse(responseURL)
	entry, entryErr := url.Parse(entryURL)
	return err == nil && entryErr == nil && len(c.controls) == 2 && c.signature != "" && response.Path != "" && response.Path != "/" && response.Path != entry.Path && soft404Signature(raw, response.Path) == c.signature
}

func soft404Reason(matched bool) string {
	if matched {
		return "soft-404 wildcard response"
	}
	return ""
}
