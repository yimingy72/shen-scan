package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"
	"scanplatform/internal/webevidence"
)

func validateBrowserTarget(input webevidence.ProbeRequest) (*url.URL, error) {
	u, err := url.Parse(input.URL)
	if err != nil || u == nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || net.ParseIP(input.ConnectIP) == nil || u.Fragment != "" || len(u.String()) > 4096 {
		return nil, fmt.Errorf("invalid fixed browser target")
	}
	return u, nil
}

func browserFixedIdentity(input webevidence.ProbeRequest, target *url.URL) (host, sni string, err error) {
	host, sni = input.Host, input.SNI
	if host == "" {
		host = input.HTTPHost
	}
	if sni == "" {
		sni = input.TLSSNI
	}
	if host == "" {
		host = target.Host
	}
	if sni == "" {
		sni = target.Hostname()
	}
	if len(host) > 1024 || len(sni) > 253 || strings.ContainsAny(host, "\r\n/\t ") || (strings.ContainsAny(sni, "\r\n/:\t ") && net.ParseIP(sni) == nil) {
		err = fmt.Errorf("invalid fixed browser Host/SNI")
	}
	return
}

// SimHash is a candidate index, never proof of interchangeable evidence. Reuse
// additionally requires byte-identical self-contained static HTML and headers,
// the same parent completion, plan, mode and explicit engine. Dynamic SPA/WAF
// challenges and pages loading any external resource are always rendered.
func staticStructure(body []byte) (string, bool) {
	z := html.NewTokenizer(bytes.NewReader(body))
	var weights [64]int
	for {
		switch z.Next() {
		case html.ErrorToken:
			if z.Err() != io.EOF {
				return "", false
			}
			var bits uint64
			for i, w := range weights {
				if w > 0 {
					bits |= 1 << i
				}
			}
			return fmt.Sprintf("%016x", bits), true
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			switch t.Data {
			case "script", "style", "iframe", "frame", "object", "embed", "form", "base", "video", "audio", "canvas", "svg":
				return "", false
			}
			for _, a := range t.Attr {
				value := strings.ToLower(a.Val)
				// Refuse escaped CSS and string-valued image-set sources as
				// well; a substring URL check alone cannot prove no dependency.
				if strings.HasPrefix(a.Key, "on") || a.Key == "http-equiv" || a.Key == "srcdoc" || strings.ContainsAny(value, "\\") || strings.Contains(value, "image-set(") || strings.Contains(value, "url(") || strings.Contains(value, "@import") {
					return "", false
				}
				switch a.Key {
				case "src", "href", "action", "poster", "srcset":
					if !strings.HasPrefix(value, "data:") {
						return "", false
					}
				}
			}
			h := fnv.New64a()
			_, _ = h.Write([]byte(t.Data))
			n := h.Sum64()
			for i := range weights {
				if n&(1<<i) != 0 {
					weights[i]++
				} else {
					weights[i]--
				}
			}
		case html.TextToken:
			text := strings.ToLower(string(z.Text()))
			if strings.Contains(text, "url(") || strings.Contains(text, "@import") {
				return "", false
			}
		}
	}
}

type renderCacheEntry struct {
	done    chan struct{}
	raw     []byte
	source  webevidence.RenderSource
	created time.Time
}
type renderCache struct {
	sync.Mutex
	entries map[string]*renderCacheEntry
	bytes   int
}

var renderedPages renderCache

func renderClusterKey(input webevidence.BrowserRequest, jsStatic bool) (string, string) {
	s := input.Seed
	if s == nil || !jsStatic || s.Completeness != "full" || s.URL != input.URL || s.DecodedBytes != len(s.Body) || s.BodySHA256 != webevidence.SHA256(s.Body) || s.StatusCode < 200 || s.StatusCode >= 300 || input.Parent.TaskID == "" || input.Parent.CompletionID == "" || s.Headers.Get("Set-Cookie") != "" || webevidence.RenderSkipReason(*s) != "" {
		return "", ""
	}
	signature, ok := staticStructure(s.Body)
	if !ok {
		return "", ""
	}
	// Full response headers are included, including CSP and content encoding.
	// Ignore Date only; it cannot change a self-contained static document.
	headers := s.Headers.Clone()
	headers.Del("Date")
	raw, _ := json.Marshal([]any{input.Parent.TaskID, input.Parent.AttemptNo, input.Parent.CompletionID, input.CFFSHA256, webevidence.SHA256(input.CFF), input.WebScanOptions, s.StatusCode, signature, s.BodySHA256, headers, selectedScreenshotEngine()})
	return webevidence.SHA256(raw), signature
}

func (c *renderCache) borrow(ctx context.Context, key string) (*renderCacheEntry, bool, error) {
	for {
		c.Lock()
		if c.entries == nil {
			c.entries = map[string]*renderCacheEntry{}
		}
		if old := c.entries[key]; old != nil {
			if !old.created.IsZero() && time.Since(old.created) > 2*time.Minute {
				delete(c.entries, key)
				c.bytes -= len(old.raw)
			} else {
				c.Unlock()
				select {
				case <-ctx.Done():
					return nil, false, context.Cause(ctx)
				case <-old.done:
				}
				if len(old.raw) > 0 {
					return old, false, nil
				}
				continue
			}
		}
		if len(c.entries) >= 64 || c.bytes >= 8<<20 {
			for k, e := range c.entries {
				if !e.created.IsZero() {
					delete(c.entries, k)
					c.bytes -= len(e.raw)
				}
			}
			if len(c.entries) >= 64 {
				c.Unlock()
				return nil, false, nil
			}
		}
		e := &renderCacheEntry{done: make(chan struct{})}
		c.entries[key] = e
		c.Unlock()
		return e, true, nil
	}
}

func (c *renderCache) finish(key, signature string, e *renderCacheEntry, result webevidence.BrowserResult, err error, bodySHA string) {
	c.Lock()
	defer c.Unlock()
	if err == nil && result.Complete && result.Error == "" && result.RenderSource == nil {
		raw, _ := json.Marshal(result)
		if len(raw) <= 1<<20 && c.bytes+len(raw) <= 8<<20 {
			e.raw = raw
			e.source = webevidence.RenderSource{ID: result.ID, Identity: result.Identity, Parent: result.Parent, BodySHA256: bodySHA, StructureSimHash: signature}
			c.bytes += len(raw)
		}
	}
	e.created = time.Now()
	if len(e.raw) == 0 {
		delete(c.entries, key)
	}
	close(e.done)
}

func reusedRender(e *renderCacheEntry, input webevidence.BrowserRequest) (result webevidence.BrowserResult) {
	_ = json.Unmarshal(e.raw, &result)
	result.ID, result.Identity, result.Parent = input.ID, input.Identity, input.Parent
	source := e.source
	result.RenderSource = &source
	result.Attempts = nil
	result.Requests = 0
	result.PermitGrants = nil
	result.SampleWindow = "reused byte-identical static document; see render_source"
	return result
}
