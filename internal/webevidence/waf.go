package webevidence

import (
	"encoding/hex"
	"strings"
	"unicode/utf8"
)

// WAFEvidence describes an observed block page, never a solved challenge or a
// product fingerprint. Signals are fixed identifiers, not untrusted page text.
type WAFEvidence struct {
	URL               string   `json:"url"`
	StatusCode        int      `json:"status_code"`
	Vendor            string   `json:"waf_vendor,omitempty"`
	Challenge         bool     `json:"waf_challenge,omitempty"`
	Blocked           bool     `json:"blocked_by_waf"`
	Signals           []string `json:"signals"`
	DOM               string   `json:"dom,omitempty"`
	DOMSHA256         string   `json:"dom_sha256,omitempty"`
	DOMTruncated      bool     `json:"dom_truncated,omitempty"`
	DOMSource         string   `json:"dom_source,omitempty"`
	ResponseHTML      []byte   `json:"response_html,omitempty"`
	ResponseSHA256    string   `json:"response_sha256,omitempty"`
	ResponseTruncated bool     `json:"response_truncated,omitempty"`
	// Describes retained bytes, independently of the parent's response digest:
	// inline, inline_truncated, prefix, hash_only, or unknown.
	ResponseBodyStorage string `json:"response_body_storage,omitempty"`
}

func (w *WAFEvidence) SetDOM(dom, source string) {
	w.DOMSHA256 = SHA256([]byte(dom))
	dom = strings.ToValidUTF8(dom, "\uFFFD")
	w.DOMTruncated = len(dom) > 64<<10
	if w.DOMTruncated {
		dom = dom[:64<<10]
		for !utf8.ValidString(dom) {
			dom = dom[:len(dom)-1]
		}
	}
	w.DOM, w.DOMSource = dom, source
}

// DetectWAF is read-only and deliberately conservative: a CDN header, a plain
// 403, a rate limit or an embedded Turnstile widget alone is not a WAF block.
func DetectWAF(r Response) *WAFEvidence {
	w := &WAFEvidence{URL: r.URL, StatusCode: r.StatusCode}
	header := func(name string) string {
		for key, values := range r.Headers {
			if strings.EqualFold(key, name) {
				return strings.ToLower(strings.Join(values, " "))
			}
		}
		return ""
	}
	body := strings.ToLower(string(r.Body))
	cf := strings.Contains(header("Server"), "cloudflare") || header("CF-Ray") != ""
	challenge := header("CF-Mitigated") == "challenge"
	if cf {
		w.Vendor = "Cloudflare"
		w.Signals = append(w.Signals, "cloudflare-header")
	}
	if challenge {
		w.Vendor, w.Challenge = "Cloudflare", true
		w.Signals = append(w.Signals, "cf-mitigated-challenge")
	}
	cfMarkup := strings.Contains(body, "/cdn-cgi/challenge-platform/") || strings.Contains(body, "_cf_chl_opt") ||
		strings.Contains(body, "cf-chl-") || strings.Contains(body, "challenges.cloudflare.com/turnstile/")
	interstitial := strings.Contains(body, "<title>just a moment") || strings.Contains(body, "checking your browser") ||
		strings.Contains(body, "performing security verification") || strings.Contains(body, "verify you are human")
	denied := r.StatusCode == 403 || r.StatusCode == 429 || r.StatusCode == 503
	if cfMarkup && (denied || interstitial) || cf && interstitial {
		w.Vendor, w.Challenge = "Cloudflare", true
		w.Signals = append(w.Signals, "cloudflare-challenge-markup")
	}
	blockPage := strings.Contains(body, "sorry, you have been blocked") || strings.Contains(body, "web application firewall") ||
		strings.Contains(body, "request blocked")
	for _, vendor := range []struct{ name, header, value, marker string }{
		{"Akamai", "Server", "akamaighost", "errors.edgesuite.net"},
		{"Imperva", "X-Iinfo", "", "incapsula incident id"},
		{"Sucuri", "X-Sucuri-ID", "", "sucuri website firewall"},
		{"AWS WAF", "X-Amzn-Waf-Action", "", "awswaf"},
	} {
		value := header(vendor.header)
		if (value != "" && (vendor.value == "" || strings.Contains(value, vendor.value)) || strings.Contains(body, vendor.marker)) && denied {
			w.Vendor = vendor.name
			w.Signals = append(w.Signals, "waf-vendor-block")
		}
	}
	w.Blocked = w.Challenge || denied && (w.Vendor != "" || blockPage)
	if !w.Blocked {
		return nil
	}
	if denied {
		w.Signals = append(w.Signals, "block-status")
	}
	if blockPage {
		w.Signals = append(w.Signals, "block-page-markup")
	}
	w.ResponseBodyStorage = "unknown"
	if digest, err := hex.DecodeString(r.BodySHA256); err == nil && len(digest) == 32 {
		w.ResponseSHA256 = r.BodySHA256
		w.ResponseBodyStorage = "hash_only"
	}
	// A missing Body is not an empty response. Only the parent's complete
	// length/digest attestation can prove that all bytes (including zero) exist.
	completeBody := r.Completeness == "full" && r.DecodedBytes == len(r.Body) &&
		w.ResponseSHA256 != "" && strings.EqualFold(w.ResponseSHA256, SHA256(r.Body)) &&
		r.BodyStorage != "prefix" && r.BodyStorage != "inline_truncated"
	if completeBody {
		w.ResponseBodyStorage = "inline"
		if len(r.Body) > 64<<10 {
			w.ResponseBodyStorage = "inline_truncated"
		}
		if len(r.Body) > 0 && BrowserApplicable(r) {
			w.SetDOM(string(r.Body), "response-html")
		}
	}
	if len(r.Body) > 0 {
		w.ResponseHTML = append([]byte(nil), r.Body[:min(len(r.Body), 64<<10)]...)
		w.ResponseTruncated = !completeBody || len(r.Body) > len(w.ResponseHTML)
		if !completeBody {
			w.ResponseBodyStorage = "prefix"
		}
	}
	return w
}
