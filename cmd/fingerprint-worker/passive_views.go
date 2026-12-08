package main

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"strings"

	native "github.com/chainreactors/fingers/fingers"
	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/utils/encode"
	"github.com/chainreactors/utils/httputils"
	"golang.org/x/net/html"
	ir "scanplatform/internal/httpfpir"
	"scanplatform/internal/webevidence"
)

type passiveViews struct {
	evidence    ir.Evidence
	content     *native.Content
	raw, hubRaw []byte
	icons       [][]byte
}

// The existing helper envelope contains decoded response bytes. Reuse the SDK
// UTF8/lower and Hub header builders; no response is fetched or synthesized.
func runtimePassiveViews(input webevidence.MatchRequest) (passiveViews, error) {
	skipOversizeIcons(&input)
	r := input.Response
	v := passiveViews{evidence: ir.Evidence{Version: ir.ViewVersion, Reference: input.ID, Kind: "collected", EntryURL: matchEntryURL(input), FinalURL: r.URL}}
	if r.BodyStorage == "hash_only" || r.BodySHA256 != "" && r.BodySHA256 != webevidence.SHA256(r.Body) {
		return v, fmt.Errorf("full matching evidence is unavailable")
	}
	if len(r.Body) > webevidence.MaxBody || len(input.Icons) > webevidence.MaxMessage/webevidence.MaxIcon {
		return v, fmt.Errorf("evidence exceeds profile")
	}
	if r.Completeness != "full" || r.StatusCode == 0 {
		return v, nil
	}
	var iconURLs []string
	for _, icon := range input.Icons {
		if icon.BodyStorage != "hash_only" && icon.Completeness == "full" && icon.StatusCode >= 200 && icon.StatusCode < 300 && (icon.BodySHA256 == "" || icon.BodySHA256 == webevidence.SHA256(icon.Body)) {
			v.icons = append(v.icons, icon.Body)
			iconURLs = append(iconURLs, icon.URL)
			v.evidence.Icons = append(v.evidence.Icons, ir.Icon{URL: icon.URL, MMH3: encode.Mmh3Hash32(icon.Body), MD5: encode.Md5Hash(icon.Body)})
		}
	}
	cert := ""
	if r.TLS != nil && r.TLS.Source == "same_http_connection" {
		for i, der := range r.TLS.PeerCertificates {
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return v, fmt.Errorf("invalid TLS evidence: %w", err)
			}
			if i == 0 {
				cert = strings.Join(parsed.DNSNames, ",") + " " + parsed.Subject.String()
			}
		}
	}
	response := &http.Response{StatusCode: r.StatusCode, Status: fmt.Sprintf("%d %s", r.StatusCode, http.StatusText(r.StatusCode)), Proto: r.Proto, ProtoMajor: 1, ProtoMinor: 1, Header: r.Headers.Clone(), Body: io.NopCloser(bytes.NewReader(r.Body)), ContentLength: int64(len(r.Body))}
	response.Header.Del("Content-Encoding")
	response.Header.Del("Transfer-Encoding")
	response.Header.Del("Content-Length")
	v.raw = httputils.ReadRaw(response)
	v.content = native.NewContent(v.raw, cert, true)
	v.content.Icons, v.content.IconURLs = v.icons, iconURLs
	header, body, _ := bytes.Cut(v.raw, []byte("\r\n\r\n"))
	response.Header = r.Headers.Clone()
	response.Body = io.NopCloser(bytes.NewReader(r.Body))
	v.hubRaw = httputils.ReadRaw(response)
	hubHeader := protocols.HTTPHeaderBlock(r.Headers)
	v.evidence.Complete = true
	v.evidence.Parts = map[string][]byte{
		"fingers.raw": v.content.Content, "fingers.header": v.content.Header, "fingers.body": v.content.Body,
		"goby.raw": []byte(strings.ToLower(string(v.raw))), "ehole.header": header, "ehole.body": body, "ehole.title": []byte(passiveTitle(string(body))),
		"hub.body": r.Body, "hub.all_headers": []byte(hubHeader), "hub.all": []byte(string(r.Body) + hubHeader), "hub.raw": v.hubRaw, "hub.response": v.hubRaw, "hub.status": []byte(fmt.Sprint(r.StatusCode)),
	}
	return v, nil
}

// Oversize icons are absent evidence, never a truncated body with a valid hash.
// The primary response remains eligible for HTML/header and active rules.
func skipOversizeIcons(input *webevidence.MatchRequest) {
	for i := range input.Icons {
		icon := &input.Icons[i]
		if len(icon.Body) > webevidence.MaxIcon {
			icon.DecodedBytes = len(icon.Body)
			icon.Body, icon.BodySHA256 = nil, ""
			icon.Completeness, icon.BodyStorage, icon.Error = "partial", "skipped_oversize", "icon exceeds profile"
		}
	}
}

func passiveTitle(body string) string {
	z := html.NewTokenizer(strings.NewReader(body))
	inside := false
	var out strings.Builder
	for {
		switch z.Next() {
		case html.ErrorToken:
			return out.String()
		case html.StartTagToken:
			if z.Token().Data == "title" {
				inside = true
			}
		case html.EndTagToken:
			if inside && z.Token().Data == "title" {
				return out.String()
			}
		case html.TextToken:
			if inside {
				out.Write(z.Text())
			}
		}
	}
}
