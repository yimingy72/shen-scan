package main

import (
	"bytes"
	"errors"
	"net/url"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
	"scanplatform/internal/webevidence"
)

// Some renderers acknowledge CSP/Emulation controls without enforcing them.
// A recognized block page is therefore rendered as inert HTML on every engine.
// Original response bytes/digest remain separate evidence; this DOM is explicitly
// marked static. No challenge code is handed to a renderer as executable content.
func browserStaticWAFBody(body []byte, base *url.URL) ([]byte, []browserBlockedRequest, error) {
	document, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	var blocked []browserBlockedRequest
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode {
			inert := false
			switch node.Data {
			case "script", "iframe", "frame", "object", "embed":
				inert = true
			}
			attrs := node.Attr[:0]
			for _, attr := range node.Attr {
				if node.Data == "script" && attr.Key == "src" {
					u, err := base.Parse(attr.Val)
					reason := "waf_evidence_only"
					if err != nil || !webevidence.BrowserURLAllowed(base, u) {
						reason = "outside_fixed_origin"
					}
					if len(blocked) < 64 {
						blocked = append(blocked, browserBlockedRequest{Source: "static-declaration", URL: attr.Val, Method: "GET", Reason: reason})
					}
				}
				if strings.HasPrefix(strings.ToLower(attr.Key), "on") || attr.Key == "srcdoc" || node.Data == "meta" && strings.EqualFold(attr.Val, "refresh") && attr.Key == "http-equiv" {
					continue
				}
				if !inert {
					attrs = append(attrs, attr)
				}
			}
			node.Attr = attrs
			if inert {
				// Template contents are inert, including nested frame documents.
				// Use escaped text rather than a subtree that an engine might execute.
				var content bytes.Buffer
				_ = html.Render(&content, node)
				node.Data, node.DataAtom, node.Namespace = "template", atom.Template, ""
				node.FirstChild, node.LastChild = nil, nil
				node.AppendChild(&html.Node{Type: html.TextNode, Data: content.String()})
				return
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
	var result bytes.Buffer
	if err := html.Render(&result, document); err != nil {
		return nil, nil, err
	}
	if result.Len() > webevidence.MaxBody {
		return nil, nil, errors.New("WAF static HTML exceeds bounded body limit")
	}
	return result.Bytes(), blocked, nil
}
