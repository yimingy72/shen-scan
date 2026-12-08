// fingerprint-worker is a persistent HTTP fingers SDK process.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"sync"

	fingers "github.com/chainreactors/fingers"
	"github.com/chainreactors/fingers/common"
	native "github.com/chainreactors/fingers/fingers"
	"github.com/chainreactors/fingers/resources"
	"github.com/chainreactors/logs"
	"github.com/chainreactors/utils/encode"
	"github.com/chainreactors/utils/httputils"
	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

var legacyEngines = []string{fingers.FingersEngine, fingers.FingerPrintEngine, fingers.EHoleEngine}
var engines = append(append([]string{}, legacyEngines...), fingers.GobyEngine)

func bundleID() string {
	hash := sha256.New()
	for _, data := range [][]byte{resources.FingersHTTPData, resources.FingerprinthubWebData, resources.EholeData, resources.AliasesData, resources.GobyData} {
		hash.Write(data)
		hash.Write([]byte{0})
	}
	hash.Write([]byte("e870395e8984/full-http-v1"))
	return hex.EncodeToString(hash.Sum(nil))
}
func legacyEmbeddedBundleID() string {
	hash := sha256.New()
	for _, data := range [][]byte{resources.FingersHTTPData, resources.FingerprinthubWebData, resources.EholeData, resources.AliasesData} {
		hash.Write(data)
		hash.Write([]byte{0})
	}
	hash.Write([]byte("e870395e8984/passive-detail-v1"))
	return hex.EncodeToString(hash.Sum(nil))
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--bundle" {
		fmt.Println(bundleID())
		return
	}
	// Upstream progress logs must not corrupt the JSONL protocol.
	output := os.Stdout
	os.Stdout = os.Stderr
	logs.Log.SetOutput(os.Stderr)
	// Per-record SDK preflight is intentionally quiet. Rejections are retained
	// in Package.Validation; real CLI failures still use bundleFatal's stderr.
	if (len(os.Args) == 2 && os.Args[1] == "--prepare-bundle") || (len(os.Args) == 3 && os.Args[1] == "--check-bundle") {
		logs.Log.SetOutput(io.Discard)
	}
	if len(os.Args) == 2 && os.Args[1] == "--inventory" {
		logs.Log.SetOutput(io.Discard)
		if err := writeInventory(output); err != nil {
			bundleFatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--capabilities" {
		if err := json.NewEncoder(output).Encode(struct {
			fb.Capabilities
			ConcurrentMatchItems int `json:"concurrent_match_items"`
		}{fb.CurrentCapabilities(), 8}); err != nil {
			bundleFatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--prepare-bundle" {
		data, err := io.ReadAll(io.LimitReader(os.Stdin, fb.MaxInputBytes+1))
		if err != nil {
			bundleFatal(err)
		}
		if len(data) > fb.MaxInputBytes {
			bundleFatal(fmt.Errorf("bundle input exceeds limit"))
		}
		var input fb.RawInput
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(&input); err != nil {
			bundleFatal(err)
		}
		var extra any
		if err = decoder.Decode(&extra); err != io.EOF {
			bundleFatal(fmt.Errorf("bundle input must contain one JSON value"))
		}
		p, err := prepareBundle(input)
		if err != nil {
			bundleFatal(err)
		}
		if _, err = loadSnapshotEngine(p); err != nil {
			bundleFatal(err)
		}
		encoded, err := fb.Encode(p)
		if err != nil {
			bundleFatal(err)
		}
		if _, err = output.Write(encoded); err != nil {
			bundleFatal(err)
		}
		return
	}
	bundle := bundleID()
	rootOnly := false
	legacyEmbedded := len(os.Args) == 2 && os.Args[1] == "--legacy-embedded"
	var snapshot *fb.Package
	var snapshotFile *os.File
	if len(os.Args) == 3 && (os.Args[1] == "--bundle-file" || os.Args[1] == "--check-bundle") {
		read := readRuntimeBundle
		if os.Args[1] == "--check-bundle" {
			read = readBundle
		} else {
			// Keep the immutable inode, not the decoded package, alive. Another
			// matcher lane can prune the Agent's one-file cache while this helper
			// still needs to load its assigned active/legacy SDK on demand.
			var err error
			snapshotFile, err = os.Open(os.Args[2])
			if err != nil {
				bundleFatal(err)
			}
			defer snapshotFile.Close()
			read = func(string) (fb.Package, []byte, error) {
				return readRuntimeBundleReader(io.NewSectionReader(snapshotFile, 0, fb.MaxPackageBytes+1))
			}
		}
		p, data, err := read(os.Args[2])
		if err != nil {
			bundleFatal(err)
		}
		snapshot = &p
		bundle = fb.Digest(data)
		rootOnly = p.Legacy()
	} else if legacyEmbedded {
		bundle = legacyEmbeddedBundleID()
		if bundle != fb.LegacyEmbeddedBundle {
			bundleFatal(fmt.Errorf("legacy embedded fingerprint bundle differs from protocol snapshot"))
		}
	} else if len(os.Args) != 1 {
		bundleFatal(fmt.Errorf("unsupported helper arguments"))
	}
	// Project immutable manifest identities before engine loading so catalog
	// decoding buffers do not compete with compiled matchers under GOMEMLIMIT.
	manifests := map[string]bool{webevidence.EmbeddedManifestHash: true}
	manifests[webevidence.IndexedEmbeddedManifestHash] = true
	if snapshot != nil && !snapshot.Legacy() && os.Args[1] != "--check-bundle" {
		manifest, indexed, err := snapshotManifestHashes(*snapshot)
		if err != nil {
			bundleFatal(err)
		}
		manifests = map[string]bool{manifest: true, indexed: true}
	}
	// The passive helper owns only its compiled IR. Legacy/active SDKs are
	// constructed for an explicit request and released before the next item.
	embedded := embeddedInput()
	loadPackage := func() (fb.Package, error) {
		if len(os.Args) == 3 {
			var p fb.Package
			var data []byte
			var err error
			if snapshotFile != nil {
				p, data, err = readRuntimeBundleReader(io.NewSectionReader(snapshotFile, 0, fb.MaxPackageBytes+1))
			} else {
				p, data, err = readRuntimeBundle(os.Args[2])
			}
			if err == nil && fb.Digest(data) != bundle {
				err = fmt.Errorf("frozen fingerprint bundle changed")
			}
			return p, err
		}
		return prepareBundle(embedded)
	}
	installFromPackage := func() (fb.Package, error) {
		return loadPackage()
	}
	loadSDK := func(activeOnly bool) (*fingers.Engine, error) {
		if legacyEmbedded {
			engine, err := fingers.NewHTTPEngine(legacyEngines...)
			if err == nil {
				engine.EnableMatchDetail()
				engine.EHole().LegacyTitleBody = true
				engine.FingerPrintHub().EnableLegacyPassive()
			}
			return engine, err
		}
		// Restore compressed embedded resources after compilation. External
		// Effective byte arrays must not remain pinned by SDK package globals.
		defer func() {
			resources.FingersHTTPData = embedded.Files["resources/fingers_http.json.gz"]
			resources.FingerprinthubWebData = embedded.Files["resources/fingerprinthub_web.json.gz"]
			resources.EholeData = embedded.Files["resources/ehole.json.gz"]
			resources.GobyData = embedded.Files["resources/goby.json.gz"]
			resources.AliasesData = embedded.Files["resources/aliases.yaml"]
		}()
		if activeOnly {
			// Drop the decoded Package before NewActiveHTTPEngine allocates so
			// both large structures never stay live on the stack together.
			if err := func() error {
				p, err := installFromPackage()
				if err != nil {
					return err
				}
				installResources(p)
				return nil
			}(); err != nil {
				return nil, err
			}
			engine, err := fingers.NewActiveHTTPEngine(fingers.FingersEngine, fingers.FingerPrintEngine)
			if err == nil {
				engine.EnableMatchDetail()
			}
			return engine, err
		}
		p, err := loadPackage()
		if err != nil {
			return nil, err
		}
		installResources(p)
		return loadSnapshotEngine(p)
	}
	var err error
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetGCPercent(25)
		debug.SetMemoryLimit(256 << 20)
	}

	if snapshot != nil && os.Args[1] == "--check-bundle" {
		if _, err := loadSDK(false); err != nil {
			bundleFatal(err)
		}
		capabilities := fb.CurrentCapabilities()
		capabilities.Bundle = bundle
		capabilities.Validation = snapshot.Validation
		capabilities.Schema = snapshot.Schema
		capabilities.SelectionProfile = snapshot.SelectionProfile
		if snapshot.Legacy() {
			capabilities.ActiveHTTP = false
			capabilities.ExecutionProfile = ""
			capabilities.HTTPEngines = append([]string{}, legacyEngines...)
			capabilities.EmbeddedBundle = fb.LegacyEmbeddedBundle
		}
		if err = json.NewEncoder(output).Encode(capabilities); err != nil {
			bundleFatal(err)
		}
		return
	}

	snapshot = nil
	debug.FreeOSMemory()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64<<10), webevidence.MaxMessage)
	encoder := json.NewEncoder(output)
	var passiveIR *passiveRuntime
	var passiveInitErr error
	var passiveOnce sync.Once
	var sdkMu, outputMu sync.Mutex
	var workers sync.WaitGroup
	slots := make(chan struct{}, 8)
	if os.Getenv("SHEN_HELPER_READY") == "1" {
		if err := encoder.Encode(map[string]any{"protocol": webevidence.Protocol, "initialized": true}); err != nil {
			bundleFatal(err)
		}
	}
	handle := func(raw []byte) {
		var engine *fingers.Engine
		var input webevidence.MatchRequest
		hadHeavyWork := false
		result := webevidence.MatchResult{Protocol: webevidence.Protocol, Bundle: bundle, SocketsClosed: true}
		if err := json.Unmarshal(raw, &input); err != nil {
			result.Error = err.Error()
		} else {
			result.ID = input.ID
			result.ExecutionProfile = input.ExecutionProfile
			result.Identity = input.Identity
			if (legacyEmbedded || rootOnly) && len(input.Templates) > 0 {
				result.Error = "Nuclei identification templates require the current HTTP profile"
			} else if input.Protocol != webevidence.Protocol {
				result.Error = "unsupported IPC protocol"
			} else if !legacyEmbedded && !rootOnly && input.ExecutionProfile == webevidence.FullProfile && input.Identity.ManifestHash != "" && !manifests[input.Identity.ManifestHash] {
				result.Error = "fingerprint manifest mismatch; cancel this run, re-import its retained package if external, and create a new run; frozen progress cannot be rewritten"
			} else if (rootOnly && input.ExpectedBundle != bundle) || (input.ExpectedBundle != "" && input.ExpectedBundle != bundle) {
				result.Error = "fingerprint bundle mismatch"
			} else if profileErr := validatePassiveAssignment(input, bundle, legacyEmbedded || rootOnly); profileErr != nil {
				result.Error = profileErr.Error()
			} else {
				if legacyEmbedded && input.Active != nil {
					result.Error = "legacy embedded profile does not support active execution"
				} else if input.WebScanOptions == nil || input.WebScanOptions.Passive {
					if input.WebScanOptions != nil && input.WebScanOptions.PassiveMatcherProfile == webevidence.PassiveIRProfile {
						passiveOnce.Do(func() {
							var p fb.Package
							p, passiveInitErr = loadPackage()
							if passiveInitErr == nil {
								passiveIR, passiveInitErr = newPassiveRuntime(p)
							}
							p = fb.Package{}
							debug.FreeOSMemory()
						})
						if passiveInitErr != nil {
							err = fmt.Errorf("compile frozen passive IR: %w", passiveInitErr)
						} else {
							result.Matches, result.Passive, err = passiveIR.match(input)
						}
					} else {
						if input.Response.StatusCode > 0 && input.Response.Completeness == "full" {
							sdkMu.Lock()
							defer sdkMu.Unlock()
							engine, err = loadSDK(false)
							hadHeavyWork = true
						}
						if err == nil {
							result.Matches, err = matchEvidence(engine, input, rootOnly || legacyEmbedded, rootOnly)
						}
					}
				}
				if err == nil && result.Error == "" && input.Active != nil && (input.WebScanOptions == nil || input.WebScanOptions.Active) {
					var activeMatches []webevidence.Match
					if engine == nil {
						sdkMu.Lock()
						defer sdkMu.Unlock()
						engine, err = loadSDK(true)
						hadHeavyWork = true
					}
					if err == nil {
						activeMatches, result.Active, err = executeActivePlanWithProof(engine, input, nil, &result.SocketsClosed, newActiveTransport)
					}
					result.Matches = append(result.Matches, activeMatches...)
				}
				if err != nil {
					result.Error = err.Error()
				}
			}
		}
		// Release on-demand SDKs back to the OS before writing the reply so
		// callers immediately see freed physical memory.
		engine = nil
		if hadHeavyWork {
			debug.FreeOSMemory()
		}
		outputMu.Lock()
		encodeErr := encoder.Encode(result)
		outputMu.Unlock()
		if encodeErr != nil {
			fmt.Fprintln(os.Stderr, encodeErr)
			os.Exit(1)
		}
	}
	for scanner.Scan() {
		raw := append([]byte(nil), scanner.Bytes()...)
		slots <- struct{}{}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			handle(raw)
		}()
	}
	workers.Wait()
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func bundleFatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
func match(engine *fingers.Engine, input webevidence.MatchRequest) ([]webevidence.Match, error) {
	return matchSnapshot(engine, input, false)
}
func matchSnapshot(engine *fingers.Engine, input webevidence.MatchRequest, rootOnly bool) ([]webevidence.Match, error) {
	return matchEvidence(engine, input, rootOnly, rootOnly)
}
func matchEvidence(engine *fingers.Engine, input webevidence.MatchRequest, legacy, rootOnly bool) ([]webevidence.Match, error) {
	skipOversizeIcons(&input)
	if input.WebScanOptions != nil && !input.WebScanOptions.Passive {
		return nil, nil
	}
	if input.Response.BodyStorage == "hash_only" || (input.Response.BodySHA256 != "" && input.Response.BodySHA256 != webevidence.SHA256(input.Response.Body)) {
		return nil, fmt.Errorf("full matching evidence is unavailable")
	}
	if len(input.Response.Body) > webevidence.MaxBody || len(input.Icons) > webevidence.MaxMessage/webevidence.MaxIcon {
		return nil, fmt.Errorf("evidence exceeds profile")
	}
	// The SDK's generic results cannot distinguish negative/hash rules over a
	// prefix. Preserve partial evidence, but do not turn it into product claims.
	if input.Response.Completeness != "full" || input.Response.StatusCode == 0 {
		return nil, nil
	}
	var icons [][]byte
	var iconURLs []string
	for _, icon := range input.Icons {
		if icon.BodyStorage != "hash_only" && icon.Completeness == "full" && icon.StatusCode >= 200 && icon.StatusCode < 300 && (icon.BodySHA256 == "" || icon.BodySHA256 == webevidence.SHA256(icon.Body)) {
			icons = append(icons, icon.Body)
			iconURLs = append(iconURLs, icon.URL)
		}
	}
	var output []webevidence.Match
	candidateReasons := map[*common.Framework]string{}
	appendMatches := func(name string, frames common.Frameworks, ids ...string) {
		ruleID, source := "", ""
		if len(ids) > 0 {
			ruleID = ids[0]
			source = fb.Repository
		}
		keys := make([]string, 0, len(frames))
		for key := range frames {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			frame := frames[key]
			detail, _ := json.Marshal(frame)
			version := ""
			if frame.Attributes != nil {
				version = frame.Version
			}
			reason := candidateReasons[frame]
			output = append(output, webevidence.Match{RuleID: ruleID, Source: source, Name: frame.Name, Version: version, Engine: name, Evidence: detail, Candidate: reason != "", CandidateReason: reason})
		}
	}
	names := engines
	if legacy {
		names = legacyEngines
	}
	for _, name := range names {
		if rootOnly && name == fingers.FingerPrintEngine {
			u, err := url.Parse(input.Response.URL)
			if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || (u.RawPath != "" && u.RawPath != "/") || u.RawQuery != "" || u.ForceQuery {
				continue
			}
		}
		for _, other := range engines {
			engine.Disable(other)
		}
		engine.Enable(name)
		response := &http.Response{StatusCode: input.Response.StatusCode, Status: fmt.Sprintf("%d %s", input.Response.StatusCode, http.StatusText(input.Response.StatusCode)), Proto: input.Response.Proto, ProtoMajor: 1, ProtoMinor: 1, Header: input.Response.Headers.Clone(), Body: io.NopCloser(bytes.NewReader(input.Response.Body)), ContentLength: int64(len(input.Response.Body))}
		// The envelope body is decoded; do not label it as a compressed wire body.
		response.Header.Del("Content-Encoding")
		response.Header.Del("Transfer-Encoding")
		response.Header.Del("Content-Length")
		if input.Response.TLS != nil && input.Response.TLS.Source == "same_http_connection" {
			state := &tls.ConnectionState{Version: input.Response.TLS.Version, ServerName: input.Response.TLS.ServerName}
			for _, der := range input.Response.TLS.PeerCertificates {
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return nil, fmt.Errorf("invalid TLS evidence: %w", err)
				}
				state.PeerCertificates = append(state.PeerCertificates, cert)
			}
			response.TLS = state
		}

		if !legacy && (name == fingers.FingersEngine || name == fingers.FingerPrintEngine) {
			if name == fingers.FingerPrintEngine {
				// This parser consumes the already-decoded body directly, without
				// decompression. Keep the actual headers for header matchers.
				response.Header = input.Response.Headers.Clone()
			}
			raw := httputils.ReadRaw(response)
			if name == fingers.FingersEngine {
				cert := ""
				if response.TLS != nil && len(response.TLS.PeerCertificates) > 0 {
					cert = strings.Join(response.TLS.PeerCertificates[0].DNSNames, ",") + " " + response.TLS.PeerCertificates[0].Subject.String()
				}
				content := native.NewContent(raw, cert, true)
				content.Icons, content.IconURLs = icons, iconURLs
				seen := map[string]bool{}
				for _, f := range engine.Fingers().HTTPFingers {
					if seen[f.SourceHash] {
						continue
					}
					seen[f.SourceHash] = true
					frame, _, ok := f.PassiveMatch(content)
					if ok {
						appendMatches(name, engine.MergeFrameworks(make(common.Frameworks), common.Frameworks{frame.Name: frame}), fb.StableRecordID(name, "resources/fingers_http.json.gz", f.SourceHash))
					}
				}
			} else {
				seen := map[string]bool{}
				engine.FingerPrintHub().WebMatchWithIconsAtURL(raw, icons, matchEntryURL(input), input.Response.URL, func(hash string, frame *common.Framework) {
					if seen[hash] {
						return
					}
					seen[hash] = true
					appendMatches(name, engine.MergeFrameworks(make(common.Frameworks), common.Frameworks{frame.Name: frame}), fb.StableRecordID(name, "resources/fingerprinthub_web.json.gz", hash))
				})
			}
		} else if name == fingers.GobyEngine {
			gobyMatches(engine, string(httputils.ReadRaw(response)), func(hash string, frame *common.Framework, reason string) {
				frames := engine.MergeFrameworks(make(common.Frameworks), common.Frameworks{frame.Name: frame})
				for _, f := range frames {
					candidateReasons[f] = reason
				}
				appendMatches(name, frames, fb.StableRecordID(name, "resources/goby.json.gz", hash))
			})
		} else if !legacy && name == fingers.EHoleEngine {
			raw := httputils.ReadRaw(response)
			header, body, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
			seen := map[string]bool{}
			for _, f := range engine.EHole().Fingerprints {
				if seen[f.SourceHash] {
					continue
				}
				seen[f.SourceHash] = true
				if frame := f.Match(string(header), string(body)); frame != nil {
					appendMatches(name, engine.MergeFrameworks(make(common.Frameworks), common.Frameworks{frame.Name: frame}), fb.StableRecordID(name, "resources/ehole.json.gz", f.SourceHash))
				}
			}
		} else {
			appendMatches(name, engine.WebMatch(response))
		}
	}
	for _, icon := range input.Icons {
		if icon.BodyStorage == "hash_only" || (icon.BodySHA256 != "" && icon.BodySHA256 != webevidence.SHA256(icon.Body)) {
			continue
		}
		if icon.Completeness == "full" && icon.StatusCode >= 200 && icon.StatusCode < 300 {

			if legacy {
				appendMatches(fingers.FaviconEngine, engine.MatchFavicon(icon.Body))
			} else {
				// Iterate source records, preserving products that share an icon hash.
				hash := encode.Mmh3Hash32(icon.Body)
				seen := map[string]bool{}
				for _, f := range engine.EHole().Fingerprints {
					if seen[f.SourceHash] {
						continue
					}
					seen[f.SourceHash] = true
					if f.Method == "faviconhash" {
						for _, h := range f.Keyword {
							if h == hash {
								frame := common.NewFramework(f.Cms, common.FrameFromEhole)
								frame.MatchDetail = &common.MatchDetail{MatcherType: "favicon_mmh3", MatcherValue: hash}
								appendMatches(fingers.EHoleEngine, engine.MergeFrameworks(make(common.Frameworks), common.Frameworks{frame.Name: frame}), fb.StableRecordID(fingers.EHoleEngine, "resources/ehole.json.gz", f.SourceHash))
								break
							}
						}
					}
				}
			}
		}
	}
	if !legacy {
		if err := appendPassiveNuclei(input, &output); err != nil {
			return nil, err
		}
	}
	return output, nil
}

func matchEntryURL(input webevidence.MatchRequest) string {
	if input.Active != nil {
		return input.Active.EntryURL
	}
	if input.Identity.EntryURL != "" {
		return input.Identity.EntryURL
	}
	return input.Response.URL
}
