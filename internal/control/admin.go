package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

const maxExpandedTargets = 65536

type taskSeed struct {
	typeName string
	payload  any
	key      string
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if err := s.db.Ping(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "database": "ok"})
}

func (s *Server) createRun(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ScanSpeed
		HTTPFetchProfile string                      `json:"http_fetch_profile"`
		WebScanOptions   *webevidence.WebScanOptions `json:"web_scan_options"`
		Name             string                      `json:"name"`
		Targets          []string                    `json:"targets"`
		Modes            []string                    `json:"modes"`
		POCEnabled       bool                        `json:"poc_enabled"`
		POCDispatchMode  string                      `json:"poc_dispatch_mode"`
		POCRuleIDs       []string                    `json:"poc_rule_ids"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if request.WebScanOptions != nil && (!webevidence.ValidPassiveMatcherProfile(request.WebScanOptions.PassiveMatcherProfile) || !request.WebScanOptions.Passive && request.WebScanOptions.PassiveMatcherProfile != "") {
		writeError(w, 400, "unsupported passive_matcher_profile or passive matching is disabled")
		return
	}
	request.Name = strings.TrimSpace(request.Name)
	if request.Name == "" || len(request.Name) > 200 {
		writeError(w, http.StatusBadRequest, "name must contain 1 to 200 characters")
		return
	}
	modes, err := normalizeModes(request.Modes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if request.POCEnabled && !contains(modes, "http") && !contains(modes, "port") && !contains(modes, "service") {
		writeError(w, http.StatusBadRequest, "poc_enabled requires http, port, or service mode")
		return
	}
	if !request.POCEnabled && len(request.POCRuleIDs) != 0 {
		writeError(w, http.StatusBadRequest, "poc_rule_ids requires poc_enabled")
		return
	}
	dispatchMode := strings.TrimSpace(request.POCDispatchMode)
	if dispatchMode == "" {
		dispatchMode = "fingerprint"
	}
	if dispatchMode != "fingerprint" && dispatchMode != "direct" {
		writeError(w, http.StatusBadRequest, "poc_dispatch_mode must be fingerprint or direct")
		return
	}
	if dispatchMode == "direct" {
		if !request.POCEnabled {
			writeError(w, http.StatusBadRequest, "direct poc_dispatch_mode requires poc_enabled")
			return
		}
		if len(request.POCRuleIDs) == 0 || len(request.POCRuleIDs) > 20 {
			writeError(w, http.StatusBadRequest, "direct poc_dispatch_mode requires 1 to 20 poc_rule_ids")
			return
		}
	}
	seeds, err := buildTaskSeedsForRun(request.Targets, modes, s.allowLocal, dispatchMode == "direct")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err = request.ScanSpeed.normalize(); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if request.ScanSpeed.Profile != "" {
		request.PortRatePPS = min(request.PortRatePPS, portTargetQuota())
		request.HTTPFetchProfile = webevidence.FetchProfile
		for _, seed := range seeds {
			if seed.typeName == "port" {
				p := seed.payload.(map[string]any)
				p["rate_pps"], p["wait_seconds"] = request.PortRatePPS, request.PortWaitSeconds
			}
		}
	}
	initialWidth := 1
	if err = s.db.QueryRow(r.Context(), `SELECT GREATEST(1,count(*)) FROM workers w
 WHERE status IN('ready','running') AND NOT maintenance AND last_heartbeat>now()-interval '90 seconds'
 AND COALESCE(spec->'capabilities'->>'masscan','true')<>'false'
 AND NOT EXISTS(SELECT 1 FROM target_quotas q WHERE q.worker_id=w.id AND q.state IN('suspect','revoking'))`).Scan(&initialWidth); err != nil {
		writeError(w, 503, "load discovery capacity failed")
		return
	}
	seeds, err = s.adaptivePortSeeds(r.Context(), seeds, initialWidth)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "load scheduling costs failed")
		return
	}
	runID := newID()
	targetJSON, _ := json.Marshal(request.Targets)
	tx, err := s.db.BeginTx(r.Context(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	if err = setHTTPFetchProfile(r.Context(), tx, request.HTTPFetchProfile); err != nil {
		writeError(w, 409, err.Error())
		return
	}
	snapshot, err := loadRuleSnapshotWithMode(r.Context(), tx, request.POCEnabled, request.POCRuleIDs, dispatchMode)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err = validateRunPOCModeCompatibility(modes, request.POCEnabled, dispatchMode, snapshot.POC, seeds); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	seeds, err = expandDirectTargetSeeds(seeds, snapshot.POC, dispatchMode)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	snapshot.ServiceProfile = "nmap-light-v1"
	snapshot.FingerprintBundle, err = defaultFingerprintBundle(r.Context(), tx)
	if err != nil {
		writeError(w, 500, "load fingerprint snapshot failed")
		return
	}
	if snapshot.FingerprintBundle != webevidence.FingerprintBundle {
		snapshot.FingerprintBundleSchema = fingerprintbundle.Schema
	}
	snapshot.WebExecutionProfile = webevidence.FullProfile
	snapshot.WebBrowserProfile = webevidence.BrowserProfile
	snapshot.WebScanOptions = request.WebScanOptions
	if snapshot.WebScanOptions == nil {
		options := webevidence.DefaultWebScanOptions()
		snapshot.WebScanOptions = &options
	}
	if snapshot.WebScanOptions.Passive && snapshot.WebScanOptions.PassiveMatcherProfile == "" {
		snapshot.WebScanOptions.PassiveMatcherProfile = webevidence.PassiveIRProfile
	}
	if err = freezeBrowserMetadata(&snapshot); err != nil {
		writeError(w, 500, "freeze browser fingerprint metadata failed")
		return
	}
	snapshot.WebProfile = webevidence.Profile
	snapshot.WebEnrichmentProfile = webevidence.EnrichmentProfile
	snapshotJSON, _ := json.Marshal(snapshot)
	if request.HTTPFetchProfile != "" || request.Profile != "" {
		var frozen map[string]any
		_ = json.Unmarshal(snapshotJSON, &frozen)
		frozen["http_fetch_profile"] = request.HTTPFetchProfile
		if request.Profile != "" {
			frozen["scan_speed"] = request.ScanSpeed
			frozen["http_rate_profile"] = request.HTTPRateProfile
		}
		snapshotJSON, _ = json.Marshal(frozen)
	}
	requiresHTTPXCFF := false
	for _, rule := range snapshot.HTTP {
		if rule.Engine == "httpx-cff" && rule.Enabled {
			requiresHTTPXCFF = true
			break
		}
	}
	_, err = tx.Exec(r.Context(), `INSERT INTO runs (id,name,targets,modes,status,poc_enabled,poc_dispatch_mode,rules_snapshot,requires_httpx_cff)
		VALUES ($1,$2,$3,$4,'pending',$5,$6,$7,$8)`,
		runID, request.Name, targetJSON, modes, request.POCEnabled, dispatchMode, snapshotJSON, requiresHTTPXCFF)
	if err == nil {
		taskRows := make([][]any, 0, len(seeds))
		targetRows := make([][]any, 0, len(seeds))
		for _, seed := range seeds {
			if request.Profile != "" {
				seed.payload.(map[string]any)["http_rate_profile"] = request.HTTPRateProfile
			}
			if request.HTTPFetchProfile != "" {
				seed.payload.(map[string]any)["http_fetch_profile"] = request.HTTPFetchProfile
			}
			if seed.typeName == "http" {
				profile, ok := seed.payload.(map[string]any)
				if !ok {
					err = errors.New("invalid HTTP seed payload")
					break
				}
				profile["fingerprint_bundle"] = snapshot.FingerprintBundle
				profile["fingerprint_bundle_schema"] = snapshot.FingerprintBundleSchema
				profile["web_enrichment_profile"] = snapshot.WebEnrichmentProfile
				profile["web_execution_profile"] = snapshot.WebExecutionProfile
				profile["web_browser_profile"] = snapshot.WebBrowserProfile
				profile["web_scan_options"] = snapshot.WebScanOptions
				profile["execution_timeout_seconds"] = 1260
				profile["max_requests"] = 16384
			}
			payload, marshalErr := json.Marshal(seed.payload)
			if marshalErr != nil {
				err = marshalErr
				break
			}
			taskID := newID()
			taskRows = append(taskRows, []any{taskID, runID, seed.typeName, payload, seed.key, payloadTarget(payload)})
			for _, key := range taskTargetKeys(payload) {
				targetRows = append(targetRows, []any{taskID, key})
			}
		}
		if err == nil {
			_, err = tx.CopyFrom(r.Context(), pgx.Identifier{"tasks"}, []string{"id", "run_id", "type", "payload", "derived_key", "target_key"}, pgx.CopyFromRows(taskRows))
		}
		if err == nil {
			_, err = tx.CopyFrom(r.Context(), pgx.Identifier{"task_targets"}, []string{"task_id", "target_key"}, pgx.CopyFromRows(targetRows))
			if err == nil {
				for _, row := range taskRows {
					if row[2] == "port" {
						err = insertPortManifest(r.Context(), tx, row[0].(string), runID, row[3].([]byte))
						if err != nil {
							break
						}
					}
				}
			}
			if err == nil {
				err = validatePortManifest(r.Context(), tx, runID)
			}
		}
	}

	if err != nil {
		writeError(w, http.StatusInternalServerError, "create run failed")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	run, err := s.loadRun(r.Context(), runID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load created run failed")
		return
	}
	notifyClaims()
	writeJSON(w, http.StatusCreated, run)
}

func shardPortSeeds(seeds []taskSeed, workers int) []taskSeed {
	var rest []taskSeed
	ips := map[string]bool{}
	httpEnabled := false
	rate, _ := portScanSettings()
	wait := portWaitSeconds()
	for _, seed := range seeds {
		if seed.typeName != "port" {
			rest = append(rest, seed)
			continue
		}
		raw, _ := json.Marshal(seed.payload)
		var p struct {
			Targets     []string
			HTTPEnabled bool `json:"http_enabled"`
			Rate        int  `json:"rate_pps"`
			Wait        int  `json:"wait_seconds"`
		}
		_ = json.Unmarshal(raw, &p)
		if p.Rate > 0 {
			rate = p.Rate
		}
		if p.Wait > 0 {
			wait = p.Wait
		}
		for _, ip := range p.Targets {
			ips[ip] = true
		}
		httpEnabled = httpEnabled || p.HTTPEnabled
	}
	addresses := make([]string, 0, len(ips))
	for ip := range ips {
		addresses = append(addresses, ip)
	}
	sort.Slice(addresses, func(i, j int) bool {
		a, _ := netip.ParseAddr(addresses[i])
		b, _ := netip.ParseAddr(addresses[j])
		return a.Compare(b) < 0
	})
	rate = min(rate, portTargetQuota())
	workers = max(workers, 1)
	// Keep one balanced wave when it fits. Larger ranges use bounded blocks
	// in whole waves so a failed block can be recovered without a giant rescan.
	maximum := max(1, (portShardTargetSeconds-wait)*rate/(2*65535))
	waves := (len(addresses) + maximum*workers - 1) / (maximum * workers)
	shards := min(len(addresses), waves*workers)
	for index := 0; index < shards; index++ {
		start, end := index*len(addresses)/shards, (index+1)*len(addresses)/shards
		targets := addresses[start:end]
		timeout := portShardTimeout(len(targets), rate, wait)
		rest = append(rest, taskSeed{typeName: "port", key: fmt.Sprintf("ports:%d", index), payload: map[string]any{
			"targets": targets, "ports": "1-65535", "rate_pps": rate, "wait_seconds": wait, "timeout_seconds": timeout, "execution_timeout_seconds": timeout + 30, "http_enabled": httpEnabled}})
	}
	return rest
}

func portScanSettings() (rate, shardMax int) {
	rate, shardMax = 20000, 12
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("SCAN_PORT_RATE_PPS"))); err == nil && n >= 1000 && n <= 20000 {
		rate = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("SCAN_PORT_SHARD_MAX"))); err == nil && n >= 1 && n <= 16 {
		shardMax = n
	}
	// Reserve the receive wait and 30 seconds to drain results.
	// Two packets per probe covers the worst case where every port responds.
	safeMax := (180 - portWaitSeconds() - 30) * rate / (2 * 65535)
	return rate, min(shardMax, max(1, safeMax))
}

func portWaitSeconds() int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("SCAN_PORT_WAIT_SECONDS"))); err == nil && n >= 2 && n <= 30 {
		return n
	}
	return portBatchWaitSeconds
}

func normalizeModes(input []string) ([]string, error) {
	seen := make(map[string]bool)
	var modes []string
	for _, mode := range input {
		mode = strings.ToLower(strings.TrimSpace(mode))
		if mode != "port" && mode != "service" && mode != "http" {
			return nil, fmt.Errorf("unsupported mode %q", mode)
		}
		if !seen[mode] {
			seen[mode] = true
			modes = append(modes, mode)
		}
	}
	if len(modes) == 0 {
		return nil, errors.New("at least one mode is required")
	}
	return modes, nil
}

func validateRunPOCModeCompatibility(modes []string, pocEnabled bool, dispatchMode string, pocRules []rulelib.Rule, seeds []taskSeed) error {
	hasDirectTCPHostnameTarget := false
	hasDirectDNSDomainTarget := false
	for _, seed := range seeds {
		switch seed.typeName {
		case "tcp_direct_target":
			hasDirectTCPHostnameTarget = true
		case "dns_direct_target":
			hasDirectDNSDomainTarget = true
		}
	}
	if !pocEnabled {
		if hasDirectTCPHostnameTarget {
			return errors.New("hostname:port targets require poc_enabled with direct tcp-basic-v1 or ssl-basic-v1 rules")
		}
		if hasDirectDNSDomainTarget {
			return errors.New("domain targets require http mode")
		}
		return nil
	}
	hasHTTPMode := contains(modes, "http")
	hasPortOrService := contains(modes, "port") || contains(modes, "service")
	hasHTTPRule, hasTCPRule, hasSSLRule, hasDNSRule := false, false, false, false
	for _, rule := range pocRules {
		switch {
		case isTCPPoCRule(rule):
			hasTCPRule = true
		case isSSLPoCRule(rule):
			hasSSLRule = true
		case isDNSPoCRule(rule):
			hasDNSRule = true
		default:
			hasHTTPRule = true
		}
	}
	if hasDirectTCPHostnameTarget && (dispatchMode != "direct" || (!hasTCPRule && !hasSSLRule)) {
		return errors.New("hostname:port targets require direct poc_dispatch_mode with at least one tcp-basic-v1 or ssl-basic-v1 rule")
	}
	if hasDirectDNSDomainTarget && (dispatchMode != "direct" || !hasDNSRule) {
		return errors.New("domain targets require http mode")
	}
	if dispatchMode == "direct" {
		if hasHTTPRule && !hasHTTPMode {
			return errors.New("direct poc_dispatch_mode with HTTP PoC rules requires http mode")
		}
		if hasTCPRule && !hasPortOrService {
			return errors.New("direct poc_dispatch_mode with TCP PoC rules requires port or service mode")
		}
		if hasSSLRule && !hasHTTPMode && !hasPortOrService {
			return errors.New("direct poc_dispatch_mode with SSL PoC rules requires http, port, or service mode")
		}
		if hasDNSRule {
			for _, seed := range seeds {
				switch seed.typeName {
				case "port", "service":
					return errors.New("dns-basic-v1 requires domain targets; bare IP or IP:port targets are not supported")
				case "dns_direct_target":
					m, _ := seed.payload.(map[string]any)
					host, _ := m["host"].(string)
					if _, ok := isValidPublicDNSDomain(host); !ok {
						return fmt.Errorf("dns-basic-v1 target %q is not a valid public domain", host)
					}
				case "tcp_direct_target":
					m, _ := seed.payload.(map[string]any)
					host, _ := m["host"].(string)
					if _, ok := isValidPublicDNSDomain(host); !ok {
						return fmt.Errorf("dns-basic-v1 target %q is not a valid public domain", host)
					}
				case "http":
					m, _ := seed.payload.(map[string]any)
					eps, _ := m["endpoints"].([]map[string]any)
					for _, ep := range eps {
						host, _ := ep["host"].(string)
						if host == "" {
							if rawURL, _ := ep["url"].(string); rawURL != "" {
								if u, err := url.Parse(rawURL); err == nil {
									host = u.Hostname()
								}
							}
						}
						if _, ok := isValidPublicDNSDomain(host); !ok {
							return errors.New("dns-basic-v1 requires domain targets; bare IP or local/reserved targets are not supported")
						}
					}
				}
			}
		}
		return nil
	}
	if !hasHTTPMode && !hasPortOrService {
		return errors.New("poc_enabled requires http, port, or service mode")
	}
	return nil
}

func expandDirectTCPSeeds(seeds []taskSeed, pocRules []rulelib.Rule) ([]taskSeed, error) {
	return expandDirectTargetSeeds(seeds, pocRules, "direct")
}

func expandDirectTargetSeeds(seeds []taskSeed, pocRules []rulelib.Rule, dispatchMode string) ([]taskSeed, error) {
	hasHTTPRule, hasSSLRule, hasDNSRule := false, false, false
	for _, rule := range pocRules {
		switch {
		case isSSLPoCRule(rule):
			hasSSLRule = true
		case isDNSPoCRule(rule):
			hasDNSRule = true
		case !isTCPPoCRule(rule):
			hasHTTPRule = true
		}
	}
	expanded := make([]taskSeed, 0, len(seeds))
	seenDNS := make(map[string]bool)
	appendDNSForHost := func(keyPrefix, rawHost string) {
		domain, ok := isValidPublicDNSDomain(rawHost)
		if !ok {
			return
		}
		for _, rule := range pocRules {
			if !isDNSPoCRule(rule) {
				continue
			}
			dedupKey := fmt.Sprintf("%s:%s:%d", domain, rule.ID, rule.Revision)
			if seenDNS[dedupKey] {
				continue
			}
			seenDNS[dedupKey] = true
			expanded = append(expanded, taskSeed{
				typeName: "poc",
				key:      fmt.Sprintf("%s:dns:%s:%s:%d", keyPrefix, domain, rule.ID, rule.Revision),
				payload: map[string]any{
					"endpoint":                  taskEndpoint{Host: domain},
					"rules":                     []rulelib.Rule{rule},
					"execution_timeout_seconds": 90,
					"matched_products":          []string{},
					"trigger_reason":            "explicit_direct_rule",
					"nuclei_cluster":            false,
				},
			})
		}
	}
	for _, seed := range seeds {
		switch seed.typeName {
		case "tcp_direct_target":
			m, ok := seed.payload.(map[string]any)
			if !ok {
				return nil, errors.New("invalid tcp_direct_target seed")
			}
			host, _ := m["host"].(string)
			port, _ := m["port"].(int)
			if host == "" || port < 1 || port > 65535 {
				return nil, errors.New("invalid tcp_direct_target endpoint")
			}
			count := 0
			for _, rule := range pocRules {
				if !isTCPPoCRule(rule) && !isSSLPoCRule(rule) {
					continue
				}
				count++
				expanded = append(expanded, taskSeed{
					typeName: "poc",
					key:      fmt.Sprintf("%s:poc:%s:%d", seed.key, rule.ID, rule.Revision),
					payload: map[string]any{
						"endpoint":                  taskEndpoint{Host: host, Port: port},
						"rules":                     []rulelib.Rule{rule},
						"execution_timeout_seconds": 90,
						"matched_products":          []string{},
						"trigger_reason":            "explicit_direct_rule",
						"nuclei_cluster":            false,
					},
				})
			}
			if dispatchMode == "direct" && hasDNSRule {
				appendDNSForHost(seed.key, host)
				count++
			}
			if count == 0 {
				return nil, errors.New("hostname:port targets require at least one tcp-basic-v1 or ssl-basic-v1 rule")
			}
		case "dns_direct_target":
			m, ok := seed.payload.(map[string]any)
			if !ok {
				return nil, errors.New("invalid dns_direct_target seed")
			}
			host, _ := m["host"].(string)
			appendDNSForHost(seed.key, host)
		case "http":
			if dispatchMode == "direct" && hasDNSRule {
				m, _ := seed.payload.(map[string]any)
				eps, _ := m["endpoints"].([]map[string]any)
				for _, ep := range eps {
					host, _ := ep["host"].(string)
					if host == "" {
						if rawURL, _ := ep["url"].(string); rawURL != "" {
							if u, err := url.Parse(rawURL); err == nil {
								host = u.Hostname()
							}
						}
					}
					appendDNSForHost(seed.key, host)
				}
				// For DNS-only direct runs, avoid generating failing HTTP 80/443 tasks
				// against domains that may only serve DNS records.
				if !hasHTTPRule && !hasSSLRule {
					continue
				}
			}
			expanded = append(expanded, seed)
		default:
			expanded = append(expanded, seed)
		}
	}
	return expanded, nil
}

func parseHostPortTarget(target string) (string, int, bool) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" || portStr == "" {
		return "", 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	return strings.TrimSpace(host), port, true
}

func buildTaskSeeds(targets, modes []string, allowPrivate bool) ([]taskSeed, error) {
	return buildTaskSeedsForRun(targets, modes, allowPrivate, false)
}

func buildTaskSeedsForRun(targets, modes []string, allowPrivate, allowDirectDNS bool) ([]taskSeed, error) {
	if len(targets) == 0 || len(targets) > maxExpandedTargets {
		return nil, fmt.Errorf("targets must contain 1 to %d entries", maxExpandedTargets)
	}
	hasPort, hasService, hasHTTP := contains(modes, "port"), contains(modes, "service"), contains(modes, "http")
	var seeds []taskSeed
	expanded := 0
	for index, raw := range targets {
		target := strings.TrimSpace(raw)
		if target == "" {
			return nil, fmt.Errorf("target %d is empty", index+1)
		}
		if strings.Contains(target, "://") {
			if !hasHTTP {
				return nil, fmt.Errorf("target %q is a URL and requires http mode", target)
			}
			parsed, err := url.ParseRequestURI(target)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
				return nil, fmt.Errorf("target %q must be an HTTP or HTTPS URL", target)
			}
			if address, err := netip.ParseAddr(parsed.Hostname()); err == nil && !allowedAddress(address, allowPrivate) {
				return nil, fmt.Errorf("target %q resolves directly to a protected address", target)
			}
			seeds = append(seeds, httpSeed([]map[string]any{{"url": parsed.String()}}, fmt.Sprintf("url:%d", index)))
			expanded++
			continue
		}
		if prefix, err := netip.ParsePrefix(target); err == nil {
			if !prefix.Addr().Is4() && hasPort {
				return nil, fmt.Errorf("target %q: port mode supports IPv4 only", target)
			}
			for address := prefix.Masked().Addr(); prefix.Contains(address); address = address.Next() {
				expanded++
				if expanded > maxExpandedTargets {
					return nil, fmt.Errorf("expanded targets exceed limit %d", maxExpandedTargets)
				}
				if !allowedAddress(address, allowPrivate) {
					return nil, fmt.Errorf("target %q includes protected address %s", target, address)
				}
				seeds = append(seeds, seedsForAddress(address, hasPort, hasHTTP, fmt.Sprintf("cidr:%d:%s", index, address))...)
			}
			continue
		}
		if address, err := netip.ParseAddr(target); err == nil {
			if hasPort && !address.Is4() {
				return nil, fmt.Errorf("target %q: port mode supports IPv4 only", target)
			}
			if !allowedAddress(address, allowPrivate) {
				return nil, fmt.Errorf("target %q is a protected address", target)
			}
			seeds = append(seeds, seedsForAddress(address, hasPort, hasHTTP, fmt.Sprintf("ip:%d", index))...)
			expanded++
			continue
		}
		if host, port, ok := parseHostPortTarget(target); ok {
			if !hasPort && !hasService {
				return nil, fmt.Errorf("target %q with port requires port or service mode", target)
			}
			if address, err := netip.ParseAddr(host); err == nil {
				if !allowedAddress(address, allowPrivate) {
					return nil, fmt.Errorf("target %q is a protected address", target)
				}
				addrText := address.String()
				seeds = append(seeds, taskSeed{
					typeName: "service",
					key:      fmt.Sprintf("hostport:%d:%s:%d", index, addrText, port),
					payload: map[string]any{
						"endpoints":                 []map[string]any{{"ip": addrText, "port": port, "work_key": fmt.Sprintf("service:%s:%d:nmap-light-v1", addrText, port)}},
						"timeout_seconds":           60,
						"execution_timeout_seconds": 90,
						"service_profile":           "nmap-light-v1",
						"http_enabled":              hasHTTP,
					},
				})
				expanded++
				continue
			}
			if net.ParseIP(host) != nil || !validHostname(host) {
				return nil, fmt.Errorf("target %q is not a valid host:port", target)
			}
			seeds = append(seeds, taskSeed{
				typeName: "tcp_direct_target",
				key:      fmt.Sprintf("hostport:%d:%s:%d", index, strings.ToLower(host), port),
				payload:  map[string]any{"host": strings.ToLower(host), "port": port},
			})
			expanded++
			continue
		}
		if net.ParseIP(target) != nil || !validHostname(target) {
			return nil, fmt.Errorf("target %q is not a valid IP, CIDR, hostname, or URL", target)
		}
		if !hasHTTP {
			if allowDirectDNS {
				seeds = append(seeds, taskSeed{
					typeName: "dns_direct_target",
					key:      fmt.Sprintf("dns:%d:%s", index, strings.ToLower(target)),
					payload:  map[string]any{"host": strings.ToLower(target)},
				})
				expanded++
				continue
			}
			return nil, fmt.Errorf("domain target %q requires http mode", target)
		}
		for _, scheme := range []string{"http", "https"} {
			seeds = append(seeds, httpSeed([]map[string]any{{"host": target, "url": scheme + "://" + target}}, fmt.Sprintf("domain:%d:%s", index, scheme)))
		}
		expanded++
	}
	if len(seeds) == 0 {
		return nil, errors.New("targets produced no executable tasks")
	}
	return seeds, nil
}

func seedsForAddress(address netip.Addr, hasPort, hasHTTP bool, key string) []taskSeed {
	text := address.String()
	if hasPort {
		rate, _ := portScanSettings()
		return []taskSeed{{
			typeName: "port",
			key:      key + ":port",
			payload: map[string]any{"targets": []string{text}, "ports": "1-65535", "rate_pps": rate,
				"wait_seconds": portWaitSeconds(), "timeout_seconds": 180, "http_enabled": hasHTTP},
		}}
	}
	if hasHTTP {
		host := text
		if address.Is6() {
			host = "[" + text + "]"
		}
		return []taskSeed{
			httpSeed([]map[string]any{{"ip": text, "url": "http://" + host}}, key+":http"),
			httpSeed([]map[string]any{{"ip": text, "url": "https://" + host}}, key+":https"),
		}
	}
	return nil
}

func httpSeed(endpoints []map[string]any, key string) taskSeed {
	for i := range endpoints {
		endpoints[i]["work_key"] = fmt.Sprintf("%s:%d", key, i)
	}
	return taskSeed{typeName: "http", key: key, payload: map[string]any{"endpoints": endpoints, "timeout_seconds": 8, "execution_timeout_seconds": 90, "max_requests": 8, "max_body_bytes": 2 << 20, "max_icons": 2, "fingerprint_bundle": webevidence.FingerprintBundle, "web_profile": webevidence.Profile}}
}

// Documentation space is not a private test network (RFC 5737, 3849, 9637).
// Keep it blocked even when operators opt in to private/loopback targets.
var documentationPrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}

func allowedAddress(address netip.Addr, allowPrivate bool) bool {
	address = address.Unmap()
	for _, prefix := range documentationPrefixes {
		// A zone must not disguise a documentation literal in an input URL.
		if prefix.Contains(address.WithZone("")) {
			return false
		}
	}
	if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() || address.IsLoopback() {
		return allowPrivate && (address.IsLoopback() || address.IsPrivate())
	}
	if address.IsPrivate() {
		return allowPrivate
	}
	// Cloud metadata is link-local, but keep the exact address explicit too.
	if address.String() == "169.254.169.254" {
		return false
	}
	return true
}

func validHostname(value string) bool {
	if len(value) > 253 || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return false
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

const runAssetStatsLateral = `LEFT JOIN LATERAL (
	  WITH browser_obs AS MATERIALIZED (
	   SELECT DISTINCT (b.payload->'browser_parent'->>'observation_id')||chr(31)||(b.payload->>'source_task_id')||chr(31)||((b.payload->>'source_attempt_no')::int)::text||chr(31)||(b.payload->>'source_completion_id') k
	   FROM tasks b
	   WHERE b.run_id=r.id AND b.state='completed' AND b.payload->>'phase'='browser'
	    AND NULLIF(b.payload->'browser_parent'->>'observation_id','') IS NOT NULL
	    AND NULLIF(b.payload->>'source_task_id','') IS NOT NULL
	    AND NULLIF(b.payload->>'source_attempt_no','') IS NOT NULL
	    AND NULLIF(b.payload->>'source_completion_id','') IS NOT NULL
	    AND EXISTS(SELECT 1 FROM assets ba WHERE ba.task_id=b.id AND ba.attempt_no=b.accepted_attempt_no)
	  ),
	  receipt_ids AS MATERIALIZED (
	   SELECT observation_id FROM port_positive_receipts WHERE run_id=r.id
	   UNION
	   SELECT p.observation_id FROM poc_template_receipts p JOIN tasks pt ON pt.id=p.task_id WHERE pt.run_id=r.id
	  ),
	  valid AS (
	   SELECT a.id, a.observed_at, (a.observation->>'kind') kind,
	    (a.observation->>'kind'='http' AND t.accepted_attempt_no IS NOT NULL AND t.completion_id IS NOT NULL AND (a.id||chr(31)||t.id||chr(31)||t.accepted_attempt_no::text||chr(31)||t.completion_id) IN (SELECT k FROM browser_obs)) suppressed,
	    CASE WHEN a.observation->>'kind'='poc' THEN a.observation->>'finding_status' END finding_status,
	    CASE WHEN a.observation->>'kind'='poc' THEN COALESCE(NULLIF(a.observation->>'purpose',''),'discovery') END purpose,
	    CASE WHEN a.observation->>'kind'='poc' AND COALESCE(a.observation->>'template_id','')<>'' AND COALESCE(a.observation->>'matched_at','')<>'' THEN (a.observation->>'template_id')||chr(31)||(a.observation->>'matched_at') END poc_dedup_key,
	    CASE WHEN a.observation->>'kind'='port' AND COALESCE(a.observation->>'error','')='' THEN COALESCE(a.target_key,'<null>')||chr(31)||COALESCE(a.observation->>'port','<null>') END port_key,
	    CASE WHEN a.observation->>'kind'='http' AND COALESCE((a.observation->>'status_code')::int,0)>0 THEN COALESCE(a.target_key,'<null>')||chr(31)||COALESCE(a.observation->>'url','<null>') END http_key
	   FROM assets a JOIN tasks t ON t.id=a.task_id AND t.run_id=r.id
	   LEFT JOIN receipt_ids rc ON rc.observation_id=a.id
	   WHERE a.run_id=r.id AND ((COALESCE(t.accepted_attempt_no,t.attempt_no)=a.attempt_no AND t.state='completed') OR rc.observation_id IS NOT NULL)
	  ),
	  dedup_poc AS (
	   SELECT DISTINCT ON (COALESCE(poc_dedup_key, id))
	    finding_status, purpose
	   FROM valid WHERE kind='poc'
	   ORDER BY COALESCE(poc_dedup_key, id),
	    CASE finding_status WHEN 'matched' THEN 0 WHEN 'not_matched' THEN 1 WHEN 'incomplete' THEN 2 ELSE 3 END,
	    observed_at DESC, id DESC
	  )
	  SELECT count(*) FILTER(WHERE NOT suppressed) asset_count,
	   (SELECT count(*) FILTER(WHERE finding_status='matched') FROM dedup_poc) finding_count,
	   (SELECT count(*) FILTER(WHERE finding_status='matched' AND purpose='verification') FROM dedup_poc) verification_finding_count,
	   (SELECT count(*) FILTER(WHERE finding_status='matched' AND purpose='check') FROM dedup_poc) check_match_count,
	   (SELECT count(*) FILTER(WHERE finding_status='matched' AND purpose='discovery') FROM dedup_poc) discovery_match_count,
	   (SELECT count(*) FROM dedup_poc) checked_count,
	   count(DISTINCT port_key) open_port_count,
	   count(DISTINCT http_key) http_count
	  FROM valid
	 ) ast ON true`

const runPOCRulesCountExpr = `CASE WHEN r.poc_enabled AND jsonb_typeof(r.rules_snapshot->'poc')='array' THEN jsonb_array_length(r.rules_snapshot->'poc') ELSE 0 END`

func runSelect(targets, runs string) string {
	return `SELECT r.id,r.name,` + targets + `,r.modes,r.status,r.created_at,r.updated_at,
	 COALESCE(ts.task_total,0),COALESCE(ts.task_done,0),COALESCE(ts.task_failed,0),COALESCE(ast.asset_count,0),r.error,
	 COALESCE(tgs.target_count,0),COALESCE(ast.open_port_count,0),COALESCE(ast.http_count,0),COALESCE(tgs.target_done,0),jsonb_array_length(r.targets),
	 r.poc_enabled,COALESCE(NULLIF(r.poc_dispatch_mode,''),'fingerprint'),` + runPOCRulesCountExpr + `,COALESCE(ast.finding_count,0),COALESCE(ast.verification_finding_count,0),COALESCE(ast.check_match_count,0),COALESCE(ast.discovery_match_count,0),COALESCE(ast.checked_count,0),r.rules_snapshot->'web_scan_options',r.rules_snapshot->'scan_speed'
	 FROM ` + runs + ` r
	 LEFT JOIN LATERAL (SELECT count(*) task_total,count(*) FILTER(WHERE state='completed') task_done,
	  count(*) FILTER(WHERE state='failed') task_failed FROM tasks WHERE run_id=r.id) ts ON true
	 LEFT JOIN LATERAL (SELECT count(*) target_count,count(*) FILTER(WHERE finished) target_done FROM (
	  SELECT bool_and(t.state='completed') finished FROM tasks t JOIN task_targets tt ON tt.task_id=t.id WHERE t.run_id=r.id GROUP BY tt.target_key) target_states) tgs ON true
	 ` + runAssetStatsLateral
}

type rowScanner interface{ Scan(...any) error }

func scanRun(row rowScanner) (Run, error) {
	var run Run
	var targets, scanOptions, scanSpeed []byte
	err := row.Scan(&run.ID, &run.Name, &targets, &run.Modes, &run.Status, &run.CreatedAt, &run.UpdatedAt,
		&run.TaskTotal, &run.TaskDone, &run.TaskFailed, &run.AssetCount, &run.Error, &run.TargetCount, &run.OpenPortCount, &run.HTTPCount, &run.TargetDone, &run.InputCount,
		&run.POCEnabled, &run.POCDispatchMode, &run.POCRulesCount, &run.FindingCount, &run.VerificationFindingCount, &run.CheckMatchCount, &run.DiscoveryMatchCount, &run.POCCheckedCount, &scanOptions, &scanSpeed)
	if err == nil {
		if len(scanSpeed) > 0 && string(scanSpeed) != "null" {
			if err = json.Unmarshal(scanSpeed, &run.ScanSpeed); err != nil {
				return run, err
			}
		}
		if len(scanOptions) > 0 && string(scanOptions) != "null" {
			var options webevidence.WebScanOptions
			if err = json.Unmarshal(scanOptions, &options); err != nil {
				return run, err
			}
			run.WebScanOptions = &options
		}
		err = json.Unmarshal(targets, &run.Targets)
		run.CreatedAt = run.CreatedAt.UTC()
		run.UpdatedAt = run.UpdatedAt.UTC()
	}
	return run, err
}

func (s *Server) loadRun(ctx context.Context, id string) (Run, error) {
	run, err := scanRun(s.db.QueryRow(ctx, `SELECT r.id,r.name,r.targets,r.modes,r.status,r.created_at,r.updated_at,
	 rs.task_total,rs.task_done,rs.task_failed,rs.asset_count,r.error,
	 rs.target_count,rs.open_port_count,rs.http_count,rs.target_done,jsonb_array_length(r.targets),
	 r.poc_enabled,COALESCE(NULLIF(r.poc_dispatch_mode,''),'fingerprint'),`+runPOCRulesCountExpr+`,rs.finding_count,rs.verification_finding_count,rs.check_match_count,rs.discovery_match_count,rs.checked_count,
	 r.rules_snapshot->'web_scan_options',r.rules_snapshot->'scan_speed'
	 FROM runs r JOIN run_summaries rs ON rs.run_id=r.id
	 WHERE r.id=$1 AND r.status IN ('completed','partial','failed','cancelled') AND rs.run_status=r.status AND rs.run_updated_at=r.updated_at`, id))
	if !errors.Is(err, pgx.ErrNoRows) {
		return run, err
	}
	return scanRun(s.db.QueryRow(ctx, runSelect(`r.targets`, `runs`)+` WHERE r.id=$1`, id))
}

func (s *Server) getRun(w http.ResponseWriter, r *http.Request) {
	run, err := s.loadRun(r.Context(), r.PathValue("id"))
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "run not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load run failed")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) getRunPOCPolicy(w http.ResponseWriter, r *http.Request) {
	var dispatchMode string
	var enabled bool
	var raw []byte
	err := s.db.QueryRow(r.Context(), `SELECT COALESCE(NULLIF(poc_dispatch_mode,''),'fingerprint'),poc_enabled,COALESCE(rules_snapshot,'{}'::jsonb) FROM runs WHERE id=$1`, r.PathValue("id")).Scan(&dispatchMode, &enabled, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "run not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load PoC policy failed")
		return
	}
	var snapshot ruleSnapshot
	if json.Unmarshal(raw, &snapshot) != nil {
		writeError(w, http.StatusInternalServerError, "decode PoC policy failed")
		return
	}
	type selectedRule struct {
		ID                 string   `json:"id"`
		TemplateID         string   `json:"template_id,omitempty"`
		PurposeClass       string   `json:"purpose_class,omitempty"`
		ExecutionRiskFlags []string `json:"execution_risk_flags,omitempty"`
		SourcePath         string   `json:"source_path,omitempty"`
	}
	selected := make([]selectedRule, 0, len(snapshot.POC))
	for _, rule := range snapshot.POC {
		item := selectedRule{ID: rule.ID}
		if rule.Nuclei != nil {
			item.TemplateID = rule.Nuclei.TemplateID
			item.PurposeClass = rule.Nuclei.PurposeClass
			item.ExecutionRiskFlags = pocpolicy.ExecutionRiskFlags(rule)
		}
		if rule.Upstream != nil {
			item.SourcePath = rule.Upstream.Path
		}
		selected = append(selected, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"poc_enabled": enabled, "poc_dispatch_mode": dispatchMode, "poc_rules_count": len(selected), "policy": snapshot.POCPolicy,
		"explicit_rule_ids": snapshot.ExplicitPOCRuleIDs, "selected_rules": selected, "decisions": snapshot.POCDecisions})
}

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	targets := `r.targets`
	if r.URL.Query().Get("summary") == "true" {
		targets = `CASE WHEN jsonb_array_length(r.targets)>2 THEN jsonb_build_array(r.targets->0,r.targets->1) ELSE r.targets END`
	}
	query := `SELECT r.id,r.name,` + targets + `,r.modes,r.status,r.created_at,r.updated_at,
	 COALESCE(rs.task_total,0),COALESCE(rs.task_done,0),COALESCE(rs.task_failed,0),COALESCE(rs.asset_count,0),r.error,
	 COALESCE(rs.target_count,0),COALESCE(rs.open_port_count,0),COALESCE(rs.http_count,0),COALESCE(rs.target_done,0),jsonb_array_length(r.targets),
	 r.poc_enabled,COALESCE(NULLIF(r.poc_dispatch_mode,''),'fingerprint'),` + runPOCRulesCountExpr + `,COALESCE(rs.finding_count,0),COALESCE(rs.verification_finding_count,0),COALESCE(rs.check_match_count,0),COALESCE(rs.discovery_match_count,0),COALESCE(rs.checked_count,0),
	 r.rules_snapshot->'web_scan_options',r.rules_snapshot->'scan_speed',
	 (rs.run_id IS NOT NULL AND r.status IN ('completed','partial','failed','cancelled') AND rs.run_status=r.status AND rs.run_updated_at=r.updated_at) AS cached
	 FROM runs r
	 LEFT JOIN run_summaries rs ON rs.run_id=r.id
	 ORDER BY r.created_at DESC LIMIT 500`
	rows, err := s.db.Query(r.Context(), query)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load runs failed")
		return
	}
	defer rows.Close()
	items := make([]Run, 0)
	var uncachedIDs []string
	uncachedIndex := map[string]int{}
	for rows.Next() {
		var run Run
		var targetsJSON, scanOptions, scanSpeed []byte
		var cached bool
		err := rows.Scan(&run.ID, &run.Name, &targetsJSON, &run.Modes, &run.Status, &run.CreatedAt, &run.UpdatedAt,
			&run.TaskTotal, &run.TaskDone, &run.TaskFailed, &run.AssetCount, &run.Error, &run.TargetCount, &run.OpenPortCount, &run.HTTPCount, &run.TargetDone, &run.InputCount,
			&run.POCEnabled, &run.POCDispatchMode, &run.POCRulesCount, &run.FindingCount, &run.VerificationFindingCount, &run.CheckMatchCount, &run.DiscoveryMatchCount, &run.POCCheckedCount, &scanOptions, &scanSpeed, &cached)
		if err == nil {
			if len(scanSpeed) > 0 && string(scanSpeed) != "null" {
				err = json.Unmarshal(scanSpeed, &run.ScanSpeed)
			}
			if err == nil && len(scanOptions) > 0 && string(scanOptions) != "null" {
				var options webevidence.WebScanOptions
				if err = json.Unmarshal(scanOptions, &options); err == nil {
					run.WebScanOptions = &options
				}
			}
			if err == nil {
				err = json.Unmarshal(targetsJSON, &run.Targets)
			}
			run.CreatedAt = run.CreatedAt.UTC()
			run.UpdatedAt = run.UpdatedAt.UTC()
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "load runs failed")
			return
		}
		if !cached {
			uncachedIndex[run.ID] = len(items)
			uncachedIDs = append(uncachedIDs, run.ID)
		}
		items = append(items, run)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "load runs failed")
		return
	}
	var toCache []Run
	if len(uncachedIDs) > 0 {
		uRows, err := s.db.Query(r.Context(), runSelect(targets, `runs`)+` WHERE r.id=ANY($1)`, uncachedIDs)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "load runs failed")
			return
		}
		defer uRows.Close()
		for uRows.Next() {
			run, err := scanRun(uRows)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "load runs failed")
				return
			}
			if idx, ok := uncachedIndex[run.ID]; ok {
				items[idx] = run
			}
			if run.Status == "completed" || run.Status == "partial" || run.Status == "failed" || run.Status == "cancelled" {
				toCache = append(toCache, run)
			}
		}
		if err := uRows.Err(); err != nil {
			writeError(w, http.StatusInternalServerError, "load runs failed")
			return
		}
	}
	if len(toCache) > 0 {
		batch := &pgx.Batch{}
		for _, run := range toCache {
			batch.Queue(`INSERT INTO run_summaries(run_id,run_status,run_updated_at,task_total,task_done,task_failed,asset_count,target_count,open_port_count,http_count,target_done,finding_count,verification_finding_count,check_match_count,discovery_match_count,checked_count)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
 ON CONFLICT(run_id) DO UPDATE SET run_status=EXCLUDED.run_status,run_updated_at=EXCLUDED.run_updated_at,task_total=EXCLUDED.task_total,task_done=EXCLUDED.task_done,task_failed=EXCLUDED.task_failed,asset_count=EXCLUDED.asset_count,target_count=EXCLUDED.target_count,open_port_count=EXCLUDED.open_port_count,http_count=EXCLUDED.http_count,target_done=EXCLUDED.target_done,finding_count=EXCLUDED.finding_count,verification_finding_count=EXCLUDED.verification_finding_count,check_match_count=EXCLUDED.check_match_count,discovery_match_count=EXCLUDED.discovery_match_count,checked_count=EXCLUDED.checked_count`,
				run.ID, run.Status, run.UpdatedAt, run.TaskTotal, run.TaskDone, run.TaskFailed, run.AssetCount, run.TargetCount, run.OpenPortCount, run.HTTPCount, run.TargetDone, run.FindingCount, run.VerificationFindingCount, run.CheckMatchCount, run.DiscoveryMatchCount, run.POCCheckedCount)
		}
		br := s.db.SendBatch(r.Context(), batch)
		_ = br.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) cancelRun(w http.ResponseWriter, r *http.Request) {
	s.changeRunStatus(w, r, "cancel")
}
func (s *Server) pauseRun(w http.ResponseWriter, r *http.Request) {
	s.changeRunStatus(w, r, "pause")
}
func (s *Server) resumeRun(w http.ResponseWriter, r *http.Request) {
	s.changeRunStatus(w, r, "resume")
}

func (s *Server) changeRunStatus(w http.ResponseWriter, r *http.Request, action string) {
	if !consumeEmptyAction(w, r) {
		return
	}
	id := r.PathValue("id")
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	if _, err = tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock($1)`, controlLockID); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var status string
	if err := tx.QueryRow(r.Context(), `SELECT status FROM runs WHERE id=$1 FOR NO KEY UPDATE`, id).Scan(&status); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "run not found")
		} else {
			writeError(w, http.StatusInternalServerError, "update run failed")
		}
		return
	}
	switch action {
	case "cancel":
		if status != "completed" && status != "failed" && status != "cancelled" && status != "partial" {
			_, err = tx.Exec(r.Context(), `UPDATE runs SET status='cancelling',updated_at=now() WHERE id=$1`, id)
			if err == nil {
				_, err = tx.Exec(r.Context(), `UPDATE tasks SET state='cancelled',lease_until=NULL,rate_until=NULL,updated_at=now()
					WHERE run_id=$1 AND state IN ('queued','leased')`, id)
			}
			if err == nil {
				_, err = tx.Exec(r.Context(), `UPDATE runs SET status='cancelled',updated_at=now() WHERE id=$1`, id)
			}
		}
	case "pause":
		if status == "pending" || status == "running" {
			_, err = tx.Exec(r.Context(), `UPDATE runs SET status='paused',updated_at=now() WHERE id=$1`, id)
		}
	case "resume":
		if status == "paused" {
			_, err = tx.Exec(r.Context(), `UPDATE runs SET status='pending',updated_at=now() WHERE id=$1`, id)
		}
	default:
		err = errors.New("unknown action")
	}
	if err == nil {
		_, err = tx.Exec(r.Context(), `DELETE FROM run_summaries WHERE run_id=$1`, id)
	}
	if err != nil || tx.Commit(r.Context()) != nil {
		writeError(w, http.StatusInternalServerError, "update run failed")
		return
	}
	run, err := s.loadRun(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load run failed")
		return
	}
	notifyClaims()
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := pagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	runID, query := r.URL.Query().Get("run_id"), strings.TrimSpace(r.URL.Query().Get("q"))
	where := ` WHERE (EXISTS(SELECT 1 FROM tasks t WHERE t.id=assets.task_id AND t.state='completed' AND COALESCE(t.accepted_attempt_no,t.attempt_no)=assets.attempt_no) OR EXISTS(SELECT 1 FROM port_positive_receipts p WHERE p.observation_id=assets.id) OR EXISTS(SELECT 1 FROM poc_template_receipts p WHERE p.observation_id=assets.id)) AND NOT EXISTS(SELECT 1 FROM tasks b JOIN assets ba ON ba.task_id=b.id AND ba.attempt_no=b.accepted_attempt_no JOIN tasks bp ON bp.id=assets.task_id WHERE b.state='completed' AND b.payload->>'phase'='browser' AND b.payload->'browser_parent'->>'observation_id'=assets.id AND b.payload->>'source_task_id'=bp.id AND (b.payload->>'source_attempt_no')::int=bp.accepted_attempt_no AND b.payload->>'source_completion_id'=bp.completion_id) AND ($1='' OR run_id=$1) AND ($2='' OR observation::text ILIKE '%' || $2 || '%')`
	var total int64
	if err := s.db.QueryRow(r.Context(), `SELECT count(*) FROM assets`+where, runID, query).Scan(&total); err != nil {
		writeError(w, http.StatusInternalServerError, "load assets failed")
		return
	}
	rows, err := s.db.Query(r.Context(), `SELECT id,run_id,observed_at,observation FROM assets`+where+` ORDER BY observed_at DESC,id LIMIT $3 OFFSET $4`, runID, query, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load assets failed")
		return
	}
	defer rows.Close()
	items := make([]Asset, 0)
	for rows.Next() {
		var item Asset
		var raw []byte
		if err := rows.Scan(&item.ID, &item.RunID, &item.ObservedAt, &raw); err != nil || json.Unmarshal(raw, &item.Observation) != nil {
			writeError(w, http.StatusInternalServerError, "load assets failed")
			return
		}
		item.ObservedAt = item.ObservedAt.UTC()
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func pagination(r *http.Request) (int, int, error) {
	limit, offset := 50, 0
	var err error
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 500 {
			return 0, 0, errors.New("limit must be between 1 and 500")
		}
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		offset, err = strconv.Atoi(raw)
		if err != nil || offset < 0 || offset > 10_000_000 {
			return 0, 0, errors.New("offset must be between 0 and 10000000")
		}
	}
	return limit, offset, nil
}

func (s *Server) listWorkers(w http.ResponseWriter, r *http.Request) {
	_, _ = s.db.Exec(r.Context(), `UPDATE workers SET status='offline' WHERE last_heartbeat < now()-interval '90 seconds' AND status <> 'offline'`)
	workers, err := s.WorkerInstances(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load workers failed")
		return
	}
	items := make([]Worker, 0, len(workers))
	tasks, err := s.db.Query(r.Context(), `SELECT t.worker_id,t.id,t.type,t.target_key,r.id,r.name,
	 ARRAY(SELECT tt.target_key FROM task_targets tt WHERE tt.task_id=t.id ORDER BY tt.target_key) FROM tasks t JOIN runs r ON r.id=t.run_id
	 WHERE t.state='leased' AND t.lease_until>now() ORDER BY t.created_at`)
	if err != nil {
		writeError(w, 503, "读取节点任务失败")
		return
	}
	active := map[string][]WorkerTask{}
	for tasks.Next() {
		var workerID string
		var task WorkerTask
		if err = tasks.Scan(&workerID, &task.ID, &task.Type, &task.Target, &task.RunID, &task.RunName, &task.Targets); err != nil {
			tasks.Close()
			writeError(w, 500, "读取节点任务失败")
			return
		}
		active[workerID] = append(active[workerID], task)
	}
	tasks.Close()
	if tasks.Err() != nil {
		writeError(w, 503, "读取节点任务失败")
		return
	}
	for _, worker := range workers {
		worker.ActiveTasks = active[worker.ID]
		if len(worker.ActiveTasks) > 0 && worker.Status == "ready" {
			worker.Status = "running"
		}
		items = append(items, worker)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) loadPool(ctx context.Context) (Pool, error) {
	var pool Pool
	err := s.db.QueryRow(ctx, `SELECT desired_workers,enabled,generation,healthy_workers,starting_workers,
		draining_workers,provider,configured,error FROM worker_pool WHERE singleton`).Scan(
		&pool.DesiredWorkers, &pool.Enabled, &pool.Generation, &pool.HealthyWorkers, &pool.StartingWorkers,
		&pool.DrainingWorkers, &pool.Provider, &pool.Configured, &pool.Error)
	return pool, err
}

func (s *Server) getPool(w http.ResponseWriter, r *http.Request) {
	pool, err := s.loadPool(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load worker pool failed")
		return
	}
	notifyClaims()
	writeJSON(w, http.StatusOK, pool)
}

func (s *Server) patchPool(w http.ResponseWriter, r *http.Request) {
	var request struct {
		DesiredWorkers     int   `json:"desired_workers"`
		Enabled            bool  `json:"enabled"`
		ExpectedGeneration int64 `json:"expected_generation"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if request.DesiredWorkers < 0 || request.DesiredWorkers > 1000 || request.ExpectedGeneration < 1 {
		writeError(w, http.StatusBadRequest, "desired_workers must be 0..1000 and expected_generation must be positive")
		return
	}
	s.providerMu.RLock()
	provider, configuredFn := s.provider, s.configured
	s.providerMu.RUnlock()
	configured := configuredFn != nil && configuredFn()
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	if _, err = tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock($1)`, controlLockID); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var storedProvider string
	var storedConfigured bool
	if err = tx.QueryRow(r.Context(), `SELECT provider, configured FROM worker_pool WHERE singleton FOR UPDATE`).Scan(&storedProvider, &storedConfigured); err != nil {
		writeError(w, 503, "无法读取 Worker 池配置")
		return
	}
	effectiveProvider := provider
	if effectiveProvider == "" {
		effectiveProvider = storedProvider
	}
	if effectiveProvider == "manual" {
		configured = true
		storedConfigured = true
	}
	if effectiveProvider != "manual" && request.Enabled && (!configured || !storedConfigured) {
		writeError(w, 409, "请先配置阿里云账号并准备云网络")
		return
	}
	if effectiveProvider == "manual" && request.Enabled {
		if _, err = tx.Exec(r.Context(), `UPDATE workers
			SET spec = spec - 'drain_reason' - 'termination_at',
			    status = CASE WHEN status='draining' AND COALESCE(spec->>'drain_reason','') IN ('', 'worker pool disabled') AND COALESCE(spec->>'termination_at','')='' THEN CASE WHEN current_task_id IS NOT NULL THEN 'running' ELSE 'ready' END ELSE status END
			WHERE COALESCE(spec->>'drain_reason','')='worker pool disabled' OR (status='draining' AND COALESCE(spec->>'drain_reason','')='' AND COALESCE(spec->>'termination_at','')='')`); err != nil {
			writeError(w, http.StatusInternalServerError, "resume manual workers failed")
			return
		}
	}
	var pool Pool
	err = tx.QueryRow(r.Context(), `UPDATE worker_pool SET desired_workers=$1,enabled=$2,generation=generation+1,
		provider=$3,configured=$4,error='',updated_at=now() WHERE singleton AND generation=$5
		RETURNING desired_workers,enabled,generation,healthy_workers,starting_workers,draining_workers,provider,configured,error`,
		request.DesiredWorkers, request.Enabled, effectiveProvider, configured, request.ExpectedGeneration).Scan(
		&pool.DesiredWorkers, &pool.Enabled, &pool.Generation, &pool.HealthyWorkers, &pool.StartingWorkers,
		&pool.DrainingWorkers, &pool.Provider, &pool.Configured, &pool.Error)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusConflict, "worker pool generation changed; reload and retry")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update worker pool failed")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	s.triggerReconcile(pool)
	notifyClaims()
	writeJSON(w, http.StatusOK, pool)
}

func (s *Server) setupCloud(w http.ResponseWriter, r *http.Request) {
	if !consumeEmptyAction(w, r) {
		return
	}
	s.providerMu.RLock()
	setup := s.cloudSetup
	s.providerMu.RUnlock()
	if setup == nil {
		writeError(w, http.StatusConflict, "cloud setup is not available for the selected provider")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	result, err := setup(ctx)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// Avoid an accidental zero time in API output when task endpoints are tested
// with a database value rounded below Go's monotonic clock.
func utcNow() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }
