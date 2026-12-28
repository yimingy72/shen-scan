package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/productcatalog"
	"scanplatform/internal/rulelib"
)

// One immutable index per frozen snapshot derivation, shared by all endpoints.
// Never consult the mutable live rule catalog while deriving historical work.
type nucleiProductIndex struct {
	rules     []rulelib.Rule
	byProduct map[string][]int
	unbound   []int
	ranges    map[string][]string
}

func compileNucleiProductIndex(rules []rulelib.Rule) nucleiProductIndex {
	index := nucleiProductIndex{rules: rules, byProduct: map[string][]int{}, ranges: map[string][]string{}}
	for i, rule := range rules {
		if len(rule.AppliesTo) == 0 {
			index.unbound = append(index.unbound, i)
		}
		for _, product := range rule.AppliesTo {
			id := productcatalog.ID(product)
			index.byProduct[id] = append(index.byProduct[id], i)
		}
		if rule.Nuclei == nil {
			continue
		}
		var info struct {
			Metadata map[string]json.RawMessage `json:"metadata"`
		}
		if json.Unmarshal(rule.Nuclei.Info, &info) != nil {
			continue
		}
		raw := info.Metadata["affected-versions"]
		var ranges []string
		if json.Unmarshal(raw, &ranges) != nil {
			var interval string
			if json.Unmarshal(raw, &interval) == nil {
				ranges = []string{interval}
			}
		}
		index.ranges[rule.ID] = ranges
	}
	return index
}

func (index nucleiProductIndex) candidates(products []string) []rulelib.Rule {
	seen := map[int]bool{}
	for _, i := range index.unbound {
		seen[i] = true
	}
	for _, p := range products {
		for _, i := range index.byProduct[productcatalog.ID(p)] {
			seen[i] = true
		}
	}
	positions := make([]int, 0, len(seen))
	for i := range seen {
		positions = append(positions, i)
	}
	sort.Ints(positions)
	out := make([]rulelib.Rule, 0, len(positions))
	for _, i := range positions {
		out = append(out, index.rules[i])
	}
	return out
}

func nucleiMatchesProduct(rule rulelib.Rule, product string) bool {
	for _, binding := range rule.AppliesTo {
		if productcatalog.ID(binding) == productcatalog.ID(product) {
			return true
		}
	}
	return false
}

func (index nucleiProductIndex) safeVersion(rule rulelib.Rule, products []string, versions map[string][]string) bool {
	if len(products) == 0 {
		return false
	}
	for _, product := range products {
		values := versions[productcatalog.ID(product)]
		if len(values) == 0 {
			return false
		}
		for _, version := range values {
			if !productcatalog.Outside(version, index.ranges[rule.ID]) {
				return false
			}
		}
	}
	return true
}

func addNucleiVersion(versions map[string][]string, name, version string) {
	id := productcatalog.ID(name)
	versions[id] = appendUniqueString(versions[id], productcatalog.Version(version))
}

func appendUniqueProductName(values []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return values
	}
	id := productcatalog.ID(value)
	for _, existing := range values {
		if strings.EqualFold(existing, value) || (id != "" && productcatalog.ID(existing) == id) {
			return values
		}
	}
	return append(values, value)
}

func nucleiProductBucket(rules []rulelib.Rule) string {
	var ids []string
	for _, rule := range rules {
		for _, product := range rule.AppliesTo {
			ids = appendUniqueString(ids, productcatalog.ID(product))
		}
	}
	sort.Strings(ids)
	return strings.Join(ids, "\x00")
}

type pocEndpointCandidate struct {
	ParentID     string
	Attempt      int
	TargetKey    string
	Origin       string
	IP           string
	Port         int
	Endpoint     taskEndpoint
	HTTPProducts []string
	Versions     map[string][]string
}

func productEndpointKey(targetKey, ip string, port int) string {
	return targetKey + "\x00" + canonicalTarget(ip) + "\x00" + strconv.Itoa(port)
}

type tcpServiceCandidate struct {
	ParentID  string
	Attempt   int
	TargetKey string
	Target    string
	IP        string
	Port      int
	Products  []string
	Versions  map[string][]string
}

func isTCPPoCRule(rule rulelib.Rule) bool {
	return rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileTCPBasicV1
}

func isSSLPoCRule(rule rulelib.Rule) bool {
	return rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileSSLBasicV1
}

func isDNSPoCRule(rule rulelib.Rule) bool {
	return rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileDNSBasicV1
}

func isTLSService(serviceName, product string, port int) bool {
	svc := strings.ToLower(strings.TrimSpace(serviceName))
	prod := strings.ToLower(strings.TrimSpace(product))
	for _, token := range []string{svc, prod} {
		if token == "" {
			continue
		}
		if token == "https" || token == "ssl" || token == "tls" || token == "imaps" || token == "smtps" ||
			token == "pop3s" || token == "ldaps" || token == "ftps" ||
			strings.HasPrefix(token, "ssl/") || strings.HasPrefix(token, "tls/") ||
			strings.Contains(token, "tls") || strings.Contains(token, "ssl") {
			return true
		}
	}
	if svc != "http" && svc != "ssh" && svc != "redis" && svc != "mysql" && svc != "ftp" && svc != "smtp" && svc != "imap" && svc != "pop3" && svc != "ldap" && svc != "telnet" {
		switch port {
		case 443, 8443, 465, 636, 990, 993, 995:
			return true
		}
	}
	return false
}

func isValidPublicDNSDomain(raw string) (string, bool) {
	domain := canonicalTarget(raw)
	if domain == "" || strings.ContainsAny(domain, ":/\\ \t\r\n") {
		return "", false
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return "", false
	}
	if !strings.Contains(domain, ".") || !validHostname(domain) {
		return "", false
	}
	if domain == "localhost" {
		return "", false
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".localdomain", ".arpa", ".lan", ".home", ".corp", ".intranet", ".private", ".invalid", ".onion"} {
		if strings.HasSuffix(domain, suffix) {
			return "", false
		}
	}
	labels := strings.Split(domain, ".")
	tld := labels[len(labels)-1]
	allDigits := len(tld) > 0
	for _, ch := range tld {
		if ch < '0' || ch > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", false
	}
	return domain, true
}

func hasOnlyGenericBinding(bindings []string, allowed map[string]bool) bool {
	if len(bindings) == 0 {
		return true
	}
	for _, b := range bindings {
		norm := strings.ToLower(strings.TrimSpace(b))
		if !allowed[norm] {
			return false
		}
	}
	return true
}

var genericTLSBindings = map[string]bool{
	"ssl": true, "tls": true, "ssl-tls": true, "tls-ssl": true,
	"certificate": true, "cert": true, "x509": true, "https-tls": true,
}

var genericDNSBindings = map[string]bool{
	"dns": true, "domain": true, "dmarc": true, "spf": true,
	"dkim": true, "caa": true, "mx": true, "txt": true, "dnssec": true,
}

type sslServiceCandidate struct {
	ParentID  string
	Attempt   int
	TargetKey string
	Host      string
	IP        string
	Port      int
	Products  []string
}

type selectedPOCTask struct {
	Rule            rulelib.Rule
	MatchedProducts []string
	TriggerReason   string
}

func selectPOCRulesForEndpoint(
	rules []rulelib.Rule,
	productIndex nucleiProductIndex,
	explicit map[string]bool,
	directMode bool,
	optimized bool,
	httpProducts []string,
	serviceProducts []string,
	versions map[string][]string,
	tcpOnly bool,
) []selectedPOCTask {
	var candidates []rulelib.Rule
	if directMode {
		candidates = rules
	} else {
		combined := make([]string, 0, len(httpProducts)+len(serviceProducts))
		combined = append(combined, httpProducts...)
		combined = append(combined, serviceProducts...)
		candidates = productIndex.candidates(combined)
		if !optimized && len(rules) != len(candidates) {
			// Keep non-optimized fallback matching consistent when AppliesTo uses aliases/CPEs.
			candidates = rules
		}
	}
	selected := make([]selectedPOCTask, 0)
	for _, rule := range candidates {
		if isSSLPoCRule(rule) || isDNSPoCRule(rule) {
			continue
		}
		if isTCPPoCRule(rule) != tcpOnly {
			continue
		}
		// Defense in depth for snapshots written before purpose evidence was
		// persisted: fingerprints and catalog-only entries never become PoCs.
		if rule.Nuclei != nil && (rule.Nuclei.CatalogOnly || rule.Nuclei.RuntimeReason != "" || rule.Nuclei.PurposeClass == pocpolicy.ClassFingerprint) {
			continue
		}
		matchedProducts := make([]string, 0)
		httpMatched, serviceMatched := false, false
		for _, product := range httpProducts {
			if nucleiMatchesProduct(rule, product) || rulelib.MatchesProducts(rule, []string{product}) {
				matchedProducts = appendUniqueProductName(matchedProducts, product)
				httpMatched = true
			}
		}
		for _, product := range serviceProducts {
			if nucleiMatchesProduct(rule, product) || rulelib.MatchesProducts(rule, []string{product}) {
				matchedProducts = appendUniqueProductName(matchedProducts, product)
				serviceMatched = true
			}
		}
		reasons := make([]string, 0, 2)
		if httpMatched {
			reasons = append(reasons, "http_technology")
		}
		if serviceMatched {
			if tcpOnly {
				reasons = append(reasons, "service_fingerprint_match")
			} else {
				reasons = append(reasons, "service_product")
			}
		}
		if directMode {
			if !explicit[rule.ID] {
				continue
			}
			reasons = appendUniqueString(reasons, "explicit_direct_rule")
		} else {
			if len(rule.AppliesTo) == 0 {
				if !explicit[rule.ID] {
					continue
				}
				reasons = append(reasons, "explicit_unbound_rule")
			} else if len(matchedProducts) == 0 {
				continue
			}
			if optimized && productIndex.safeVersion(rule, matchedProducts, versions) {
				continue
			}
		}
		sort.Strings(matchedProducts)
		selected = append(selected, selectedPOCTask{
			Rule:            rule,
			MatchedProducts: matchedProducts,
			TriggerReason:   strings.Join(reasons, "+"),
		})
	}
	return selected
}

func selectSSLPOCRules(rules []rulelib.Rule, explicit map[string]bool, directMode bool, products []string) []selectedPOCTask {
	selected := make([]selectedPOCTask, 0)
	for _, rule := range rules {
		if !isSSLPoCRule(rule) {
			continue
		}
		if rule.Nuclei != nil && (rule.Nuclei.CatalogOnly || rule.Nuclei.RuntimeReason != "" || rule.Nuclei.PurposeClass == pocpolicy.ClassFingerprint) {
			continue
		}
		if directMode {
			if !explicit[rule.ID] {
				continue
			}
			selected = append(selected, selectedPOCTask{Rule: rule, TriggerReason: "explicit_direct_rule"})
			continue
		}
		matched := make([]string, 0)
		for _, p := range products {
			if nucleiMatchesProduct(rule, p) || rulelib.MatchesProducts(rule, []string{p}) {
				matched = appendUniqueProductName(matched, p)
			}
		}
		switch {
		case hasOnlyGenericBinding(rule.AppliesTo, genericTLSBindings):
			selected = append(selected, selectedPOCTask{Rule: rule, MatchedProducts: matched, TriggerReason: "tls_endpoint_match"})
		case len(matched) > 0:
			sort.Strings(matched)
			selected = append(selected, selectedPOCTask{Rule: rule, MatchedProducts: matched, TriggerReason: "tls_product_match"})
		case explicit[rule.ID]:
			selected = append(selected, selectedPOCTask{Rule: rule, TriggerReason: "explicit_unbound_rule"})
		}
	}
	return selected
}

func selectDNSPOCRules(rules []rulelib.Rule, explicit map[string]bool, directMode bool, products []string) []selectedPOCTask {
	selected := make([]selectedPOCTask, 0)
	for _, rule := range rules {
		if !isDNSPoCRule(rule) {
			continue
		}
		if rule.Nuclei != nil && (rule.Nuclei.CatalogOnly || rule.Nuclei.RuntimeReason != "" || rule.Nuclei.PurposeClass == pocpolicy.ClassFingerprint) {
			continue
		}
		if directMode {
			if !explicit[rule.ID] {
				continue
			}
			selected = append(selected, selectedPOCTask{Rule: rule, TriggerReason: "explicit_direct_rule"})
			continue
		}
		matched := make([]string, 0)
		for _, p := range products {
			if nucleiMatchesProduct(rule, p) || rulelib.MatchesProducts(rule, []string{p}) {
				matched = appendUniqueProductName(matched, p)
			}
		}
		switch {
		case hasOnlyGenericBinding(rule.AppliesTo, genericDNSBindings):
			selected = append(selected, selectedPOCTask{Rule: rule, MatchedProducts: matched, TriggerReason: "domain_target_match"})
		case len(matched) > 0:
			sort.Strings(matched)
			selected = append(selected, selectedPOCTask{Rule: rule, MatchedProducts: matched, TriggerReason: "domain_product_match"})
		case explicit[rule.ID]:
			selected = append(selected, selectedPOCTask{Rule: rule, TriggerReason: "explicit_unbound_rule"})
		}
	}
	return selected
}

func deriveFingerprintPOCTasks(ctx context.Context, tx pgx.Tx, triggerTaskID, runID string, triggerAttempt int, triggerType, sourceTarget string, snapshot ruleSnapshot) error {
	directMode := snapshot.POCDispatchMode == "direct"
	serviceProducts := make(map[string][]string)
	serviceVersions := make(map[string]map[string][]string)
	tcpCandidates := make(map[string]*tcpServiceCandidate)
	sslCandidates := make(map[string]*sslServiceCandidate)
	allTargetProducts := make([]string, 0)
	optimized := snapshot.WebScanOptions != nil && snapshot.WebScanOptions.FingerprintMode != ""
	productIndex := compileNucleiProductIndex(snapshot.POC)
	serviceRows, err := tx.Query(ctx, `SELECT a.task_id,a.attempt_no,a.target_key,COALESCE(a.observation->>'target',''),COALESCE(a.observation->>'ip',''),
		COALESCE((a.observation->>'port')::int,0),COALESCE(a.observation->>'service',''),COALESCE(a.observation->>'product',''),
		COALESCE(a.observation->>'version',''),COALESCE(a.observation->>'outcome','')
		FROM assets a JOIN tasks t ON t.id=a.task_id AND t.attempt_no=a.attempt_no
		WHERE a.run_id=$1 AND a.target_key=$2 AND a.observation->>'kind'='service'
		AND COALESCE(a.observation->>'error','')='' AND COALESCE(a.observation->>'outcome','') NOT IN('skipped','skipped_by_policy','not_open','error') AND
		(t.state='completed' OR ($3='service' AND t.id=$4 AND t.attempt_no=$5))
		ORDER BY a.task_id,a.attempt_no,a.batch_seq,a.item_index`,
		runID, sourceTarget, triggerType, triggerTaskID, triggerAttempt)
	if err != nil {
		return fmt.Errorf("load service fingerprints: %w", err)
	}
	for serviceRows.Next() {
		var sTaskID, targetKey, obsTarget, ip, serviceName, product, version, outcome string
		var sAttempt, port int
		if err = serviceRows.Scan(&sTaskID, &sAttempt, &targetKey, &obsTarget, &ip, &port, &serviceName, &product, &version, &outcome); err != nil {
			serviceRows.Close()
			return fmt.Errorf("load service fingerprints: %w", err)
		}
		_ = outcome
		product = strings.TrimSpace(product)
		serviceName = strings.TrimSpace(serviceName)
		key := productEndpointKey(targetKey, ip, port)
		if product != "" {
			serviceProducts[key] = appendUniqueString(serviceProducts[key], product)
			if serviceVersions[key] == nil {
				serviceVersions[key] = map[string][]string{}
			}
			addNucleiVersion(serviceVersions[key], product, version)
		}
		if triggerType == "service" && sTaskID == triggerTaskID && sAttempt == triggerAttempt && ip != "" && port >= 1 && port <= 65535 {
			tcpKey := fmt.Sprintf("%s\x00%d\x00%s", sTaskID, sAttempt, key)
			cand := tcpCandidates[tcpKey]
			if cand == nil {
				cand = &tcpServiceCandidate{
					ParentID:  sTaskID,
					Attempt:   sAttempt,
					TargetKey: targetKey,
					Target:    obsTarget,
					IP:        ip,
					Port:      port,
					Versions:  map[string][]string{},
				}
				tcpCandidates[tcpKey] = cand
			}
			for _, label := range []string{product, serviceName} {
				label = strings.TrimSpace(label)
				if label == "" || strings.EqualFold(label, "unknown") {
					continue
				}
				cand.Products = appendUniqueProductName(cand.Products, label)
				allTargetProducts = appendUniqueProductName(allTargetProducts, label)
				if version != "" {
					addNucleiVersion(cand.Versions, label, version)
				}
			}
			if isTLSService(serviceName, product, port) || directMode {
				sslHost := ""
				if obsTarget != "" {
					if _, parseErr := netip.ParseAddr(obsTarget); parseErr != nil && validHostname(obsTarget) {
						sslHost = canonicalTarget(obsTarget)
					}
				}
				if sslHost == "" {
					if _, parseErr := netip.ParseAddr(targetKey); parseErr != nil && validHostname(targetKey) {
						sslHost = canonicalTarget(targetKey)
					}
				}
				hostOrIP := sslHost
				if hostOrIP == "" {
					hostOrIP = ip
				}
				sslKey := productEndpointKey(targetKey, hostOrIP, port)
				sc := sslCandidates[sslKey]
				if sc == nil {
					sc = &sslServiceCandidate{
						ParentID:  sTaskID,
						Attempt:   sAttempt,
						TargetKey: targetKey,
						Host:      sslHost,
						IP:        ip,
						Port:      port,
					}
					sslCandidates[sslKey] = sc
				}
				for _, p := range cand.Products {
					sc.Products = appendUniqueProductName(sc.Products, p)
				}
			}
		}
	}
	serviceRows.Close()
	if err = serviceRows.Err(); err != nil {
		return fmt.Errorf("load service fingerprints: %w", err)
	}

	httpRows, err := tx.Query(ctx, `SELECT a.task_id,a.attempt_no,a.target_key,a.observation,t.payload
		FROM assets a JOIN tasks t ON t.id=a.task_id AND t.attempt_no=a.attempt_no
		WHERE a.run_id=$1 AND a.observation->>'kind'='http' AND COALESCE((a.observation->>'status_code')::int,0)>0
        AND COALESCE(a.observation->>'error','')='' AND (
          COALESCE(a.observation->>'coverage','') NOT IN('partial','incomplete','missing','unconfirmed')
          OR (a.observation->>'coverage'='partial' AND (COALESCE((a.observation->'http_progress'->>'complete')::boolean,false) OR a.observation ? 'browser'))
        )
		AND (($2='http' AND t.id=$3 AND t.attempt_no=$4) OR ($2='service' AND a.target_key=$5 AND t.state='completed'))
		ORDER BY a.task_id,a.attempt_no,a.batch_seq,a.item_index`, runID, triggerType, triggerTaskID, triggerAttempt, sourceTarget)
	if err != nil {
		return fmt.Errorf("load HTTP fingerprints: %w", err)
	}
	candidates := make(map[string]*pocEndpointCandidate)
	for httpRows.Next() {
		var parentID, targetKey string
		var attempt int
		var raw, taskPayload []byte
		if err = httpRows.Scan(&parentID, &attempt, &targetKey, &raw, &taskPayload); err != nil {
			httpRows.Close()
			return fmt.Errorf("load HTTP fingerprints: %w", err)
		}
		var observation Observation
		var config struct {
			Endpoints            []taskEndpoint `json:"endpoints"`
			WebEnrichmentProfile string         `json:"web_enrichment_profile"`
		}
		if json.Unmarshal(raw, &observation) != nil || json.Unmarshal(taskPayload, &config) != nil {
			httpRows.Close()
			return errors.New("invalid persisted HTTP fingerprint")
		}
		for _, endpoint := range config.Endpoints {
			if observation.WorkKey != "" && endpoint.WorkKey != "" && observation.WorkKey != endpoint.WorkKey {
				continue
			}
			observedURL, ok := observedEndpoint(endpoint, observation.URL)
			if !ok {
				continue
			}
			endpointTarget := endpoint.URL
			if endpointTarget == "" {
				endpointTarget = endpoint.Host
			}
			if endpointTarget == "" {
				endpointTarget = endpoint.IP
			}
			if observation.Target != "" && canonicalTarget(observation.Target) != canonicalTarget(endpointTarget) {
				continue
			}
			observedURL.Path, observedURL.RawPath, observedURL.RawQuery, observedURL.Fragment = "/", "", "", ""
			derivedEndpoint := endpoint
			derivedEndpoint.URL = observedURL.String()
			if config.WebEnrichmentProfile != "" && endpoint.URL != "" {
				// New enrichment never promotes a redirect/collection path into a
				// PoC entry. Explicit PoC policy still uses the original assignment.
				input, err := endpointBaseURL(endpoint)
				if err != nil {
					return err
				}
				input.Path, input.RawPath = strings.TrimRight(input.Path, "/"), strings.TrimRight(input.RawPath, "/")
				if input.Path == "" {
					input.Path, input.RawPath = "/", ""
				}
				input.RawQuery, input.Fragment, input.ForceQuery = "", "", false
				derivedEndpoint.URL = input.String()
			}
			ip := observation.IP
			if ip == "" {
				ip = endpoint.IP
			}
			port := observation.Port
			if port == 0 {
				port = urlPortNumber(observedURL)
			}
			key := fmt.Sprintf("%s\x00%d\x00%s", parentID, attempt, origin(observedURL))
			candidate := candidates[key]
			if candidate == nil {
				candidate = &pocEndpointCandidate{ParentID: parentID, Attempt: attempt, TargetKey: targetKey,
					Origin: origin(observedURL), IP: ip, Port: port, Endpoint: derivedEndpoint, Versions: map[string][]string{}}
				candidates[key] = candidate
			}
			for _, technology := range observation.Technologies {
				if !technology.Candidate && strings.TrimSpace(technology.Name) != "" {
					name := strings.TrimSpace(technology.Name)
					candidate.HTTPProducts = appendUniqueProductName(candidate.HTTPProducts, name)
					allTargetProducts = appendUniqueProductName(allTargetProducts, name)
					addNucleiVersion(candidate.Versions, name, technology.Version)
					if cid := strings.TrimSpace(technology.CanonicalProductID); cid != "" {
						addNucleiVersion(candidate.Versions, cid, technology.Version)
					}
				}
			}
			if strings.EqualFold(observedURL.Scheme, "https") {
				sslPort := urlPortNumber(observedURL)
				sslHost := canonicalTarget(observedURL.Hostname())
				if sslHost == "" {
					sslHost = ip
				}
				sslKey := productEndpointKey(targetKey, sslHost, sslPort)
				sc := sslCandidates[sslKey]
				if sc == nil {
					sc = &sslServiceCandidate{
						ParentID:  parentID,
						Attempt:   attempt,
						TargetKey: targetKey,
						Host:      canonicalTarget(observedURL.Hostname()),
						IP:        ip,
						Port:      sslPort,
					}
					sslCandidates[sslKey] = sc
				}
				for _, p := range candidate.HTTPProducts {
					sc.Products = appendUniqueProductName(sc.Products, p)
				}
			}
			break
		}
	}
	httpRows.Close()
	if err = httpRows.Err(); err != nil {
		return fmt.Errorf("load HTTP fingerprints: %w", err)
	}

	explicit := make(map[string]bool, len(snapshot.ExplicitPOCRuleIDs))
	for _, id := range snapshot.ExplicitPOCRuleIDs {
		explicit[id] = true
	}
	keys := make([]string, 0, len(candidates))
	for key := range candidates {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		candidate := candidates[key]
		serviceKey := productEndpointKey(candidate.TargetKey, candidate.IP, candidate.Port)
		service := serviceProducts[serviceKey]
		for id, versions := range serviceVersions[serviceKey] {
			for _, version := range versions {
				candidate.Versions[id] = appendUniqueString(candidate.Versions[id], version)
			}
		}
		for _, chosen := range selectPOCRulesForEndpoint(snapshot.POC, productIndex, explicit, directMode, optimized,
			candidate.HTTPProducts, service, candidate.Versions, false) {
			if err := insertPOCTask(ctx, tx, runID, candidate.ParentID, candidate.Attempt, candidate.Origin,
				candidate.TargetKey, candidate.Endpoint, chosen.Rule, chosen.MatchedProducts, chosen.TriggerReason, true, optimized); err != nil {
				return err
			}
		}
	}
	if len(tcpCandidates) > 0 {
		tcpKeys := make([]string, 0, len(tcpCandidates))
		for key := range tcpCandidates {
			tcpKeys = append(tcpKeys, key)
		}
		sort.Strings(tcpKeys)
		for _, key := range tcpKeys {
			cand := tcpCandidates[key]
			ep := taskEndpoint{IP: cand.IP, Port: cand.Port}
			if cand.Target != "" {
				if _, err := netip.ParseAddr(cand.Target); err != nil && validHostname(cand.Target) {
					ep.Host = canonicalTarget(cand.Target)
				}
			}
			endpointKey := fmt.Sprintf("tcp:%s:%s:%d", canonicalTarget(cand.TargetKey), canonicalTarget(cand.IP), cand.Port)
			for _, chosen := range selectPOCRulesForEndpoint(snapshot.POC, productIndex, explicit, directMode, optimized,
				nil, cand.Products, cand.Versions, true) {
				if err := insertPOCTask(ctx, tx, runID, cand.ParentID, cand.Attempt, endpointKey,
					cand.TargetKey, ep, chosen.Rule, chosen.MatchedProducts, chosen.TriggerReason, true, false); err != nil {
					return err
				}
			}
		}
	}
	if len(sslCandidates) > 0 {
		sslKeys := make([]string, 0, len(sslCandidates))
		for key := range sslCandidates {
			sslKeys = append(sslKeys, key)
		}
		sort.Strings(sslKeys)
		for _, key := range sslKeys {
			cand := sslCandidates[key]
			serviceKey := productEndpointKey(cand.TargetKey, cand.IP, cand.Port)
			mergedProducts := append([]string(nil), cand.Products...)
			for _, p := range serviceProducts[serviceKey] {
				mergedProducts = appendUniqueProductName(mergedProducts, p)
			}
			ep := taskEndpoint{Host: cand.Host, IP: cand.IP, Port: cand.Port}
			hostOrIP := cand.Host
			if hostOrIP == "" {
				hostOrIP = cand.IP
			}
			endpointKey := fmt.Sprintf("ssl:%s:%s:%d", canonicalTarget(cand.TargetKey), canonicalTarget(hostOrIP), cand.Port)
			for _, chosen := range selectSSLPOCRules(snapshot.POC, explicit, directMode, mergedProducts) {
				if err := insertPOCTask(ctx, tx, runID, cand.ParentID, cand.Attempt, endpointKey,
					cand.TargetKey, ep, chosen.Rule, chosen.MatchedProducts, chosen.TriggerReason, true, false); err != nil {
					return err
				}
			}
		}
	}
	if !directMode {
		if domain, ok := isValidPublicDNSDomain(sourceTarget); ok {
			endpointKey := "dns:" + domain
			for _, chosen := range selectDNSPOCRules(snapshot.POC, explicit, false, allTargetProducts) {
				if err := insertPOCTask(ctx, tx, runID, triggerTaskID, triggerAttempt, endpointKey,
					sourceTarget, taskEndpoint{Host: domain}, chosen.Rule, chosen.MatchedProducts, chosen.TriggerReason, true, false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
