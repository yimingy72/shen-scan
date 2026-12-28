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

func deriveFingerprintPOCTasks(ctx context.Context, tx pgx.Tx, triggerTaskID, runID string, triggerAttempt int, triggerType, sourceTarget string, snapshot ruleSnapshot) error {
	serviceProducts := make(map[string][]string)
	serviceVersions := make(map[string]map[string][]string)
	tcpCandidates := make(map[string]*tcpServiceCandidate)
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
				if version != "" {
					addNucleiVersion(cand.Versions, label, version)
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
					addNucleiVersion(candidate.Versions, name, technology.Version)
					if cid := strings.TrimSpace(technology.CanonicalProductID); cid != "" {
						addNucleiVersion(candidate.Versions, cid, technology.Version)
					}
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
	directMode := snapshot.POCDispatchMode == "direct"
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
	return nil
}
