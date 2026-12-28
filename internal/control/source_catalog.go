package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
)

const catalogNULDisplay = "␀"

func catalogRuleJSON(rule rulelib.Rule) ([]byte, []string, error) {
	// Original template bytes live in rule_source_files. Keeping them out of
	// JSONB avoids PostgreSQL's U+0000 restriction and removes a large duplicate.
	rule.Template = ""
	return catalogIndexJSON(rule)
}

func catalogIndexJSON(input any) ([]byte, []string, error) {
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err = decoder.Decode(&value); err != nil {
		return nil, nil, err
	}
	var trailing any
	if err = decoder.Decode(&trailing); err != io.EOF {
		return nil, nil, errors.New("catalog rule JSON contains trailing data")
	}
	notes := make([]string, 0)
	value = sanitizeCatalogJSON(value, "$", &notes)
	sort.Strings(notes)
	notes = uniqueCatalogNotes(notes)
	raw, err = json.Marshal(value)
	return raw, notes, err
}

func sanitizeCatalogJSON(value any, jsonPath string, notes *[]string) any {
	switch typed := value.(type) {
	case string:
		if strings.ContainsRune(typed, 0) {
			*notes = append(*notes, jsonPath+": NUL displayed as "+catalogNULDisplay)
			return strings.ReplaceAll(typed, "\x00", catalogNULDisplay)
		}
		return typed
	case []any:
		for index := range typed {
			typed[index] = sanitizeCatalogJSON(typed[index], jsonPath+"["+strconv.Itoa(index)+"]", notes)
		}
		return typed
	case map[string]any:
		result := make(map[string]any, len(typed))
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			displayKey := key
			if strings.ContainsRune(displayKey, 0) {
				displayKey = strings.ReplaceAll(displayKey, "\x00", catalogNULDisplay)
				*notes = append(*notes, jsonPath+": object key NUL displayed as "+catalogNULDisplay)
			}
			if _, collision := result[displayKey]; collision {
				base := displayKey
				for suffix := 2; ; suffix++ {
					displayKey = base + " [catalog key " + strconv.Itoa(suffix) + "]"
					if _, exists := result[displayKey]; !exists {
						break
					}
				}
				*notes = append(*notes, jsonPath+": sanitized object key collision was disambiguated")
			}
			result[displayKey] = sanitizeCatalogJSON(typed[key], jsonPath+"."+displayKey, notes)
		}
		return result
	default:
		return value
	}
}

func uniqueCatalogNotes(values []string) []string {
	if len(values) < 2 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func persistSourceCatalog(ctx context.Context, tx pgx.Tx, sourceID, revision, converterVersion,
	previousRevision, previousConverterVersion string, rules []rulelib.Rule, hashes map[string]string, stats *ruleSourceStats) error {
	previous := make(map[string]string)
	if previousRevision != "" && previousConverterVersion != "" {
		rows, err := tx.Query(ctx, `SELECT id,content_hash FROM rule_source_catalog
			WHERE source_id=$1 AND revision=$2 AND converter_version=$3`, sourceID, previousRevision, previousConverterVersion)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, hash string
			if err = rows.Scan(&id, &hash); err != nil {
				rows.Close()
				return err
			}
			previous[id] = hash
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
	}
	current := make(map[string]string)
	rows, err := tx.Query(ctx, `SELECT id,content_hash FROM rule_source_catalog
		WHERE source_id=$1 AND revision=$2 AND converter_version=$3`, sourceID, revision, converterVersion)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, hash string
		if err = rows.Scan(&id, &hash); err != nil {
			rows.Close()
			return err
		}
		current[id] = hash
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	copyRows := make([][]any, 0, len(rules))
	seen := make(map[string]bool, len(rules))
	for _, rule := range rules {
		hash := hashes[rule.ID]
		seen[rule.ID] = true
		if prior, exists := previous[rule.ID]; !exists {
			stats.Added++
		} else if prior == hash {
			stats.Unchanged++
		} else {
			stats.Updated++
		}
		if stored, exists := current[rule.ID]; exists {
			if stored != hash {
				return fmt.Errorf("immutable source catalog rule %q changed for revision %s converter %s", rule.ID, revision, converterVersion)
			}
			continue
		}
		raw, sanitizedFields, marshalErr := catalogRuleJSON(rule)
		if marshalErr != nil {
			return fmt.Errorf("encode source catalog rule %q: %w", rule.ID, marshalErr)
		}
		copyRows = append(copyRows, []any{sourceID, revision, converterVersion, rule.ID, raw, hash, sanitizedFields})
	}
	for id := range previous {
		if !seen[id] {
			stats.Retired++
		}
	}
	if len(copyRows) == 0 {
		return nil
	}
	copied, err := tx.CopyFrom(ctx, pgx.Identifier{"rule_source_catalog"},
		[]string{"source_id", "revision", "converter_version", "id", "rule", "content_hash", "sanitized_fields"}, pgx.CopyFromRows(copyRows))
	if err != nil {
		return err
	}
	if copied != int64(len(copyRows)) {
		return fmt.Errorf("stored %d of %d source catalog rules", copied, len(copyRows))
	}
	return nil
}

func (s *Server) sourceCatalogVersion(ctx context.Context, sourceID, requestedRevision string) (string, string, error) {
	if strings.TrimSpace(requestedRevision) == "" {
		var revision, converterVersion string
		err := s.db.QueryRow(ctx, `SELECT revision,converter_version FROM rule_sources WHERE id=$1`, sourceID).Scan(&revision, &converterVersion)
		if err != nil || revision == "" || converterVersion == "" {
			return "", "", pgx.ErrNoRows
		}
		return revision, converterVersion, nil
	}
	revision := strings.TrimSpace(requestedRevision)
	var converterVersion string
	err := s.db.QueryRow(ctx, `SELECT converter_version FROM rule_source_catalog WHERE source_id=$1 AND revision=$2
		ORDER BY converter_version DESC LIMIT 1`, sourceID, revision).Scan(&converterVersion)
	return revision, converterVersion, err
}

func (s *Server) listRuleSourceCatalog(w http.ResponseWriter, r *http.Request) {
	sourceID := r.PathValue("id")
	revision, converterVersion, err := s.sourceCatalogVersion(r.Context(), sourceID, r.URL.Query().Get("revision"))
	if err != nil {
		writeError(w, http.StatusNotFound, "rule source revision not found")
		return
	}
	limit, offset, err := pagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	kind, err := libraryFilter(r.URL.Query().Get("kind"), "kind", "http", "port", "poc")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	engine := strings.TrimSpace(r.URL.Query().Get("engine"))
	purpose, err := libraryFilter(r.URL.Query().Get("purpose"), "purpose", "discovery", "verification", "check")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled, err := libraryFilter(r.URL.Query().Get("enabled"), "enabled", "true", "false")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	runtime, err := libraryFilter(r.URL.Query().Get("runtime"), "runtime", "available", "catalog_only")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	purposeClass, err := libraryFilter(r.URL.Query().Get("purpose_class"), "purpose_class", "fingerprint", "vulnerability", "mixed", "unknown", "invalid")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	severity, err := libraryFilter(r.URL.Query().Get("severity"), "severity", "info", "low", "medium", "high", "critical")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	compatible, err := libraryFilter(r.URL.Query().Get("compatible"), "compatible", "true", "false")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	excludeKind, err := libraryFilter(r.URL.Query().Get("exclude_kind"), "exclude_kind", "http", "port", "poc")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	executionProfile, err := libraryFilter(r.URL.Query().Get("execution_profile"), "execution_profile",
		rulelib.NucleiExecutionProfileHTTPBasic, rulelib.NucleiExecutionProfileTCPBasicV1,
		rulelib.NucleiExecutionProfileSSLBasicV1, rulelib.NucleiExecutionProfileDNSBasicV1,
		rulelib.NucleiExecutionProfileFingerprint)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	protocol, err := libraryFilter(r.URL.Query().Get("protocol"), "protocol", "http", "tcp", "network", "dns", "ssl")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if protocol == "network" {
		protocol = "tcp"
	}
	product := strings.TrimSpace(r.URL.Query().Get("product"))
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	const filtered = ` FROM rule_source_catalog WHERE source_id=$1 AND revision=$2 AND converter_version=$3
		AND ($4='' OR rule->>'kind'=$4) AND ($5='' OR rule->>'engine'=$5)
		AND ($6='' OR CASE WHEN rule->>'purpose' IN ('verification','check') THEN rule->>'purpose' ELSE 'discovery' END=$6)
		AND ($7='' OR rule->>'enabled'=$7) AND ($8='' OR rule::text ILIKE '%'||$8||'%')
		AND ($9='' OR CASE WHEN COALESCE(rule#>>'{nuclei,runtime_reason}','')='' THEN 'available' ELSE 'catalog_only' END=$9)
		AND ($10='' OR COALESCE(NULLIF(rule->>'policy_class',''),NULLIF(rule#>>'{nuclei,purpose_class}',''))=$10)
		AND ($11='' OR lower(COALESCE(rule->>'severity','info'))=$11)
		AND ($12='' OR ($12='true' AND COALESCE(rule#>>'{nuclei,compatible_profile}','') IN ('http-basic-v1','tcp-basic-v1','ssl-basic-v1','dns-basic-v1')) OR ($12='false' AND COALESCE(rule#>>'{nuclei,compatible_profile}','') NOT IN ('http-basic-v1','tcp-basic-v1','ssl-basic-v1','dns-basic-v1')))
		AND ($13='' OR rule->>'kind'<>$13)
		AND ($14='' OR COALESCE(rule->'applies_to','[]'::jsonb)::text ILIKE '%'||$14||'%' OR COALESCE(rule#>>'{nuclei,info,metadata,product}','') ILIKE '%'||$14||'%')
		AND ($15='' OR COALESCE(NULLIF(rule#>>'{nuclei,execution_profile}',''),NULLIF(rule#>>'{nuclei,compatible_profile}',''))=$15)
		AND ($16='' OR COALESCE(rule->'nuclei'->'protocols','[]'::jsonb) ? $16)`
	args := []any{sourceID, revision, converterVersion, kind, engine, purpose, enabled, query, runtime, purposeClass, severity, compatible, excludeKind, product, executionProfile, protocol}
	var total int64
	if err = s.db.QueryRow(r.Context(), `SELECT count(*)`+filtered, args...).Scan(&total); err != nil {
		writeError(w, http.StatusInternalServerError, "load rule source catalog failed")
		return
	}
	rows, err := s.db.Query(r.Context(), `SELECT rule,sanitized_fields`+filtered+` ORDER BY rule->>'kind',lower(rule->>'name'),id LIMIT $17 OFFSET $18`,
		append(args, limit, offset)...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load rule source catalog failed")
		return
	}
	defer rows.Close()
	promotedSHAs, promotedPaths := s.loadPromotedSourceMarkers(r.Context(), sourceID)
	items := make([]ruleSummary, 0, limit)
	for rows.Next() {
		var raw []byte
		var sanitizedFields []string
		var rule rulelib.Rule
		if err = rows.Scan(&raw, &sanitizedFields); err != nil || json.Unmarshal(raw, &rule) != nil {
			writeError(w, http.StatusInternalServerError, "load rule source catalog failed")
			return
		}
		item := summarizeRule(rule, sourceID)
		item.CatalogSanitizedFields = sanitizedFields
		if rule.Upstream != nil && (promotedSHAs[rule.Upstream.SHA256] || promotedPaths[rule.Upstream.Path]) {
			item.Promoted = true
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "load rule source catalog failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "revision": revision, "converter_version": converterVersion})
}

func (s *Server) loadPromotedSourceMarkers(ctx context.Context, sourceID string) (map[string]bool, map[string]bool) {
	shas := map[string]bool{}
	paths := map[string]bool{}
	rows, err := s.db.Query(ctx, `SELECT COALESCE(rule#>>'{upstream,sha256}',''),COALESCE(rule#>>'{nuclei,content_sha256}',''),COALESCE(rule#>>'{upstream,path}','')
		FROM rule_library WHERE deleted_at IS NULL AND (source_id=$1 OR rule#>>'{upstream,source_id}'=$1)`, sourceID)
	if err != nil {
		return shas, paths
	}
	defer rows.Close()
	for rows.Next() {
		var upSHA, contentSHA, upPath string
		if rows.Scan(&upSHA, &contentSHA, &upPath) == nil {
			if upSHA != "" {
				shas[upSHA] = true
			}
			if contentSHA != "" {
				shas[contentSHA] = true
			}
			if upPath != "" {
				paths[upPath] = true
			}
		}
	}
	return shas, paths
}

func (s *Server) getRuleSourceCatalogRule(w http.ResponseWriter, r *http.Request) {
	revision, converterVersion, err := s.sourceCatalogVersion(r.Context(), r.PathValue("id"), r.URL.Query().Get("revision"))
	if err != nil {
		writeError(w, http.StatusNotFound, "rule source revision not found")
		return
	}
	var raw []byte
	var sanitizedFields []string
	err = s.db.QueryRow(r.Context(), `SELECT rule,sanitized_fields FROM rule_source_catalog WHERE source_id=$1 AND revision=$2 AND converter_version=$3 AND id=$4`,
		r.PathValue("id"), revision, converterVersion, r.PathValue("ruleID")).Scan(&raw, &sanitizedFields)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "source catalog rule not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load source catalog rule failed")
		return
	}
	var rule rulelib.Rule
	if json.Unmarshal(raw, &rule) != nil {
		writeError(w, http.StatusInternalServerError, "decode source catalog rule failed")
		return
	}
	if rule.Engine == "nuclei" && rule.Nuclei != nil && rule.Upstream != nil {
		rev := rule.Upstream.Revision
		if rev == "" {
			rev = revision
		}
		var template []byte
		if err = s.db.QueryRow(r.Context(), `SELECT data FROM rule_source_files WHERE source_id=$1 AND revision=$2 AND path=$3`,
			rule.Upstream.SourceID, rev, rule.Upstream.Path).Scan(&template); err != nil {
			writeError(w, http.StatusInternalServerError, "load source catalog template failed")
			return
		}
		rule.Template = string(template)
		if rule.Kind == "poc" {
			if analysis, compatErr := rulelib.AnalyzeNucleiOriginal(template); compatErr == nil {
				rule.Nuclei.CompatibleProfile = analysis.Metadata.ExecutionProfile
				rule.Nuclei.CompatibilityReason = "compatible"
			} else {
				rule.Nuclei.CompatibleProfile = ""
				rule.Nuclei.CompatibilityReason = compatErr.Error()
			}
		}
	}
	summary := summarizeRule(rule, r.PathValue("id"))
	promotedSHAs, promotedPaths := s.loadPromotedSourceMarkers(r.Context(), r.PathValue("id"))
	if rule.Upstream != nil && (promotedSHAs[rule.Upstream.SHA256] || promotedPaths[rule.Upstream.Path]) {
		summary.Promoted = true
	}
	writeJSON(w, http.StatusOK, struct {
		rulelib.Rule
		CatalogSanitizedFields []string `json:"catalog_sanitized_fields,omitempty"`
		CVEs                   []string `json:"cves,omitempty"`
		CompatibleProfile      string   `json:"compatible_profile,omitempty"`
		HTTPBasicCompatible    bool     `json:"http_basic_compatible"`
		TCPBasicCompatible     bool     `json:"tcp_basic_compatible"`
		SSLBasicCompatible     bool     `json:"ssl_basic_compatible"`
		DNSBasicCompatible     bool     `json:"dns_basic_compatible"`
		Compatible             bool     `json:"compatible"`
		CompatibilityReason    string   `json:"compatibility_reason,omitempty"`
		Promoted               bool     `json:"promoted,omitempty"`
	}{
		Rule:                   rule,
		CatalogSanitizedFields: sanitizedFields,
		CVEs:                   summary.CVEs,
		CompatibleProfile:      summary.CompatibleProfile,
		HTTPBasicCompatible:    summary.HTTPBasicCompatible,
		TCPBasicCompatible:     summary.TCPBasicCompatible,
		SSLBasicCompatible:     summary.SSLBasicCompatible,
		DNSBasicCompatible:     summary.DNSBasicCompatible,
		Compatible:             summary.Compatible,
		CompatibilityReason:    summary.CompatibilityReason,
		Promoted:               summary.Promoted,
	})
}

type promoteItemError struct {
	RuleID string `json:"rule_id"`
	Error  string `json:"error"`
}

func (s *Server) promoteSourceCatalogRules(w http.ResponseWriter, r *http.Request) {
	sourceID := r.PathValue("id")
	var request struct {
		Revision       string   `json:"revision,omitempty"`
		SkipExisting   bool     `json:"skip_existing,omitempty"`
		UpdateExisting bool     `json:"update_existing,omitempty"`
		Enable         *bool    `json:"enable,omitempty"`
		Enabled        *bool    `json:"enabled,omitempty"`
		AppliesTo      []string `json:"applies_to,omitempty"`
		Items          []struct {
			RuleID    string   `json:"rule_id"`
			AppliesTo []string `json:"applies_to,omitempty"`
			Enable    *bool    `json:"enable,omitempty"`
			Enabled   *bool    `json:"enabled,omitempty"`
		} `json:"items"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(request.Items) == 0 || len(request.Items) > 100 {
		writeError(w, http.StatusBadRequest, "items must contain 1 to 100 catalog rules")
		return
	}
	seenIDs := make(map[string]bool, len(request.Items))
	for index := range request.Items {
		request.Items[index].RuleID = strings.TrimSpace(request.Items[index].RuleID)
		if request.Items[index].RuleID == "" {
			writeError(w, http.StatusBadRequest, "each item requires a non-empty rule_id")
			return
		}
		if seenIDs[request.Items[index].RuleID] {
			writeError(w, http.StatusBadRequest, "duplicate catalog rule_id "+request.Items[index].RuleID)
			return
		}
		seenIDs[request.Items[index].RuleID] = true
	}
	revision, converterVersion, err := s.sourceCatalogVersion(r.Context(), sourceID, request.Revision)
	if err != nil {
		writeError(w, http.StatusNotFound, "rule source revision not found")
		return
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())

	batchMode := len(request.Items) > 1
	defaultEnabled := false
	if request.Enable != nil {
		defaultEnabled = *request.Enable
	} else if request.Enabled != nil {
		defaultEnabled = *request.Enabled
	}
	sharedAppliesTo := cleanAppliesToList(request.AppliesTo)

	allSaved := make([]ruleSummary, 0, len(request.Items))
	promotedCount := 0
	updatedCount := 0
	skippedCount := 0
	itemErrors := make([]promoteItemError, 0)

	for _, item := range request.Items {
		itemEnabled := defaultEnabled
		if item.Enable != nil {
			itemEnabled = *item.Enable
		} else if item.Enabled != nil {
			itemEnabled = *item.Enabled
		}

		failItem := func(status int, msg string) bool {
			if !batchMode {
				writeError(w, status, msg)
				return true
			}
			itemErrors = append(itemErrors, promoteItemError{RuleID: item.RuleID, Error: msg})
			return false
		}

		var raw []byte
		err = tx.QueryRow(r.Context(), `SELECT rule FROM rule_source_catalog WHERE source_id=$1 AND revision=$2 AND converter_version=$3 AND id=$4`,
			sourceID, revision, converterVersion, item.RuleID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			if failItem(http.StatusNotFound, "source catalog rule not found: "+item.RuleID) {
				return
			}
			continue
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "load source catalog rule failed")
			return
		}
		var catalogRule rulelib.Rule
		if json.Unmarshal(raw, &catalogRule) != nil || catalogRule.Upstream == nil {
			if failItem(http.StatusInternalServerError, "decode source catalog rule failed") {
				return
			}
			continue
		}
		if catalogRule.Kind != "poc" || (catalogRule.Nuclei != nil && catalogRule.Nuclei.PurposeClass == pocpolicy.ClassFingerprint) {
			if failItem(http.StatusBadRequest, "fingerprint templates cannot be promoted as PoC rules: "+item.RuleID) {
				return
			}
			continue
		}
		rev := catalogRule.Upstream.Revision
		if rev == "" {
			rev = revision
		}
		var template []byte
		err = tx.QueryRow(r.Context(), `SELECT data FROM rule_source_files WHERE source_id=$1 AND revision=$2 AND path=$3`,
			catalogRule.Upstream.SourceID, rev, catalogRule.Upstream.Path).Scan(&template)
		if errors.Is(err, pgx.ErrNoRows) {
			if failItem(http.StatusNotFound, "source catalog template file not found: "+item.RuleID) {
				return
			}
			continue
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "load source catalog template failed")
			return
		}
		analysis, analyzeErr := rulelib.AnalyzeNucleiOriginal(template)
		if analyzeErr != nil {
			if failItem(http.StatusBadRequest, fmt.Sprintf("catalog rule %s is not http-basic-v1, tcp-basic-v1, ssl-basic-v1, or dns-basic-v1 compatible: %v", item.RuleID, analyzeErr)) {
				return
			}
			continue
		}
		products := cleanAppliesToList(item.AppliesTo)
		if len(products) == 0 {
			products = cleanAppliesToList(catalogRule.AppliesTo)
		}
		if len(products) == 0 {
			products = sharedAppliesTo
		}
		if len(products) == 0 {
			products = inferNucleiAppliesTo(analysis.Metadata.ExecutionProfile, analysis.Products, analysis.Tags, catalogRule.Upstream.Path)
		}
		rule, parseErr := rulelib.ParseNucleiOriginalWithProducts(string(template), products)
		if parseErr != nil {
			if failItem(http.StatusBadRequest, fmt.Sprintf("catalog rule %s cannot be promoted: %v", item.RuleID, parseErr)) {
				return
			}
			continue
		}
		rule.Enabled = itemEnabled
		rule.Source = catalogRule.Source
		rule.Upstream = &rulelib.Upstream{
			SourceID: catalogRule.Upstream.SourceID,
			Revision: rev,
			Path:     catalogRule.Upstream.Path,
			SHA256:   catalogRule.Upstream.SHA256,
		}
		assessment := pocpolicy.Annotate(&rule)
		if assessment.Blocked {
			if failItem(http.StatusBadRequest, fmt.Sprintf("catalog rule %s blocked by PoC policy: %s", item.RuleID, assessment.BlockReason)) {
				return
			}
			continue
		}
		if _, err = refreshRulePurpose(&rule); err != nil {
			if failItem(http.StatusBadRequest, fmt.Sprintf("catalog rule %s purpose refresh failed: %v", item.RuleID, err)) {
				return
			}
			continue
		}
		if err = rulelib.Validate(rule); err != nil {
			if failItem(http.StatusBadRequest, fmt.Sprintf("catalog rule %s invalid: %v", item.RuleID, err)) {
				return
			}
			continue
		}
		if err = validateRuleRuntimeState(rule); err != nil {
			if failItem(http.StatusBadRequest, err.Error()) {
				return
			}
			continue
		}
		var existingRevision int
		var deletedAt *string
		err = tx.QueryRow(r.Context(), `SELECT (rule->>'revision')::int, deleted_at::text FROM rule_library WHERE id=$1 FOR UPDATE`, rule.ID).Scan(&existingRevision, &deletedAt)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusInternalServerError, "check existing PoC rule failed")
			return
		}
		existingRow := err == nil
		updatingExisting := existingRow && deletedAt == nil
		if updatingExisting {
			if request.SkipExisting && !request.UpdateExisting {
				skippedCount++
				continue
			}
			if !request.UpdateExisting {
				if failItem(http.StatusConflict, "PoC rule already exists in library: "+rule.ID) {
					return
				}
				continue
			}
		}
		if existingRow {
			rule.Revision = existingRevision + 1
		}
		encoded, _ := json.Marshal(rule)
		hash := sourceRuleHash(rule)
		if existingRow {
			_, err = tx.Exec(r.Context(), `UPDATE rule_library SET rule=$2,deleted_at=NULL,seed_version=$3,source_id=$4,upstream_hash=$5,
				local_modified=false,enabled_override=CASE WHEN $6 THEN true ELSE NULL END,upstream_retired=false,updated_at=now() WHERE id=$1`,
				rule.ID, encoded, currentRuleSeedVersion, sourceID, hash, rule.Enabled)
		} else {
			_, err = tx.Exec(r.Context(), `INSERT INTO rule_library(id,rule,seed_version,source_id,upstream_hash,enabled_override) VALUES($1,$2,$3,$4,$5,$6)`,
				rule.ID, encoded, currentRuleSeedVersion, sourceID, hash, rule.Enabled)
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "save promoted PoC rule failed")
			return
		}
		summary := summarizeRule(rule, sourceID)
		summary.Promoted = true
		allSaved = append(allSaved, summary)
		if updatingExisting {
			updatedCount++
		} else {
			promotedCount++
		}
	}
	if batchMode && len(allSaved) == 0 && skippedCount == 0 && len(itemErrors) > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":         itemErrors[0].Error,
			"items":         allSaved,
			"count":         0,
			"promoted":      0,
			"updated":       0,
			"skipped":       0,
			"skipped_count": 0,
			"errors":        itemErrors,
		})
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"items":         allSaved,
		"count":         len(allSaved),
		"promoted":      promotedCount,
		"updated":       updatedCount,
		"skipped":       skippedCount,
		"skipped_count": skippedCount,
		"errors":        itemErrors,
	})
}
