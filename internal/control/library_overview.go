package control

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/rulesource"
	"scanplatform/internal/servicecatalog"
)

type libraryFunnelOverview struct {
	RawUpstreamRecords  int64   `json:"raw_upstream_records"`
	MergedHTTPCatalog   int64   `json:"merged_http_catalog"`
	UniqueHTTPCatalog   int64   `json:"unique_http_catalog"`
	ExactDuplicates     int64   `json:"exact_duplicates"`
	SimilarRecords      int64   `json:"similar_records"`
	DedupRatePct        float64 `json:"dedup_rate_pct"`
	ActiveHTTPEnabled   int64   `json:"active_http_enabled"`
	PassiveIREquivalent int64   `json:"passive_ir_equivalent"`
	PassiveRetained     int64   `json:"passive_retained"`
	ActiveHTTPCapable   int64   `json:"active_http_capable"`
	WappalyzerRules     int64   `json:"wappalyzer_rules"`
	WappalyzerJSDOM     int64   `json:"wappalyzer_js_dom"`
	CatalogOnlyHTTP     int64   `json:"catalog_only_http"`
	LocalModified       int64   `json:"local_modified"`
	LocalOverrides      int64   `json:"local_overrides"`
	LocalCustom         int64   `json:"local_custom"`
	ConflictsOrPending  int64   `json:"conflicts_or_pending"`
}

type portServiceOverview struct {
	Engine                string                     `json:"engine"`
	Fallback              string                     `json:"fallback"`
	ActiveProbesCount     int                        `json:"active_probes_count"`
	PassiveTLSParsers     int                        `json:"passive_tls_parsers_count"`
	TotalNativeProbes     int                        `json:"total_native_capabilities"`
	DistinctServicesCount int                        `json:"distinct_services_count"`
	MatcherRulesCount     int64                      `json:"matcher_rules_count"`
	Probes                []servicecatalog.ProbeSpec `json:"probes"`
}

type pocTemplatesOverview struct {
	LibraryTotal               int64 `json:"library_total"`
	LibraryEnabled             int64 `json:"library_enabled"`
	LibraryDisabled            int64 `json:"library_disabled"`
	HTTPBasicTotal             int64 `json:"http_basic_total"`
	HTTPBasicEnabled           int64 `json:"http_basic_enabled"`
	TCPBasicTotal              int64 `json:"tcp_basic_total"`
	TCPBasicEnabled            int64 `json:"tcp_basic_enabled"`
	SSLBasicTotal              int64 `json:"ssl_basic_total"`
	SSLBasicEnabled            int64 `json:"ssl_basic_enabled"`
	DNSBasicTotal              int64 `json:"dns_basic_total"`
	DNSBasicEnabled            int64 `json:"dns_basic_enabled"`
	VerificationCount          int64 `json:"verification_count"`
	UpstreamCatalogTotal       int64 `json:"upstream_catalog_total"`
	UpstreamVulnerabilityCount int64 `json:"upstream_vulnerability_count"`
	UpstreamCompatibleCount    int64 `json:"upstream_compatible_count"`
}

type sourceSubEngineSummary struct {
	Key             string `json:"key"`
	Label           string `json:"label"`
	Total           int    `json:"total"`
	Loaded          int    `json:"loaded"`
	ExactDuplicates int    `json:"exact_duplicates"`
	SimilarRecords  int    `json:"similar_records"`
	IREquivalent    int    `json:"ir_equivalent"`
	IRRetained      int    `json:"ir_retained"`
	IRCatalogOnly   int    `json:"ir_catalog_only"`
	IRRejected      int    `json:"ir_rejected"`
}

type sourceIRBreakdown struct {
	Equivalent  int `json:"equivalent"`
	Retained    int `json:"retained"`
	CatalogOnly int `json:"catalog_only"`
	Rejected    int `json:"rejected"`
}

type sourceOverviewCard struct {
	ruleSourceStatus
	Kind               string                   `json:"kind"` // http_bundle | http_rules | nuclei_catalog
	MergedContribution int64                    `json:"merged_contribution"`
	DedupShared        int                      `json:"dedup_shared"`
	EnabledCount       int64                    `json:"enabled_count"`
	LocalOverrides     int64                    `json:"local_overrides"`
	ConflictsCount     int                      `json:"conflicts_count"`
	IRBreakdown        sourceIRBreakdown        `json:"ir_breakdown"`
	DiffSummary        *syncSourceDiff          `json:"diff_summary,omitempty"`
	SubSources         []sourceSubEngineSummary `json:"sub_sources,omitempty"`
}

var fingersSubEngineLabels = map[string]string{
	"fingers":        "Fingers",
	"fingerprinthub": "FingerprintHub",
	"ehole":          "EHole",
	"goby":           "Goby",
	"aliases":        "产品别名",
}

func (s *Server) getLibraryOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sources, err := s.loadAllRuleSources(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load rule sources failed")
		return
	}

	var funnel libraryFunnelOverview
	var portMatchersCount int64
	var pocStats pocTemplatesOverview

	// Query rule_library metrics cleanly in one pass.
	var httpLibTotal, httpLibEnabled, httpLibActiveCapable, httpWappTotal, httpWappEnabled, httpNucleiTotal, httpNucleiEnabled, httpCatalogOnly, httpLocalMod, httpLocalOverride, httpLocalCustom int64
	err = s.db.QueryRow(ctx, `SELECT
		COUNT(*) FILTER (WHERE rule->>'kind'='http'),
		COUNT(*) FILTER (WHERE rule->>'kind'='http' AND (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE rule->>'kind'='http' AND (rule->'collection' IS NOT NULL OR rule->>'engine'='nuclei')),
		COUNT(*) FILTER (WHERE rule->>'kind'='http' AND source_id='wappalyzer'),
		COUNT(*) FILTER (WHERE rule->>'kind'='http' AND source_id='wappalyzer' AND (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE rule->>'kind'='http' AND source_id='nuclei-templates'),
		COUNT(*) FILTER (WHERE rule->>'kind'='http' AND source_id='nuclei-templates' AND (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE rule->>'kind'='http' AND COALESCE((rule#>>'{nuclei,catalog_only}')::boolean,false)),
		COUNT(*) FILTER (WHERE rule->>'kind'='http' AND local_modified),
		COUNT(*) FILTER (WHERE rule->>'kind'='http' AND (local_modified OR enabled_override IS NOT NULL)),
		COUNT(*) FILTER (WHERE rule->>'kind'='http' AND source_id='' AND NOT COALESCE((rule->>'builtin')::boolean,false)),
		COUNT(*) FILTER (WHERE rule->>'kind'='port'),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc'),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc' AND (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc' AND NOT (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc' AND rule#>>'{nuclei,execution_profile}'='http-basic-v1'),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc' AND rule#>>'{nuclei,execution_profile}'='http-basic-v1' AND (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc' AND rule#>>'{nuclei,execution_profile}'='tcp-basic-v1'),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc' AND rule#>>'{nuclei,execution_profile}'='tcp-basic-v1' AND (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc' AND rule#>>'{nuclei,execution_profile}'='ssl-basic-v1'),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc' AND rule#>>'{nuclei,execution_profile}'='ssl-basic-v1' AND (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc' AND rule#>>'{nuclei,execution_profile}'='dns-basic-v1'),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc' AND rule#>>'{nuclei,execution_profile}'='dns-basic-v1' AND (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc' AND rule->>'purpose'='verification')
		FROM rule_library WHERE deleted_at IS NULL`).Scan(
		&httpLibTotal, &httpLibEnabled, &httpLibActiveCapable, &httpWappTotal, &httpWappEnabled,
		&httpNucleiTotal, &httpNucleiEnabled,
		&httpCatalogOnly, &httpLocalMod, &httpLocalOverride, &httpLocalCustom,
		&portMatchersCount,
		&pocStats.LibraryTotal, &pocStats.LibraryEnabled, &pocStats.LibraryDisabled,
		&pocStats.HTTPBasicTotal, &pocStats.HTTPBasicEnabled,
		&pocStats.TCPBasicTotal, &pocStats.TCPBasicEnabled,
		&pocStats.SSLBasicTotal, &pocStats.SSLBasicEnabled,
		&pocStats.DNSBasicTotal, &pocStats.DNSBasicEnabled,
		&pocStats.VerificationCount,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load library overview failed")
		return
	}

	var nucleiCatalogHTTPTotal, nucleiCatalogHTTPCatalogOnly int64
	err = s.db.QueryRow(ctx, `SELECT
		COUNT(*),
		COUNT(*) FILTER (WHERE COALESCE((c.rule#>>'{nuclei,catalog_only}')::boolean,false))
		FROM rule_source_catalog c
		JOIN rule_sources s ON s.id=c.source_id AND s.revision=c.revision AND s.converter_version=c.converter_version
		WHERE c.source_id='nuclei-templates' AND c.rule->>'kind'='http'`).Scan(
		&nucleiCatalogHTTPTotal, &nucleiCatalogHTTPCatalogOnly,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load nuclei catalog counts failed")
		return
	}

	// Count current fingers catalog entries (indexed in rule_source_catalog for active revision).
	var fingersCatalogTotal, fingersCatalogEnabled, fingersActiveCapable int64
	err = s.db.QueryRow(ctx, `SELECT
		COUNT(*),
		COUNT(*) FILTER (WHERE (c.rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE c.rule->'capabilities' ? 'http_active')
		FROM rule_source_catalog c
		JOIN rule_sources s ON s.id=c.source_id AND s.revision=c.revision AND s.converter_version=c.converter_version
		WHERE c.source_id='fingers' AND c.rule->>'kind'='http'`).Scan(
		&fingersCatalogTotal, &fingersCatalogEnabled, &fingersActiveCapable,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load fingers catalog counts failed")
		return
	}

	// Per-source HTTP local override counts for rule_library-backed sources.
	localOverridesBySource := map[string]int64{}
	rows, err := s.db.Query(ctx, `SELECT source_id,
		COUNT(*) FILTER (WHERE local_modified OR enabled_override IS NOT NULL)
		FROM rule_library WHERE deleted_at IS NULL AND source_id<>'' AND rule->>'kind'='http' GROUP BY source_id`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load source overrides failed")
		return
	}
	for rows.Next() {
		var sid string
		var ov int64
		if err = rows.Scan(&sid, &ov); err != nil {
			rows.Close()
			writeError(w, http.StatusInternalServerError, "load source overrides failed")
			return
		}
		localOverridesBySource[sid] = ov
	}
	rows.Close()

	// Also count tombstoned HTTP source rules so preserved local deletes are reflected.
	tombstoneRows, err := s.db.Query(ctx, `SELECT source_id, COUNT(*) FROM rule_library WHERE deleted_at IS NOT NULL AND source_id<>'' AND rule->>'kind'='http' GROUP BY source_id`)
	if err == nil {
		for tombstoneRows.Next() {
			var sid string
			var cnt int64
			if tombstoneRows.Scan(&sid, &cnt) == nil {
				localOverridesBySource[sid] += cnt
			}
		}
		tombstoneRows.Close()
	}

	cards := make([]sourceOverviewCard, 0, len(sources))
	for _, src := range sources {
		card := sourceOverviewCard{ruleSourceStatus: src}
		switch src.ID {
		case rulesource.FingersID:
			card.Kind = "http_bundle"
			card.MergedContribution = fingersCatalogTotal
			card.EnabledCount = fingersCatalogEnabled
			for _, key := range []string{"fingers", "fingerprinthub", "ehole", "goby", "aliases"} {
				st, hasVal := src.Stats.Validation[key]
				var irCounts map[string]int
				if src.Incremental != nil && src.Incremental.Result.Sources != nil {
					irCounts = src.Incremental.Result.Sources[key]
				}
				if !hasVal && len(irCounts) == 0 {
					continue
				}
				sub := sourceSubEngineSummary{
					Key:             key,
					Label:           fingersSubEngineLabels[key],
					Total:           st.Total,
					Loaded:          st.Loaded,
					ExactDuplicates: st.ExactDuplicates,
					SimilarRecords:  st.SimilarRecords,
					IREquivalent:    irCounts["equivalent"],
					IRRetained:      irCounts["retained"],
					IRCatalogOnly:   irCounts["catalog_only"],
					IRRejected:      irCounts["rejected"],
				}
				card.SubSources = append(card.SubSources, sub)
				if key != "aliases" {
					funnel.RawUpstreamRecords += int64(st.Total)
					funnel.ExactDuplicates += int64(st.ExactDuplicates)
					funnel.SimilarRecords += int64(st.SimilarRecords)
					card.DedupShared += st.ExactDuplicates + st.SimilarRecords
				}
			}
		case rulesource.WappalyzerID:
			card.Kind = "http_rules"
			card.MergedContribution = httpWappTotal
			card.EnabledCount = httpWappEnabled
			card.LocalOverrides = localOverridesBySource[src.ID]
			funnel.RawUpstreamRecords += int64(src.Stats.Total)
			if src.Incremental != nil && src.Incremental.Result.Stats != nil {
				funnel.ExactDuplicates += int64(src.Incremental.Result.Stats.DuplicateOccurrences)
				card.DedupShared = src.Incremental.Result.Stats.DuplicateOccurrences
			}
		case rulesource.NucleiID:
			var compatCount int64
			if src.Revision != "" {
				_ = s.db.QueryRow(ctx, `SELECT COUNT(*) FROM rule_source_catalog c
					JOIN rule_sources s ON s.id=c.source_id AND s.revision=c.revision AND s.converter_version=c.converter_version
					WHERE c.source_id=$1 AND c.rule->>'kind'='poc' AND c.rule#>>'{nuclei,compatible_profile}' IN ('http-basic-v1','tcp-basic-v1','ssl-basic-v1','dns-basic-v1')`, src.ID).Scan(&compatCount)
			}
			applyNucleiSourceOverview(&card, &funnel, &pocStats, src, httpNucleiTotal, httpNucleiEnabled,
				httpCatalogOnly, nucleiCatalogHTTPTotal, nucleiCatalogHTTPCatalogOnly, compatCount, localOverridesBySource[src.ID])
		}
		if src.Incremental != nil {
			for subID, counts := range src.Incremental.Result.Sources {
				card.IRBreakdown.Equivalent += counts["equivalent"]
				card.IRBreakdown.Retained += counts["retained"]
				card.IRBreakdown.CatalogOnly += counts["catalog_only"]
				card.IRBreakdown.Rejected += counts["rejected"]
				if src.ID != rulesource.NucleiID {
					_ = subID
					funnel.PassiveIREquivalent += int64(counts["equivalent"])
					funnel.PassiveRetained += int64(counts["retained"])
					funnel.CatalogOnlyHTTP += int64(counts["catalog_only"])
				}
			}
			if src.Incremental.Result.Stats != nil {
				card.ConflictsCount = src.Incremental.Result.Stats.Rejected
			}
			if src.Incremental.Outcome == "conflict" || src.Incremental.Outcome == "rejected" {
				if card.ConflictsCount == 0 {
					card.ConflictsCount = 1
				}
			}
			if src.ID == rulesource.WappalyzerID && src.Incremental.Result.Sources != nil {
				w := src.Incremental.Result.Sources[rulesource.WappalyzerID]
				funnel.WappalyzerJSDOM = int64(w["retained"])
			}
		}
		card.DiffSummary = buildSyncSourceDiff(src)
		funnel.ConflictsOrPending += int64(card.ConflictsCount)
		cards = append(cards, card)
	}

	// Add non-source HTTP rules (built-in/custom) into raw baseline so funnel >= merged.
	funnel.MergedHTTPCatalog = httpLibTotal + fingersCatalogTotal
	funnel.UniqueHTTPCatalog = funnel.MergedHTTPCatalog - funnel.ExactDuplicates
	if funnel.UniqueHTTPCatalog < 0 {
		funnel.UniqueHTTPCatalog = funnel.MergedHTTPCatalog
	}
	if funnel.RawUpstreamRecords < funnel.MergedHTTPCatalog {
		funnel.RawUpstreamRecords = funnel.MergedHTTPCatalog
	}
	if funnel.RawUpstreamRecords > 0 && funnel.ExactDuplicates > 0 {
		funnel.DedupRatePct = float64(int((float64(funnel.ExactDuplicates)/float64(funnel.RawUpstreamRecords))*1000+0.5)) / 10
	}
	funnel.ActiveHTTPEnabled = httpLibEnabled + fingersCatalogEnabled
	funnel.ActiveHTTPCapable = httpLibActiveCapable + fingersActiveCapable
	funnel.WappalyzerRules = httpWappTotal
	if funnel.WappalyzerJSDOM == 0 {
		funnel.WappalyzerJSDOM = httpWappEnabled
	}
	funnel.LocalModified = httpLocalMod
	funnel.LocalOverrides = httpLocalOverride
	funnel.LocalCustom = httpLocalCustom

	allProbes := servicecatalog.AllProbes()
	activeProbes := servicecatalog.ActiveProbes()
	passiveProbes := servicecatalog.PassiveAndTLSProbes()
	distinctServices := make(map[string]bool, len(allProbes))
	for _, p := range allProbes {
		distinctServices[p.Service] = true
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"funnel": funnel,
		"port_service": portServiceOverview{
			Engine:                "go-fastpath-v1",
			Fallback:              "nmap-service-v1",
			ActiveProbesCount:     len(activeProbes),
			PassiveTLSParsers:     len(passiveProbes),
			TotalNativeProbes:     len(allProbes),
			DistinctServicesCount: len(distinctServices),
			MatcherRulesCount:     portMatchersCount,
			Probes:                allProbes,
		},
		"poc_templates":   pocStats,
		"sources":         cards,
		"active_sync_job": s.activeSyncJob(),
		"active_jobs":     s.activeSyncJobs(),
		"latest_sync_job": s.latestSyncJob(),
	})
}

func applyNucleiSourceOverview(
	card *sourceOverviewCard,
	funnel *libraryFunnelOverview,
	pocStats *pocTemplatesOverview,
	src ruleSourceStatus,
	httpNucleiTotal, httpNucleiEnabled, httpCatalogOnly, nucleiCatalogHTTPTotal, nucleiCatalogHTTPCatalogOnly, compatCount, httpLocalOverrides int64,
) {
	card.Kind = "nuclei_catalog"
	if src.Stats.Catalog != nil {
		pocStats.UpstreamCatalogTotal = int64(src.Stats.Catalog.Total)
		pocStats.UpstreamVulnerabilityCount = int64(src.Stats.Catalog.Purpose["vulnerability"])
		card.DedupShared = src.Stats.Catalog.Duplicates.ExactRedundant + src.Stats.Catalog.Duplicates.NearEntries
	}
	switch {
	case httpNucleiTotal > 0:
		card.MergedContribution = httpNucleiTotal
	case src.Stats.Catalog != nil:
		card.MergedContribution = int64(src.Stats.Catalog.Purpose["fingerprint"])
	}
	if nucleiCatalogHTTPTotal > 0 {
		funnel.RawUpstreamRecords += nucleiCatalogHTTPTotal
	} else if httpNucleiTotal > 0 {
		funnel.RawUpstreamRecords += httpNucleiTotal
	}
	funnel.CatalogOnlyHTTP += httpCatalogOnly + nucleiCatalogHTTPCatalogOnly
	// Keep Nuclei HTTP enabled count strictly scoped to kind='http' rules;
	// never fall back to enabledBySource which could include promoted PoCs.
	card.EnabledCount = httpNucleiEnabled
	card.LocalOverrides = httpLocalOverrides
	if src.Revision != "" {
		pocStats.UpstreamCompatibleCount = compatCount
	}
}

func (s *Server) loadAllRuleSources(ctx context.Context) ([]ruleSourceStatus, error) {
	rows, err := s.db.Query(ctx, `SELECT id,name,repository,license,status,revision,updated_at,error,stats,samples,generation,ir_snapshot_id,ir_candidate_id,ir_snapshot_id<>'' AND ir_generation=generation
		FROM rule_sources ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ruleSourceStatus, 0, 3)
	for rows.Next() {
		var item ruleSourceStatus
		var statsRaw, samplesRaw []byte
		if err = rows.Scan(&item.ID, &item.Name, &item.Repository, &item.License, &item.Status, &item.Revision,
			&item.UpdatedAt, &item.Error, &statsRaw, &samplesRaw, &item.Generation, &item.IRSnapshot, &item.IRCandidate, &item.IRCurrent); err != nil ||
			json.Unmarshal(statsRaw, &item.Stats) != nil || json.Unmarshal(samplesRaw, &item.Samples) != nil {
			return nil, errors.New("decode rule source failed")
		}
		if item.Stats.Reasons == nil {
			item.Stats.Reasons = map[string]int{}
		}
		if item.Samples == nil {
			item.Samples = []rulesource.Rejection{}
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range items {
		if err = s.loadLatestSourceIR(ctx, &items[i]); err != nil {
			return nil, err
		}
	}
	return items, nil
}

type incrementalDiffItem struct {
	LineageID     string `json:"lineage_id"`
	Name          string `json:"name"`
	Source        string `json:"source"`
	Path          string `json:"path"`
	Change        string `json:"change"`
	Disposition   string `json:"disposition"`
	IRStatus      string `json:"ir_status"`
	IRReason      string `json:"ir_reason,omitempty"`
	DuplicateOf   string `json:"duplicate_of,omitempty"`
	LocalModified bool   `json:"local_modified,omitempty"`
	LocalDeleted  bool   `json:"local_deleted,omitempty"`
	Conflict      string `json:"conflict,omitempty"`
}

func (s *Server) getSourceIRSnapshotDetail(w http.ResponseWriter, r *http.Request) {
	sourceID := r.PathValue("id")
	snapshotID := r.PathValue("snapshot")
	var compressed []byte
	var sha, revision string
	var resultRaw []byte
	err := s.db.QueryRow(r.Context(), `SELECT ledger,sha256,revision,result FROM rule_source_ir_snapshots WHERE source_id=$1 AND id=$2`, sourceID, snapshotID).
		Scan(&compressed, &sha, &revision, &resultRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "source IR snapshot not found")
		return
	}
	if err != nil || fb.Digest(compressed) != sha {
		writeError(w, http.StatusInternalServerError, "source IR snapshot integrity failure")
		return
	}
	var result rulesource.IRSourceResult
	_ = json.Unmarshal(resultRaw, &result)

	var updateOutcome, updateError string
	_ = s.db.QueryRow(r.Context(), `SELECT outcome,error FROM rule_source_ir_updates WHERE source_id=$1 AND snapshot_id=$2 ORDER BY created_at DESC,id DESC LIMIT 1`, sourceID, snapshotID).
		Scan(&updateOutcome, &updateError)

	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "open source IR snapshot failed")
		return
	}
	defer gz.Close()
	ledger, err := io.ReadAll(io.LimitReader(gz, ir.MaxBytes+1))
	if err != nil || len(ledger) > ir.MaxBytes {
		writeError(w, http.StatusInternalServerError, "decode source IR snapshot failed")
		return
	}

	changeFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("change")))
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	limit := 100
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if n, convErr := strconv.Atoi(rawLimit); convErr == nil && n > 0 && n <= 200 {
			limit = n
		}
	}

	items := make([]incrementalDiffItem, 0)
	totalMatching := 0
	conflictsCount := 0
	preservedCount := 0
	irBreakdown := map[string]int{}

	if result.Schema == ir.FileInventorySchema {
		inv, decErr := ir.DecodeFileInventory(ledger)
		if decErr != nil {
			writeError(w, http.StatusInternalServerError, "decode file inventory snapshot failed")
			return
		}
		changeByPath := make(map[string]ir.FileInventoryChange, len(inv.Changes))
		for _, ch := range inv.Changes {
			changeByPath[ch.Path] = ch
		}
		paths := make([]string, 0, len(inv.Records)+len(inv.Changes))
		seenPath := make(map[string]bool, len(inv.Records)+len(inv.Changes))
		for p := range inv.Records {
			paths = append(paths, p)
			seenPath[p] = true
		}
		for _, ch := range inv.Changes {
			if !seenPath[ch.Path] {
				paths = append(paths, ch.Path)
				seenPath[ch.Path] = true
			}
		}
		sort.Strings(paths)
		irBreakdown["catalog_only"] = len(inv.Records)
		for _, p := range paths {
			rec, ok := inv.Records[p]
			ch := changeByPath[p]
			change := ch.Change
			if change == "" {
				change = "unchanged"
			}
			id := rec.ID
			if !ok {
				id = ch.LineageID
			}
			sourceName := rec.Container.Source
			if sourceName == "" {
				sourceName = inv.Source.Source
			}
			disposition := rec.ReviewStatus
			if disposition == "" {
				disposition = ch.ReviewStatus
			}
			irStatus := rec.Status
			if irStatus == "" {
				irStatus = ir.CatalogOnly
			}
			if !matchesDiffFilter(changeFilter, query, id, p, p, change, "", false, false) {
				continue
			}
			totalMatching++
			if len(items) < limit {
				items = append(items, incrementalDiffItem{
					LineageID:   id,
					Name:        p,
					Source:      sourceName,
					Path:        p,
					Change:      change,
					Disposition: disposition,
					IRStatus:    irStatus,
				})
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"source_id":      sourceID,
			"snapshot_id":    snapshotID,
			"revision":       revision,
			"schema":         result.Schema,
			"outcome":        updateOutcome,
			"error":          updateError,
			"files":          inv.Stats,
			"ir_breakdown":   irBreakdown,
			"total_matching": totalMatching,
			"items":          items,
		})
		return
	}

	snap, decErr := ir.DecodeIncremental(ledger)
	if decErr != nil {
		writeError(w, http.StatusInternalServerError, "decode incremental snapshot failed")
		return
	}
	for _, row := range snap.Records {
		a := snap.Artifacts[row.Candidate]
		if row.UpstreamPresent && a.Status != "" {
			irBreakdown[a.Status]++
		}
		if row.Conflict != "" || a.Status == ir.Rejected {
			conflictsCount++
		}
		if row.Overlay.Content != nil || row.Overlay.Enabled != nil || row.Overlay.Deleted {
			preservedCount++
		}
		change := row.Change
		if !row.UpstreamPresent {
			change = "removed"
		}
		localMod := row.Overlay.Content != nil || row.Overlay.Enabled != nil
		hasConflict := row.Conflict != "" || a.Status == ir.Rejected
		if !matchesDiffFilter(changeFilter, query, row.LineageID, row.Input.Name, row.Input.Item.Container.Path, change, row.Conflict, localMod || row.Overlay.Deleted, hasConflict) {
			continue
		}
		totalMatching++
		if len(items) < limit {
			items = append(items, incrementalDiffItem{
				LineageID:     row.LineageID,
				Name:          row.Input.Name,
				Source:        row.Input.Item.Container.Source,
				Path:          row.Input.Item.Container.Path,
				Change:        change,
				Disposition:   row.Disposition,
				IRStatus:      a.Status,
				IRReason:      a.Reason,
				DuplicateOf:   row.DuplicateOf,
				LocalModified: localMod,
				LocalDeleted:  row.Overlay.Deleted,
				Conflict:      row.Conflict,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"source_id":            sourceID,
		"snapshot_id":          snapshotID,
		"previous_snapshot_id": snap.Previous,
		"revision":             revision,
		"schema":               result.Schema,
		"outcome":              updateOutcome,
		"error":                updateError,
		"stats":                snap.Stats,
		"sources":              result.Sources,
		"ir_breakdown":         irBreakdown,
		"conflicts_count":      conflictsCount,
		"preserved_count":      preservedCount,
		"total_matching":       totalMatching,
		"items":                items,
	})
}

func matchesDiffFilter(changeFilter, query, id, name, path, change, conflict string, localPreserved, hasConflict bool) bool {
	switch changeFilter {
	case "":
		// By default show non-unchanged or conflicted/local-preserved items if no explicit "all" is requested?
		// Keep "" matching all so callers can query ?change=added|modified|removed|conflict|preserved|changed.
	case "all":
	case "changed":
		if change == "unchanged" && !hasConflict && !localPreserved {
			return false
		}
	case "conflict":
		if !hasConflict {
			return false
		}
	case "preserved":
		if !localPreserved {
			return false
		}
	default:
		if change != changeFilter {
			return false
		}
	}
	if query != "" {
		return strings.Contains(strings.ToLower(name), query) ||
			strings.Contains(strings.ToLower(path), query) ||
			strings.Contains(strings.ToLower(id), query) ||
			strings.Contains(strings.ToLower(conflict), query)
	}
	return true
}

func (s *Server) resetLibraryRuleToUpstream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())

	var sourceID string
	var currentRaw []byte
	err = tx.QueryRow(r.Context(), `SELECT source_id,rule FROM rule_library WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, id).Scan(&sourceID, &currentRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load rule failed")
		return
	}
	if sourceID == "" {
		writeError(w, http.StatusBadRequest, "only source-synced rules can be reset to upstream")
		return
	}
	var current rulelib.Rule
	if json.Unmarshal(currentRaw, &current) != nil {
		writeError(w, http.StatusInternalServerError, "decode stored rule failed")
		return
	}
	var upstreamRaw []byte
	var upstreamRevision string
	err = tx.QueryRow(r.Context(), `SELECT c.rule,s.revision FROM rule_source_catalog c
		JOIN rule_sources s ON s.id=c.source_id AND s.revision=c.revision AND s.converter_version=c.converter_version
		WHERE c.source_id=$1 AND c.id=$2`, sourceID, id).Scan(&upstreamRaw, &upstreamRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "upstream rule not found in current source revision")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load upstream rule failed")
		return
	}
	var upstream rulelib.Rule
	if json.Unmarshal(upstreamRaw, &upstream) != nil {
		writeError(w, http.StatusInternalServerError, "decode upstream rule failed")
		return
	}
	if upstream.Engine == "nuclei" && upstream.Upstream != nil && upstream.Upstream.Path != "" {
		rev := upstream.Upstream.Revision
		if rev == "" {
			rev = upstreamRevision
		}
		var template []byte
		if err = tx.QueryRow(r.Context(), `SELECT data FROM rule_source_files WHERE source_id=$1 AND revision=$2 AND path=$3`,
			upstream.Upstream.SourceID, rev, upstream.Upstream.Path).Scan(&template); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeError(w, http.StatusNotFound, "upstream rule template file not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "load upstream rule template failed")
			return
		}
		upstream.Template = string(template)
	}
	upstream.Builtin = false
	upstream.Revision = current.Revision + 1
	raw, _ := json.Marshal(upstream)
	hash := sourceRuleHash(upstream)
	if _, err = tx.Exec(r.Context(), `UPDATE rule_library SET rule=$2,upstream_hash=$3,local_modified=false,enabled_override=NULL,upstream_retired=false,updated_at=now() WHERE id=$1`,
		id, raw, hash); err != nil {
		writeError(w, http.StatusInternalServerError, "reset rule failed")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, upstream)
}
