package pocpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"scanplatform/internal/rulelib"
)

const maxCatalogSamples = 20

var cveIDPattern = regexp.MustCompile(`(?i)CVE-[0-9]{4}-[0-9]{4,}`)

// CatalogAudit is a deterministic, bounded summary of the upstream Nuclei
// catalog. It never changes execution support; it exposes intent, risk,
// duplicate and conflict evidence next to the original source revision/path.
type CatalogAudit struct {
	Total      int            `json:"total"`
	Purpose    map[string]int `json:"purpose"`
	Protocols  map[string]int `json:"protocols"`
	Risks      map[string]int `json:"risks"`
	Severities map[string]int `json:"severities"`
	Duplicates DuplicateStats `json:"duplicates"`
	Conflicts  ConflictStats  `json:"conflicts"`
}

type DuplicateStats struct {
	ExactGroups    int              `json:"exact_groups"`
	ExactEntries   int              `json:"exact_entries"`
	ExactRedundant int              `json:"exact_redundant"`
	NearGroups     int              `json:"near_groups"`
	NearEntries    int              `json:"near_entries"`
	Samples        []DuplicateEntry `json:"samples,omitempty"`
}

type DuplicateEntry struct {
	Kind          string   `json:"kind"`
	TemplateIDs   []string `json:"template_ids"`
	Paths         []string `json:"paths"`
	ContentSHA256 []string `json:"content_sha256,omitempty"`
	Kept          string   `json:"kept,omitempty"`
	Reason        string   `json:"reason"`
}

type ConflictStats struct {
	SameTemplateID int                `json:"same_template_id"`
	SharedCVE      int                `json:"shared_cve"`
	Samples        []ConflictEvidence `json:"samples,omitempty"`
}

type ConflictEvidence struct {
	Kind        string   `json:"kind"`
	TemplateID  string   `json:"template_id,omitempty"`
	CVE         string   `json:"cve,omitempty"`
	TemplateIDs []string `json:"template_ids,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	Reason      string   `json:"reason"`
}

type catalogEntry struct {
	rule       rulelib.Rule
	path       string
	templateID string
	contentSHA string
	normalized string
	identity   string
	purpose    string
}

// AuditCatalog annotates each catalog rule with the shared purpose evidence
// and returns source-level statistics. The slice is updated in place because
// the caller persists the same rules immediately afterwards.
func AuditCatalog(rules []rulelib.Rule) CatalogAudit {
	audit := CatalogAudit{
		Purpose: map[string]int{}, Protocols: map[string]int{}, Risks: map[string]int{}, Severities: map[string]int{},
	}
	entries := make([]catalogEntry, 0, len(rules))
	for index := range rules {
		rule := &rules[index]
		if rule.Engine != "nuclei" || rule.Nuclei == nil {
			continue
		}
		assessment := AnnotateCatalog(rule)
		audit.Total++
		audit.Purpose[assessment.Class]++
		severity := rule.Severity
		if severity == "" {
			severity = "unknown"
		}
		audit.Severities[severity]++
		protocols := rule.Nuclei.Protocols
		if len(protocols) == 0 {
			audit.Protocols["unknown"]++
		} else {
			for _, protocol := range protocols {
				audit.Protocols[protocol]++
			}
		}
		for _, risk := range assessment.ExecutionRiskFlags {
			audit.Risks[risk]++
		}
		path := ""
		if rule.Upstream != nil {
			path = rule.Upstream.Path
		}
		entries = append(entries, catalogEntry{
			rule: *rule, path: path, templateID: rule.Nuclei.TemplateID,
			contentSHA: contentKey(*rule), normalized: normalizedContentSHA(rule.Template), identity: infoIdentity(*rule),
			purpose: assessment.Class,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].path == entries[j].path {
			return entries[i].rule.ID < entries[j].rule.ID
		}
		return entries[i].path < entries[j].path
	})
	audit.Duplicates, audit.Conflicts = duplicateAndConflictStats(entries)
	return audit
}

func duplicateAndConflictStats(entries []catalogEntry) (DuplicateStats, ConflictStats) {
	var duplicates DuplicateStats
	var conflicts ConflictStats
	// Exactly identical bytes are the only automatic duplicate class.
	byContent := map[string][]catalogEntry{}
	for _, entry := range entries {
		if entry.contentSHA != "" {
			byContent[entry.contentSHA] = append(byContent[entry.contentSHA], entry)
		}
	}
	contentKeys := sortedKeys(byContent)
	for _, key := range contentKeys {
		group := byContent[key]
		if len(group) < 2 {
			continue
		}
		duplicates.ExactGroups++
		duplicates.ExactEntries += len(group)
		duplicates.ExactRedundant += len(group) - 1
		if len(duplicates.Samples) < maxCatalogSamples {
			duplicates.Samples = append(duplicates.Samples, duplicateEntry("exact_content", group, group[0].path,
				"identical template bytes (source paths kept for provenance)"))
		}
	}
	// Near duplicates are reported, never merged: formatting/comment-only
	// copies and the same upstream template ID with different content.
	nearGroups := map[string][]catalogEntry{}
	for _, entry := range entries {
		if entry.normalized != "" {
			nearGroups["content\x00"+entry.normalized] = append(nearGroups["content\x00"+entry.normalized], entry)
		}
	}
	byTemplate := map[string][]catalogEntry{}
	for _, entry := range entries {
		key := strings.ToLower(entry.templateID)
		if key != "" {
			byTemplate[key] = append(byTemplate[key], entry)
		}
	}
	// Same display name, product and protocol set with distinct template IDs is
	// a near-identity signal only. It is common for CVE families and is never
	// merged automatically.
	byIdentity := map[string][]catalogEntry{}
	for _, entry := range entries {
		if entry.identity != "" {
			byIdentity[entry.identity] = append(byIdentity[entry.identity], entry)
		}
	}
	for _, key := range sortedKeys(byIdentity) {
		group := byIdentity[key]
		unique := map[string]bool{}
		for _, entry := range group {
			unique[entry.templateID] = true
		}
		if len(group) > 1 && len(unique) > 1 {
			nearGroups["identity\x00"+key] = group
		}
	}
	templateKeys := sortedKeys(byTemplate)
	for _, key := range templateKeys {
		group := byTemplate[key]
		if len(group) < 2 {
			continue
		}
		unique := map[string]bool{}
		for _, entry := range group {
			unique[entry.contentSHA] = true
		}
		if len(unique) > 1 {
			nearGroups["template\x00"+key] = group
			conflicts.SameTemplateID++
			if len(conflicts.Samples) < maxCatalogSamples {
				conflicts.Samples = append(conflicts.Samples, ConflictEvidence{Kind: "same_template_id",
					TemplateID: group[0].templateID, TemplateIDs: entryTemplateIDs(group), Paths: entryPaths(group),
					Reason: "same upstream template id with different content; keep one version before execution"})
			}
		}
	}
	nearKeys := sortedKeys(nearGroups)
	nearInvolved := map[string]bool{}
	for _, key := range nearKeys {
		group := nearGroups[key]
		uniqueSHA := map[string]bool{}
		for _, entry := range group {
			uniqueSHA[entry.contentSHA] = true
		}
		if len(group) < 2 || len(uniqueSHA) < 2 {
			continue
		}
		duplicates.NearGroups++
		for _, entry := range group {
			nearInvolved[entry.rule.ID] = true
		}
		if len(duplicates.Samples) < maxCatalogSamples {
			kind := "normalized_content"
			reason := "content differs only in comments/blank lines or line endings"
			switch {
			case strings.HasPrefix(key, "template\x00"):
				kind = "same_template_id"
				reason = "same upstream template id with different content"
			case strings.HasPrefix(key, "identity\x00"):
				kind = "same_name_product"
				reason = "same display name, product and protocol set with distinct template IDs; review only"
			}
			duplicates.Samples = append(duplicates.Samples, duplicateEntry(kind, group, "", reason))
		}
	}
	duplicates.NearEntries = len(nearInvolved)
	// Shared CVE IDs are informative: multiple detection variants are allowed,
	// but the catalog must show them together instead of presenting each as the
	// only template for that CVE.
	cveTemplates := map[string]map[string]bool{}
	cvePaths := map[string]map[string]bool{}
	for _, entry := range entries {
		for _, cve := range ruleCVEs(entry.rule) {
			if cveTemplates[cve] == nil {
				cveTemplates[cve] = map[string]bool{}
				cvePaths[cve] = map[string]bool{}
			}
			cveTemplates[cve][entry.templateID] = true
			if entry.path != "" {
				cvePaths[cve][entry.path] = true
			}
		}
	}
	for _, cve := range sortedKeys(cveTemplates) {
		if len(cveTemplates[cve]) < 2 {
			continue
		}
		conflicts.SharedCVE++
		if len(conflicts.Samples) < maxCatalogSamples {
			conflicts.Samples = append(conflicts.Samples, ConflictEvidence{Kind: "shared_cve", CVE: cve,
				TemplateIDs: sortedSet(cveTemplates[cve]), Paths: sortedSet(cvePaths[cve]),
				Reason: "multiple catalog templates reference the same CVE; keep their identities separate"})
		}
	}
	sort.Slice(conflicts.Samples, func(i, j int) bool {
		if conflicts.Samples[i].Kind == conflicts.Samples[j].Kind {
			return conflicts.Samples[i].TemplateID+conflicts.Samples[i].CVE < conflicts.Samples[j].TemplateID+conflicts.Samples[j].CVE
		}
		return conflicts.Samples[i].Kind < conflicts.Samples[j].Kind
	})
	return duplicates, conflicts
}

func duplicateEntry(kind string, group []catalogEntry, kept, reason string) DuplicateEntry {
	shas := make([]string, 0, len(group))
	for _, entry := range group {
		shas = append(shas, entry.contentSHA)
	}
	return DuplicateEntry{Kind: kind, TemplateIDs: entryTemplateIDs(group), Paths: entryPaths(group),
		ContentSHA256: sortedSetValues(shas), Kept: kept, Reason: reason}
}

func entryTemplateIDs(group []catalogEntry) []string {
	values := make([]string, 0, len(group))
	for _, entry := range group {
		values = append(values, entry.templateID)
	}
	return sortedSetValues(values)
}

func entryPaths(group []catalogEntry) []string {
	values := make([]string, 0, len(group))
	for _, entry := range group {
		if entry.path != "" {
			values = append(values, entry.path)
		}
	}
	return sortedSetValues(values)
}

func infoIdentity(rule rulelib.Rule) string {
	if rule.Nuclei == nil || len(rule.Nuclei.Info) == 0 {
		return ""
	}
	var info struct {
		Name     string `json:"name"`
		Metadata struct {
			Product json.RawMessage `json:"product"`
		} `json:"metadata"`
	}
	if json.Unmarshal(rule.Nuclei.Info, &info) != nil {
		return ""
	}
	name := strings.ToLower(strings.Join(strings.Fields(info.Name), " "))
	if name == "" {
		return ""
	}
	var product string
	var products []string
	if json.Unmarshal(info.Metadata.Product, &product) == nil {
		products = []string{product}
	} else {
		_ = json.Unmarshal(info.Metadata.Product, &products)
	}
	cleaned := make([]string, 0, len(products))
	for _, value := range products {
		value = strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
		if value != "" {
			cleaned = append(cleaned, value)
		}
	}
	if len(cleaned) == 0 {
		return ""
	}
	sort.Strings(cleaned)
	protocols := append([]string(nil), rule.Nuclei.Protocols...)
	sort.Strings(protocols)
	return name + "\x00" + strings.Join(cleaned, ",") + "\x00" + strings.Join(protocols, ",")
}

func ruleCVEs(rule rulelib.Rule) []string {
	if rule.Nuclei == nil {
		return nil
	}
	text := strings.Join([]string{rule.Nuclei.TemplateID, string(rule.Nuclei.Info), string(rule.Nuclei.Classification)}, "\n")
	matches := cveIDPattern.FindAllString(text, -1)
	seen := map[string]bool{}
	result := make([]string, 0, len(matches))
	for _, match := range matches {
		match = strings.ToUpper(match)
		if !seen[match] {
			seen[match] = true
			result = append(result, match)
		}
	}
	sort.Strings(result)
	return result
}

func normalizedContentSHA(data string) string {
	if data == "" {
		return ""
	}
	text := strings.ReplaceAll(data, "\r\n", "\n")
	lines := make([]string, 0, 64)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, " \t\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, line)
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

func sortedKeys[T any](values map[string]T) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sortedSet(values map[string]bool) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		if value != "" {
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func sortedSetValues(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
