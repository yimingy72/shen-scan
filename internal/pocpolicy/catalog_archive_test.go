package pocpolicy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"scanplatform/internal/rulesource"
)

// TestAuditOfficialNucleiArchive is opt-in so ordinary tests stay offline. It
// exercises the real source converter and the shared classifier against a
// fixed extracted archive.
func TestAuditOfficialNucleiArchive(t *testing.T) {
	root := os.Getenv("TEST_NUCLEI_TEMPLATES_DIR")
	if root == "" {
		t.Skip("set TEST_NUCLEI_TEMPLATES_DIR to an extracted official archive")
	}
	files := make(map[string][]byte)
	err := filepath.WalkDir(root, func(filePath string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		relative, err := filepath.Rel(root, filePath)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(filePath)
		if err == nil {
			files[filepath.ToSlash(relative)] = data
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := rulesource.ConvertNuclei(files)
	if err != nil {
		t.Fatal(err)
	}
	audit := AuditCatalog(catalog.Rules)
	if audit.Total == 0 || audit.Purpose[ClassFingerprint] == 0 || audit.Purpose[ClassVulnerability] == 0 {
		t.Fatalf("archive audit is incomplete: %+v", audit)
	}
	if output := os.Getenv("TEST_NUCLEI_AUDIT_OUT"); output != "" {
		report := struct {
			Revision string         `json:"revision"`
			YAML     int            `json:"yaml"`
			Accepted int            `json:"accepted"`
			Skipped  map[string]int `json:"skipped"`
			Audit    CatalogAudit   `json:"audit"`
		}{Revision: os.Getenv("TEST_NUCLEI_TEMPLATES_REVISION"), YAML: catalog.Total,
			Accepted: len(catalog.Rules), Skipped: catalog.Skipped, Audit: audit}
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(output, append(raw, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("total_templates=%d yaml=%d accepted=%d skipped=%v purpose=%v protocols=%v risks=%v severities=%v exact_groups=%d exact_entries=%d near_groups=%d near_entries=%d same_template_id=%d shared_cve=%d",
		audit.Total, catalog.Total, len(catalog.Rules), catalog.Skipped, audit.Purpose, audit.Protocols, audit.Risks,
		audit.Severities, audit.Duplicates.ExactGroups, audit.Duplicates.ExactEntries, audit.Duplicates.NearGroups,
		audit.Duplicates.NearEntries, audit.Conflicts.SameTemplateID, audit.Conflicts.SharedCVE)
}
