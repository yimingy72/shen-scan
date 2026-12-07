package httpfpir

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	fb "scanplatform/internal/fingerprintbundle"
)

const FileInventorySchema = "shen-http-fp-file-inventory-v1"
const nucleiRepository = "https://github.com/projectdiscovery/nuclei-templates"
const pendingFileReview = "pending_review"

// This is the same saved HTTP fingerprint scope as http-fp-offline, not the
// complete Nuclei repository. File contents are hashed, never decoded as YAML.
func nucleiFileScope(p string) bool {
	ext := strings.ToLower(path.Ext(p))
	return fs.ValidPath(p) && !strings.Contains(p, "\\") && (ext == ".yaml" || ext == ".yml") &&
		(strings.HasPrefix(p, "http/technologies/") || strings.HasPrefix(p, "http/exposed-panels/"))
}

type FileInventorySource struct {
	Source        string `json:"source"`
	Repository    string `json:"repository"`
	Revision      string `json:"revision"`
	LicensePath   string `json:"license_path"`
	LicenseSHA256 string `json:"license_sha256"`
	LicenseBytes  int64  `json:"license_bytes"`
}

// FileCatalogRecord deliberately has no template, program, binding, legacy unit
// or enabled field. Its catalog-only status does not replace the classification
// of the corresponding phase-one IR source item.
type FileCatalogRecord struct {
	ID           string    `json:"catalog_record_id"`
	Container    Container `json:"container"`
	SizeBytes    int64     `json:"size_bytes"`
	Status       string    `json:"status"`
	ReviewStatus string    `json:"review_status"`
}

type FileInventoryChange struct {
	Path         string             `json:"path"`
	LineageID    string             `json:"lineage_id"`
	Change       string             `json:"change"`
	Before       *FileCatalogRecord `json:"before,omitempty"`
	AfterID      string             `json:"after_catalog_record_id,omitempty"`
	ReviewStatus string             `json:"review_status"`
}

type FileInventoryStats struct {
	Files            int   `json:"files"`
	Added            int   `json:"added"`
	Modified         int   `json:"modified"`
	Deleted          int   `json:"deleted"`
	Unchanged        int   `json:"unchanged"`
	FilesRead        int   `json:"files_read"`
	FilesHashed      int   `json:"files_hashed"`
	BytesHashed      int64 `json:"bytes_hashed"`
	LicenseFilesRead int   `json:"license_files_read"`
	LicenseBytes     int64 `json:"license_bytes_hashed"`
	RecordsGenerated int   `json:"records_generated"`
	RecordsReused    int   `json:"records_reused"`
}

// Each run is a new immutable sidecar, independent of the five-source shadow
// ledger. Changes carry the full old identity; Previous links older snapshots.
// Failure returns no candidate and never writes or edits a previous manifest.
type FileInventorySnapshot struct {
	Schema   string                       `json:"schema"`
	ID       string                       `json:"snapshot_id"`
	Previous string                       `json:"previous_snapshot_id,omitempty"`
	Source   FileInventorySource          `json:"source"`
	Records  map[string]FileCatalogRecord `json:"records"`
	Changes  []FileInventoryChange        `json:"changes"`
	Stats    FileInventoryStats           `json:"stats"`
}

func fileRecordID(r FileCatalogRecord) string {
	r.ID = ""
	return ID("offline-file-catalog-record-v1", r)
}

func fileLineage(p string) string {
	return ID("offline-file-catalog-lineage-v1", struct{ Source, Repository, Path string }{"nuclei", nucleiRepository, p})
}

func (s *FileInventorySnapshot) snapshotID() string {
	copy := *s
	copy.ID = ""
	return ID("offline-file-inventory-snapshot-v1", copy)
}

func digestString(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && s == strings.ToLower(s)
}

// hashInventoryFile streams bounded regular files. OpenRoot confines all reads
// to the saved corpus; symlinks and concurrent replacements fail the import.
func hashInventoryFile(root *os.Root, p string, limit int64) (string, int64, error) {
	info, err := root.Lstat(p)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return "", 0, fmt.Errorf("not a bounded regular inventory file: %s", p)
	}
	f, err := root.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return "", 0, fmt.Errorf("inventory file replaced before read: %s", p)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil {
		return "", 0, err
	}
	end, err := root.Lstat(p)
	if err != nil || n > limit || n != info.Size() || !os.SameFile(info, end) || !end.ModTime().Equal(info.ModTime()) {
		return "", 0, fmt.Errorf("inventory file changed during read: %s", p)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func ImportNucleiFileInventory(dir, revision string, previous *FileInventorySnapshot) (*FileInventorySnapshot, error) {
	if strings.TrimSpace(revision) == "" {
		return nil, fmt.Errorf("file inventory requires an explicit source revision (use unverified-local-directory when unknown)")
	}
	if previous != nil {
		if err := previous.ValidateFileInventory(); err != nil {
			return nil, fmt.Errorf("previous file inventory: %w", err)
		}
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("file inventory root must be a saved directory: %s", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	license, licenseBytes, err := hashInventoryFile(root, "LICENSE.md", fb.MaxAliasBytes)
	if err != nil {
		return nil, err
	}
	s := &FileInventorySnapshot{Schema: FileInventorySchema, Source: FileInventorySource{"nuclei", nucleiRepository, revision, "LICENSE.md", license, licenseBytes}, Records: map[string]FileCatalogRecord{}}
	s.Stats.LicenseFilesRead, s.Stats.LicenseBytes = 1, licenseBytes
	if previous != nil {
		s.Previous = previous.ID
	}
	// ponytail: rehash every selected file on each import; an mtime cache cannot
	// establish raw-byte identity. Only changed metadata records are regenerated.
	for _, scope := range []string{"http", "http/technologies", "http/exposed-panels"} {
		entry, err := root.Lstat(scope)
		if err != nil || !entry.IsDir() {
			return nil, fmt.Errorf("missing/non-directory saved HTTP scope: %s", scope)
		}
		if scope == "http" {
			continue
		}
		err = fs.WalkDir(root.FS(), scope, func(p string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlink in saved HTTP scope: %s", p)
			}
			if entry.IsDir() || !nucleiFileScope(p) {
				return nil
			}
			if len(s.Records) >= fb.MaxRecords {
				return fmt.Errorf("file inventory count limit")
			}
			sha, size, err := hashInventoryFile(root, p, fb.MaxDecodedFileBytes)
			if err != nil {
				return err
			}
			s.Stats.FilesRead++
			s.Stats.FilesHashed++
			s.Stats.BytesHashed += size
			c := Container{"nuclei", nucleiRepository, revision, p, sha, sha, "LICENSE.md#sha256:" + license}
			if previous != nil {
				if old, ok := previous.Records[p]; ok && old.Container == c && old.SizeBytes == size {
					s.Records[p] = old
					s.Stats.RecordsReused++
					return nil
				}
			}
			r := FileCatalogRecord{Container: c, SizeBytes: size, Status: CatalogOnly, ReviewStatus: pendingFileReview}
			r.ID = fileRecordID(r)
			s.Records[p] = r
			s.Stats.RecordsGenerated++
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	paths := map[string]bool{}
	for p := range s.Records {
		paths[p] = true
	}
	if previous != nil {
		for p := range previous.Records {
			paths[p] = true
		}
	}
	for _, p := range SortedKeys(paths) {
		change := FileInventoryChange{Path: p, LineageID: fileLineage(p), Change: "added", AfterID: s.Records[p].ID, ReviewStatus: pendingFileReview}
		if previous != nil {
			if before, ok := previous.Records[p]; ok {
				switch {
				case change.AfterID == before.ID:
					change.Change = "unchanged"
				case change.AfterID == "":
					change.Change, change.Before = "deleted", &before
				default:
					change.Change, change.Before = "modified", &before
				}
			}
		}
		s.Changes = append(s.Changes, change)
		switch change.Change {
		case "added":
			s.Stats.Added++
		case "modified":
			s.Stats.Modified++
		case "deleted":
			s.Stats.Deleted++
		case "unchanged":
			s.Stats.Unchanged++
		}
	}
	s.Stats.Files = len(s.Records)
	s.ID = s.snapshotID()
	return s, s.ValidateFileInventory()
}

func validateFileRecord(p string, r FileCatalogRecord) error {
	c := r.Container
	if !nucleiFileScope(p) || c.Path != p || c.Source != "nuclei" || c.Repository != nucleiRepository || strings.TrimSpace(c.Revision) == "" || !digestString(c.SHA256) || c.DecodedSHA256 != c.SHA256 || !strings.HasPrefix(c.Notice, "LICENSE.md#sha256:") || !digestString(strings.TrimPrefix(c.Notice, "LICENSE.md#sha256:")) || r.SizeBytes < 0 || r.SizeBytes > fb.MaxDecodedFileBytes || r.ID != fileRecordID(r) || r.Status != CatalogOnly || r.ReviewStatus != pendingFileReview {
		return fmt.Errorf("invalid catalog-only file identity: %s", p)
	}
	return nil
}

func (s *FileInventorySnapshot) ValidateFileInventory() error {
	source := s.Source
	if s.Schema != FileInventorySchema || s.ID != s.snapshotID() || s.Previous != "" && !digestString(s.Previous) || source.Source != "nuclei" || source.Repository != nucleiRepository || strings.TrimSpace(source.Revision) == "" || source.LicensePath != "LICENSE.md" || !digestString(source.LicenseSHA256) || source.LicenseBytes < 0 || source.LicenseBytes > fb.MaxAliasBytes || len(s.Records) > fb.MaxRecords || len(s.Changes) > 2*fb.MaxRecords {
		return fmt.Errorf("invalid file inventory contract/identity")
	}
	stats := FileInventoryStats{Files: len(s.Records), FilesRead: len(s.Records), FilesHashed: len(s.Records), LicenseFilesRead: 1, LicenseBytes: source.LicenseBytes}
	for p, r := range s.Records {
		if err := validateFileRecord(p, r); err != nil {
			return err
		}
		if r.Container.Revision != source.Revision || r.Container.Notice != "LICENSE.md#sha256:"+source.LicenseSHA256 {
			return fmt.Errorf("file inventory source provenance mismatch")
		}
		stats.BytesHashed += r.SizeBytes
	}
	seen, current := map[string]bool{}, 0
	lastPath := ""
	for _, c := range s.Changes {
		if seen[c.Path] || c.Path <= lastPath || c.LineageID != fileLineage(c.Path) || c.ReviewStatus != pendingFileReview || c.AfterID != s.Records[c.Path].ID {
			return fmt.Errorf("invalid/repeated file inventory change")
		}
		seen[c.Path], lastPath = true, c.Path
		if c.Before != nil {
			if err := validateFileRecord(c.Path, *c.Before); err != nil {
				return err
			}
		}
		if c.AfterID != "" {
			current++
		}
		switch c.Change {
		case "added", "unchanged":
			if c.Before != nil || c.AfterID == "" || c.Change == "unchanged" && s.Previous == "" {
				return fmt.Errorf("invalid added/unchanged file identity")
			}
			if c.Change == "added" {
				stats.Added++
			} else {
				stats.Unchanged++
			}
		case "modified", "deleted":
			if s.Previous == "" || c.Before == nil || c.Before.ID == c.AfterID || (c.Change == "deleted") != (c.AfterID == "") {
				return fmt.Errorf("missing previous file identity")
			}
			if c.Change == "modified" {
				stats.Modified++
			} else {
				stats.Deleted++
			}
		default:
			return fmt.Errorf("unknown file inventory change")
		}
	}
	stats.RecordsGenerated, stats.RecordsReused = stats.Added+stats.Modified, stats.Unchanged
	if current != len(s.Records) || stats != s.Stats {
		return fmt.Errorf("file inventory counts do not reconcile")
	}
	return nil
}

func EncodeFileInventory(s *FileInventorySnapshot) ([]byte, error) {
	if err := s.ValidateFileInventory(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("file inventory size limit")
	}
	return b, err
}

func DecodeFileInventory(b []byte) (*FileInventorySnapshot, error) {
	var s FileInventorySnapshot
	if err := StrictJSON(b, &s); err != nil {
		return nil, err
	}
	return &s, s.ValidateFileInventory()
}
