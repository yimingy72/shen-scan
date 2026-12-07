// http-fp-offline stages pinned local corpora. It does not fetch rules or send
// target requests. Its artifacts cannot be loaded by production helpers.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/rulesource"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	bundle := flag.String("bundle", "", "existing prepared HTTP fingerprint bundle JSON (required)")
	wapp := flag.String("wapp", "", "pinned wappalyzergo fingerprints_data.json (required)")
	nuclei := flag.String("nuclei-root", "", "local nuclei-templates root; inventory http/technologies and http/exposed-panels (required)")
	nucleiRev := flag.String("nuclei-revision", "unverified-local-directory", "verified upstream revision, or explicitly unverified")
	out := flag.String("out", "", "output staging directory (required; use an ignored directory)")
	stage := flag.String("stage", "", "saved Stage JSON for passive replay instead of source conversion")
	evidence := flag.String("evidence", "", "saved JSON array of versioned Evidence for --stage replay")
	compare := flag.Bool("compare-reference", false, "save and compare complete Evaluate outcomes/bindings during replay")
	flag.Parse()
	if *stage != "" || *evidence != "" || *compare {
		if *stage == "" || *evidence == "" || *out == "" || *bundle != "" || *wapp != "" || *nuclei != "" || flag.NArg() != 0 {
			return fmt.Errorf("replay requires --stage --evidence --out, without source conversion flags")
		}
		return replay(*stage, *evidence, *out, *compare, os.Stdout)
	}
	if *bundle == "" || *wapp == "" || *nuclei == "" || *out == "" || flag.NArg() != 0 {
		return fmt.Errorf("--bundle --wapp --nuclei-root --out required")
	}
	if e := os.MkdirAll(filepath.Join(*out, "blobs"), 0700); e != nil {
		return e
	}
	read := func(path string) ([]byte, error) {
		b, e := os.ReadFile(path)
		if e == nil && len(b) > fb.MaxDecodedFileBytes {
			return nil, fmt.Errorf("input size limit")
		}
		return b, e
	}
	store := func(b []byte) error { return os.WriteFile(filepath.Join(*out, "blobs", fb.Digest(b)), b, 0600) }
	b, e := os.ReadFile(*bundle)
	if e != nil {
		return e
	}
	p, e := fb.Decode(b)
	if e != nil {
		return e
	}
	s, e := ir.ConvertBundle(p)
	if e != nil {
		return e
	}
	for _, f := range p.Files {
		if e = store(f.Raw); e != nil {
			return e
		}
	}
	b, e = read(*wapp)
	if e != nil {
		return e
	}
	if fb.Digest(b) != "349c5bd2daf5cb3cbdf96c814bfc8caa14af1ffd81aaaee4f4c6e9361409fdcc" {
		return fmt.Errorf("Wapp corpus differs from reviewed v0.2.96 bytes; stage a separately reviewed adapter/profile")
	}
	if e = store(b); e != nil {
		return e
	}
	notice, e := read(filepath.Join(filepath.Dir(*wapp), "LICENSE.md"))
	if e != nil {
		return e
	}
	if e = store(notice); e != nil {
		return e
	}
	c := ir.Container{Source: "wappalyzer", Repository: "https://github.com/projectdiscovery/wappalyzergo", Revision: "v0.2.96", Path: "fingerprints_data.json", SHA256: fb.Digest(b), DecodedSHA256: fb.Digest(b), Notice: "blobs/" + fb.Digest(notice)}
	if e = s.AddWapp(c, b); e != nil {
		return e
	}
	files := map[string][]byte{}
	notice, e = read(filepath.Join(*nuclei, "LICENSE.md"))
	if e != nil {
		return e
	}
	files["LICENSE.md"] = notice
	if e = store(notice); e != nil {
		return e
	}
	for _, dir := range []string{"http/technologies", "http/exposed-panels"} {
		e = filepath.WalkDir(filepath.Join(*nuclei, dir), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			if ext != ".yaml" && ext != ".yml" {
				return nil
			}
			raw, err := read(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(*nuclei, path)
			if err != nil {
				return err
			}
			files[filepath.ToSlash(rel)] = raw
			return nil
		})
		if e != nil {
			return e
		}
	}
	cat, e := rulesource.ConvertNuclei(files)
	if e != nil {
		return e
	}
	byPath := map[string]rulelib.Rule{}
	for _, r := range cat.Rules {
		byPath[r.Upstream.Path] = r
	}
	for _, path := range ir.SortedKeys(files) {
		if path == "LICENSE.md" {
			continue
		}
		raw := files[path]
		if e = store(raw); e != nil {
			return e
		}
		r, ok := byPath[path]
		catalogOnly := !ok || r.Nuclei == nil || r.Nuclei.CatalogOnly
		c := ir.Container{Source: "nuclei", Repository: cat.Repository, Revision: *nucleiRev, Path: path, SHA256: fb.Digest(raw), DecodedSHA256: fb.Digest(raw), Notice: "blobs/" + fb.Digest(notice)}
		if e = s.AddNuclei(c, raw, catalogOnly, r.ID); e != nil {
			return e
		}
	}
	b, e = ir.Encode(s)
	if e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(*out, "stage.json"), b, 0600); e != nil {
		return e
	}
	summary := struct {
		Schema, StageSHA256, LegacyManifest, AliasRevision string
		NucleiArchiveDigest                                string
		PhysicalTargetRequests                             int
		Coverage                                           map[string]*ir.Coverage
		NucleiCatalogTotal                                 int
		NucleiCatalogSkipped                               map[string]int
	}{ir.Schema, fb.Digest(b), s.LegacyManifest, s.AliasRevision, cat.Digest, 0, s.Coverage(), cat.Total, cat.Skipped}
	b, e = json.MarshalIndent(summary, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(*out, "coverage.json"), append(b, '\n'), 0600); e != nil {
		return e
	}
	fmt.Println(string(b))
	return nil
}
