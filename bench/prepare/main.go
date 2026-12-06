// prepare builds the local adapters and an overlay-only browser TEST launcher.
// Generated files may contain discovered absolute paths and stay ignored.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	if err := prepare(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func prepare() error {
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	dir := filepath.Join(root, "bench", ".cache", "bin")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	build := func(bin, work string, args ...string) error {
		c := exec.Command(bin, args...)
		c.Dir = work
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		return c.Run()
	}
	goBin, webGo := os.Getenv("SHEN_GO_BIN"), os.Getenv("SHEN_WEB_GO_BIN")
	if goBin == "" || webGo == "" {
		return fmt.Errorf("Go toolchains must be discovered first")
	}
	if err = build(goBin, root, "build", "-o", filepath.Join(dir, "native-tool"), "./bench/native-tool"); err != nil {
		return err
	}
	if err = build(goBin, filepath.Join(root, "cmd", "fingerprint-worker"), "build", "-o", filepath.Join(dir, "fingerprint-worker"), "."); err != nil {
		return err
	}
	if err = build(webGo, filepath.Join(root, "cmd", "web-probe-worker"), "build", "-o", filepath.Join(dir, "web-probe-worker"), "."); err != nil {
		return err
	}
	overlay, _ := json.Marshal(map[string]any{"Replace": map[string]string{filepath.Join(root, "cmd", "web-probe-worker", "bench_owned_local_test.go"): filepath.Join(root, "bench", "overlays", "owned_local.go.txt")}})
	overlayPath := filepath.Join(dir, "overlay.json")
	if err = os.WriteFile(overlayPath, overlay, 0600); err != nil {
		return err
	}
	if err = build(webGo, filepath.Join(root, "cmd", "web-probe-worker"), "test", "-c", "-overlay", overlayPath, "-o", filepath.Join(dir, "web-browser-test"), "."); err != nil {
		return err
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	script := "#!/bin/sh\nset -eu\nexport SHEN_BENCH_OWNED_LOCAL=1\nexport SHEN_CHROME_BIN=" + quote(os.Getenv("SHEN_CHROME_BIN")) + "\n"
	script += "export SHEN_BENCH_METRICS_FILE=" + quote(filepath.Join(root, "bench", ".cache", "screenshot-events.jsonl")) + "\n"
	script += "case ${1-} in\n--capabilities) export SHEN_BENCH_HELPER_MODE=capabilities ;;\n--browser-worker) export SHEN_BENCH_HELPER_MODE=browser ;;\n*) exec " + quote(filepath.Join(dir, "web-probe-worker")) + " \"$@\" ;;\nesac\nexec " + quote(filepath.Join(dir, "web-browser-test")) + " '-test.run=^TestBenchHelper$'\n"
	if err = os.WriteFile(filepath.Join(dir, "owned-local-web"), []byte(script), 0700); err != nil {
		return err
	}
	for _, name := range []string{"nmap"} {
		p := filepath.Join(dir, name)
		os.Remove(p)
		if err = os.Symlink("native-tool", p); err != nil {
			return err
		}
	}
	return build(goBin, root, "build", "-o", filepath.Join(dir, "harness"), "./bench/harness")
}
