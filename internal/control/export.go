package control

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"scanplatform/internal/webevidence"
)

const exportPageSize = 200

// Export uses exactly the list API queries, within one read-only snapshot. A
// private temporary file prevents a failed later page becoming a successful,
// apparently complete download. Memory is bounded by one result page.
func normalizeExportFormat(raw string) string {
	format := strings.ToLower(strings.TrimSpace(raw))
	if format == "md" {
		return "markdown"
	}
	return format
}

func (s *Server) exportRun(w http.ResponseWriter, r *http.Request) {
	format := normalizeExportFormat(r.URL.Query().Get("format"))
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	s.serveRunExport(w, r, format, kind)
}

func (s *Server) exportRunFindings(w http.ResponseWriter, r *http.Request) {
	format := normalizeExportFormat(r.URL.Query().Get("format"))
	if format == "" {
		format = "json"
	}
	s.serveRunExport(w, r, format, "findings")
}

func (s *Server) serveRunExport(w http.ResponseWriter, r *http.Request, format, kind string) {
	if !contains([]string{"csv", "json", "markdown"}, format) || !contains([]string{"targets", "ports", "http", "findings"}, kind) || (format == "markdown" && kind != "findings") {
		writeError(w, http.StatusBadRequest, "请选择 csv/json（或 findings 的 markdown）格式及 targets/ports/http/findings 类型")
		return
	}
	file, err := os.CreateTemp("", "scan-export-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "无法准备导出文件")
		return
	}
	defer os.Remove(file.Name())
	defer file.Close()
	run, snapshotAt, err := s.prepareRunExport(r.Context(), file, r.PathValue("id"), format, kind)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "任务不存在")
		return
	}
	if err != nil {
		slog.Error("prepare run export", "run_id", r.PathValue("id"), "error", err)
		writeError(w, http.StatusInternalServerError, "导出失败，未生成完整文件")
		return
	}
	info, err := file.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取导出文件失败")
		return
	}
	filename := exportFilename(run.ID, kind, format, snapshotAt)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Export-Snapshot-At", snapshotAt.Format(time.RFC3339Nano))
	w.Header().Set("Content-Type", map[string]string{
		"csv":      "text/csv; charset=utf-8",
		"json":     "application/json; charset=utf-8",
		"markdown": "text/markdown; charset=utf-8",
	}[format])
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	http.ServeContent(w, r, filename, time.Time{}, file)
}

func exportFilename(id, kind, format string, at time.Time) string {
	var safe strings.Builder
	for _, c := range id {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' {
			safe.WriteRune(c)
		}
		if safe.Len() >= 64 {
			break
		}
	}
	ext := format
	if ext == "markdown" {
		ext = "md"
	}
	return "scan-" + safe.String() + "-" + kind + "-" + at.UTC().Format("20060102T150405Z") + "." + ext
}

func (s *Server) prepareRunExport(ctx context.Context, file io.Writer, id, format, kind string) (Run, time.Time, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Run{}, time.Time{}, err
	}
	defer tx.Rollback(ctx)
	// Target quality is paginated below; do not materialize the full input array.
	run, err := scanRun(tx.QueryRow(ctx, runSelect(`'[]'::jsonb`, `runs`)+` WHERE r.id=$1`, id))
	if err != nil {
		return run, time.Time{}, err
	}
	var at time.Time
	if err = tx.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&at); err != nil {
		return run, at, err
	}
	out := newRunExportWriter(file, format, kind, run, at.UTC())
	if err = out.start(); err != nil {
		return run, at, err
	}
	err = eachExportPage(ctx, tx, "targets", id, "", func(item map[string]any) error {
		return out.writeItem("target_quality", item)
	})
	if err == nil {
		err = out.startItems()
	}
	if err == nil && kind == "ports" {
		// Ports are grouped per source target by the existing list endpoint.
		err = eachExportPage(ctx, tx, "targets", id, "", func(target map[string]any) error {
			key, _ := target["target"].(string)
			return eachExportPage(ctx, tx, kind, id, key, func(item map[string]any) error {
				item["source_target"] = key
				return out.writeItem("result", item)
			})
		})
	} else if err == nil && kind != "targets" {
		err = eachExportPage(ctx, tx, kind, id, "", func(item map[string]any) error { return out.writeItem("result", item) })
	}
	if err == nil {
		err = out.finish()
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	return run, at.UTC(), err
}

func eachExportPage(ctx context.Context, tx pgx.Tx, kind, id, target string, write func(map[string]any) error) error {
	for offset := 0; ; offset += exportPageSize {
		var total int64
		var raw json.RawMessage
		var err error
		var counts [8]int64
		switch kind {
		case "targets":
			err = tx.QueryRow(ctx, targetResultPageQuery, id, "", "", exportPageSize, offset).Scan(&total, &counts[0], &counts[1], &counts[2], &counts[3], &counts[4], &raw)
		case "ports":
			err = tx.QueryRow(ctx, portResultPageQuery, id, target, exportPageSize, offset).Scan(&total, &raw)
		case "http":
			err = tx.QueryRow(ctx, httpResultPageQuery, id, "", "", "all", exportPageSize, offset).Scan(&total, &raw)
		case "findings":
			err = tx.QueryRow(ctx, findingResultPageQuery, id, "all", "", "", "", exportPageSize, offset).Scan(&total, &counts[0], &counts[1], &counts[2], &counts[3], &counts[4], &counts[5], &counts[6], &raw)
		default:
			return errors.New("unknown export kind")
		}
		if err != nil {
			return err
		}
		var page []map[string]any
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.UseNumber()
		if err = decoder.Decode(&page); err != nil {
			return err
		}
		if len(page) == 0 && int64(offset) < total {
			return errors.New("export pagination ended before total")
		}
		for _, item := range page {
			if err = write(item); err != nil {
				return err
			}
		}
		if int64(offset+len(page)) >= total {
			return nil
		}
	}
}

var exportCSVColumns = strings.Fields("target source_target observed_at updated_at port url status_code finding_status severity coverage port_coverage state port_state error")

type runExportWriter struct {
	out          io.Writer
	csv          *csv.Writer
	markdown     bool
	kind         string
	run          Run
	at           time.Time
	first        bool
	runJSON      []byte
	mdTargets    int
	mdStatusCnt  map[string]int
	mdFindings   []markdownFindingEntry
	mdSeenKeys   map[string]bool
}

type markdownFindingEntry struct {
	ID              string
	ObservedAt      string
	RuleID          string
	RuleName        string
	TemplateID      string
	ExecutionProf   string
	Severity        string
	Protocol        string
	Target          string
	MatchedAt       string
	MatchedProduct  string
	MatcherName     string
	TriggerReason   string
	EvidenceSummary string
}

func newRunExportWriter(out io.Writer, format, kind string, run Run, at time.Time) *runExportWriter {
	w := &runExportWriter{out: out, kind: kind, run: run, at: at, first: true}
	if format == "csv" {
		w.csv = csv.NewWriter(out)
	} else if format == "markdown" {
		w.markdown = true
		w.mdStatusCnt = map[string]int{}
		w.mdSeenKeys = map[string]bool{}
	}
	return w
}

func (w *runExportWriter) start() error {
	raw, err := json.Marshal(w.run)
	if err != nil {
		return err
	}
	var metadata map[string]json.RawMessage
	if err = json.Unmarshal(raw, &metadata); err != nil {
		return err
	}
	// Original input targets are deliberately not loaded; target_quality holds
	// the complete paginated effective target list, so do not imply empty input.
	delete(metadata, "targets")
	w.runJSON, err = json.Marshal(metadata)
	if err != nil {
		return err
	}
	if w.markdown {
		return nil
	}
	if w.csv != nil {
		columns := append([]string{"run_id", "run_name", "run_status", "run_modes", "snapshot_at", "export_complete", "export_kind", "record_type"}, exportCSVColumns...)
		return w.csv.Write(append(columns, "details_json", "run_json"))
	}
	_, err = fmt.Fprintf(w.out, `{"snapshot_at":%q,"complete":true,"kind":%q,"run":%s,"target_quality":[`, w.at.Format(time.RFC3339Nano), w.kind, w.runJSON)
	return err
}

func (w *runExportWriter) startItems() error {
	w.first = true
	if w.csv != nil || w.markdown {
		return nil
	}
	_, err := io.WriteString(w.out, `],"items":[`)
	return err
}

func (w *runExportWriter) writeItem(recordType string, item map[string]any) error {
	var rawEvidence string
	if w.markdown && recordType == "result" {
		rawEvidence = exportCell(item["evidence"])
	}
	cleanExportValue(item)
	if w.markdown {
		if recordType == "target_quality" {
			w.mdTargets++
			return nil
		}
		status := strings.ToLower(strings.TrimSpace(exportCell(item["finding_status"])))
		if status == "" {
			status = "matched"
		}
		w.mdStatusCnt[status]++
		if status != "matched" {
			return nil
		}
		entry := buildMarkdownFindingEntry(item, rawEvidence)
		dedupKey := entry.dedupKey()
		if w.mdSeenKeys[dedupKey] {
			return nil
		}
		w.mdSeenKeys[dedupKey] = true
		w.mdFindings = append(w.mdFindings, entry)
		return nil
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	if w.csv != nil {
		row := []string{w.run.ID, w.run.Name, w.run.Status, exportCell(w.run.Modes), w.at.Format(time.RFC3339Nano), "true", w.kind, recordType}
		for _, key := range exportCSVColumns {
			row = append(row, exportCell(item[key]))
		}
		row = append(row, string(raw), string(w.runJSON))
		for i := range row {
			row[i] = safeExportCSVCell(row[i])
		}
		return w.csv.Write(row)
	}
	if !w.first {
		if _, err = io.WriteString(w.out, ","); err != nil {
			return err
		}
	}
	w.first = false
	_, err = w.out.Write(raw)
	return err
}

func (w *runExportWriter) finish() error {
	if w.markdown {
		return w.writeMarkdownReport()
	}
	if w.csv != nil {
		w.csv.Flush()
		return w.csv.Error()
	}
	_, err := io.WriteString(w.out, "]}\n")
	return err
}

func exportCell(value any) string {
	if value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	raw, _ := json.Marshal(value)
	return string(raw)
}

func safeExportCSVCell(value string) string {
	trimmed := strings.TrimLeftFunc(value, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) || c == '\ufeff' })
	if (len(value) > 0 && strings.ContainsRune("=+-@\t\r", rune(value[0]))) || (len(trimmed) > 0 && strings.ContainsRune("=+-@\t\r", rune(trimmed[0]))) {
		return "'" + value
	}
	return value
}

var (
	mdProxyLoopbackRe = regexp.MustCompile(`\b127\.0\.0\.1:\d+\b`)
	mdSecretAssignRe  = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[_-]?key|token|secret|password|passwd|session[_-]?id)\b(\s*[:=]\s*(?:(?:bearer|basic|token)\s+)?[^\s;,\]]+|\s+bearer\s+[^\s;,\]]+)`)
	mdHTTPURLRe       = regexp.MustCompile(`https?://[^\s<>"'` + "`" + `]+`)
)

func redactMarkdownText(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = mdProxyLoopbackRe.ReplaceAllString(s, "[redacted-proxy]")
	s = mdSecretAssignRe.ReplaceAllString(s, "$1=[REDACTED]")
	s = mdHTTPURLRe.ReplaceAllStringFunc(s, func(u string) string {
		if strings.Contains(u, "127.0.0.1:") {
			return "[redacted-proxy]"
		}
		return webevidence.RedactURL(u)
	})
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 400 {
		s = s[:397] + "..."
	}
	return s
}

func buildMarkdownFindingEntry(item map[string]any, rawEvidence string) markdownFindingEntry {
	severity := strings.ToLower(strings.TrimSpace(exportCell(item["severity"])))
	if severity == "" {
		severity = "info"
	}
	protocol := strings.ToUpper(strings.TrimSpace(exportCell(item["protocol"])))
	if protocol == "" {
		urlStr := strings.ToLower(exportCell(item["url"]))
		switch {
		case strings.HasPrefix(urlStr, "ssl://"):
			protocol = "SSL"
		case strings.HasPrefix(urlStr, "dns://"):
			protocol = "DNS"
		case strings.HasPrefix(urlStr, "tcp://"):
			protocol = "TCP"
		default:
			protocol = "HTTP"
		}
	}
	target := redactMarkdownText(exportCell(item["url"]))
	if target == "" {
		target = redactMarkdownText(exportCell(item["target"]))
	}
	if target == "" {
		target = redactMarkdownText(exportCell(item["host"]))
	}
	matchedAt := redactMarkdownText(exportCell(item["matched_at"]))
	if matchedAt == "" {
		matchedAt = target
	}
	matcherName := strings.TrimSpace(exportCell(item["matcher_name"]))
	if matcherName == "" {
		matcherName = strings.TrimSpace(exportCell(item["matcher"]))
	}
	return markdownFindingEntry{
		ID:              strings.TrimSpace(exportCell(item["id"])),
		ObservedAt:      strings.TrimSpace(exportCell(item["observed_at"])),
		RuleID:          strings.TrimSpace(exportCell(item["rule_id"])),
		RuleName:        strings.TrimSpace(exportCell(item["rule_name"])),
		TemplateID:      strings.TrimSpace(exportCell(item["template_id"])),
		ExecutionProf:   strings.TrimSpace(exportCell(item["execution_profile"])),
		Severity:        severity,
		Protocol:        protocol,
		Target:          target,
		MatchedAt:       matchedAt,
		MatchedProduct:  strings.TrimSpace(exportCell(item["matched_product"])),
		MatcherName:     redactMarkdownText(matcherName),
		TriggerReason:   redactMarkdownText(exportCell(item["trigger_reason"])),
		EvidenceSummary: redactMarkdownText(rawEvidence),
	}
}

func (e markdownFindingEntry) dedupKey() string {
	if e.ID != "" {
		return "id:" + e.ID
	}
	return strings.Join([]string{e.RuleID, e.TemplateID, e.Protocol, e.Target, e.MatchedAt, e.ObservedAt}, "|")
}

func mdEscapeTableCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func (w *runExportWriter) writeMarkdownReport() error {
	findings := append([]markdownFindingEntry(nil), w.mdFindings...)
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].ObservedAt != findings[j].ObservedAt {
			return findings[i].ObservedAt > findings[j].ObservedAt
		}
		return findings[i].ID > findings[j].ID
	})
	sevOrder := []string{"critical", "high", "medium", "low", "info"}
	sevCounts := map[string]int{}
	for _, f := range findings {
		if !contains(sevOrder, f.Severity) {
			sevCounts["info"]++
		} else {
			sevCounts[f.Severity]++
		}
	}
	var b strings.Builder
	b.WriteString("# 漏洞扫描防守评估报告\n\n")
	b.WriteString("## 1. 任务摘要\n\n")
	b.WriteString(fmt.Sprintf("- **任务 ID**: `%s`\n", mdEscapeTableCell(w.run.ID)))
	b.WriteString(fmt.Sprintf("- **任务名称**: %s\n", mdEscapeTableCell(w.run.Name)))
	b.WriteString(fmt.Sprintf("- **任务状态**: %s\n", mdEscapeTableCell(w.run.Status)))
	b.WriteString(fmt.Sprintf("- **扫描模式**: %s\n", mdEscapeTableCell(strings.Join(w.run.Modes, ", "))))
	b.WriteString(fmt.Sprintf("- **目标总数**: %d\n", w.mdTargets))
	b.WriteString(fmt.Sprintf("- **报告快照时间 (UTC)**: %s\n", w.at.UTC().Format(time.RFC3339)))
	b.WriteString(fmt.Sprintf("- **检测结果统计**: 命中 %d / 未命中 %d / 错误 %d / 未完成 %d\n\n",
		len(findings), w.mdStatusCnt["not_matched"], w.mdStatusCnt["error"], w.mdStatusCnt["incomplete"]))

	b.WriteString("## 2. 按严重级别统计\n\n")
	b.WriteString("| 严重级别 | 命中数量 |\n")
	b.WriteString("| --- | ---: |\n")
	for _, sev := range sevOrder {
		b.WriteString(fmt.Sprintf("| %s | %d |\n", strings.ToUpper(sev), sevCounts[sev]))
	}
	b.WriteString("\n## 3. 漏洞命中明细\n\n")
	if len(findings) == 0 {
		b.WriteString("本次导出快照中暂无已确认的漏洞命中记录。\n")
		_, err := io.WriteString(w.out, b.String())
		return err
	}
	for i, f := range findings {
		title := f.RuleName
		if title == "" {
			title = f.RuleID
		}
		if title == "" {
			title = f.TemplateID
		}
		b.WriteString(fmt.Sprintf("### %d. [%s] %s\n\n", i+1, strings.ToUpper(f.Severity), mdEscapeTableCell(title)))
		b.WriteString(fmt.Sprintf("- **协议**: %s\n", mdEscapeTableCell(f.Protocol)))
		b.WriteString(fmt.Sprintf("- **目标**: `%s`\n", mdEscapeTableCell(f.Target)))
		if f.MatchedAt != "" && f.MatchedAt != f.Target {
			b.WriteString(fmt.Sprintf("- **命中位置**: `%s`\n", mdEscapeTableCell(f.MatchedAt)))
		}
		if f.RuleID != "" {
			b.WriteString(fmt.Sprintf("- **规则 ID**: `%s`\n", mdEscapeTableCell(f.RuleID)))
		}
		if f.TemplateID != "" {
			b.WriteString(fmt.Sprintf("- **模板 ID**: `%s`", mdEscapeTableCell(f.TemplateID)))
			if f.ExecutionProf != "" {
				b.WriteString(fmt.Sprintf(" (%s)", mdEscapeTableCell(f.ExecutionProf)))
			}
			b.WriteString("\n")
		}
		if f.MatcherName != "" {
			b.WriteString(fmt.Sprintf("- **匹配器**: %s\n", mdEscapeTableCell(f.MatcherName)))
		}
		if f.MatchedProduct != "" {
			b.WriteString(fmt.Sprintf("- **关联组件**: %s\n", mdEscapeTableCell(f.MatchedProduct)))
		}
		if f.TriggerReason != "" {
			b.WriteString(fmt.Sprintf("- **触发原因**: %s\n", mdEscapeTableCell(f.TriggerReason)))
		}
		if f.ObservedAt != "" {
			b.WriteString(fmt.Sprintf("- **发现时间**: %s\n", mdEscapeTableCell(f.ObservedAt)))
		}
		if f.EvidenceSummary != "" {
			b.WriteString(fmt.Sprintf("- **脱敏证据摘要**: `%s`\n", strings.ReplaceAll(f.EvidenceSummary, "`", "'")))
		}
		b.WriteString("\n")
	}
	_, err := io.WriteString(w.out, b.String())
	return err
}

// Exports are result summaries, never raw evidence, binary screenshots, worker
// credentials, or request headers. Apply recursively to nested check evidence.
func cleanExportValue(value any) {
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			lower := strings.ToLower(key)
			if contains([]string{"request_raw", "response_raw", "body_excerpt", "headers", "evidence", "checks", "banner", "png", "http_progress"}, lower) || exportSecretKey(lower) {
				delete(v, key)
				continue
			}
			if text, ok := item.(string); ok {
				if u, err := url.Parse(text); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
					v[key] = webevidence.RedactURL(text)
				}
			}
			cleanExportValue(item)
		}
	case []any:
		for _, item := range v {
			cleanExportValue(item)
		}
	}
}

func exportSecretKey(key string) bool {
	return webevidence.SecretKey(key)
}
