package control

import (
	"context"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

const (
	openFloodThreshold = 1024
	// A target below the flood threshold keeps the historical budget (every
	// positive port). Flood targets get a small bounded fingerprint subset so a
	// wildcard SYN responder cannot fill every service and HTTP queue.
	defaultFingerprintLimit          = 1024
	defaultOpenFloodFingerprintLimit = 64
	maxOpenFloodFingerprintLimit     = 1024
)

// openFloodFingerprintLimit is the per-target fingerprint subset for open-flood
// hosts. It is bounded by the full (non-flood) limit so operators can widen the
// budget explicitly but never exceed the historical maximum.
func openFloodFingerprintLimit() int {
	limit := defaultOpenFloodFingerprintLimit
	if value, err := strconv.Atoi(strings.TrimSpace(os.Getenv("SCAN_OPEN_FLOOD_FINGERPRINT_LIMIT"))); err == nil && value >= 1 && value <= maxOpenFloodFingerprintLimit {
		limit = value
	}
	return limit
}

// Common Web entry ports are probed first inside a bounded fingerprint budget,
// so an open-flood target still reaches its real HTTP services.
var commonWebPorts = []int{80, 443, 8080, 8443, 8000, 8008, 8081, 8088, 8888, 8880, 3000, 3001, 5000, 7001, 7002, 8090, 9000, 9001, 9080, 9090, 9200, 9443}

// High-value non-Web service ports are next: they are cheap to identify and
// keep protocol-confirmed filtering meaningful on dense hosts.
var priorityServicePorts = []int{21, 22, 23, 25, 53, 110, 139, 143, 389, 445, 465, 587, 636, 993, 995, 1433, 1521, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 11211, 27017}

// fingerprintPriorityPorts is ordered: Web first, then service evidence.
var fingerprintPriorityPorts = func() []int {
	ports := make([]int, 0, len(commonWebPorts)+len(priorityServicePorts))
	ports = append(ports, commonWebPorts...)
	ports = append(ports, priorityServicePorts...)
	return ports
}()

var commonWebPortSet = func() map[int]bool {
	set := make(map[int]bool, len(commonWebPorts))
	for _, port := range commonWebPorts {
		set[port] = true
	}
	return set
}()

// isCommonWebPort reports whether a port is a conventional HTTP(S) entry point.
// It never widens protocol evidence; it only decides what a bounded queue keeps.
func isCommonWebPort(port int) bool { return commonWebPortSet[port] }

// Only historical policies may trim HTTP follow-up on an open-flood target.
// New speed profiles freeze full coverage without relabeling old results.
func targetOpenFlood(ctx context.Context, tx pgx.Tx, runID, target string) (bool, error) {
	var flood bool
	err := tx.QueryRow(ctx, `SELECT p.open_flood AND NOT COALESCE((r.rules_snapshot->>'full_port_fingerprint_coverage')::boolean,false)
 FROM run_target_policies p JOIN runs r ON r.id=p.run_id WHERE p.run_id=$1 AND p.target_key=$2`, runID, target).Scan(&flood)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return flood, err
}

// Port evidence is never capped. Historical snapshots retain their bounded
// flood policy; explicit speed profiles keep every downstream service probe.
func fingerprintPorts(ctx context.Context, tx pgx.Tx, runID, target string, ports []int, discovering ...bool) ([]int, error) {
	// All intake paths share one unique positive-port set and downstream budget.
	// Already scheduled endpoints were removed by the stable service-work binding.
	var priorPorts, alreadySelected, limit int
	var fullCoverage bool
	err := tx.QueryRow(ctx, `SELECT count(DISTINCT port),COALESCE((SELECT (rules_snapshot->>'full_port_fingerprint_coverage')::boolean FROM runs WHERE id=$1),false) FROM (
        SELECT port FROM port_positive_receipts WHERE run_id=$1 AND target_key=$2
        UNION SELECT (a.observation->>'port')::int FROM assets a JOIN tasks t ON t.id=a.task_id
        WHERE a.run_id=$1 AND a.target_key=$2 AND a.observation->>'kind'='port' AND t.state='completed'
        AND a.attempt_no=COALESCE(t.accepted_attempt_no,t.attempt_no) AND COALESCE(a.observation->>'error','')=''
        UNION SELECT unnest($3::int[])) positive`, runID, target, ports).Scan(&priorPorts, &fullCoverage)
	if err != nil {
		return nil, err
	}
	flood := priorPorts > openFloodThreshold
	floodLimit, normalLimit := openFloodFingerprintLimit(), defaultFingerprintLimit
	if fullCoverage {
		floodLimit, normalLimit = 65535, 65535
	}
	err = tx.QueryRow(ctx, `INSERT INTO run_target_policies(run_id,target_key,open_flood,open_port_count,fingerprint_limit)
        VALUES($1,$2,$3,$4,CASE WHEN $3 THEN $5::int ELSE $6::int END) ON CONFLICT(run_id,target_key) DO UPDATE SET
        open_flood=run_target_policies.open_flood OR EXCLUDED.open_flood,
        open_port_count=GREATEST(run_target_policies.open_port_count,EXCLUDED.open_port_count),
        fingerprint_limit=CASE WHEN run_target_policies.open_flood OR EXCLUDED.open_flood
            THEN LEAST(run_target_policies.fingerprint_limit,EXCLUDED.fingerprint_limit)
            ELSE GREATEST(run_target_policies.fingerprint_limit,EXCLUDED.fingerprint_limit) END,
        updated_at=now()
        RETURNING fingerprint_limit,fingerprint_count`, runID, target, flood, priorPorts, floodLimit, normalLimit).Scan(&limit, &alreadySelected)
	if err != nil {
		return nil, err
	}
	if !fullCoverage && len(discovering) > 0 && discovering[0] {
		// A stream below the flood threshold is not proof of a sparse host.
		// Reserve the early budget for a fixed priority set, so arbitrary ports
		// cannot consume it before late Web ports or other discovery slices arrive.
		limit = min(limit, openFloodFingerprintLimit())
		ports, err = streamFingerprintPorts(ctx, tx, runID, target, ports, limit)
		if err != nil {
			return nil, err
		}
	}
	remaining := max(0, limit-alreadySelected)
	selected := []int{}
	if remaining > 0 {
		selected = sampleFingerprintPorts(ports, remaining)
	}
	_, err = tx.Exec(ctx, `UPDATE run_target_policies SET fingerprint_count=fingerprint_count+$3 WHERE run_id=$1 AND target_key=$2`, runID, target, len(selected))
	return selected, err
}

func sampleFingerprintPorts(ports []int, limit int) []int {
	if len(ports) <= limit {
		return ports
	}
	available := make(map[int]bool, len(ports))
	for _, port := range ports {
		available[port] = true
	}
	chosen := make(map[int]bool, limit)
	// Bound the budget but keep the ports an operator actually cares about:
	// common Web ports first, then high-value service ports, then a spread.
	for _, port := range fingerprintPriorityPorts {
		if len(chosen) >= limit {
			break
		}
		if available[port] {
			chosen[port] = true
		}
	}
	remaining := limit - len(chosen)
	for i := 0; i < remaining; i++ {
		index := i * (len(ports) - 1) / max(remaining-1, 1)
		chosen[ports[index]] = true
	}
	for _, port := range ports {
		if len(chosen) >= limit {
			break
		}
		chosen[port] = true
	}
	out := make([]int, 0, len(chosen))
	for port := range chosen {
		out = append(out, port)
	}
	sort.Ints(out)
	return out
}
