package control

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Stream nonstandard ports too, while keeping enough of the bounded early
// budget unused for every priority port arriving in later Masscan slices. All
// positive evidence is retained; this limits only downstream work on a flood.
func streamFingerprintPorts(ctx context.Context, tx pgx.Tx, runID, target string, ports []int, limit int) ([]int, error) {
	priority := fingerprintPriorityPorts[:min(limit, len(fingerprintPriorityPorts))]
	var selectedTail int
	if err := tx.QueryRow(ctx, `SELECT count(DISTINCT port) FROM port_service_work WHERE run_id=$1 AND target_key=$2 AND NOT(port=ANY($3::int[]))`, runID, target, priority).Scan(&selectedTail); err != nil {
		return nil, err
	}
	tail := max(0, limit-len(priority)-selectedTail)
	selected := make([]int, 0, len(ports))
	preferred := make(map[int]bool, len(priority))
	for _, port := range priority {
		preferred[port] = true
	}
	for _, port := range ports {
		if preferred[port] {
			selected = append(selected, port)
		} else if tail > 0 {
			selected = append(selected, port)
			tail--
		}
	}
	return selected, nil
}
