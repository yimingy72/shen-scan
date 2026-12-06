package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type rpcProfile struct {
	Count   int     `json:"count"`
	Seconds float64 `json:"seconds"`
}

func (o *observer) profileRPC(path string) func() {
	started := time.Now()
	if strings.HasPrefix(path, "/api/tasks/") {
		path = "/api/tasks/" + path[strings.LastIndex(path, "/")+1:]
	}
	return func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.epoch.IsZero() {
			return
		}
		if o.rpc == nil {
			o.rpc = make(map[string]rpcProfile)
		}
		p := o.rpc[path]
		p.Count++
		p.Seconds += time.Since(started).Seconds()
		o.rpc[path] = p
	}
}

// Runs after the measured scan. The writer receipt still counts the identical
// committed transactions; its first modified relation is a partition, not a
// claim that a transaction touched only one table.
func diagnostics(ctx context.Context, db *pgxpool.Pool, o *observer, started time.Time, runs []string) error {
	var tasks, services []json.RawMessage
	rows, err := db.Query(ctx, `SELECT jsonb_build_object('id',t.id,'type',t.type,'phase',COALESCE(payload->>'phase',''),'target',target_key,'queued',extract(epoch FROM created_at-$2),'started',extract(epoch FROM first_started_at-$2),'completed',extract(epoch FROM completed_at-$2),'batches',(SELECT count(*) FROM task_batches b WHERE b.task_id=t.id),'endpoints',COALESCE(jsonb_array_length(payload->'endpoints'),0),'state',state) FROM tasks t WHERE run_id=ANY($1) ORDER BY first_started_at`, runs, started)
	if err != nil {
		return err
	}
	for rows.Next() {
		var b []byte
		if err = rows.Scan(&b); err != nil {
			rows.Close()
			return err
		}
		tasks = append(tasks, b)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	rows, err = db.Query(ctx, `SELECT jsonb_build_object('target',observation->>'ip','port',observation->'port','engine',observation->>'engine','service',observation->>'service','outcome',observation->>'outcome','error',observation->>'error','banner',observation->>'banner') FROM assets WHERE run_id=ANY($1) AND observation->>'kind'='service'`, runs)
	if err != nil {
		return err
	}
	for rows.Next() {
		var b []byte
		if err = rows.Scan(&b); err != nil {
			rows.Close()
			return err
		}
		services = append(services, b)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	sources := map[string]int{}
	rows, err = db.Query(ctx, `SELECT first_relation,count(*) FROM bench_write_transactions GROUP BY first_relation`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k string
		var n int
		if err = rows.Scan(&k, &n); err != nil {
			rows.Close()
			return err
		}
		sources[k] = n
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	o.mu.Lock()
	rpc := make(map[string]rpcProfile, len(o.rpc))
	for k, v := range o.rpc {
		rpc[k] = v
	}
	o.mu.Unlock()
	b, err := json.MarshalIndent(map[string]any{"tasks": tasks, "services": services, "transactions_by_first_relation": sources, "rpc": rpc}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile("bench/.cache/diagnostics.json", append(b, '\n'), 0600)
}
