package main

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Existing test DB: only a fresh schema is touched. Default: native ephemeral
// PostgreSQL on an available loopback port, found via PATH / SHEN_PG_BIN_DIR.
func database(ctx context.Context) (string, func(), error) {
	if u := os.Getenv("CONTROL_TEST_DATABASE_URL"); u != "" {
		return u, func() {}, nil
	}
	dir, err := os.MkdirTemp("bench/.cache", "postgres-")
	if err != nil {
		return "", nil, err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return "", nil, err
	}
	bin := func(name string) string {
		if d := os.Getenv("SHEN_PG_BIN_DIR"); d != "" {
			return filepath.Join(d, name)
		}
		return name
	}
	for _, n := range []string{"initdb", "pg_ctl"} {
		if _, err := exec.LookPath(bin(n)); err != nil {
			os.RemoveAll(dir)
			return "", nil, fmt.Errorf("native PostgreSQL %s required (PATH or SHEN_PG_BIN_DIR): %w", n, err)
		}
	}
	log, err := os.Create(filepath.Join(dir, "postgres.log"))
	if err != nil {
		return "", nil, err
	}
	run := func(args ...string) error {
		c := exec.CommandContext(ctx, bin(args[0]), args[1:]...)
		c.Stdout, c.Stderr = log, log
		return c.Run()
	}
	if err = run("initdb", "-D", filepath.Join(dir, "data"), "-A", "trust", "-U", "bench", "--no-locale", "-E", "UTF8"); err != nil {
		log.Close()
		os.RemoveAll(dir)
		return "", nil, fmt.Errorf("initdb: %w", err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	if err = run("pg_ctl", "-D", filepath.Join(dir, "data"), "-l", filepath.Join(dir, "server.log"), "-o", fmt.Sprintf("-h 127.0.0.1 -p %d -k '' -c max_connections=150", port), "-w", "start"); err != nil {
		log.Close()
		os.RemoveAll(dir)
		return "", nil, fmt.Errorf("pg_ctl start: %w", err)
	}
	cleanup := func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c := exec.CommandContext(cctx, bin("pg_ctl"), "-D", filepath.Join(dir, "data"), "-m", "immediate", "-w", "stop")
		c.Stdout, c.Stderr = log, log
		c.Run()
		log.Close()
		os.RemoveAll(dir)
	}
	return fmt.Sprintf("postgres://bench@127.0.0.1:%d/postgres?sslmode=disable", port), cleanup, nil
}

func isolatedDB(ctx context.Context, base string) (*pgxpool.Pool, string, func(), error) {
	admin, err := pgxpool.New(ctx, base)
	if err != nil {
		return nil, "", nil, err
	}
	schema := fmt.Sprintf("shen_bench_%d", time.Now().UnixNano())
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		admin.Close()
		return nil, "", nil, err
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, "", nil, err
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	db, err := pgxpool.New(ctx, u.String())
	if err != nil {
		return nil, "", nil, err
	}
	cleanup := func() {
		db.Close()
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		admin.Exec(cctx, "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	}
	return db, u.String(), cleanup, nil
}

// Database-local observation: a transaction's receipt commits or rolls back
// together with its real row writes. Read-only transactions never enter here.
// No scanner code is instrumented. Trigger overhead IS included in all runs.
func installWriteObserver(ctx context.Context, db *pgxpool.Pool) error {
	_, err := db.Exec(ctx, `CREATE TABLE bench_write_transactions(xid bigint PRIMARY KEY,first_relation text NOT NULL);
 CREATE FUNCTION bench_record_write() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
 INSERT INTO bench_write_transactions VALUES(txid_current(),TG_TABLE_NAME) ON CONFLICT DO NOTHING;
 RETURN NULL;
 END $$;`)
	if err != nil {
		return err
	}
	rows, err := db.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname=current_schema() AND tablename<>'bench_write_transactions'`)
	if err != nil {
		return err
	}
	var tables []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		tables = append(tables, name)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, name := range tables {
		if strings.ContainsAny(name, `";`) {
			return fmt.Errorf("unexpected schema table name")
		}
		if _, err = db.Exec(ctx, `CREATE TRIGGER bench_observe_write AFTER INSERT OR UPDATE OR DELETE ON "`+name+`" FOR EACH ROW EXECUTE FUNCTION bench_record_write()`); err != nil {
			return err
		}
	}
	return nil
}
