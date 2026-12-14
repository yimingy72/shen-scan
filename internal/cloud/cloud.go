package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/aliyun/alibaba-cloud-sdk-go/services/cms"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/vpc"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanplatform/internal/control"
)

const cloudSchema = `
CREATE TABLE IF NOT EXISTS cloud_instances (
  instance_id text PRIMARY KEY,
  provider text NOT NULL,
  pool_id text NOT NULL DEFAULT '',
  state text NOT NULL,
  generation bigint NOT NULL,
  operation_key text NOT NULL DEFAULT '',
  drain_started timestamptz,
  missing_confirmations integer NOT NULL DEFAULT 0,
  release_confirmed boolean NOT NULL DEFAULT false,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS cloud_operations (
  idempotency_key text PRIMARY KEY,
  provider text NOT NULL,
  pool_id text NOT NULL DEFAULT '',
  operation text NOT NULL,
  state text NOT NULL,
  generation bigint NOT NULL DEFAULT 0,
  amount integer NOT NULL DEFAULT 0,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  error text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS cloud_provider_settings (
  provider text PRIMARY KEY,
  settings jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS cloud_account_settings (
  provider text PRIMARY KEY,
  settings jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE cloud_instances ADD COLUMN IF NOT EXISTS pool_id text NOT NULL DEFAULT '';
ALTER TABLE cloud_instances ADD COLUMN IF NOT EXISTS operation_key text NOT NULL DEFAULT '';
ALTER TABLE cloud_instances ADD COLUMN IF NOT EXISTS drain_started timestamptz;
ALTER TABLE cloud_instances ADD COLUMN IF NOT EXISTS missing_confirmations integer NOT NULL DEFAULT 0;
ALTER TABLE cloud_instances ADD COLUMN IF NOT EXISTS release_confirmed boolean NOT NULL DEFAULT false;
ALTER TABLE cloud_instances ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE cloud_operations ADD COLUMN IF NOT EXISTS pool_id text NOT NULL DEFAULT '';
ALTER TABLE cloud_operations ADD COLUMN IF NOT EXISTS generation bigint NOT NULL DEFAULT 0;
ALTER TABLE cloud_operations ADD COLUMN IF NOT EXISTS amount integer NOT NULL DEFAULT 0;
ALTER TABLE cloud_operations ADD COLUMN IF NOT EXISTS error text NOT NULL DEFAULT '';
ALTER TABLE cloud_operations ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX IF NOT EXISTS cloud_instances_pool_idx ON cloud_instances(provider,pool_id,state);
CREATE INDEX IF NOT EXISTS cloud_operations_active_idx ON cloud_operations(provider,pool_id,operation,state,updated_at);
`

type controller struct {
	ctx        context.Context
	cancel     context.CancelFunc
	db         *pgxpool.Pool
	server     *control.Server
	cfg        config
	configErr  error
	ecs        *ecs.Client
	cms        *cms.Client
	vpc        *vpc.Client
	cfgMu      sync.RWMutex
	reconcile  sync.Mutex
	wg         sync.WaitGroup
	account    accountSettings
	pkgScanner *packageScanner
}

func (c *controller) scanner() *packageScanner {
	c.cfgMu.RLock()
	s := c.pkgScanner
	c.cfgMu.RUnlock()
	if s != nil {
		return s
	}
	c.cfgMu.Lock()
	if c.pkgScanner == nil {
		c.pkgScanner = newPackageScanner()
	}
	s = c.pkgScanner
	c.cfgMu.Unlock()
	return s
}

// Start installs the selected provider and starts periodic pool reconciliation.
// When SCAN_CLOUD_PROVIDER is unset or "auto", Start activates Alibaba Cloud
// automatically if a saved account exists in the database, or falls back to
// manual mode until an administrator configures Alibaba Cloud in the UI.
func Start(ctx context.Context, databaseURL string, server *control.Server) (close func(), err error) {
	if server == nil {
		return nil, errors.New("control server is required")
	}
	cfg, cfgErr := configFromEnv()
	if cfg.providerMode != "auto" && cfg.providerMode != "manual" && cfg.providerMode != "aliyun" {
		return nil, cfgErr
	}
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("open cloud database: %w", err)
	}
	if err = db.Ping(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping cloud database: %w", err)
	}
	if _, err = db.Exec(ctx, cloudSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate cloud database: %w", err)
	}
	hints := server.RuntimeHints()
	if hints.DownloadDir != "" {
		cfg.downloadDir = hints.DownloadDir
	}
	if hints.TLSCertFile != "" {
		cfg.tlsCertFile = hints.TLSCertFile
	}
	scanner := newPackageScanner()
	var account accountSettings
	if !cfg.isManualLocked() {
		var saved bool
		account, saved, err = loadAccount(ctx, db, &cfg)
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("load cloud account: %w", err)
		}
		if saved {
			cfg.provider = "aliyun"
		}
		stored, hasStored, err := readStoredSettings(ctx, db)
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("load cloud settings: %w", err)
		}
		if hasStored {
			applyStoredSettings(stored, &cfg)
		}
		cfg.resolveRuntime(ctx, scanner, control.RequestOrigin{}, true)
		if cfg.envPoolID == "" && cfg.dbPoolID == "" && cfg.poolID != "" {
			cfg.dbPoolID = cfg.poolID
			nextSettings := stored
			nextSettings.PoolID = cfg.poolID
			if raw, mErr := json.Marshal(nextSettings); mErr == nil {
				_, _ = db.Exec(ctx, `INSERT INTO cloud_provider_settings(provider,settings) VALUES('aliyun',$1)
					ON CONFLICT(provider) DO UPDATE SET settings=EXCLUDED.settings,updated_at=now()`, raw)
			}
		}
		if cfg.provider == "aliyun" {
			cfgErr = cfg.validate()
		} else {
			cfgErr = cfg.envParseErr
		}
	}
	cloudCtx, cancel := context.WithCancel(ctx)
	c := &controller{
		ctx:        cloudCtx,
		cancel:     cancel,
		db:         db,
		server:     server,
		cfg:        cfg,
		configErr:  cfgErr,
		account:    account,
		pkgScanner: scanner,
	}
	if cfg.provider == "aliyun" && cfgErr == nil {
		c.ecs, c.cms, c.vpc, c.configErr = newAliyunClients(cfg)
	}
	server.SetPoolProvider(cfg.provider, c.configured, c.Reconcile)
	server.SetCloudSetup(c.Setup)
	server.SetCloudAdmin(c.adminSettings)
	skipInitial := false
	if cfg.provider == "manual" {
		initCtx, initCancel := context.WithTimeout(ctx, 5*time.Second)
		if pool, poolErr := c.loadPool(initCtx); poolErr == nil {
			_ = c.Reconcile(initCtx, pool)
			skipInitial = true
		}
		initCancel()
	}
	c.wg.Add(1)
	go c.loop(skipInitial)
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			c.wg.Wait()
			db.Close()
		})
	}, nil
}

func (c *controller) configured() bool {
	c.cfgMu.RLock()
	defer c.cfgMu.RUnlock()
	return c.cfg.provider == "manual" || (c.configErr == nil && c.cfg.readyError() == nil)
}

func (c *controller) tryLockReconcile(ctx context.Context, maxWait time.Duration) bool {
	if c.reconcile.TryLock() {
		return true
	}
	if maxWait <= 0 {
		return false
	}
	deadline := time.NewTimer(maxWait)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return c.reconcile.TryLock()
		case <-ticker.C:
			if c.reconcile.TryLock() {
				return true
			}
		}
	}
}

func (c *controller) loop(skipInitial bool) {
	defer c.wg.Done()
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	if skipInitial {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
		}
	}
	for {
		pool, err := c.loadPool(c.ctx)
		if err != nil {
			slog.Error("load worker pool for cloud reconcile", "error", err)
		} else {
			ctx, cancel := context.WithTimeout(c.ctx, 90*time.Second)
			_ = c.Reconcile(ctx, pool)
			cancel()
		}
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *controller) loadPool(ctx context.Context) (control.Pool, error) {
	var pool control.Pool
	err := c.db.QueryRow(ctx, `SELECT desired_workers,enabled,generation,healthy_workers,starting_workers,
		draining_workers,provider,configured,error FROM worker_pool WHERE singleton`).Scan(
		&pool.DesiredWorkers, &pool.Enabled, &pool.Generation, &pool.HealthyWorkers, &pool.StartingWorkers,
		&pool.DrainingWorkers, &pool.Provider, &pool.Configured, &pool.Error)
	return pool, err
}

// Reconcile is safe to call from both the API-triggered path and the periodic loop.
func (c *controller) Reconcile(ctx context.Context, pool control.Pool) error {
	if !c.reconcile.TryLock() {
		return nil
	}
	defer c.reconcile.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	// API-triggered callbacks are snapshots. Re-read after taking the lock so a
	// delayed reconcile cannot create against an older enabled/generation value.
	fresh, err := c.loadPool(ctx)
	if err != nil {
		return err
	}
	pool = fresh
	c.cfgMu.RLock()
	cfg := c.cfg
	cfgErr := c.configErr
	c.cfgMu.RUnlock()

	if cfg.provider == "aliyun" && cfgErr != nil && cfg.providerMode != "" {
		cfg.resolveRuntime(ctx, c.scanner(), control.RequestOrigin{}, false)
		if newErr := cfg.validate(); newErr == nil {
			if ec, cm, vp, cliErr := newAliyunClients(cfg); cliErr == nil {
				c.cfgMu.Lock()
				c.cfg = cfg
				c.configErr = nil
				c.ecs, c.cms, c.vpc = ec, cm, vp
				c.cfgMu.Unlock()
				cfgErr = nil
			}
		} else {
			cfgErr = newErr
		}
	}
	if cfgErr != nil {
		return c.server.UpdatePoolRuntime(ctx, cfg.provider, false, pool.HealthyWorkers, pool.StartingWorkers, pool.DrainingWorkers, safeAccountError(cfgErr, cfg).Error())
	}
	if cfg.provider == "manual" {
		return c.reconcileManual(ctx, pool)
	}
	if err := cfg.readyError(); err != nil {
		return c.server.UpdatePoolRuntime(ctx, "aliyun", false, pool.HealthyWorkers, pool.StartingWorkers, pool.DrainingWorkers, err.Error())
	}
	return c.reconcileAliyun(ctx, pool)
}

func (c *controller) reconcileManual(ctx context.Context, pool control.Pool) error {
	if !pool.Enabled {
		_, _ = c.db.Exec(ctx, `UPDATE workers SET status='draining' WHERE status IN ('ready','running')`)
	} else {
		_, _ = c.db.Exec(ctx, `UPDATE workers
			SET spec = spec - 'drain_reason' - 'termination_at',
			    status = CASE WHEN status='draining' AND COALESCE(spec->>'drain_reason','') IN ('', 'worker pool disabled') AND COALESCE(spec->>'termination_at','')='' THEN CASE WHEN current_task_id IS NOT NULL THEN 'running' ELSE 'ready' END ELSE status END
			WHERE COALESCE(spec->>'drain_reason','')='worker pool disabled' OR (status='draining' AND COALESCE(spec->>'drain_reason','')='' AND COALESCE(spec->>'termination_at','')='')`)
	}
	workers, err := c.server.WorkerInstances(ctx)
	if err != nil {
		_ = c.server.UpdatePoolRuntime(ctx, "manual", true, pool.HealthyWorkers, pool.StartingWorkers, pool.DrainingWorkers, err.Error())
		return err
	}
	healthy, draining := 0, 0
	for _, worker := range workers {
		switch worker.Status {
		case "ready", "running":
			healthy++
		case "draining":
			draining++
		}
	}
	quotaError := ""
	allocations, err := c.server.UnknownWorkerQuotas(ctx)
	if err != nil {
		quotaError = "load unknown worker allocations: " + err.Error()
	} else {
		for _, allocation := range allocations {
			if !allocation.RevokeDeadline.IsZero() && time.Now().After(allocation.RevokeDeadline) {
				quotaError = "blocked_quota_unknown: manual worker stop requires confirmation; target allocations remain reserved"
				break
			}
		}
	}
	return c.server.UpdatePoolRuntime(ctx, "manual", true, healthy, 0, draining, quotaError)
}

func joinErrors(errs ...error) string {
	parts := make([]string, 0, len(errs))
	for _, err := range errs {
		if err != nil {
			// Filter each SDK error while its type is still available, before
			// aggregation turns it into an ordinary string error.
			parts = append(parts, shortError(err))
		}
	}
	return strings.Join(parts, "; ")
}
