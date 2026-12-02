package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
)

const (
	purposeBackfillBatch = 200
	purposeBackfillMax   = 10_000
)

// refreshRulePurpose fills derived purpose evidence for an already validated
// Nuclei rule. Original rules use Nuclei.Metadata; legacy rules cannot carry
// NucleiMetadata, so their derived class is stored in Rule.PolicyClass. It is
// metadata only and never an execution grant.
func refreshRulePurpose(rule *rulelib.Rule) (bool, error) {
	if rule.Engine != "nuclei" || rule.Kind != "poc" {
		return false, nil
	}
	if rule.Nuclei != nil {
		if rule.Nuclei.PurposeClass != "" {
			return false, nil
		}
		assessment := pocpolicy.Annotate(rule)
		if assessment.Blocked {
			return false, errors.New(assessment.BlockReason)
		}
		if rule.Nuclei.PurposeClass == "" {
			return false, errors.New("purpose classification produced no class")
		}
		rule.PolicyClass = assessment.Class
		return true, nil
	}
	if rule.PolicyClass != "" {
		return false, nil
	}
	purpose, err := pocpolicy.Classify(*rule)
	if err != nil {
		return false, err
	}
	rule.PolicyClass = purpose.Class
	return true, nil
}

// backfillNucleiPurpose is a bounded keyset backfill for libraries created
// before purpose evidence existed. It runs before a purpose-class filter so
// display, count and pagination use the same persisted value. Individual
// invalid rules are skipped with a log rather than making the whole library
// unreadable; the query remains bounded and never filters after pagination.
func backfillNucleiPurpose(ctx context.Context, db *pgxpool.Pool) error {
	last := ""
	processed := 0
	for {
		rows, err := db.Query(ctx, `SELECT id,rule FROM rule_library
			WHERE deleted_at IS NULL AND rule->>'engine'='nuclei'
			AND COALESCE(NULLIF(rule#>>'{nuclei,purpose_class}',''),NULLIF(rule->>'policy_class','')) IS NULL
			AND ($1='' OR id>$1) ORDER BY id LIMIT $2`, last, purposeBackfillBatch)
		if err != nil {
			return fmt.Errorf("query rule purpose metadata: %w", err)
		}
		type item struct {
			id  string
			raw []byte
		}
		items := make([]item, 0, purposeBackfillBatch)
		for rows.Next() {
			var value item
			if err = rows.Scan(&value.id, &value.raw); err != nil {
				rows.Close()
				return fmt.Errorf("read rule purpose metadata: %w", err)
			}
			items = append(items, value)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return fmt.Errorf("read rule purpose metadata: %w", err)
		}
		if len(items) == 0 {
			return nil
		}
		for _, value := range items {
			last = value.id
			processed++
			var rule rulelib.Rule
			if json.Unmarshal(value.raw, &rule) != nil {
				slog.Warn("skip malformed rule purpose metadata", "rule_id", value.id)
				continue
			}
			changed, err := refreshRulePurpose(&rule)
			if err != nil {
				slog.Warn("skip unclassifiable rule purpose metadata", "rule_id", value.id, "error", err)
				continue
			}
			if !changed {
				continue
			}
			raw, err := json.Marshal(rule)
			if err != nil {
				return fmt.Errorf("encode rule purpose metadata %s: %w", value.id, err)
			}
			if _, err = db.Exec(ctx, `UPDATE rule_library SET rule=$2
				WHERE id=$1 AND deleted_at IS NULL
				AND COALESCE(NULLIF(rule#>>'{nuclei,purpose_class}',''),NULLIF(rule->>'policy_class','')) IS NULL`, value.id, raw); err != nil {
				return fmt.Errorf("store rule purpose metadata %s: %w", value.id, err)
			}
		}
		if len(items) < purposeBackfillBatch {
			return nil
		}
		if processed >= purposeBackfillMax {
			return fmt.Errorf("rule purpose metadata backfill exceeded %d rules", purposeBackfillMax)
		}
	}
}
