package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
)

const (
	purposeBackfillBatch    = 200
	purposeBackfillMax      = 10_000
	purposeBackfillAttempts = 2
)

func purposeContentSHA(rule rulelib.Rule) string {
	if rule.Nuclei != nil && rule.Nuclei.ContentSHA256 != "" {
		return strings.ToLower(rule.Nuclei.ContentSHA256)
	}
	sum := sha256.Sum256([]byte(rule.Template))
	return hex.EncodeToString(sum[:])
}

func purposeMetadataCurrent(rule rulelib.Rule) bool {
	return rule.PolicyClass != "" &&
		rule.PolicyClassVersion == pocpolicy.PurposePolicyVersion &&
		rule.PolicyContentSHA256 == purposeContentSHA(rule)
}

func equalStringSlices(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// refreshRulePurpose fills or upgrades derived purpose evidence for an already
// validated Nuclei rule. Original rules use Nuclei.Metadata; legacy rules
// cannot carry NucleiMetadata, so their derived class is stored in Rule fields.
// The version and content SHA make stale nonempty values detectable. It is
// metadata only and never an execution grant.
func refreshRulePurpose(rule *rulelib.Rule) (bool, error) {
	if rule.Engine != "nuclei" || rule.Kind != "poc" {
		return false, nil
	}
	contentSHA := purposeContentSHA(*rule)
	version := pocpolicy.PurposePolicyVersion
	if rule.Nuclei != nil {
		oldNucleiClass := rule.Nuclei.PurposeClass
		oldNucleiReasons := append([]string(nil), rule.Nuclei.PurposeReasons...)
		oldNucleiRisk := append([]string(nil), rule.Nuclei.RiskFlags...)
		oldTopClass := rule.PolicyClass
		oldTopVersion := rule.PolicyClassVersion
		oldTopContent := rule.PolicyContentSHA256
		oldTopReasons := append([]string(nil), rule.PolicyReasons...)
		oldTopRisk := append([]string(nil), rule.PolicyRiskFlags...)
		assessment := pocpolicy.Annotate(rule)
		if assessment.Blocked {
			return false, errors.New(assessment.BlockReason)
		}
		if rule.Nuclei.PurposeClass == "" {
			return false, errors.New("purpose classification produced no class")
		}
		reasons := append([]string(nil), rule.Nuclei.PurposeReasons...)
		risk := append([]string(nil), rule.Nuclei.RiskFlags...)
		rule.PolicyClass = assessment.Class
		rule.PolicyClassVersion = version
		rule.PolicyContentSHA256 = contentSHA
		rule.PolicyReasons = append([]string(nil), reasons...)
		rule.PolicyRiskFlags = append([]string(nil), risk...)
		changed := oldNucleiClass != assessment.Class ||
			!equalStringSlices(oldNucleiReasons, reasons) ||
			!equalStringSlices(oldNucleiRisk, risk) ||
			oldTopClass != rule.PolicyClass ||
			oldTopVersion != version ||
			oldTopContent != contentSHA ||
			!equalStringSlices(oldTopReasons, reasons) ||
			!equalStringSlices(oldTopRisk, risk)
		return changed, nil
	}
	oldClass := rule.PolicyClass
	oldVersion := rule.PolicyClassVersion
	oldContent := rule.PolicyContentSHA256
	oldReasons := append([]string(nil), rule.PolicyReasons...)
	oldRisk := append([]string(nil), rule.PolicyRiskFlags...)
	purpose, err := pocpolicy.Classify(*rule)
	if err != nil {
		return false, err
	}
	rule.PolicyClass = purpose.Class
	rule.PolicyClassVersion = version
	rule.PolicyContentSHA256 = contentSHA
	rule.PolicyReasons = append([]string(nil), purpose.Reasons...)
	rule.PolicyRiskFlags = append([]string(nil), purpose.RiskFlags...)
	changed := oldClass != rule.PolicyClass ||
		oldVersion != version ||
		oldContent != contentSHA ||
		!equalStringSlices(oldReasons, rule.PolicyReasons) ||
		!equalStringSlices(oldRisk, rule.PolicyRiskFlags)
	return changed, nil
}

func setJSONRaw(root map[string]json.RawMessage, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	root[key] = raw
	return nil
}

// applyPurposeJSON changes only derived purpose fields while preserving every
// other key in the stored rule, including unknown future fields.
func applyPurposeJSON(raw []byte, rule rulelib.Rule) ([]byte, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	if err := setJSONRaw(root, "policy_class", rule.PolicyClass); err != nil {
		return nil, err
	}
	if err := setJSONRaw(root, "policy_class_version", rule.PolicyClassVersion); err != nil {
		return nil, err
	}
	if err := setJSONRaw(root, "policy_content_sha256", rule.PolicyContentSHA256); err != nil {
		return nil, err
	}
	if err := setJSONRaw(root, "policy_reasons", rule.PolicyReasons); err != nil {
		return nil, err
	}
	if err := setJSONRaw(root, "policy_risk_flags", rule.PolicyRiskFlags); err != nil {
		return nil, err
	}
	if rule.Nuclei != nil {
		if nucleiRaw, ok := root["nuclei"]; ok {
			var nuclei map[string]json.RawMessage
			if json.Unmarshal(nucleiRaw, &nuclei) == nil {
				if err := setJSONRaw(nuclei, "purpose_class", rule.Nuclei.PurposeClass); err != nil {
					return nil, err
				}
				if err := setJSONRaw(nuclei, "purpose_reasons", rule.Nuclei.PurposeReasons); err != nil {
					return nil, err
				}
				if err := setJSONRaw(nuclei, "risk_flags", rule.Nuclei.RiskFlags); err != nil {
					return nil, err
				}
				encoded, err := json.Marshal(nuclei)
				if err != nil {
					return nil, err
				}
				root["nuclei"] = encoded
			}
		}
	}
	return json.Marshal(root)
}

// updateRulePurposeCAS writes only derived purpose fields against the exact
// stored JSON that was classified. A concurrent disable, edit or delete makes
// the CAS miss; a bounded retry re-reads the latest row instead of restoring an
// old revision. Rules that disappear are not recreated.
func updateRulePurposeCAS(ctx context.Context, db *pgxpool.Pool, id string, raw []byte) error {
	for attempt := 0; attempt < purposeBackfillAttempts; attempt++ {
		var rule rulelib.Rule
		if json.Unmarshal(raw, &rule) != nil {
			slog.Warn("skip malformed rule purpose metadata", "rule_id", id)
			return nil
		}
		changed, err := refreshRulePurpose(&rule)
		if err != nil {
			slog.Warn("skip unclassifiable rule purpose metadata", "rule_id", id, "error", err)
			return nil
		}
		if !changed {
			return nil
		}
		next, err := applyPurposeJSON(raw, rule)
		if err != nil {
			return fmt.Errorf("encode rule purpose metadata %s: %w", id, err)
		}
		result, err := db.Exec(ctx, `UPDATE rule_library SET rule=$2::jsonb
			WHERE id=$1 AND deleted_at IS NULL AND rule=$3::jsonb`, id, string(next), string(raw))
		if err != nil {
			return fmt.Errorf("store rule purpose metadata %s: %w", id, err)
		}
		if result.RowsAffected() == 1 {
			return nil
		}
		if err = db.QueryRow(ctx, `SELECT rule FROM rule_library WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&raw); errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return fmt.Errorf("reload rule purpose metadata %s: %w", id, err)
		}
	}
	slog.Debug("skip rule purpose metadata after concurrent changes", "rule_id", id)
	return nil
}

// backfillNucleiPurpose is a bounded keyset backfill for libraries created
// before purpose evidence existed and for cached values from older classifier
// versions. It runs before a purpose-class filter so display, count and
// pagination use the same persisted value. Individual invalid rules are
// skipped with a log rather than making the whole library unreadable.
func backfillNucleiPurpose(ctx context.Context, db *pgxpool.Pool) error {
	last := ""
	processed := 0
	for {
		rows, err := db.Query(ctx, `SELECT id,rule FROM rule_library
			WHERE deleted_at IS NULL AND rule->>'engine'='nuclei'
			AND (
				COALESCE(rule->>'policy_class_version','') <> $1
				OR COALESCE(rule->>'policy_content_sha256','') = ''
				OR COALESCE(rule->>'policy_class','') = ''
				OR (rule ? 'nuclei' AND COALESCE(rule#>>'{nuclei,purpose_class}','') = '')
				OR (COALESCE(rule#>>'{nuclei,content_sha256}','') <> ''
					AND COALESCE(rule->>'policy_content_sha256','') <> rule#>>'{nuclei,content_sha256}')
			)
			AND ($2='' OR id>$2) ORDER BY id LIMIT $3`, pocpolicy.PurposePolicyVersion, last, purposeBackfillBatch)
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
			if err = updateRulePurposeCAS(ctx, db, value.id, value.raw); err != nil {
				return err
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
