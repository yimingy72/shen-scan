-- Existing spent values include conservative reservations, not confirmed
-- upstream billing. Preserve them and all cooldowns; do not invent history.
ALTER TABLE hunter_daily_budgets
  ADD COLUMN confirmed_spent INTEGER NOT NULL DEFAULT 0 CHECK(confirmed_spent>=0),
  ADD COLUMN settlement_adjustment INTEGER NOT NULL DEFAULT 0;
COMMENT ON COLUMN hunter_daily_budgets.reserved IS 'Cumulative local point reservations, not actual upstream charges';
COMMENT ON COLUMN hunter_daily_budgets.spent IS 'Conservative budget used, including in-flight and unknown charges';
COMMENT ON COLUMN hunter_daily_budgets.confirmed_spent IS 'Only explicit upstream consumption evidence since migration 053';
COMMENT ON COLUMN hunter_daily_budgets.settlement_adjustment IS 'Signed cumulative corrections from confirmed settlement; protects concurrent balance snapshots';
