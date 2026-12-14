-- Keep the unfunded part of reservations when a balance snapshot falls below
-- in-flight points. Refunds must clear this deficit before releasing credits.
ALTER TABLE hunter_daily_budgets
  ADD COLUMN balance_debt INTEGER NOT NULL DEFAULT 0 CHECK(balance_debt>=0);
-- Older zero balances lost their signed deficit. Pending reservations there
-- cannot safely be refunded until covered by a fresh valid balance snapshot.
UPDATE hunter_daily_budgets SET balance_debt=in_flight WHERE remaining=0 AND in_flight>0;
COMMENT ON COLUMN hunter_daily_budgets.balance_debt IS 'Unfunded reservations hidden by the zero remaining floor; refunds offset this before increasing spendable points';
