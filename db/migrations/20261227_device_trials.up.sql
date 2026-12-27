-- Anonymous trials: one per device and product, with no email and no
-- license key. They are not licenses — a license has an owner to email,
-- to show a portal to and to count as a customer, and these have none.
--
-- A plan opts in. Trial plans that already exist were set up to be sold
-- or handed out by an operator, and must not start giving themselves to
-- anyone who asks. At most one per product, so "the product's trial" is
-- never a guess between two.
ALTER TABLE plans ADD COLUMN IF NOT EXISTS anonymous_trial BOOLEAN NOT NULL DEFAULT false;
CREATE UNIQUE INDEX IF NOT EXISTS idx_plans_anonymous_trial ON plans(product_id) WHERE anonymous_trial;

-- The row outlives the trial: it is the record that this device has had
-- one. It names no plan, so replacing the trial plan does not hand every
-- device a second trial. device_hash is SHA-256 of the product and the
-- device identifier; the identifier itself is not stored.
CREATE TABLE IF NOT EXISTS device_trials (
    id          TEXT PRIMARY KEY,
    product_id  TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    device_hash TEXT NOT NULL,
    started_at  TIMESTAMPTZ NOT NULL,
    ends_at     TIMESTAMPTZ NOT NULL,
    UNIQUE(product_id, device_hash)
);
