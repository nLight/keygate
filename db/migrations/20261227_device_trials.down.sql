DROP TABLE IF EXISTS device_trials;
DROP INDEX IF EXISTS idx_plans_anonymous_trial;
ALTER TABLE plans DROP COLUMN IF EXISTS anonymous_trial;
