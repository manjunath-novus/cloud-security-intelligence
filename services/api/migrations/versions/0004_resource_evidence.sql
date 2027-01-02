-- Historical records have no reliable observation timestamp.
ALTER TABLE "CloudResource"
    ADD COLUMN IF NOT EXISTS "observedAt" timestamptz,
    ADD COLUMN IF NOT EXISTS "lastEvaluation" jsonb;
