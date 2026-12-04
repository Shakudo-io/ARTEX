-- The panel is the sole writer. Runner and reaper receive no DB credentials.
CREATE TABLE IF NOT EXISTS panel_lifecycle (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 state text NOT NULL CHECK (state IN ('active','draining','drained','resuming')),
 generation bigint NOT NULL CHECK (generation >= 0),
 job_key text NOT NULL,
 recovery boolean NOT NULL DEFAULT false
);
INSERT INTO panel_lifecycle(singleton,state,generation,job_key) VALUES (true,'active',0,'') ON CONFLICT (singleton) DO NOTHING;
CREATE TABLE IF NOT EXISTS panel_lifecycle_results (
 job_key text NOT NULL,
 operation text NOT NULL,
 request jsonb NOT NULL,
 result jsonb NOT NULL,
 revoked boolean NOT NULL DEFAULT false,
 PRIMARY KEY(job_key,operation)
);
