-- MFA hardening (Auth DB). last_used_step is the newest 30-second TOTP step a
-- factor has accepted; a code for that step or an older one is a replay.
-- mfa_attempts counts the codes tried against a session's MFA challenge.

BEGIN;

ALTER TABLE factors ADD COLUMN IF NOT EXISTS last_used_step BIGINT NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS mfa_attempts INTEGER NOT NULL DEFAULT 0;

COMMIT;
