-- Track the last accepted 30-second RFC 6238 TOTP time step per user so a
-- 6-digit TOTP code cannot be replayed within the +/-1 step (90s) skew window
-- or under concurrent verification attempts.
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_totp_step BIGINT;
