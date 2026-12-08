CREATE TABLE IF NOT EXISTS app_attest_keys (
    key_id TEXT PRIMARY KEY NOT NULL,
    app_id TEXT NOT NULL,
    public_key BLOB NOT NULL CHECK (length(public_key) = 65),
    counter INTEGER NOT NULL CHECK (counter BETWEEN 0 AND 4294967295),
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    registered_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS used_download_challenges (
    challenge_id TEXT PRIMARY KEY NOT NULL,
    key_id TEXT NOT NULL REFERENCES app_attest_keys(key_id),
    counter INTEGER NOT NULL CHECK (counter BETWEEN 1 AND 4294967295),
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS used_download_challenges_expiry
    ON used_download_challenges(expires_at);

-- 服务端验签通过后执行普通 INSERT。挑战消费和计数器推进同属这个语句。
CREATE TRIGGER IF NOT EXISTS consume_download_challenge
AFTER INSERT ON used_download_challenges
BEGIN
    UPDATE app_attest_keys SET counter = NEW.counter
    WHERE key_id = NEW.key_id AND active = 1 AND counter < NEW.counter
        AND NEW.expires_at > unixepoch();
    SELECT CASE WHEN changes() <> 1 THEN RAISE(ABORT, 'download_authorization_rejected') END;
END;
