package main

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/mattn/go-sqlite3"
)

var (
	errUnknownKey = errors.New("App Attest key is unregistered")
	errDisabled   = errors.New("App Attest key is disabled")
	errRegistered = errors.New("App Attest key is already registered")
	errReplay     = errors.New("challenge or assertion has already been used")
)

type verifiedKey struct {
	appID     string
	publicKey []byte
	counter   uint32
}

type authStore struct {
	db *sql.DB
}

// openStore 初始化本机 SQLite 文件，事务提交使用 WAL 和 FULL 同步。
func openStore(path string) (*authStore, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: abs, RawQuery: "_journal_mode=WAL&_synchronous=FULL&_busy_timeout=5000&_txlock=immediate"}
	db, err := sql.Open("sqlite3", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS app_attest_keys (
			key_id TEXT PRIMARY KEY NOT NULL,
			app_id TEXT NOT NULL,
			public_key BLOB NOT NULL CHECK (length(public_key) = 65),
			counter INTEGER NOT NULL CHECK (counter BETWEEN 0 AND 4294967295),
			active INTEGER NOT NULL CHECK (active IN (0, 1)),
			registered_at INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS app_attest_keys_registered_at ON app_attest_keys(registered_at);
		CREATE TABLE IF NOT EXISTS used_challenges (
			challenge_id TEXT PRIMARY KEY NOT NULL,
			expires_at INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS used_challenges_expiry ON used_challenges(expires_at);
		CREATE TABLE IF NOT EXISTS admin_account (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			username TEXT NOT NULL,
			password_salt BLOB NOT NULL CHECK (length(password_salt) = 16),
			password_hash BLOB NOT NULL CHECK (length(password_hash) = 32)
		);
		CREATE TABLE IF NOT EXISTS daily_downloads (
			day_start INTEGER PRIMARY KEY,
			download_count INTEGER NOT NULL CHECK (download_count > 0)
		);
	`); err != nil {
		db.Close()
		return nil, err
	}
	return &authStore{db: db}, nil
}

// lookup 返回已经登记且启用的密钥及服务器最后接受的计数器。
func (s *authStore) lookup(ctx context.Context, keyID string) (verifiedKey, error) {
	var key verifiedKey
	var active bool
	err := s.db.QueryRowContext(ctx, `SELECT app_id, public_key, counter, active
		FROM app_attest_keys WHERE key_id = ?`, keyID).Scan(&key.appID, &key.publicKey, &key.counter, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return verifiedKey{}, errUnknownKey
	}
	if err != nil {
		return verifiedKey{}, err
	}
	if !active {
		return verifiedKey{}, errDisabled
	}
	return key, nil
}

// register 同时消费注册挑战和登记公钥，重复请求不会重置旧计数器。
func (s *authStore) register(ctx context.Context, challenge challengeData, appID string, publicKey []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	if err := useChallenge(ctx, tx, challenge, now); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO app_attest_keys
		(key_id, app_id, public_key, counter, active, registered_at) VALUES (?, ?, ?, 0, 1, ?)
		ON CONFLICT(key_id) DO NOTHING`, challenge.KeyID, appID, publicKey, now)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errRegistered
	}
	return tx.Commit()
}

// authorize 在一个事务里消费下载挑战并提高计数器，仅提交成功后才允许发包。
func (s *authStore) authorize(ctx context.Context, challenge challengeData, counter uint32) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := useChallenge(ctx, tx, challenge, time.Now().Unix()); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE app_attest_keys SET counter = ?
		WHERE key_id = ? AND active = 1 AND counter < ?`, counter, challenge.KeyID, counter)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errReplay
	}
	return tx.Commit()
}

// useChallenge 在持有写事务后再次确认有效期，并依靠主键约束禁止重复消费。
func useChallenge(ctx context.Context, tx *sql.Tx, challenge challengeData, now int64) error {
	if challenge.ExpiresAt <= now {
		return errChallenge
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO used_challenges (challenge_id, expires_at) VALUES (?, ?)`,
		challenge.ID, challenge.ExpiresAt)
	var sqliteErr sqlite3.Error
	if errors.As(err, &sqliteErr) && sqliteErr.ExtendedCode == sqlite3.ErrConstraintPrimaryKey {
		return errReplay
	}
	return err
}

// cleanup 删除超过有效期的消费记录，登记公钥和计数器持续保留。
func (s *authStore) cleanup(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM used_challenges WHERE expires_at <= ?`, time.Now().Unix())
	return err
}
