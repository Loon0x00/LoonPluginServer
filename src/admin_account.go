package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
	"golang.org/x/term"
)

var (
	errAdminUnconfigured = errors.New("administrator account is not configured")
	errAdminConfigured   = errors.New("administrator account already exists")
	adminUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$`)
)

const minAdminPasswordChars = 8

type adminAccount struct {
	username string
	salt     []byte
	hash     []byte
}

// initAdminCommand 从部署终端或私有密码文件读取管理员账号，并写入 SQLite。
func initAdminCommand(args []string) error {
	flags := flag.NewFlagSet("admin-init", flag.ContinueOnError)
	database := flags.String("db", "", "local SQLite file used by serve")
	username := flags.String("username", "", "administrator username")
	passwordFile := flags.String("password-file", "", "private file containing the administrator password")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *database == "" || (*username == "") != (*passwordFile == "") {
		return errors.New("admin-init requires -db and optionally both -username and -password-file")
	}
	store, err := openStore(*database)
	if err != nil {
		return err
	}
	defer store.db.Close()
	if *passwordFile == "" {
		return ensureAdminAccount(store, "")
	}
	account, err := readAdminCredentials(*username, *passwordFile)
	if err != nil {
		return err
	}
	defer clear(account.hash)
	return store.insertAdmin(context.Background(), account)
}

// readTerminalAdminCredentials 只在实际终端提示用户，并通过终端隐藏密码输入。
func readTerminalAdminCredentials() (adminAccount, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return adminAccount{}, errors.New("管理员尚未设置。请在终端启动服务，或使用 admin-init -username 和 -password-file 预置账号")
	}
	return promptAdminCredentials(os.Stdin, os.Stdout, func() ([]byte, error) {
		return term.ReadPassword(fd)
	})
}

// promptAdminCredentials 按顺序读取用户名、密码和确认密码。readPassword 负责无回显输入。
func promptAdminCredentials(input io.Reader, output io.Writer, readPassword func() ([]byte, error)) (adminAccount, error) {
	reader := bufio.NewReader(input)
	var username string
	for {
		fmt.Fprint(output, "请输入后台管理员账号：")
		line, err := reader.ReadString('\n')
		if err != nil {
			return adminAccount{}, err
		}
		username = strings.TrimSpace(line)
		if adminUsernamePattern.MatchString(username) {
			break
		}
		fmt.Fprintln(output, "账号需为 3 至 32 个字符，以字母或数字开头，可使用字母、数字、点、下划线和连字符。")
	}
	for {
		fmt.Fprintf(output, "请输入后台管理员密码（至少 %d 个字符）：", minAdminPasswordChars)
		password, err := readPassword()
		fmt.Fprintln(output)
		if err != nil {
			clear(password)
			return adminAccount{}, err
		}
		if !validAdminPassword(string(password)) || bytes.ContainsAny(password, "\r\n") {
			clear(password)
			fmt.Fprintf(output, "请输入至少 %d 个字符、最多 256 字节的密码。\n", minAdminPasswordChars)
			continue
		}
		fmt.Fprint(output, "请再次输入密码：")
		confirmation, err := readPassword()
		fmt.Fprintln(output)
		matched := bytes.Equal(password, confirmation)
		clear(confirmation)
		if err != nil {
			clear(password)
			return adminAccount{}, err
		}
		if matched {
			account, err := createAdminAccount(username, string(password))
			clear(password)
			return account, err
		}
		clear(password)
		fmt.Fprintln(output, "两次输入的密码不一致，请重新输入。")
	}
}

// readAdminCredentials 读取仅供服务器用户访问的单行密码文件，并生成可入库的账户。
func readAdminCredentials(username, file string) (adminAccount, error) {
	if !adminUsernamePattern.MatchString(username) {
		return adminAccount{}, errors.New("admin username must contain 3 to 32 letters, digits, dots, underscores or hyphens and start with a letter or digit")
	}
	info, err := os.Lstat(file)
	if err != nil {
		return adminAccount{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return adminAccount{}, errors.New("admin password file must be a regular file accessible only by its owner")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return adminAccount{}, err
	}
	defer clear(raw)
	password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if !validAdminPassword(password) || strings.ContainsAny(password, "\r\n") {
		return adminAccount{}, fmt.Errorf("admin password must be a single line with at least %d characters and at most 256 bytes", minAdminPasswordChars)
	}
	return createAdminAccount(username, password)
}

// ensureAdminAccount 保留已设置的账号，空库从部署终端或兼容密码文件初始化。
func ensureAdminAccount(store *authStore, passwordFile string) error {
	ctx := context.Background()
	_, err := store.readAdmin(ctx)
	if !errors.Is(err, errAdminUnconfigured) {
		return err
	}
	var account adminAccount
	if passwordFile == "" {
		account, err = readTerminalAdminCredentials()
	} else {
		account, err = readAdminCredentials("admin", passwordFile)
	}
	if err != nil {
		return err
	}
	defer clear(account.hash)
	err = store.insertAdmin(ctx, account)
	if errors.Is(err, errAdminConfigured) {
		return nil
	}
	return err
}

// readAdmin 读取唯一管理员的账号与经加盐处理的密码摘要。
func (s *authStore) readAdmin(ctx context.Context) (adminAccount, error) {
	var account adminAccount
	err := s.db.QueryRowContext(ctx, `SELECT username, password_salt, password_hash FROM admin_account WHERE id = 1`).
		Scan(&account.username, &account.salt, &account.hash)
	if errors.Is(err, sql.ErrNoRows) {
		return adminAccount{}, errAdminUnconfigured
	}
	return account, err
}

// insertAdmin 只允许首次创建账号，竞争或重复设置时保留已保存的账号。
func (s *authStore) insertAdmin(ctx context.Context, account adminAccount) error {
	result, err := s.db.ExecContext(ctx, `INSERT INTO admin_account (id, username, password_salt, password_hash)
		VALUES (1, ?, ?, ?) ON CONFLICT(id) DO NOTHING`, account.username, account.salt, account.hash)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return errAdminConfigured
	}
	return err
}

// createAdminAccount 生成独立随机盐并对新密码计算 scrypt 摘要。
func createAdminAccount(username, password string) (adminAccount, error) {
	salt, err := randomBytes(16)
	if err != nil {
		return adminAccount{}, err
	}
	hash, err := adminPasswordHash(password, salt)
	return adminAccount{username: username, salt: salt, hash: hash}, err
}

// matches 核对账号和密码，避免存储或回传密码原文。
func (a adminAccount) matches(username, password string) (bool, error) {
	hash, err := adminPasswordHash(password, a.salt)
	if err != nil {
		return false, err
	}
	defer clear(hash)
	return subtle.ConstantTimeCompare(hash, a.hash) == 1 && username == a.username, nil
}

// adminPasswordHash 使用固定的 scrypt 参数生成 32 字节摘要。
func adminPasswordHash(password string, salt []byte) ([]byte, error) {
	raw := []byte(password)
	defer clear(raw)
	return scrypt.Key(raw, salt, 1<<15, 8, 3, 32)
}

// validAdminPassword 限制首次设置的密码长度，同时接受空格和 Unicode 文本。
func validAdminPassword(value string) bool {
	return len(value) <= 256 && utf8.ValidString(value) && utf8.RuneCountInString(value) >= minAdminPasswordChars && strings.TrimSpace(value) != ""
}
