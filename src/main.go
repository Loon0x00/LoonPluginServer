package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var appIDPattern = regexp.MustCompile(`^[A-Z0-9]{10}\.[A-Za-z0-9.-]+$`)

// buildVersion 由构建脚本写入版本标签，直接编译源码时显示 dev。
var buildVersion = "dev"

type secretFile struct {
	Version    int    `json:"v"`
	PrivateKey string `json:"hpkePrivateKey"`
	HMACKey    string `json:"challengeHmacKey"`
}

// main 启动密钥初始化命令或插件下载服务。
func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("LoonPluginServer failed", "error", err)
		os.Exit(1)
	}
}

// run 解析子命令，首次部署时用 keygen 创建独立的服务端密钥文件。
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: loon-plugin-server keygen|admin-init|serve (use -h after a command)")
	}
	var err error
	switch args[0] {
	case "keygen":
		flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
		path := flags.String("out", "", "new secret file path")
		if err = flags.Parse(args[1:]); err == nil {
			if *path == "" || flags.NArg() != 0 {
				return errors.New("usage: loon-plugin-server keygen -out /private/path/keys.json")
			}
			err = createSecrets(*path)
		}
	case "serve":
		err = serve(args[1:])
	case "admin-init":
		err = initAdminCommand(args[1:])
	default:
		return errors.New("usage: loon-plugin-server keygen|admin-init|serve (use -h after a command)")
	}
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

// createSecrets 生成 HPKE 和 HMAC 密钥，以 0600 权限独占新建文件。
func createSecrets(path string) error {
	_, sk, err := fileKEM.GenerateKeyPair()
	if err != nil {
		return err
	}
	raw, err := sk.MarshalBinary()
	if err != nil {
		return err
	}
	defer clear(raw)
	hmacKey, err := randomBytes(32)
	if err != nil {
		return err
	}
	defer clear(hmacKey)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	value := secretFile{Version: protocolVersion, PrivateKey: wireEncoding.EncodeToString(raw), HMACKey: wireEncoding.EncodeToString(hmacKey)}
	err = json.NewEncoder(file).Encode(value)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// loadSecrets 读取仅供服务进程使用的本地密钥文件并检查版本和格式。
func loadSecrets(path string) (secretFile, error) {
	var result secretFile
	info, err := os.Lstat(path)
	if err != nil {
		return result, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return result, errors.New("secret file must be a regular file accessible only by its owner")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return result, err
	}
	defer clear(data)
	if json.Unmarshal(data, &result) != nil || result.Version != protocolVersion {
		return result, errors.New("invalid or unsupported secret file")
	}
	return result, nil
}

// parseLogLevel 将管理员指定的日志等级名称 name 转换为 Go 标准库的最低输出等级。
func parseLogLevel(name string) (slog.Level, error) {
	switch strings.ToLower(name) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid log level %q, expected debug, info, warn or error", name)
	}
}

// serve 校验第三方部署的地址和私有路径，并启动受保护的 HTTP 服务。
func serve(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	defaultLogLevel := os.Getenv("LOON_PLUGIN_SERVER_LOG_LEVEL")
	if defaultLogLevel == "" {
		defaultLogLevel = "info"
	}
	logLevelName := flags.String("log-level", defaultLogLevel, "minimum log level: debug, info, warn or error (can also set LOON_PLUGIN_SERVER_LOG_LEVEL)")
	listen := flags.String("listen", "127.0.0.1:8080", "listen address")
	origin := flags.String("origin", "", "public HTTPS origin, such as https://plugins.example.com")
	directory := flags.String("plugins", "", "private directory containing .lpx files")
	database := flags.String("db", "", "local SQLite file path")
	secretPath := flags.String("keys", "", "private secret file created by keygen")
	adminPassword := flags.String("admin-password-file", "", "enable web admin; initialize the default admin only if no account exists")
	webAdmin := flags.Bool("web-admin", false, "enable web admin and prompt for the first account in an interactive terminal")
	localTest := flags.Bool("local-test", false, "enable web admin over direct loopback HTTP for local testing")
	ids := flags.String("app-ids", "ASX2695DJ4.com.ruikq.decar", "comma-separated allowed Apple App IDs")
	tlsCert := flags.String("tls-cert", "", "PEM certificate chain for direct HTTPS")
	tlsKey := flags.String("tls-key", "", "PEM private key for direct HTTPS")
	if err := flags.Parse(args); err != nil {
		return err
	}
	logLevel, err := parseLogLevel(*logLevelName)
	if err != nil {
		return err
	}
	previousLogLevel := slog.SetLogLoggerLevel(logLevel)
	defer slog.SetLogLoggerLevel(previousLogLevel)
	if flags.NArg() != 0 || *directory == "" || *database == "" || *secretPath == "" || (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("serve requires -origin, -plugins, -db and -keys; direct TLS requires both TLS flags")
	}
	if (*adminPassword != "" && (*webAdmin || *localTest)) || (*localTest && (*webAdmin || *tlsCert != "")) {
		return errors.New("choose one admin mode: a password file, web admin, or direct local HTTP testing")
	}
	var publicOrigin string
	if *localTest {
		publicOrigin, err = parseLocalOrigin(*origin, *listen)
	} else {
		publicOrigin, err = parseOrigin(*origin)
	}
	if err != nil {
		return err
	}
	privateDir, err := privatePluginDirectory(*directory, *database, *secretPath, *tlsKey, *adminPassword)
	if err != nil {
		return err
	}
	appIDs := strings.Split(*ids, ",")
	for i, id := range appIDs {
		appIDs[i] = strings.TrimSpace(id)
		if !appIDPattern.MatchString(appIDs[i]) {
			return fmt.Errorf("invalid App Attest application ID: %q", appIDs[i])
		}
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(appleRootPEM) {
		return errors.New("could not load embedded Apple App Attestation root")
	}
	verifier, err := newAppAttestVerifier(roots, appIDs)
	if err != nil {
		return err
	}
	saved, err := loadSecrets(*secretPath)
	if err != nil {
		return err
	}
	senderBytes, err := decodeFixed(wireEncoding, saved.PrivateKey, 32)
	if err != nil {
		return errors.New("invalid server HPKE private key")
	}
	senderKey, err := fileKEM.UnmarshalBinaryPrivateKey(senderBytes)
	clear(senderBytes)
	if err != nil {
		return err
	}
	publicBytes, err := senderKey.Public().MarshalBinary()
	if err != nil {
		return err
	}
	secret, err := decodeFixed(wireEncoding, saved.HMACKey, 32)
	if err != nil {
		return errors.New("invalid challenge HMAC key")
	}
	store, err := openStore(*database)
	if err != nil {
		return err
	}
	defer store.db.Close()
	keyID := sha256.Sum256(publicBytes)
	handler := &pluginServer{origin: publicOrigin, pluginDir: privateDir, verifier: verifier, store: store,
		secret: secret, senderKey: senderKey, senderID: hex.EncodeToString(keyID[:]),
		senderPublic: wireEncoding.EncodeToString(publicBytes), work: make(chan struct{}, 4)}
	var adminURL string
	if *adminPassword != "" || *webAdmin || *localTest {
		if err := ensureAdminAccount(store, *adminPassword); err != nil {
			return err
		}
		handler.admin = newWebAdmin(handler, *localTest)
		adminURL = publicOrigin + "/admin/"
	}
	server := &http.Server{Addr: *listen, Handler: handler,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelError),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 2 * time.Minute, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
	return runHTTPServer(server, store, *tlsCert, *tlsKey, adminURL)
}

// parseLocalOrigin 只允许本机测试模式使用与监听地址完全匹配的 HTTP 回环源。
func parseLocalOrigin(raw, listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	number, portErr := strconv.Atoi(port)
	origin := "http://" + listen
	if err != nil || !net.ParseIP(host).IsLoopback() || portErr != nil || number < 1 || number > 65535 ||
		strconv.Itoa(number) != port || strings.TrimSuffix(raw, "/") != origin {
		return "", errors.New("-local-test requires a numeric loopback listen address and the same HTTP origin")
	}
	return origin, nil
}

// parseOrigin 要求公开地址为根路径 HTTPS 源，挑战不会信任客户端传入的 Host。
func parseOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.ForceQuery ||
		u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("-origin must be an HTTPS origin without a path, credentials, query or fragment")
	}
	return "https://" + strings.ToLower(u.Host), nil
}

// privatePluginDirectory 解析发布目录，并拒绝把私钥或 SQLite 文件置于发布目录内。
func privatePluginDirectory(directory string, privatePaths ...string) (string, error) {
	base, err := filepath.Abs(directory)
	if err != nil {
		return "", err
	}
	base, err = filepath.EvalSymlinks(base)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(base)
	if err != nil || !info.IsDir() {
		return "", errors.New("plugin directory must exist")
	}
	for _, name := range privatePaths {
		if name == "" {
			continue
		}
		abs, err := filepath.Abs(name)
		if err != nil {
			return "", err
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if errors.Is(err, os.ErrNotExist) {
			parent, parentErr := filepath.EvalSymlinks(filepath.Dir(abs))
			if parentErr != nil {
				return "", parentErr
			}
			resolved, err = filepath.Join(parent, filepath.Base(abs)), nil
		}
		if err != nil {
			return "", err
		}
		relative, err := filepath.Rel(base, resolved)
		if err != nil || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))) {
			return "", errors.New("database and secret files must be outside the plugin directory")
		}
	}
	return base, nil
}

// runHTTPServer 在证书与监听均就绪后报告部署成功，并定期清理过期挑战。
func runHTTPServer(server *http.Server, store *authStore, cert, key, adminURL string) error {
	if cert != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return err
		}
		server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{pair}}
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var maintenanceDone = make(chan struct{})
	go func() {
		defer close(maintenanceDone)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := store.cleanup(ctx); err != nil && ctx.Err() == nil {
					slog.Warn("clean expired challenges", "error", err)
				}
			}
		}
	}()
	defer func() { stop(); <-maintenanceDone }()
	serveErr := make(chan error, 1)
	go func() {
		slog.Info("LoonPluginServer listening", "address", listener.Addr().String(), "app_attest", appAttestEnvironment)
		if adminURL != "" {
			fmt.Printf("部署成功\n管理后台：%s\n", adminURL)
		}
		if cert != "" {
			serveErr <- server.ServeTLS(listener, "", "")
		} else {
			serveErr <- server.Serve(listener)
		}
	}()
	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	}
}
