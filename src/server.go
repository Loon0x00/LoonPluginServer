package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cloudflare/circl/kem"
)

const (
	registrationChallengePath = "/v1/app-attest/challenge"
	registrationPath          = "/v1/app-attest/register"
	downloadChallengePath     = "/v1/plugins/download/challenge"
	downloadWebSocketPath     = "/v1/plugins/download/ws"
	encryptedContentType      = "application/vnd.loon.plugin-encrypted"
)

var (
	pluginPathPattern = regexp.MustCompile(`^/[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.lpx$`)
	appBuildPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$`)
	pluginHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errArtifactSize   = errors.New("plugin is empty or exceeds 32 MiB")
)

type pluginServer struct {
	origin       string
	pluginDir    string
	store        *authStore
	verifier     *appAttestVerifier
	secret       []byte
	senderKey    kem.PrivateKey
	senderID     string
	senderPublic string
	work         chan struct{}
	admin        *adminPanel
}

type challengeRequest struct {
	KeyID              string `json:"keyId"`
	AppBuild           string `json:"appBuild"`
	Path               string `json:"path,omitempty"`
	RecipientPublicKey string `json:"recipientPublicKey,omitempty"`
	CachedSHA256       string `json:"cachedSHA256,omitempty"`
}

type proofRequest struct {
	Challenge string `json:"challenge"`
	Proof     string `json:"proof"`
}

// ServeHTTP 分发后台、公开列表和下载授权请求。只有原插件 URL 的授权 POST 返回文件。
func (s *pluginServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if s.admin != nil && (r.URL.Path == "/admin" || strings.HasPrefix(r.URL.Path, "/admin/")) && r.URL.EscapedPath() == r.URL.Path {
		s.admin.ServeHTTP(w, r)
		return
	}
	if r.URL.RawQuery != "" || r.URL.EscapedPath() != r.URL.Path {
		writeError(w, http.StatusBadRequest, "invalid_url")
		return
	}
	switch r.URL.Path {
	case pluginCatalogPath:
		s.servePluginCatalog(w, r)
	case registrationChallengePath:
		if requirePOST(w, r) {
			s.issueChallenge(w, r, registerAction, registerTTL)
		}
	case registrationPath:
		if requirePOST(w, r) {
			s.register(w, r)
		}
	case downloadChallengePath:
		if requirePOST(w, r) {
			s.issueChallenge(w, r, downloadAction, downloadTTL)
		}
	case downloadWebSocketPath:
		s.downloadWebSocket(w, r)
	default:
		if !pluginPathPattern.MatchString(r.URL.Path) {
			writeError(w, http.StatusNotFound, "plugin_not_found")
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			s.describeDownload(w, r.URL.Path)
		case http.MethodPost:
			s.download(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		}
	}
}

// describeDownload 在首次 GET 中返回同源授权入口和应用层服务端公钥。
func (s *pluginServer) describeDownload(w http.ResponseWriter, path string) {
	file, err := s.openPlugin(path)
	if err != nil {
		artifactError(w, err)
		return
	}
	file.Close()
	w.Header().Set("WWW-Authenticate", `Loon-Attest realm="plugin-download", version="1"`)
	writeJSON(w, http.StatusUnauthorized, map[string]any{
		"error": "attestation_required", "v": protocolVersion, "origin": s.origin, "path": path,
		"registrationChallenge": registrationChallengePath, "registration": registrationPath,
		"downloadChallenge": downloadChallengePath, "download": path,
		"webSocket":           downloadWebSocketPath,
		"conditionalDownload": true,
		"serverKeyId":         s.senderID, "serverPublicKey": s.senderPublic,
	})
}

// issueChallenge 生成注册挑战，或为已登记的 key 绑定文件摘要和临时接收公钥。
func (s *pluginServer) issueChallenge(w http.ResponseWriter, r *http.Request, action string, ttl time.Duration) {
	var request challengeRequest
	if !readJSON(w, r, &request, 4096) {
		return
	}
	if _, err := decodeFixed(keyEncoding, request.KeyID, 32); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_key_id")
		return
	}
	if !appBuildPattern.MatchString(request.AppBuild) {
		writeError(w, http.StatusBadRequest, "invalid_app_build")
		return
	}
	var artifact, format string
	var size int
	if action == downloadAction {
		if !pluginPathPattern.MatchString(request.Path) || !validRecipient(request.RecipientPublicKey) ||
			(request.CachedSHA256 != "" && !pluginHashPattern.MatchString(request.CachedSHA256)) {
			writeError(w, http.StatusBadRequest, "invalid_download_request")
			return
		}
		if _, err := s.store.lookup(r.Context(), request.KeyID); err != nil {
			handleAuthError(w, err)
			return
		}
		if !s.takeWork(w) {
			return
		}
		defer s.releaseWork()
		data, digest, err := s.readPlugin(request.Path)
		if err != nil {
			artifactError(w, err)
			return
		}
		artifact, size = digest, len(data)
		format = pluginPayloadFormat(data)
		if format == "" {
			writeError(w, http.StatusUnprocessableEntity, "unsupported_plugin_format")
			return
		}
	} else if request.Path != "" || request.RecipientPublicKey != "" || request.CachedSHA256 != "" {
		writeError(w, http.StatusBadRequest, "invalid_registration_request")
		return
	}
	challenge, err := newChallenge(s.origin, action, request.KeyID, time.Now(), ttl)
	if err != nil {
		internalError(w, err)
		return
	}
	challenge.AppBuild = request.AppBuild
	if action == downloadAction {
		challenge.Path, challenge.SHA256, challenge.Size = request.Path, artifact, size
		challenge.PluginFormat = format
		challenge.NotModified = request.CachedSHA256 == artifact
		challenge.RecipientPublicKey, challenge.ServerKeyID = request.RecipientPublicKey, s.senderID
	}
	token, err := signChallenge(challenge, s.secret)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"challenge": token})
}

// validRecipient 检查临时 X25519 公钥的编码，并拒绝低阶点。
func validRecipient(encoded string) bool {
	raw, err := decodeFixed(wireEncoding, encoded, 32)
	if err != nil {
		return false
	}
	// X25519 的 ECDH 会拒绝全零共享秘密。固定的本地测试标量仅用于校验输入。
	curve := ecdh.X25519()
	key, err := curve.NewPublicKey(raw)
	if err != nil {
		return false
	}
	local, err := curve.NewPrivateKey(make([]byte, 32))
	if err != nil {
		return false
	}
	_, err = local.ECDH(key)
	return err == nil
}

// register 从通过 Apple 校验的证书中提取公钥后完成首次登记。
func (s *pluginServer) register(w http.ResponseWriter, r *http.Request) {
	challenge, digest, proof, ok := s.readProof(w, r, registerAction, 64<<10)
	if !ok || !s.takeWork(w) {
		return
	}
	defer s.releaseWork()
	keyID, err := decodeFixed(keyEncoding, challenge.KeyID, 32)
	if err != nil {
		handleAuthError(w, errChallenge)
		return
	}
	appID, publicKey, err := s.verifier.attest(proof, keyID, digest, challenge.AppBuild, time.Now())
	if err == nil {
		err = s.store.register(r.Context(), challenge, appID, publicKey)
	} else {
		slog.Debug("App Attest registration rejected", "error", err)
	}
	if err != nil {
		handleAuthError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// download 将已授权的加密包写入原插件地址的 HTTP 响应。
func (s *pluginServer) download(w http.ResponseWriter, r *http.Request) {
	_ = s.sendDownload(w, r, func(prefix, ciphertext []byte) error {
		w.Header().Set("Content-Type", encryptedContentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(prefix)+len(ciphertext)))
		if _, err := w.Write(prefix); err != nil {
			return err
		}
		_, err := w.Write(ciphertext)
		return err
	})
}

// sendDownload 验证断言、插件版本及防重放状态，供 HTTP 和 WebSocket 共用。
// w 接收协议错误，r 携带原插件路径和证明，send 发送授权通过后的加密包。
func (s *pluginServer) sendDownload(w http.ResponseWriter, r *http.Request, send func([]byte, []byte) error) error {
	challenge, digest, proof, ok := s.readProof(w, r, downloadAction, 4096)
	if !ok {
		return nil
	}
	if challenge.Path != r.URL.Path || challenge.ServerKeyID != s.senderID {
		writeError(w, http.StatusForbidden, "challenge_target_mismatch")
		return nil
	}
	if !s.takeWork(w) {
		return nil
	}
	defer s.releaseWork()
	key, err := s.store.lookup(r.Context(), challenge.KeyID)
	if err != nil {
		handleAuthError(w, err)
		return nil
	}
	counter, err := s.verifier.assert(proof, key, digest, challenge.AppBuild)
	if err != nil || counter <= key.counter {
		if err == nil {
			err = errReplay
		}
		handleAuthError(w, err)
		return nil
	}
	data, actualDigest, err := s.readPlugin(challenge.Path)
	if err != nil {
		artifactError(w, err)
		return nil
	}
	if len(data) != challenge.Size || actualDigest != challenge.SHA256 ||
		(challenge.PluginFormat != "" && pluginPayloadFormat(data) != challenge.PluginFormat) {
		writeError(w, http.StatusConflict, "plugin_changed")
		return nil
	}
	publicBytes, err := decodeFixed(wireEncoding, challenge.RecipientPublicKey, 32)
	if err != nil {
		handleAuthError(w, errChallenge)
		return nil
	}
	recipient, err := fileKEM.UnmarshalBinaryPublicKey(publicBytes)
	if err != nil {
		handleAuthError(w, errChallenge)
		return nil
	}
	if err := s.store.authorize(r.Context(), challenge, counter); err != nil {
		handleAuthError(w, err)
		return nil
	}
	if challenge.NotModified {
		// 挑战已绑定文件摘要和未修改状态。验证证明后，用同一认证格式保护空载荷。
		data = nil
	}
	prefix, ciphertext, err := encryptPlugin(data, digest, recipient, s.senderID, s.senderKey)
	if err != nil {
		internalError(w, err)
		return nil
	}
	if err := send(prefix, ciphertext); err != nil {
		return err
	}
	if !challenge.NotModified {
		// 内容已发出，统计使用独立超时，不因客户端此时断连而取消写入。
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		if err := s.store.recordDownload(ctx, time.Now()); err != nil {
			slog.Warn("record plugin download", "error", err)
		}
	}
	return nil
}

// pluginPayloadFormat 区分原始插件文本和以 plugin.lpx 为入口的 ZIP 数据。
func pluginPayloadFormat(data []byte) string {
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		return pluginBundle
	}
	if utf8.Valid(data) && bytes.IndexByte(data, 0) == -1 && len(bytes.TrimSpace(data)) > 0 {
		return pluginText
	}
	return ""
}

// readProof 统一限制请求和证明大小，并在执行密码操作前拒绝无效挑战。
func (s *pluginServer) readProof(w http.ResponseWriter, r *http.Request, action string, max int) (challengeData, [32]byte, []byte, bool) {
	var request proofRequest
	var zero [32]byte
	if !readJSON(w, r, &request, int64(wireEncoding.EncodedLen(max)+4608)) {
		if action == registerAction {
			slog.Debug("App Attest registration rejected", "reason", "request_json")
		}
		return challengeData{}, zero, nil, false
	}
	challenge, digest, err := verifyChallenge(request.Challenge, s.origin, action, s.secret, time.Now())
	if err != nil {
		if action == registerAction {
			slog.Debug("App Attest registration rejected", "reason", "invalid_or_expired_challenge")
		}
		handleAuthError(w, err)
		return challengeData{}, zero, nil, false
	}
	proof, err := wireEncoding.DecodeString(request.Proof)
	if err != nil || len(proof) == 0 || len(proof) > max || wireEncoding.EncodeToString(proof) != request.Proof {
		if action == registerAction {
			slog.Debug("App Attest registration rejected", "reason", "invalid_proof_encoding")
		}
		writeError(w, http.StatusBadRequest, "invalid_proof_encoding")
		return challengeData{}, zero, nil, false
	}
	return challenge, digest, proof, true
}

// openPlugin 只打开私有目录中与公开 URL 对应的常规文件，并拒绝链接和超限文件。
func (s *pluginServer) openPlugin(path string) (*os.File, error) {
	if !pluginPathPattern.MatchString(path) {
		return nil, os.ErrNotExist
	}
	filename := filepath.Join(s.pluginDir, path[1:])
	info, err := os.Lstat(filename)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrNotExist
	}
	if info.Size() <= 0 || info.Size() > maxPluginBytes {
		return nil, errArtifactSize
	}
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) {
		file.Close()
		return nil, os.ErrNotExist
	}
	return file, nil
}

// readPlugin 读取和计算同一份文件快照，授权时使用相同的字节用于实际加密。
func (s *pluginServer) readPlugin(path string) ([]byte, string, error) {
	file, err := s.openPlugin(path)
	if err != nil {
		return nil, "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxPluginBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(data) == 0 || len(data) > maxPluginBytes {
		return nil, "", errArtifactSize
	}
	digest := sha256.Sum256(data)
	return data, hex.EncodeToString(digest[:]), nil
}

// takeWork 限制同时执行文件读取、验签或加密的请求数量。
func (s *pluginServer) takeWork(w http.ResponseWriter) bool {
	select {
	case s.work <- struct{}{}:
		return true
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "busy")
		return false
	}
}

// releaseWork 释放当前请求的工作名额。
func (s *pluginServer) releaseWork() { <-s.work }

// requirePOST 对授权接口拒绝其他 HTTP 方法。
func requirePOST(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodPost {
		return true
	}
	w.Header().Set("Allow", "POST")
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
	return false
}

// readJSON 只接受一个受大小限制的 JSON 请求对象。
func readJSON(w http.ResponseWriter, r *http.Request, value any, limit int64) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "expected_json")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(value); err == nil {
		var extra json.RawMessage
		err = decoder.Decode(&extra)
		if errors.Is(err, io.EOF) {
			return true
		}
	}
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large")
	} else {
		writeError(w, http.StatusBadRequest, "invalid_json")
	}
	return false
}

// writeJSON 写入机器可读的协议响应。
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// writeError 返回稳定的错误码，避免泄露证书、密钥和内部文件路径。
func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

// internalError 写入诊断日志，同时仅向客户端报告服务暂不可用。
func internalError(w http.ResponseWriter, err error) {
	slog.Error("plugin server", "error", err)
	writeError(w, http.StatusServiceUnavailable, "server_unavailable")
}

// artifactError 区分不存在、大小超限和文件系统失败。
func artifactError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, os.ErrNotExist):
		writeError(w, http.StatusNotFound, "plugin_not_found")
	case errors.Is(err, errArtifactSize):
		writeError(w, http.StatusUnprocessableEntity, "invalid_plugin_size")
	default:
		internalError(w, err)
	}
}

// handleAuthError 保留客户端可处理的授权状态，其他错误统一报告服务暂不可用。
func handleAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errUnknownKey):
		writeError(w, http.StatusUnauthorized, "key_unregistered")
	case errors.Is(err, errDisabled):
		writeError(w, http.StatusForbidden, "key_disabled")
	case errors.Is(err, errInvalidProof):
		writeError(w, http.StatusForbidden, "invalid_app_attest_proof")
	case errors.Is(err, errRegistered):
		writeError(w, http.StatusConflict, "key_already_registered")
	case errors.Is(err, errReplay):
		writeError(w, http.StatusConflict, "replay")
	case errors.Is(err, errChallenge):
		writeError(w, http.StatusBadRequest, "invalid_or_expired_challenge")
	default:
		internalError(w, err)
	}
}
