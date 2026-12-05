package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"
)

const (
	protocolVersion = 1
	registerAction  = "app-attest-register"
	downloadAction  = "plugin-download"
	maxPluginBytes  = 32 << 20
	pluginText      = "text-v1"
	pluginBundle    = "bundle-v1"
	hpkeInfo        = "LoonPluginServer/v1/file-key"
	fileAADPrefix   = "LoonPluginServer/v1/file\x00"
	registerTTL     = 5 * time.Minute
	downloadTTL     = time.Minute
)

var (
	wireEncoding = base64.RawURLEncoding.Strict()
	keyEncoding  = base64.StdEncoding.Strict()
	fileKEM      = hpke.KEM_X25519_HKDF_SHA256.Scheme()
	fileHPKE     = hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)
	errChallenge = errors.New("invalid or expired challenge")
)

// challengeData 保存服务端生成且客户端需直接对原始 JSON 字节计算摘要的字段。
type challengeData struct {
	Version            int    `json:"v"`
	Action             string `json:"action"`
	ID                 string `json:"challengeId"`
	Origin             string `json:"origin"`
	KeyID              string `json:"keyId"`
	AppBuild           string `json:"appBuild"`
	IssuedAt           int64  `json:"issuedAt"`
	ExpiresAt          int64  `json:"expiresAt"`
	Path               string `json:"path,omitempty"`
	SHA256             string `json:"sha256,omitempty"`
	Size               int    `json:"size,omitempty"`
	PluginFormat       string `json:"pluginFormat,omitempty"`
	NotModified        bool   `json:"notModified,omitempty"`
	RecipientPublicKey string `json:"recipientPublicKey,omitempty"`
	ServerKeyID        string `json:"serverKeyId,omitempty"`
}

type fileHeader struct {
	Version      int    `json:"v"`
	ServerKeyID  string `json:"serverKeyId"`
	Encapsulated string `json:"enc"`
	WrappedKey   string `json:"wrappedKey"`
	Nonce        string `json:"nonce"`
}

// newChallenge 填充绑定当前源、用途与登记密钥的挑战字段。
func newChallenge(origin, action, keyID string, now time.Time, ttl time.Duration) (challengeData, error) {
	id, err := randomBytes(32)
	if err != nil {
		return challengeData{}, err
	}
	return challengeData{Version: protocolVersion, Action: action, Origin: origin,
		ID: wireEncoding.EncodeToString(id), KeyID: keyID, IssuedAt: now.Unix(), ExpiresAt: now.Add(ttl).Unix()}, nil
}

// signChallenge 以 Base64URL(JSON).Base64URL(HMAC) 编码挑战，签发阶段无需写库。
func signChallenge(data challengeData, secret []byte) (string, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	return wireEncoding.EncodeToString(raw) + "." + wireEncoding.EncodeToString(challengeMAC(raw, secret)), nil
}

// verifyChallenge 对原始字节验 MAC 并核对用途、源及期限，返回 App Attest 输入摘要。
func verifyChallenge(token, origin, action string, secret []byte, now time.Time) (challengeData, [32]byte, error) {
	var data challengeData
	var hash [32]byte
	if len(token) > 4096 {
		return data, hash, errChallenge
	}
	payload, mac, ok := strings.Cut(token, ".")
	if !ok {
		return data, hash, errChallenge
	}
	raw, err := wireEncoding.DecodeString(payload)
	if err != nil || wireEncoding.EncodeToString(raw) != payload {
		return data, hash, errChallenge
	}
	provided, err := decodeFixed(wireEncoding, mac, sha256.Size)
	if err != nil || !hmac.Equal(challengeMAC(raw, secret), provided) {
		return data, hash, errChallenge
	}
	if json.Unmarshal(raw, &data) != nil || data.Version != protocolVersion || data.Origin != origin ||
		data.Action != action || data.IssuedAt > now.Unix() || data.ExpiresAt <= now.Unix() {
		return data, hash, errChallenge
	}
	return data, sha256.Sum256(raw), nil
}

// challengeMAC 把 HMAC 限定在本协议的挑战签发用途。
func challengeMAC(raw, secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("LoonPluginServer/v1/challenge\x00"))
	mac.Write(raw)
	return mac.Sum(nil)
}

// decodeFixed 校验密钥等固定长度字段，拒绝非规范 Base64 文本。
func decodeFixed(encoding *base64.Encoding, value string, size int) ([]byte, error) {
	if len(value) != encoding.EncodedLen(size) {
		return nil, errors.New("invalid base64 field length")
	}
	data, err := encoding.DecodeString(value)
	if err != nil || len(data) != size || encoding.EncodeToString(data) != value {
		return nil, errors.New("invalid base64 field")
	}
	return data, nil
}

// randomBytes 从系统随机源读取一次性挑战、文件密钥或 nonce。
func randomBytes(size int) ([]byte, error) {
	data := make([]byte, size)
	_, err := rand.Read(data)
	return data, err
}

// encryptPlugin 以 AES-GCM 加密文件，并用 HPKE Auth 向请求绑定的临时公钥封装文件密钥。
func encryptPlugin(data []byte, digest [32]byte, receiver kem.PublicKey, senderKeyID string, senderKey kem.PrivateKey) ([]byte, []byte, error) {
	fileKey, err := randomBytes(32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(fileKey)
	block, err := aes.NewCipher(fileKey)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce, err := randomBytes(gcm.NonceSize())
	if err != nil {
		return nil, nil, err
	}
	sender, err := fileHPKE.NewSender(receiver, []byte(hpkeInfo))
	if err != nil {
		return nil, nil, err
	}
	enc, sealer, err := sender.SetupAuth(rand.Reader, senderKey)
	if err != nil {
		return nil, nil, err
	}
	wrapped, err := sealer.Seal(fileKey, digest[:])
	if err != nil {
		return nil, nil, err
	}
	header, err := json.Marshal(fileHeader{Version: protocolVersion, ServerKeyID: senderKeyID,
		Encapsulated: wireEncoding.EncodeToString(enc), WrappedKey: wireEncoding.EncodeToString(wrapped),
		Nonce: wireEncoding.EncodeToString(nonce)})
	if err != nil {
		return nil, nil, err
	}
	prefix := binary.BigEndian.AppendUint32(nil, uint32(len(header)))
	ciphertext := gcm.Seal(nil, nonce, data, append([]byte(fileAADPrefix), digest[:]...))
	return append(prefix, header...), ciphertext, nil
}
