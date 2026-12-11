package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"
)

//go:embed apple-app-attestation-root.pem
var appleRootPEM []byte

var (
	attestationNonceOID = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}
	productionAAGUID    = [16]byte{'a', 'p', 'p', 'a', 't', 't', 'e', 's', 't'}
	errInvalidProof     = errors.New("invalid App Attest proof")
)

// appAttestVerifier 校验配置的 Loon 应用身份及当前构建允许的凭证环境。
type appAttestVerifier struct {
	roots   *x509.CertPool
	appIDs  map[[32]byte]string
	decoder cbor.DecMode
}

type attestationObject struct {
	Format   string `cbor:"fmt"`
	AuthData []byte `cbor:"authData"`
	Proof    struct {
		Certificates [][]byte `cbor:"x5c"`
		Receipt      []byte   `cbor:"receipt"`
	} `cbor:"attStmt"`
}

type assertionObject struct {
	Signature []byte `cbor:"signature"`
	AuthData  []byte `cbor:"authenticatorData"`
}

type authenticatorData struct {
	appID        string
	counter      uint32
	appBuild     string
	credentialID []byte
	publicKey    []byte
}

// invalidProofAt 保留对外通用的证明错误，给现有后台日志提供具体校验项。
func invalidProofAt(check string) error {
	return fmt.Errorf("%w: %s", errInvalidProof, check)
}

// newAppAttestVerifier 从显式信任的根证书和 App ID 构建校验器。
func newAppAttestVerifier(roots *x509.CertPool, appIDs []string) (*appAttestVerifier, error) {
	if roots == nil || len(appIDs) == 0 {
		return nil, errors.New("App Attest root and application IDs are required")
	}
	decoder, err := (cbor.DecOptions{
		DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden,
		TagsMd: cbor.TagsForbidden, MaxNestedLevels: 8, MaxArrayElements: 32, MaxMapPairs: 32,
	}).DecMode()
	if err != nil {
		return nil, err
	}
	allowed := make(map[[32]byte]string, len(appIDs))
	for _, appID := range appIDs {
		allowed[sha256.Sum256([]byte(appID))] = appID
	}
	return &appAttestVerifier{roots: roots, appIDs: allowed, decoder: decoder}, nil
}

// attest 校验证书链、nonce、应用身份和凭证 ID，返回证书中的 P-256 公钥。
func (v *appAttestVerifier) attest(proof, keyID []byte, clientHash [32]byte, expectedBuild string, now time.Time) (string, []byte, error) {
	var object attestationObject
	if v.decoder.Unmarshal(proof, &object) != nil {
		return "", nil, invalidProofAt("attestation_cbor")
	}
	if object.Format != "apple-appattest" || len(object.Proof.Receipt) == 0 {
		return "", nil, invalidProofAt("attestation_format_or_receipt")
	}
	auth, err := v.parseAuthData(object.AuthData, true)
	if err != nil {
		return "", nil, err
	}
	if auth.counter != 0 {
		return "", nil, invalidProofAt("registration_counter")
	}
	if !bytes.Equal(auth.credentialID, keyID) {
		return "", nil, invalidProofAt("credential_id_mismatch")
	}
	if auth.appBuild != "" && auth.appBuild != expectedBuild {
		return "", nil, invalidProofAt("bundle_version_mismatch")
	}
	leaf, err := v.verifyChain(object.Proof.Certificates, now)
	if err != nil {
		return "", nil, invalidProofAt("certificate_chain")
	}
	if !verifyCertificateNonce(leaf, proofHash(object.AuthData, clientHash)) {
		return "", nil, invalidProofAt("certificate_nonce_mismatch")
	}
	publicKey, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve != elliptic.P256() {
		return "", nil, invalidProofAt("certificate_public_key_format")
	}
	encoded := elliptic.Marshal(publicKey.Curve, publicKey.X, publicKey.Y)
	digest := sha256.Sum256(encoded)
	if !bytes.Equal(digest[:], keyID) || !bytes.Equal(encoded, auth.publicKey) {
		return "", nil, invalidProofAt("credential_public_key_mismatch")
	}
	return auth.appID, encoded, nil
}

// assert 使用注册时提取的公钥验证下载证明，返回 Apple 签名覆盖的计数器。
func (v *appAttestVerifier) assert(proof []byte, key verifiedKey, clientHash [32]byte, expectedBuild string) (uint32, error) {
	var object assertionObject
	if v.decoder.Unmarshal(proof, &object) != nil {
		return 0, errInvalidProof
	}
	auth, err := v.parseAuthData(object.AuthData, false)
	if err != nil || auth.appID != key.appID || (auth.appBuild != "" && auth.appBuild != expectedBuild) {
		return 0, errInvalidProof
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), key.publicKey)
	if x == nil {
		return 0, errInvalidProof
	}
	nonce := proofHash(object.AuthData, clientHash)
	publicKey := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	// 真机对 nonce 使用 ECDSA/SHA-256 签名。Go 的 VerifyASN1 接收签名摘要。
	digest := sha256.Sum256(nonce[:])
	// 保留对直接以 nonce 作为摘要的既有签名格式的支持。
	if !ecdsa.VerifyASN1(publicKey, digest[:], object.Signature) &&
		!ecdsa.VerifyASN1(publicKey, nonce[:], object.Signature) {
		return 0, errInvalidProof
	}
	return auth.counter, nil
}

// parseAuthData 解析固定认证头、注册凭证及 Apple 可选扩展。
func (v *appAttestVerifier) parseAuthData(data []byte, attestation bool) (authenticatorData, error) {
	if len(data) < 37 {
		return authenticatorData{}, invalidProofAt("authenticator_data_length")
	}
	appID := v.appIDs[[32]byte(data[:32])]
	flags := data[32]
	// Apple 发布的 App Attest 样例即使带有凭证和扩展，也可能清空 WebAuthn 的相应标志。
	if appID == "" {
		return authenticatorData{}, invalidProofAt("app_id_not_allowed")
	}
	// Apple TV 的固定长度断言只带 37 字节认证头，标志为 0x40。
	if !attestation && flags&0xc0 == 0x40 && (flags != 0x40 || len(data) != 37) {
		return authenticatorData{}, invalidProofAt("assertion_flags")
	}
	auth := authenticatorData{appID: appID, counter: binary.BigEndian.Uint32(data[33:37])}
	rest := data[37:]
	if attestation {
		var err error
		rest, err = v.parseCredential(rest, &auth)
		if err != nil {
			return authenticatorData{}, err
		}
	}
	if len(rest) != 0 || flags&0x80 != 0 {
		var extensions map[string]cbor.RawMessage
		if v.decoder.Unmarshal(rest, &extensions) != nil || extensions == nil {
			return authenticatorData{}, invalidProofAt("authenticator_extensions_cbor")
		}
		if raw, exists := extensions["apple_validation_category_01"]; exists {
			if err := v.validateCategory(raw); err != nil {
				return authenticatorData{}, err
			}
		}
		if raw, exists := extensions["apple_bundle_version_01"]; exists {
			if v.decoder.Unmarshal(raw, &auth.appBuild) != nil || auth.appBuild == "" {
				return authenticatorData{}, invalidProofAt("bundle_version_encoding")
			}
		}
	}
	return auth, nil
}

// validateCategory 兼容 Apple 的小端 UInt32 字节串和 CBOR 无符号整数，返回分类校验结果。
func (v *appAttestVerifier) validateCategory(raw cbor.RawMessage) error {
	var category uint32
	var littleEndian []byte
	if err := v.decoder.Unmarshal(raw, &littleEndian); err == nil && len(littleEndian) == 4 {
		category = binary.LittleEndian.Uint32(littleEndian)
	} else if v.decoder.Unmarshal(raw, &category) != nil {
		return invalidProofAt("validation_category_encoding")
	}
	if !allowsAppAttestCategory(category) {
		return invalidProofAt(fmt.Sprintf("validation_category_not_allowed (received=%d)", category))
	}
	return nil
}

// parseCredential 校验当前构建允许的 AAGUID、凭证 ID 和 ES256 COSE 公钥。
func (v *appAttestVerifier) parseCredential(data []byte, auth *authenticatorData) ([]byte, error) {
	if len(data) < 50 || binary.BigEndian.Uint16(data[16:18]) != 32 {
		return nil, invalidProofAt("credential_data_length")
	}
	aaguid := appAttestEnvironmentForAAGUID(data[:16])
	if aaguid != appAttestEnvironment {
		return nil, invalidProofAt(fmt.Sprintf("aaguid_environment_mismatch (expected=%s, received=%s)", appAttestEnvironment, aaguid))
	}
	auth.credentialID = data[18:50]
	var cose struct {
		Type      int    `cbor:"1,keyasint"`
		Algorithm int    `cbor:"3,keyasint"`
		Curve     int    `cbor:"-1,keyasint"`
		X         []byte `cbor:"-2,keyasint"`
		Y         []byte `cbor:"-3,keyasint"`
	}
	rest, err := v.decoder.UnmarshalFirst(data[50:], &cose)
	if err != nil || cose.Type != 2 || cose.Algorithm != -7 || cose.Curve != 1 || len(cose.X) != 32 || len(cose.Y) != 32 {
		return nil, invalidProofAt("credential_public_key_format")
	}
	auth.publicKey = make([]byte, 65)
	auth.publicKey[0] = 4
	copy(auth.publicKey[1:33], cose.X)
	copy(auth.publicKey[33:], cose.Y)
	return rest, nil
}

// appAttestEnvironmentForAAGUID 返回固定的环境标签，便于诊断环境不匹配。
func appAttestEnvironmentForAAGUID(aaguid []byte) string {
	if bytes.Equal(aaguid, productionAAGUID[:]) {
		return "production"
	}
	switch string(aaguid) {
	case "appattestdevelop", "appattestsandbox":
		return "development"
	default:
		return "unknown"
	}
}

// verifyChain 只用随程序发布的 Apple App Attest 根校验叶证书。
func (v *appAttestVerifier) verifyChain(chain [][]byte, now time.Time) (*x509.Certificate, error) {
	if len(chain) < 2 || len(chain) > 4 {
		return nil, errInvalidProof
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || leaf.IsCA {
		return nil, errInvalidProof
	}
	intermediates := x509.NewCertPool()
	for _, der := range chain[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errInvalidProof
		}
		intermediates.AddCert(cert)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: v.roots, Intermediates: intermediates,
		CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return leaf, err
}

// verifyCertificateNonce 核对 Apple 叶证书中显式标签 1 下的 32 字节 nonce。
func verifyCertificateNonce(leaf *x509.Certificate, expected [32]byte) bool {
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(attestationNonceOID) {
			var wrapped struct {
				Nonce []byte `asn1:"explicit,tag:1"`
			}
			rest, err := asn1.Unmarshal(ext.Value, &wrapped)
			return err == nil && len(rest) == 0 && bytes.Equal(wrapped.Nonce, expected[:])
		}
	}
	return false
}

// proofHash 计算 Apple 定义的 SHA-256(authenticatorData || clientDataHash)。
func proofHash(authData []byte, clientHash [32]byte) [32]byte {
	h := sha256.New()
	h.Write(authData)
	h.Write(clientHash[:])
	return [32]byte(h.Sum(nil))
}
