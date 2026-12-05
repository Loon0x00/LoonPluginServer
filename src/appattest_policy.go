//go:build !loon_plugin_attest_test

package main

import "crypto/ecdsa"

const appAttestEnvironment = "production"

// allowsAppAttestCategory 接受 TestFlight 和 App Store 的发行分类。
func allowsAppAttestCategory(category uint32) bool {
	return category == 2 || category == 4
}

// allowsAppAttestAssertionFlags 拒绝 assertion 中的凭证数据标志。
func allowsAppAttestAssertionFlags(flags byte) bool {
	return flags&0x40 == 0
}

// verifyAppAttestAssertion 校验生产环境的下载证明签名。
func verifyAppAttestAssertion(key *ecdsa.PublicKey, digest [32]byte, signature []byte) bool {
	return ecdsa.VerifyASN1(key, digest[:], signature)
}
