//go:build !loon_plugin_attest_test

package main

const appAttestEnvironment = "production"

// allowsAppAttestCategory 接受 TestFlight 和 App Store 的发行分类。
func allowsAppAttestCategory(category uint32) bool {
	return category == 2 || category == 4
}
