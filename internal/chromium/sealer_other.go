//go:build !windows

package chromium

// ensureSealerPlatform on non-Windows (Linux, darwin) uses the legacy v10
// AES-128-CBC scheme, which requires no OS keyring or DPAPI and is what Chrome
// itself falls back to when the OS keyring is unavailable.
func ensureSealerPlatform(profileDir string, userDataDir string) (Sealer, error) {
	return NewLegacySealer()
}
