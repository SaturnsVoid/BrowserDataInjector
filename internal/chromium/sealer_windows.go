//go:build windows

package chromium

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"bdi/internal/cryptoutil"
)

// gcmSealer implements Chrome's v80+ Windows scheme: AES-256-GCM with a random
// 32-byte key stored base64-encoded under the profile's Local State
// os_crypt.encrypted_key field.
type gcmSealer struct{ key []byte }

func (s *gcmSealer) Seal(pt []byte) ([]byte, error) { return cryptoutil.ChromiumGCMEncrypt(s.key, pt) }
func (s *gcmSealer) Mode() string                   { return "chrome-v10-gcm" }

// ensureSealerPlatform loads or creates the Local State key for Windows.
func ensureSealerPlatform(profileDir string, userDataDir string) (Sealer, error) {
	if userDataDir == "" {
		userDataDir = filepath.Dir(profileDir)
	}
	lsPath := filepath.Join(userDataDir, "Local State")
	key, err := loadLocalStateKey(lsPath)
	if err != nil {
		return nil, err
	}
	if key == nil {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := saveLocalStateKey(lsPath, key); err != nil {
			return nil, err
		}
	}
	return &gcmSealer{key: key}, nil
}

type localState struct {
	OSCrypt map[string]any `json:"os_crypt"`
}

// loadLocalStateKey reads and DPAPI-unwraps the Chromium key from Local State.
func loadLocalStateKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st localState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, nil
	}
	enc, _ := st.OSCrypt["encrypted_key"].(string)
	if enc == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, nil
	}
	// The Chromium key is DPAPI-wrapped and prefixed with "DPAPI".
	if len(raw) > 5 && string(raw[:5]) == "DPAPI" {
		unwrapped, err := dpapiUnprotect(raw[5:])
		if err != nil {
			return nil, nil
		}
		raw = unwrapped
	}
	if len(raw) == 32 {
		return raw, nil
	}
	return nil, nil
}

// saveLocalStateKey DPAPI-wraps key and stores it in Local State.
func saveLocalStateKey(path string, key []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var st localState
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &st)
	}
	if st.OSCrypt == nil {
		st.OSCrypt = map[string]any{}
	}
	wrapped, err := dpapiProtect(key)
	if err != nil {
		return fmt.Errorf("dpapi protect: %w", err)
	}
	blob := append([]byte("DPAPI"), wrapped...)
	st.OSCrypt["encrypted_key"] = base64.StdEncoding.EncodeToString(blob)
	out, err := json.MarshalIndent(st, "", "   ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		return fmt.Errorf("write Local State: %w", err)
	}
	return nil
}
