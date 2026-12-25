// Package browsers locates browser profile directories on Linux and Windows.
package browsers

import (
	"os"
	"path/filepath"
	"runtime"
)

// Browser describes a detectable browser and its profile locations.
type Browser struct {
	Name string
	Kind string // "chromium" or "firefox"
	// Profiles are candidate profile directories (each a Chrome "Default"
	// style dir, or a Firefox profile dir).
	Profiles []string
}

// home returns the current user's home directory, or "" if unavailable.
func home() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return h
}

// exists reports whether p exists on disk.
func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// Detect returns the browsers installed/found on this machine.
func Detect() []Browser {
	if runtime.GOOS == "windows" {
		return detectWindows()
	}
	return detectLinux()
}

// detectLinux returns browsers found in Linux profile locations.
func detectLinux() []Browser {
	h := home()
	cfg := filepath.Join(h, ".config")
	chromiumLike := []struct {
		name string
		dir  string
	}{
		{"Google Chrome", filepath.Join(cfg, "google-chrome")},
		{"Chromium", filepath.Join(cfg, "chromium")},
		{"Microsoft Edge", filepath.Join(cfg, "microsoft-edge")},
		{"Brave", filepath.Join(cfg, "BraveSoftware", "Brave-Browser")},
		{"Vivaldi", filepath.Join(cfg, "vivaldi")},
		{"Opera", filepath.Join(cfg, "opera")},
	}
	var out []Browser
	for _, c := range chromiumLike {
		if !exists(c.dir) {
			continue
		}
		b := Browser{Name: c.name, Kind: "chromium"}
		for _, prof := range chromeProfiles(c.dir) {
			b.Profiles = append(b.Profiles, prof)
		}
		if len(b.Profiles) > 0 {
			out = append(out, b)
		}
	}

	// Firefox
	ffRoot := filepath.Join(h, ".mozilla", "firefox")
	if exists(ffRoot) {
		if profs := firefoxProfiles(ffRoot); len(profs) > 0 {
			out = append(out, Browser{Name: "Mozilla Firefox", Kind: "firefox", Profiles: profs})
		}
	}
	return out
}

// chromeProfiles returns the Default and numbered profile dirs under root.
func chromeProfiles(root string) []string {
	// A Chrome user-data-dir has "Default" and optionally "Profile N" dirs.
	var profs []string
	if exists(filepath.Join(root, "Default")) {
		profs = append(profs, filepath.Join(root, "Default"))
	}
	matches, _ := filepath.Glob(filepath.Join(root, "Profile *"))
	profs = append(profs, matches...)
	return profs
}

// firefoxProfiles returns Firefox profile dirs under root (and snap wrappers).
func firefoxProfiles(root string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var profs []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		if exists(filepath.Join(dir, "prefs.js")) || exists(filepath.Join(dir, "key4.db")) ||
			exists(filepath.Join(dir, "logins.json")) || exists(filepath.Join(dir, "places.sqlite")) {
			profs = append(profs, dir)
		}
	}
	return profs
}

// detectWindows returns browsers found in Windows profile locations.
func detectWindows() []Browser {
	var out []Browser
	local := os.Getenv("LOCALAPPDATA")
	roaming := os.Getenv("APPDATA")
	chromiumLike := []struct {
		name string
		dir  string
	}{
		{"Google Chrome", filepath.Join(local, "Google", "Chrome", "User Data")},
		{"Chromium", filepath.Join(local, "Chromium", "User Data")},
		{"Microsoft Edge", filepath.Join(local, "Microsoft", "Edge", "User Data")},
		{"Brave", filepath.Join(local, "BraveSoftware", "Brave-Browser", "User Data")},
		{"Vivaldi", filepath.Join(local, "Vivaldi", "User Data")},
		{"Opera", filepath.Join(roaming, "Opera Software", "Opera Stable")},
	}
	for _, c := range chromiumLike {
		if !exists(c.dir) {
			continue
		}
		b := Browser{Name: c.name, Kind: "chromium"}
		b.Profiles = append(b.Profiles, chromeProfiles(c.dir)...)
		if len(b.Profiles) > 0 {
			out = append(out, b)
		}
	}
	ffRoot := filepath.Join(roaming, "Mozilla", "Firefox", "Profiles")
	if exists(ffRoot) {
		if profs := firefoxProfiles(ffRoot); len(profs) > 0 {
			out = append(out, Browser{Name: "Mozilla Firefox", Kind: "firefox", Profiles: profs})
		}
	}
	return out
}
