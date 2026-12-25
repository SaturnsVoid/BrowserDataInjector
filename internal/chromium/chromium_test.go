package chromium

import (
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"bdi/internal/cryptoutil"
	"bdi/internal/fakedata"
	"bdi/internal/sqlite"
)

func TestInjectCreatesReadableArtifacts(t *testing.T) {
	dir := t.TempDir()
	ds := fakedata.Generate(42, 2, 3, 1)
	o := Options{ProfileDir: filepath.Join(dir, "Default"), UserDataDir: dir, Dataset: &ds}
	if err := Inject(o); err != nil {
		t.Fatal(err)
	}

	// --- Login Data ---
	db, err := sqlite.Open(filepath.Join(o.ProfileDir, "Login Data"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var pw []byte
	var origin, user string
	if err := db.QueryRow(`SELECT origin_url, username_value, password_value FROM logins LIMIT 1`).Scan(&origin, &user, &pw); err != nil {
		t.Fatal(err)
	}
	key, _ := cryptoutil.LinuxChromiumKey()
	block, _ := aes.NewCipher(key)
	dec := cipher.NewCBCDecrypter(block, []byte("                "))
	out := make([]byte, len(pw)-3)
	dec.CryptBlocks(out, pw[3:])
	pad := int(out[len(out)-1])
	gotPW := string(out[:len(out)-pad])
	if gotPW != ds.Logins[0].Password {
		t.Fatalf("login password = %q, want %q", gotPW, ds.Logins[0].Password)
	}

	// --- Cookies ---
	cdb, err := sqlite.Open(filepath.Join(o.ProfileDir, "Cookies"))
	if err != nil {
		t.Fatal(err)
	}
	defer cdb.Close()
	var host, name, val string
	var enc []byte
	if err := cdb.QueryRow(`SELECT host_key, name, value, encrypted_value FROM cookies LIMIT 1`).Scan(&host, &name, &val, &enc); err != nil {
		t.Fatal(err)
	}
	if len(enc) < 3 || string(enc[:3]) != "v10" {
		t.Fatalf("cookie encrypted_value = %x", enc)
	}
	if val != ds.Cookies[0].Value {
		t.Fatalf("cookie value = %q", val)
	}

	// --- Web Data ---
	wdb, err := sqlite.Open(filepath.Join(o.ProfileDir, "Web Data"))
	if err != nil {
		t.Fatal(err)
	}
	defer wdb.Close()
	var n int
	wdb.QueryRow(`SELECT COUNT(*) FROM credit_cards`).Scan(&n)
	if n != len(ds.Cards) {
		t.Fatalf("credit_cards = %d", n)
	}
	wdb.QueryRow(`SELECT COUNT(*) FROM addresses`).Scan(&n)
	if n != len(ds.Addresses) {
		t.Fatalf("addresses = %d", n)
	}
	wdb.QueryRow(`SELECT COUNT(*) FROM address_type_tokens`).Scan(&n)
	if n == 0 {
		t.Fatal("address_type_tokens empty")
	}
	wdb.QueryRow(`SELECT COUNT(*) FROM autofill`).Scan(&n)
	if n != len(ds.Autofill) {
		t.Fatalf("autofill = %d", n)
	}

	// --- History ---
	hdb, err := sqlite.Open(filepath.Join(o.ProfileDir, "History"))
	if err != nil {
		t.Fatal(err)
	}
	defer hdb.Close()
	hdb.QueryRow(`SELECT COUNT(*) FROM urls`).Scan(&n)
	if n == 0 || n > len(ds.History) {
		t.Fatalf("urls = %d", n)
	}
	hdb.QueryRow(`SELECT COUNT(*) FROM visits`).Scan(&n)
	if n == 0 || n > len(ds.History) {
		t.Fatalf("visits = %d", n)
	}

	// --- Bookmarks JSON ---
	b, err := os.ReadFile(filepath.Join(o.ProfileDir, "Bookmarks"))
	if err != nil {
		t.Fatal(err)
	}
	var bk map[string]any
	if err := json.Unmarshal(b, &bk); err != nil {
		t.Fatal(err)
	}
	if bk["version"].(float64) != 1 {
		t.Fatalf("version = %v", bk["version"])
	}
	cs, _ := bk["checksum"].(string)
	if len(cs) != 32 {
		t.Fatalf("checksum = %q", cs)
	}
	roots := bk["roots"].(map[string]any)
	if len(roots) != 3 {
		t.Fatalf("roots = %v", roots)
	}

	// --- Local Storage LevelDB ---
	ldbPath := filepath.Join(o.ProfileDir, "Local Storage", "leveldb")
	if _, err := os.Stat(ldbPath); err != nil {
		t.Fatal(err)
	}
}

func TestInjectIdempotent(t *testing.T) {
	dir := t.TempDir()
	ds := fakedata.Generate(7, 2, 3, 2)
	o := Options{ProfileDir: filepath.Join(dir, "Default"), UserDataDir: dir, Dataset: &ds}
	if err := Inject(o); err != nil {
		t.Fatal(err)
	}
	db, _ := sql.Open("sqlite", filepath.Join(o.ProfileDir, "History"))
	defer db.Close()
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM visits`).Scan(&n)
	if n == 0 {
		t.Fatal("no visits after first inject")
	}
	if err := Inject(o); err != nil {
		t.Fatal(err)
	}
	var n1 int
	db.QueryRow(`SELECT COUNT(*) FROM visits`).Scan(&n1)
	if n1 != n {
		t.Fatalf("visits grew from %d to %d on second run", n, n1)
	}
}
