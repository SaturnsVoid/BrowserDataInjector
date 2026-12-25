// Package chromium injects generated fake data into Chromium-family browser
// profiles (Chrome, Chromium, Edge, Brave, Vivaldi, Opera).
package chromium

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bdi/internal/cryptoutil"
	"bdi/internal/fakedata"
	"bdi/internal/sqlite"
)

// chromeEpochDelta is the number of microseconds between 1601-01-01 UTC and
// the Unix epoch.
const chromeEpochDelta = 11644473600000000

// ChromeTime converts a Go time.Time into Chromium's "microseconds since
// Windows epoch" timestamp.
func ChromeTime(t time.Time) int64 {
	return t.Unix()*1e6 + chromeEpochDelta
}

// Sealer encrypts values for storage in a Chromium profile. On Linux this is
// the legacy "v10" AES-128-CBC scheme keyed with PBKDF2("peanuts"). On Windows
// it is AES-256-GCM with a per-profile key stored (DPAPI-wrapped) in the
// profile's Local State file.
type Sealer interface {
	Seal(plaintext []byte) ([]byte, error)
	Mode() string
}

// legacySealer implements the Linux/legacy Chromium v10 CBC scheme.
type legacySealer struct{ key []byte }

// NewLegacySealer returns a sealer for the legacy v10 CBC scheme.
func NewLegacySealer() (Sealer, error) {
	k, err := cryptoutil.LinuxChromiumKey()
	if err != nil {
		return nil, err
	}
	return &legacySealer{key: k}, nil
}

func (s *legacySealer) Seal(pt []byte) ([]byte, error) {
	return cryptoutil.ChromiumCBCEncrypt(s.key, pt)
}
func (s *legacySealer) Mode() string { return "chrome-v10-cbc" }

// EnsureSealer returns a sealer appropriate for the host OS and makes sure the
// profile's Local State is configured to match it.
func EnsureSealer(profileDir string, userDataDir string) (Sealer, error) {
	return ensureSealerPlatform(profileDir, userDataDir)
}

// Options controls a single injection run.
type Options struct {
	ProfileDir  string // the "Default"/"Profile N" directory
	UserDataDir string // parent of ProfileDir (holds Local State)
	Dataset     *fakedata.Dataset
	Sealer      Sealer
	Log         func(format string, args ...any)
}

// logf reports progress when Options.Log is set.
func (o *Options) logf(format string, args ...any) {
	if o.Log != nil {
		o.Log(format, args...)
	}
}

// Inject writes all generated artifacts into the Chromium profile at
// Options.ProfileDir.
func Inject(o Options) error {
	if o.ProfileDir == "" {
		return fmt.Errorf("empty profile dir")
	}
	if err := os.MkdirAll(o.ProfileDir, 0o755); err != nil {
		return err
	}
	if o.Sealer == nil {
		s, err := EnsureSealer(o.ProfileDir, o.UserDataDir)
		if err != nil {
			return err
		}
		o.Sealer = s
	}
	if o.Dataset == nil {
		o.Dataset = &fakedata.Dataset{}
	}

	if err := injectCookies(o); err != nil {
		return fmt.Errorf("cookies: %w", err)
	}
	if err := injectLogins(o); err != nil {
		return fmt.Errorf("logins: %w", err)
	}
	if err := injectWebData(o); err != nil {
		return fmt.Errorf("web data: %w", err)
	}
	if err := injectHistory(o); err != nil {
		return fmt.Errorf("history: %w", err)
	}
	if err := injectBookmarks(o); err != nil {
		return fmt.Errorf("bookmarks: %w", err)
	}
	if err := injectLocalStorage(o); err != nil {
		return fmt.Errorf("local storage: %w", err)
	}
	if err := injectTopSites(o); err != nil {
		return fmt.Errorf("top sites: %w", err)
	}
	return nil
}

// ensureSchema makes sure the target sqlite file exists. If the target profile
// is a copy of a real profile the schema is already there; if it is a fresh
// directory we create a minimal compatible database inline.
func openAndInit(path string, createSQL string) (*sql.DB, error) {
	db, err := sqlite.OpenOrCreate(path)
	if err != nil {
		return nil, err
	}
	if createSQL != "" {
		if _, err := db.Exec(createSQL); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

// ---------------------------------------------------------------------------
// Cookies
// ---------------------------------------------------------------------------

const cookiesSchema = `
CREATE TABLE IF NOT EXISTS meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
INSERT OR IGNORE INTO meta(key,value) VALUES('version','24');
INSERT OR IGNORE INTO meta(key,value) VALUES('last_compatible_version','24');
CREATE TABLE IF NOT EXISTS cookies(
  creation_utc INTEGER NOT NULL,
  host_key TEXT NOT NULL,
  top_frame_site_key TEXT NOT NULL,
  name TEXT NOT NULL,
  value TEXT NOT NULL,
  encrypted_value BLOB NOT NULL,
  path TEXT NOT NULL,
  expires_utc INTEGER NOT NULL,
  is_secure INTEGER NOT NULL,
  is_httponly INTEGER NOT NULL,
  last_access_utc INTEGER NOT NULL,
  has_expires INTEGER NOT NULL,
  is_persistent INTEGER NOT NULL,
  priority INTEGER NOT NULL,
  samesite INTEGER NOT NULL,
  source_scheme INTEGER NOT NULL,
  source_port INTEGER NOT NULL,
  last_update_utc INTEGER NOT NULL,
  source_type INTEGER NOT NULL,
  has_cross_site_ancestor INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS cookies_unique_index ON cookies(host_key, top_frame_site_key, has_cross_site_ancestor, name, path, source_scheme, source_port);
`

// injectCookies writes the Chromium Cookies SQLite database.
func injectCookies(o Options) error {
	path := filepath.Join(o.ProfileDir, "Cookies")
	db, err := openAndInit(path, cookiesSchema)
	if err != nil {
		return err
	}
	defer db.Close()

	cols, err := sqlite.ColumnNames(db, "cookies")
	if err != nil {
		return err
	}
	colSet := toSet(cols)

	now := time.Now()
	for i, c := range o.Dataset.Cookies {
		host := c.Host
		if host == "" {
			host = ".example.com"
		}
		// Chrome on Linux stores the plaintext cookie value in `value` and the
		// encrypted copy (SHA256(host)||value) in encrypted_value.
		blob, err := o.Sealer.Seal(cryptoutil.CookiePlaintext(host, c.Value))
		if err != nil {
			return err
		}
		created := c.CreationTime
		if created.IsZero() {
			created = now.Add(-time.Duration(24+i) * time.Hour)
		}
		expires := c.Expires
		hasExpires := 1
		if expires.IsZero() {
			expires = now.AddDate(1, 0, 0)
			hasExpires = 1
		}
		samesite := c.SameSite
		if samesite == 0 {
			samesite = 1 // Lax
		}
		pathVal := c.Path
		if pathVal == "" {
			pathVal = "/"
		}
		row := map[string]any{
			"creation_utc":            ChromeTime(created),
			"host_key":                host,
			"top_frame_site_key":      "",
			"name":                    c.Name,
			"value":                   c.Value,
			"encrypted_value":         blob,
			"path":                    pathVal,
			"expires_utc":             ChromeTime(expires),
			"is_secure":               boolInt(c.Secure),
			"is_httponly":             boolInt(c.HTTPOnly),
			"last_access_utc":         ChromeTime(now),
			"has_expires":             hasExpires,
			"is_persistent":           1,
			"priority":                1,
			"samesite":                samesite,
			"source_scheme":           2, // HTTPS
			"source_port":             443,
			"last_update_utc":         ChromeTime(now),
			"source_type":             0,
			"has_cross_site_ancestor": 0,
		}
		if err := upsert(db, "cookies", row, colSet,
			[]string{"host_key", "top_frame_site_key", "has_cross_site_ancestor", "name", "path", "source_scheme", "source_port"}); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Login Data
// ---------------------------------------------------------------------------

const loginsSchema = `
CREATE TABLE IF NOT EXISTS meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
INSERT OR IGNORE INTO meta(key,value) VALUES('version','34');
CREATE TABLE IF NOT EXISTS logins (
  origin_url VARCHAR NOT NULL, action_url VARCHAR,
  username_element VARCHAR, username_value VARCHAR, password_element VARCHAR,
  password_value BLOB, submit_element VARCHAR, signon_realm VARCHAR NOT NULL,
  date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL,
  scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER,
  form_data BLOB, display_name VARCHAR, icon_url VARCHAR, federation_url VARCHAR,
  skip_zero_click INTEGER, generation_upload_status INTEGER,
  possible_username_pairs BLOB, id INTEGER PRIMARY KEY AUTOINCREMENT,
  date_last_used INTEGER NOT NULL DEFAULT 0, moving_blocked_for BLOB,
  date_password_modified INTEGER NOT NULL DEFAULT 0,
  UNIQUE (origin_url, username_element, username_value, password_element, signon_realm)
);
`

// injectLogins writes the Chromium "Login Data" SQLite database.
func injectLogins(o Options) error {
	path := filepath.Join(o.ProfileDir, "Login Data")
	// A fresh DB would miss all the auxiliary Chrome tables; that is fine for
	// tests and the schema we create is sufficient for Chrome to read logins.
	create := loginsSchema
	if _, err := os.Stat(path); err == nil {
		create = ""
	}
	db, err := openAndInit(path, create)
	if err != nil {
		return err
	}
	defer db.Close()

	cols, err := sqlite.ColumnNames(db, "logins")
	if err != nil {
		return err
	}
	colSet := toSet(cols)
	now := time.Now()
	for i, l := range o.Dataset.Logins {
		pw, err := o.Sealer.Seal([]byte(l.Password))
		if err != nil {
			return err
		}
		created := l.DateCreated
		if created.IsZero() {
			created = now.Add(-time.Duration(i+1) * time.Hour)
		}
		row := map[string]any{
			"origin_url":               l.Origin,
			"action_url":               l.ActionURL,
			"username_element":         l.UsernameField,
			"username_value":           l.Username,
			"password_element":         l.PasswordField,
			"password_value":           pw,
			"submit_element":           "",
			"signon_realm":             l.Origin + "/",
			"date_created":             ChromeTime(created),
			"blacklisted_by_user":      0,
			"scheme":                   0,
			"password_type":            0,
			"times_used":               1,
			"display_name":             l.DisplayName,
			"skip_zero_click":          0,
			"generation_upload_status": 0,
			"date_last_used":           ChromeTime(now),
			"date_password_modified":   ChromeTime(created),
		}
		if err := upsert(db, "logins", row, colSet,
			[]string{"origin_url", "username_element", "username_value", "password_element", "signon_realm"}); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Web Data (autofill, addresses, credit cards)
// ---------------------------------------------------------------------------

const webDataSchema = `
CREATE TABLE IF NOT EXISTS meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
INSERT OR IGNORE INTO meta(key,value) VALUES('version','95');
CREATE TABLE IF NOT EXISTS autofill (
  name VARCHAR, value VARCHAR, value_lower VARCHAR,
  date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0,
  count INTEGER DEFAULT 1, PRIMARY KEY (name, value)
);
CREATE TABLE IF NOT EXISTS addresses (
  guid VARCHAR PRIMARY KEY, use_count INTEGER NOT NULL DEFAULT 0,
  use_date INTEGER NOT NULL DEFAULT 0, date_modified INTEGER NOT NULL DEFAULT 0,
  language_code VARCHAR, label VARCHAR, initial_creator_id INTEGER DEFAULT 0,
  record_type INTEGER
);
CREATE TABLE IF NOT EXISTS address_type_tokens (
  guid VARCHAR, type INTEGER, value VARCHAR, verification_status INTEGER DEFAULT 0,
  observations BLOB, PRIMARY KEY (guid, type)
);
CREATE TABLE IF NOT EXISTS credit_cards (
  guid VARCHAR PRIMARY KEY, name_on_card VARCHAR, expiration_month INTEGER,
  expiration_year INTEGER, card_number_encrypted BLOB,
  date_modified INTEGER NOT NULL DEFAULT 0, use_count INTEGER NOT NULL DEFAULT 0,
  use_date INTEGER NOT NULL DEFAULT 0, billing_address_id VARCHAR,
  nickname VARCHAR, is_user_confirmed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS local_ibans (
  guid VARCHAR PRIMARY KEY, use_count INTEGER NOT NULL DEFAULT 0,
  use_date INTEGER NOT NULL DEFAULT 0, value_encrypted VARCHAR, nickname VARCHAR
);
`

// Autofill field type IDs from Chromium's autofill/core/browser/field_types.h.
const (
	ADT_NAME_FIRST       = 3
	ADT_NAME_MIDDLE      = 4
	ADT_NAME_LAST        = 5
	ADT_NAME_FULL        = 7
	ADT_EMAIL_ADDRESS    = 9
	ADT_PHONE_WHOLE      = 14
	ADT_ADDRESS_LINE1    = 30
	ADT_ADDRESS_LINE2    = 31
	ADT_ADDRESS_CITY     = 33
	ADT_ADDRESS_STATE    = 34
	ADT_ADDRESS_ZIP      = 35
	ADT_ADDRESS_COUNTRY  = 36
	ADT_COMPANY_NAME     = 60
	ADT_ADDRESS_FULL     = 77
	ADT_ADDRESS_STREET   = 103
	ADT_ADDRESS_HOUSE_NO = 104
)

// injectWebData writes the Chromium "Web Data" SQLite database (cards, addresses, autofill).
func injectWebData(o Options) error {
	path := filepath.Join(o.ProfileDir, "Web Data")
	create := webDataSchema
	if _, err := os.Stat(path); err == nil {
		create = ""
	}
	db, err := openAndInit(path, create)
	if err != nil {
		return err
	}
	defer db.Close()

	now := time.Now()

	// --- autofill (form history hints) ---
	cols, err := sqlite.ColumnNames(db, "autofill")
	if err != nil {
		return err
	}
	colSet := toSet(cols)
	for i, e := range o.Dataset.Autofill {
		row := map[string]any{
			"name":           e.Name,
			"value":          e.Value,
			"value_lower":    strings.ToLower(e.Value),
			"date_created":   ChromeTime(now.Add(-time.Duration(i+2*24) * time.Hour)),
			"date_last_used": ChromeTime(now.Add(-time.Duration(i) * time.Hour)),
			"count":          3,
		}
		if err := upsert(db, "autofill", row, colSet, []string{"name", "value"}); err != nil {
			return err
		}
	}

	// --- addresses ---
	addrCols, err := sqlite.ColumnNames(db, "addresses")
	if err != nil {
		return err
	}
	addrSet := toSet(addrCols)
	tokenCols, err := sqlite.ColumnNames(db, "address_type_tokens")
	if err != nil {
		return err
	}
	tokenSet := toSet(tokenCols)

	for _, a := range o.Dataset.Addresses {
		guid := a.GUID
		if guid == "" {
			guid = newGUID()
		}
		row := map[string]any{
			"guid":               guid,
			"use_count":          2,
			"use_date":           ChromeTime(now.Add(-24 * time.Hour)),
			"date_modified":      ChromeTime(now.Add(-48 * time.Hour)),
			"language_code":      "en-US",
			"label":              "",
			"initial_creator_id": 0,
			"record_type":        0,
		}
		if err := upsert(db, "addresses", row, addrSet, []string{"guid"}); err != nil {
			return err
		}
		tokens := []struct {
			typ int
			val string
		}{
			{ADT_NAME_FIRST, a.GivenName},
			{ADT_NAME_LAST, a.FamilyName},
			{ADT_NAME_FULL, strings.TrimSpace(a.GivenName + " " + a.FamilyName)},
			{ADT_EMAIL_ADDRESS, a.Email},
			{ADT_PHONE_WHOLE, a.Phone},
			{ADT_COMPANY_NAME, a.Organization},
			{ADT_ADDRESS_LINE1, a.Street},
			{ADT_ADDRESS_CITY, a.City},
			{ADT_ADDRESS_STATE, a.State},
			{ADT_ADDRESS_ZIP, a.PostalCode},
			{ADT_ADDRESS_COUNTRY, a.Country},
		}
		for _, tok := range tokens {
			if tok.val == "" {
				continue
			}
			trow := map[string]any{
				"guid":                guid,
				"type":                tok.typ,
				"value":               tok.val,
				"verification_status": 0,
			}
			if err := upsert(db, "address_type_tokens", trow, tokenSet, []string{"guid", "type"}); err != nil {
				return err
			}
		}
	}

	// --- credit cards ---
	ccCols, err := sqlite.ColumnNames(db, "credit_cards")
	if err != nil {
		return err
	}
	ccSet := toSet(ccCols)
	for _, c := range o.Dataset.Cards {
		guid := c.GUID
		if guid == "" {
			guid = newGUID()
		}
		sealed, err := o.Sealer.Seal([]byte(c.Number))
		if err != nil {
			return err
		}
		row := map[string]any{
			"guid":                  guid,
			"name_on_card":          c.NameOnCard,
			"expiration_month":      c.ExpMonth,
			"expiration_year":       c.ExpYear,
			"card_number_encrypted": sealed,
			"date_modified":         ChromeTime(now.Add(-72 * time.Hour)),
			"use_count":             1,
			"use_date":              ChromeTime(now.Add(-24 * time.Hour)),
			"billing_address_id":    c.BillingGUID,
			"nickname":              c.Nickname,
			"is_user_confirmed":     1,
		}
		if err := upsert(db, "credit_cards", row, ccSet, []string{"guid"}); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// toSet builds a string set from a slice.
func toSet(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// boolInt maps a bool to SQLite's 0/1 integer representation.
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// upsert inserts or replaces a row, filtering columns to those that exist in
// the live schema (Chrome schemas drift between versions).
func upsert(db *sql.DB, table string, row map[string]any, cols map[string]bool, keyCols []string) error {
	var names []string
	var placeholders []string
	var vals []any
	for k, v := range row {
		if !cols[k] {
			continue
		}
		names = append(names, k)
		placeholders = append(placeholders, "?")
		vals = append(vals, v)
	}
	if len(names) == 0 {
		return fmt.Errorf("no matching columns for table %s", table)
	}
	// DELETE by key then INSERT avoids depending on a composite PRIMARY KEY or
	// UNIQUE index existing in an older profile schema.
	var whereParts []string
	var keyVals []any
	for _, k := range keyCols {
		if _, ok := row[k]; ok && cols[k] {
			whereParts = append(whereParts, k+" = ?")
			keyVals = append(keyVals, row[k])
		}
	}
	if len(whereParts) > 0 {
		q := fmt.Sprintf("DELETE FROM %s WHERE %s", table, strings.Join(whereParts, " AND "))
		if _, err := db.Exec(q, keyVals...); err != nil {
			return err
		}
	}
	q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", table, strings.Join(names, ", "), strings.Join(placeholders, ", "))
	_, err := db.Exec(q, vals...)
	return err
}

// newGUID returns a random UUID-shaped identifier for Chromium sync fields.
func newGUID() string {
	b := make([]byte, 16)
	randRead(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// jsonSubset is a small helper used by non-sqlite artifacts.
func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "   ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
