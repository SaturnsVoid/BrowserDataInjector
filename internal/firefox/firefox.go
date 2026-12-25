// Package firefox injects generated fake data into Firefox profiles.
package firefox

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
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

// Options controls a single Firefox injection run.
type Options struct {
	ProfileDir string
	Dataset    *fakedata.Dataset
	MasterKey  []byte // 32-byte AES master key; generated if nil
	Log        func(format string, args ...any)
}

// logf reports progress when Options.Log is set.
func (o *Options) logf(format string, args ...any) {
	if o.Log != nil {
		o.Log(format, args...)
	}
}

// Inject writes all generated artifacts into a Firefox profile directory.
func Inject(o Options) error {
	if o.ProfileDir == "" {
		return fmt.Errorf("empty profile dir")
	}
	if err := os.MkdirAll(o.ProfileDir, 0o755); err != nil {
		return err
	}
	if o.Dataset == nil {
		o.Dataset = &fakedata.Dataset{}
	}
	if len(o.MasterKey) != cryptoutil.FirefoxMasterKeyLen {
		o.MasterKey = make([]byte, cryptoutil.FirefoxMasterKeyLen)
		if _, err := rand.Read(o.MasterKey); err != nil {
			return err
		}
	}
	if err := injectKey4DB(o); err != nil {
		return fmt.Errorf("key4.db: %w", err)
	}
	if err := injectLoginsJSON(o); err != nil {
		return fmt.Errorf("logins.json: %w", err)
	}
	if err := injectCookies(o); err != nil {
		return fmt.Errorf("cookies.sqlite: %w", err)
	}
	if err := injectPlaces(o); err != nil {
		return fmt.Errorf("places.sqlite: %w", err)
	}
	if err := injectFormHistory(o); err != nil {
		return fmt.Errorf("formhistory.sqlite: %w", err)
	}
	if err := injectAutofillProfiles(o); err != nil {
		return fmt.Errorf("autofill-profiles.json: %w", err)
	}
	if err := injectLocalStorage(o); err != nil {
		return fmt.Errorf("storage/localstorage: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// key4.db
// ---------------------------------------------------------------------------

// key4Columns are the NSS attribute columns Firefox 115+ stores in
// nssPrivate. NSS issues SELECTs naming these columns, so the table must be a
// superset of what the installed NSS knows about.
var key4Columns = []string{
	"a0", "a1", "a2", "a3", "a4", "a10", "a11", "a12",
	"a80", "a81", "a82", "a83", "a84", "a85", "a86", "a87", "a88", "a89",
	"a8a", "a8b", "a8c", "a90",
	"a100", "a101", "a102", "a103", "a104", "a105", "a106", "a107", "a108",
	"a109", "a10a", "a10b", "a10c", "a110", "a111",
	"a120", "a121", "a122", "a123", "a124", "a125", "a126", "a127", "a128",
	"a129", "a130", "a131", "a132", "a133", "a134",
	"a160", "a161", "a162", "a163", "a164", "a165", "a166", "a170", "a171",
	"a172", "a180", "a181", "a200", "a201", "a202", "a210",
	"a40000211", "a40000212", "a40000213", "a220", "a221", "a222", "a223",
	"a224", "a225", "a226", "a227", "a22e", "a22f", "a22a", "a22b", "a22c",
	"a22d", "a250", "a251", "a252", "a300", "a301", "a302", "a400", "a401",
	"a402", "a403", "a404", "a405", "a406", "a480", "a481", "a482", "a500",
	"a501", "a502", "a503",
	"a601", "a602", "a603", "a604", "a605", "a606", "a607", "a608", "a609",
	"a60a", "a60b", "a60c", "a60d", "a60e", "a60f", "a610", "a611", "a612",
	"a617", "a618", "a619", "a61a", "a61b", "a61c", "a61e", "a61f", "a620",
	"a621", "a622", "a623", "a624", "a625", "a626", "a627", "a629", "a628",
	"a62a", "a62b", "a62c", "a62d", "a62e", "a62f", "a630", "a631", "a632",
	"a633", "a634", "a635", "a636", "a637",
	"a80000001", "ace534351", "ace534352", "ace534353", "ace534354",
	"ace534355", "ace534356", "ace534357", "ace534358", "ace534364",
	"ace534365", "ace534366", "ace534367", "ace534368", "ace534369",
	"ace534373", "ace534374", "ace536351", "ace536352", "ace536353",
	"ace536354", "ace536355", "ace536356", "ace536357", "ace536358",
	"ace536359", "ace53635a", "ace53635b", "ace53635c", "ace53635d",
	"ace53635e", "ace53635f", "ace536360", "ace5363b4", "ace5363b5",
	"ad5a0db00",
}

const key4CreateSQL = `
CREATE TABLE IF NOT EXISTS metaData (
  id PRIMARY KEY UNIQUE ON CONFLICT REPLACE, item1, item2
);
`

// injectKey4DB writes the NSS key database. It stores:
//   - metaData(id='password'): 20-byte global salt and the PBE-SHA1-3DES
//     encrypted "password-check\x02\x02" blob (empty master password);
//   - nssPrivate: the 32-byte AES master key wrapped with PBES2
//     (PBKDF2-HMAC-SHA256 + AES-256-CBC), CKA_ID = FirefoxLoginKeyID, which is
//     what logins.json decryption looks up.
func injectKey4DB(o Options) error {
	path := filepath.Join(o.ProfileDir, "key4.db")
	db, err := sqlite.OpenOrCreate(path)
	if err != nil {
		return err
	}
	defer db.Close()

	if ok, err := sqlite.TableExists(db, "metaData"); err != nil {
		return err
	} else if !ok {
		if _, err := db.Exec(key4CreateSQL); err != nil {
			return err
		}
	}
	if ok, err := sqlite.TableExists(db, "nssPrivate"); err != nil {
		return err
	} else if !ok {
		cols := []string{"id INTEGER PRIMARY KEY UNIQUE ON CONFLICT ABORT"}
		for _, c := range key4Columns {
			cols = append(cols, c)
		}
		ddl := "CREATE TABLE nssPrivate (" + join(cols, ", ") + ");" +
			"CREATE INDEX issuer ON nssPrivate (a81);" +
			"CREATE INDEX subject ON nssPrivate (a101);" +
			"CREATE INDEX label ON nssPrivate (a3);" +
			"CREATE INDEX ckaid ON nssPrivate (a102);"
		if _, err := db.Exec(ddl); err != nil {
			return err
		}
	}

	globalSalt := make([]byte, 20)
	if _, err := rand.Read(globalSalt); err != nil {
		return err
	}
	checkSalt := make([]byte, 20)
	if _, err := rand.Read(checkSalt); err != nil {
		return err
	}
	// Empty master password: NSS derives the PBE keys from globalSalt alone.
	empty := []byte("")
	checkBlob, err := cryptoutil.FirefoxPBEEncryptLegacy(globalSalt, empty, checkSalt, []byte("password-check\x02\x02"))
	if err != nil {
		return err
	}

	keySalt := make([]byte, 20)
	if _, err := rand.Read(keySalt); err != nil {
		return err
	}
	wrappedKey, err := cryptoutil.FirefoxPBES2Encrypt(globalSalt, empty, keySalt, o.MasterKey)
	if err != nil {
		return err
	}

	if _, err := db.Exec(`DELETE FROM metaData WHERE id='password'`); err != nil {
		return err
	}
	if _, err := db.Exec(`INSERT INTO metaData (id, item1, item2) VALUES ('password', ?, ?)`, globalSalt, checkBlob); err != nil {
		return err
	}

	// A single key entry; remove any older ones so readers pick ours.
	if _, err := db.Exec(`DELETE FROM nssPrivate`); err != nil {
		return err
	}
	row := map[string]any{
		"id":   1,
		"a0":   []byte{0, 0, 0, 4},
		"a1":   []byte{1},
		"a2":   []byte{1},
		"a3":   []byte{0xa5, 0x00, 0x5a},
		"a11":  wrappedKey,
		"a100": []byte{0, 0, 0, 0x1f},
		"a102": cryptoutil.FirefoxLoginKeyID,
		"a103": []byte{0},
		"a104": []byte{1},
		"a105": []byte{1},
		"a106": []byte{1},
		"a107": []byte{1},
		"a108": []byte{1},
		"a10a": []byte{0},
		"a161": []byte{0, 0, 0, 0x20},
		"a162": []byte{1},
		"a163": []byte{0},
		"a164": []byte{0},
		"a165": []byte{1},
		"a170": []byte{1},
	}
	cols, err := sqlite.ColumnNames(db, "nssPrivate")
	if err != nil {
		return err
	}
	colSet := map[string]bool{}
	for _, c := range cols {
		colSet[c] = true
	}
	if err := insertRow(db, "nssPrivate", row, colSet); err != nil {
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// logins.json (uses key4.db's nssPrivate master key)
// ---------------------------------------------------------------------------

type ffLogin struct {
	ID                  int    `json:"id"`
	Hostname            string `json:"hostname"`
	FormSubmitURL       string `json:"formSubmitURL,omitempty"`
	HTTPRealm           any    `json:"httpRealm"`
	UsernameField       string `json:"usernameField"`
	PasswordField       string `json:"passwordField"`
	EncryptedUsername   string `json:"encryptedUsername"`
	EncryptedPassword   string `json:"encryptedPassword"`
	GUID                string `json:"guid"`
	EncType             int    `json:"encType"`
	TimeCreated         int64  `json:"timeCreated"`
	TimeLastUsed        int64  `json:"timeLastUsed"`
	TimePasswordChanged int64  `json:"timePasswordChanged"`
	TimeLastChanged     int64  `json:"timeLastChanged"`
	Username            string `json:"username,omitempty"`
	Password            string `json:"password,omitempty"`
}

// injectLoginsJSON writes Firefox's encrypted logins.json.
func injectLoginsJSON(o Options) error {
	var logins []ffLogin
	now := time.Now().UnixMilli()
	for i, l := range o.Dataset.Logins {
		encUser, err := cryptoutil.FirefoxLoginEncrypt(o.MasterKey, []byte(l.Username))
		if err != nil {
			return err
		}
		encPass, err := cryptoutil.FirefoxLoginEncrypt(o.MasterKey, []byte(l.Password))
		if err != nil {
			return err
		}
		f := ffLogin{
			ID:                  i + 1,
			Hostname:            l.Origin,
			FormSubmitURL:       l.ActionURL,
			HTTPRealm:           nil,
			UsernameField:       l.UsernameField,
			PasswordField:       l.PasswordField,
			EncryptedUsername:   base64.StdEncoding.EncodeToString(encUser),
			EncryptedPassword:   base64.StdEncoding.EncodeToString(encPass),
			GUID:                randomGUID(),
			EncType:             1, // login
			TimeCreated:         now - int64(i+1)*3600_000,
			TimeLastUsed:        now - int64(i)*600_000,
			TimePasswordChanged: now - int64(i+1)*3600_000,
			TimeLastChanged:     now - int64(i+1)*3600_000,
		}
		logins = append(logins, f)
	}
	return writeJSON(filepath.Join(o.ProfileDir, "logins.json"), map[string]any{
		"logins":                           logins,
		"potentiallyVulnerablePasswords":   []any{},
		"dismissedBreachAlertsByLoginGUID": map[string]any{},
		"version":                          3,
	})
}

// ---------------------------------------------------------------------------
// cookies.sqlite
// ---------------------------------------------------------------------------

const firefoxCookiesSchema = `
CREATE TABLE IF NOT EXISTS moz_cookies (
  id INTEGER PRIMARY KEY,
  originAttributes TEXT NOT NULL DEFAULT '',
  name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER,
  lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER,
  isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0,
  sameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0,
  isPartitionedAttributeSet INTEGER DEFAULT 0,
  CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes)
);
`

// firefoxCookiesSchemaVersion matches COOKIES_SCHEMA_VERSION in
// netwerk/cookie/CookieService.cpp (16 since Firefox 116).
const firefoxCookiesSchemaVersion = 16

// injectCookies writes the Firefox cookies.sqlite database (schema 16).
func injectCookies(o Options) error {
	path := filepath.Join(o.ProfileDir, "cookies.sqlite")
	create := firefoxCookiesSchema
	if _, err := os.Stat(path); err == nil {
		create = ""
	}
	db, err := sqlite.OpenOrCreate(path)
	if err != nil {
		return err
	}
	defer db.Close()
	if create != "" {
		if _, err := db.Exec(create); err != nil {
			return err
		}
		if _, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, firefoxCookiesSchemaVersion)); err != nil {
			return err
		}
	}
	cols, err := sqlite.ColumnNames(db, "moz_cookies")
	if err != nil {
		return err
	}
	colSet := map[string]bool{}
	for _, c := range cols {
		colSet[c] = true
	}
	now := time.Now()
	for _, c := range o.Dataset.Cookies {
		host := c.Host
		if host == "" {
			host = ".example.com"
		}
		expiry := c.Expires.UnixMilli()
		if c.Expires.IsZero() {
			expiry = now.AddDate(1, 0, 0).UnixMilli()
		}
		pathVal := c.Path
		if pathVal == "" {
			pathVal = "/"
		}
		row := map[string]any{
			"originAttributes": "",
			"name":             c.Name,
			"value":            c.Value,
			"host":             host,
			"path":             pathVal,
			"expiry":           expiry,
			"lastAccessed":     now.UnixMilli() * 1000,
			"creationTime":     now.Add(-48*time.Hour).UnixMilli() * 1000,
			"isSecure":         boolInt(c.Secure),
			"isHttpOnly":       boolInt(c.HTTPOnly),
			"inBrowserElement": 0,
			"sameSite":         c.SameSite,
			"schemeMap":        2,
		}
		// Replace any existing cookie with the same (host, name, path).
		db.Exec(`DELETE FROM moz_cookies WHERE host=? AND name=? AND path=?`, host, c.Name, pathVal)
		if err := insertRow(db, "moz_cookies", row, colSet); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// places.sqlite (history + bookmarks)
// ---------------------------------------------------------------------------

const placesSchema = `
CREATE TABLE IF NOT EXISTS moz_meta (
  key TEXT PRIMARY KEY, value NOT NULL
);
CREATE TABLE IF NOT EXISTS moz_origins (
  id INTEGER PRIMARY KEY, prefix TEXT NOT NULL, host TEXT NOT NULL,
  frecency INTEGER NOT NULL, recalc_frecency INTEGER NOT NULL DEFAULT 0,
  alt_frecency INTEGER, recalc_alt_frecency INTEGER NOT NULL DEFAULT 0,
  UNIQUE(prefix, host)
);
CREATE TABLE IF NOT EXISTS moz_places (
  id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
  rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0,
  hidden INTEGER DEFAULT 0, typed INTEGER DEFAULT 0,
  frecency INTEGER DEFAULT -1, last_visit_date INTEGER,
  guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL,
  url_hash INTEGER DEFAULT 0 NOT NULL, description TEXT,
  preview_image_url TEXT, site_name TEXT, origin_id INTEGER REFERENCES moz_origins(id),
  recalc_frecency INTEGER NOT NULL DEFAULT 0,
  alt_frecency INTEGER, recalc_alt_frecency INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS moz_historyvisits (
  id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER,
  visit_date INTEGER, visit_type INTEGER, session INTEGER,
  source INTEGER DEFAULT 0 NOT NULL
);
CREATE TABLE IF NOT EXISTS moz_bookmarks (
  id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER DEFAULT NULL,
  parent INTEGER, position INTEGER, title LONGVARCHAR,
  keyword_id INTEGER, folder_type TEXT, dateAdded INTEGER,
  lastModified INTEGER, guid TEXT, syncStatus INTEGER NOT NULL DEFAULT 0,
  syncChangeCounter INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS moz_bookmarks_roots (
  root_name VARCHAR(16) UNIQUE, folder_id INTEGER, CONSTRAINT pk PRIMARY KEY(root_name)
);
`

// placesSchemaVersion matches nsINavHistoryService::DATABASE_SCHEMA_VERSION
// (82 as of Firefox 141). Older databases (<52) are rejected by Firefox.
const placesSchemaVersion = 82

// injectPlaces writes the Firefox places.sqlite database (history, bookmarks, origins).
func injectPlaces(o Options) error {
	path := filepath.Join(o.ProfileDir, "places.sqlite")
	create := placesSchema
	if _, err := os.Stat(path); err == nil {
		create = ""
	}
	db, err := sqlite.OpenOrCreate(path)
	if err != nil {
		return err
	}
	defer db.Close()
	if create != "" {
		if _, err := db.Exec(create); err != nil {
			return err
		}
		if _, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, placesSchemaVersion)); err != nil {
			return err
		}
	}
	if ok, _ := sqlite.TableExists(db, "moz_places"); !ok {
		return nil
	}

	originSet := map[string]bool{}
	if ocols, err := sqlite.ColumnNames(db, "moz_origins"); err == nil {
		for _, c := range ocols {
			originSet[c] = true
		}
	}

	pcols, err := sqlite.ColumnNames(db, "moz_places")
	if err != nil {
		return err
	}
	pSet := map[string]bool{}
	for _, c := range pcols {
		pSet[c] = true
	}
	vcols, err := sqlite.ColumnNames(db, "moz_historyvisits")
	if err != nil {
		return err
	}
	vSet := map[string]bool{}
	for _, c := range vcols {
		vSet[c] = true
	}

	now := time.Now()
	const chromeEpochDelta = 11644473600000000
	toChrome := func(t time.Time) int64 { return t.Unix()*1e6 + chromeEpochDelta }

	for _, h := range o.Dataset.History {
		var pid int64
		err := db.QueryRow(`SELECT id FROM moz_places WHERE url=?`, h.URL).Scan(&pid)
		if err == nil && pid > 0 {
			continue
		}
		visitDate := h.VisitTime
		if visitDate.IsZero() {
			visitDate = now.Add(-24 * time.Hour)
		}
		visitCount := h.VisitCount
		if visitCount == 0 {
			visitCount = 1
		}
		prow := map[string]any{
			"url":             h.URL,
			"title":           h.Title,
			"rev_host":        reverseHost(h.URL),
			"visit_count":     visitCount,
			"hidden":          0,
			"typed":           h.TypedCount,
			"frecency":        -1,
			"last_visit_date": h.VisitTime.UnixMicro(),
			"guid":            randomGUID(),
			"foreign_count":   0,
			"url_hash":        0,
			"origin_id":       ensureOrigin(db, originSet, h.URL),
		}
		if err := insertRow(db, "moz_places", prow, pSet); err != nil {
			return err
		}
		if err := db.QueryRow(`SELECT id FROM moz_places WHERE url=?`, h.URL).Scan(&pid); err != nil {
			continue
		}
		vrow := map[string]any{
			"from_visit": 0,
			"place_id":   pid,
			"visit_date": visitDate.UnixMicro(),
			"visit_type": h.VisitTypeFX,
			"session":    h.Session,
			"source":     0,
		}
		if vrow["visit_type"] == 0 {
			vrow["visit_type"] = 1
		}
		_ = toChrome
		if err := insertRow(db, "moz_historyvisits", vrow, vSet); err != nil {
			return err
		}
	}

	// Bookmarks: ensure the root folders exist, then insert generated bookmarks
	// into the "Other Bookmarks" folder.
	if ok, _ := sqlite.TableExists(db, "moz_bookmarks"); ok {
		bcols, err := sqlite.ColumnNames(db, "moz_bookmarks")
		if err != nil {
			return err
		}
		bSet := map[string]bool{}
		for _, c := range bcols {
			bSet[c] = true
		}
		ensureBookmarkRoots(db)
		var otherID, barID int64
		db.QueryRow(`SELECT id FROM moz_bookmarks WHERE parent=0 AND title='Other Bookmarks'`).Scan(&otherID)
		db.QueryRow(`SELECT id FROM moz_bookmarks WHERE parent=0 AND title='Bookmarks Toolbar'`).Scan(&barID)
		if otherID == 0 {
			otherID = insertRowReturningID(db, "moz_bookmarks", map[string]any{
				"type": 2, "parent": 0, "position": 1, "title": "Other Bookmarks",
				"guid": randomGUID(), "dateAdded": now.UnixMicro(),
				"lastModified": now.UnixMicro(),
			}, bSet)
		}
		if barID == 0 {
			barID = insertRowReturningID(db, "moz_bookmarks", map[string]any{
				"type": 2, "parent": 0, "position": 0, "title": "Bookmarks Toolbar",
				"guid": randomGUID(), "dateAdded": now.UnixMicro(),
				"lastModified": now.UnixMicro(),
			}, bSet)
		}
		parent := otherID
		for i, bm := range o.Dataset.Bookmarks {
			var fk int64
			err := db.QueryRow(`SELECT id FROM moz_places WHERE url=?`, bm.URL).Scan(&fk)
			if err != nil || fk == 0 {
				prow := map[string]any{
					"url": bm.URL, "title": bm.Title, "rev_host": reverseHost(bm.URL),
					"visit_count": 1, "hidden": 0, "typed": 0, "frecency": -1,
					"guid": randomGUID(), "foreign_count": 1, "url_hash": 0,
					"origin_id": ensureOrigin(db, originSet, bm.URL),
				}
				if err := insertRow(db, "moz_places", prow, pSet); err != nil {
					return err
				}
				db.QueryRow(`SELECT id FROM moz_places WHERE url=?`, bm.URL).Scan(&fk)
			}
			added := bm.AddedAt.UnixMicro()
			if bm.AddedAt.IsZero() {
				added = now.Add(-time.Duration(i+1) * 24 * time.Hour).UnixMicro()
			}
			row := map[string]any{
				"type": 1, "fk": fk, "parent": parent, "position": i,
				"title": bm.Title, "dateAdded": added, "lastModified": added,
				"guid": randomGUID(),
			}
			if err := insertRow(db, "moz_bookmarks", row, bSet); err != nil {
				return err
			}
		}
	}
	return nil
}

// ensureBookmarkRoots inserts the standard Firefox bookmark root mappings.
func ensureBookmarkRoots(db *sql.DB) {
	_, _ = db.Exec(`INSERT OR IGNORE INTO moz_bookmarks_roots(root_name, folder_id) VALUES('places','1'),('menu','2'),('tags','4'),('unfiled','5'),('toolbar','3'),('mobile','6')`)
}

// ensureOrigin returns the moz_origins.id for rawURL's scheme+host, inserting
// the row when missing. moz_places.origin_id has a foreign key onto it.
func ensureOrigin(db *sql.DB, originSet map[string]bool, rawURL string) int64 {
	prefix, host := "https://", rawURL
	if i := indexOf(host, "://"); i >= 0 {
		prefix = host[:i+3]
		host = host[i+3:]
	}
	if i := indexOf(host, "/"); i >= 0 {
		host = host[:i]
	}
	var id int64
	if err := db.QueryRow(`SELECT id FROM moz_origins WHERE prefix=? AND host=?`, prefix, host).Scan(&id); err == nil && id > 0 {
		return id
	}
	row := map[string]any{"prefix": prefix, "host": host, "frecency": 0}
	return insertRowReturningID(db, "moz_origins", row, originSet)
}

// reverseHost returns Firefox's reversed-host form of a URL's host.
func reverseHost(rawURL string) string {
	h := rawURL
	if i := indexOf(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := indexOf(h, "/"); i >= 0 {
		h = h[:i]
	}
	rev := ""
	for i := len(h) - 1; i >= 0; i-- {
		rev += string(h[i])
	}
	return rev + "."
}

// indexOf is a small substring helper kept local to avoid extra imports.
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------------------
// formhistory.sqlite
// ---------------------------------------------------------------------------

const formHistorySchema = `
CREATE TABLE IF NOT EXISTS moz_formhistory (
  id INTEGER PRIMARY KEY, fieldname LONGVARCHAR, value LONGVARCHAR,
  timesUsed INTEGER, firstUsed INTEGER, lastUsed INTEGER,
  guid TEXT
);
`

// injectFormHistory writes the Firefox formhistory.sqlite database (schema 6).
func injectFormHistory(o Options) error {
	path := filepath.Join(o.ProfileDir, "formhistory.sqlite")
	create := formHistorySchema
	if _, err := os.Stat(path); err == nil {
		create = ""
	}
	db, err := sqlite.OpenOrCreate(path)
	if err != nil {
		return err
	}
	defer db.Close()
	if create != "" {
		if _, err := db.Exec(create); err != nil {
			return err
		}
		// formhistory.sqlite is at SCHEMA_VERSION 6 since Firefox 109
		// (older databases are migrated by Firefox's own schema code).
		if _, err := db.Exec(`PRAGMA user_version = 6`); err != nil {
			return err
		}
	}
	if ok, _ := sqlite.TableExists(db, "moz_formhistory"); !ok {
		return nil
	}
	cols, err := sqlite.ColumnNames(db, "moz_formhistory")
	if err != nil {
		return err
	}
	colSet := map[string]bool{}
	for _, c := range cols {
		colSet[c] = true
	}
	// Make the indexes Firefox expects (created by its schema code).
	_, _ = db.Exec(`CREATE INDEX IF NOT EXISTS moz_formhistory_index ON moz_formhistory (fieldname)`)
	_, _ = db.Exec(`CREATE INDEX IF NOT EXISTS moz_formhistory_lastused_index ON moz_formhistory (lastUsed)`)
	_, _ = db.Exec(`CREATE INDEX IF NOT EXISTS moz_formhistory_guid_index ON moz_formhistory (guid)`)
	now := time.Now()
	for i, e := range o.Dataset.Autofill {
		db.Exec(`DELETE FROM moz_formhistory WHERE fieldname=? AND value=?`, e.Name, e.Value)
		row := map[string]any{
			"fieldname": e.Name,
			"value":     e.Value,
			"timesUsed": 3,
			"firstUsed": now.Add(-time.Duration(i+10) * 24 * time.Hour).UnixMicro(),
			"lastUsed":  now.Add(-time.Duration(i) * time.Hour).UnixMicro(),
			"guid":      randomGUID(),
		}
		if err := insertRow(db, "moz_formhistory", row, colSet); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// autofill-profiles.json
// ---------------------------------------------------------------------------

// injectAutofillProfiles writes Firefox's autofill-profiles.json.
func injectAutofillProfiles(o Options) error {
	now := time.Now().UnixMilli()
	var addresses []map[string]any
	for i, a := range o.Dataset.Addresses {
		guid := a.GUID
		if guid == "" {
			guid = randomGUID()
		}
		addresses = append(addresses, map[string]any{
			"guid":             guid,
			"version":          1,
			"timeCreated":      now - int64(i+1)*86400_000,
			"timeLastUsed":     now - int64(i)*86400_000,
			"timeLastModified": now - int64(i+1)*86400_000,
			"timesUsed":        2,
			"given-name":       a.GivenName,
			"additional-name":  "",
			"family-name":      a.FamilyName,
			"organization":     a.Organization,
			"street-address":   a.Street,
			"address-level2":   a.City,
			"address-level1":   a.State,
			"postal-code":      a.PostalCode,
			"country":          a.Country,
			"tel":              a.Phone,
			"email":            a.Email,
		})
	}
	var cards []map[string]any
	for i, c := range o.Dataset.Cards {
		guid := c.GUID
		if guid == "" {
			guid = randomGUID()
		}
		masked := "************" + last4(c.Number)
		m := strings.Fields(c.NameOnCard)
		given, family := c.NameOnCard, ""
		if len(m) >= 2 {
			given, family = m[0], strings.Join(m[1:], " ")
		}
		cards = append(cards, map[string]any{
			"guid":                guid,
			"version":             3,
			"timeCreated":         now - int64(i+1)*86400_000,
			"timeLastUsed":        now - int64(i)*86400_000,
			"timeLastModified":    now - int64(i+1)*86400_000,
			"timesUsed":           1,
			"cc-name":             c.NameOnCard,
			"cc-given-name":       given,
			"cc-additional-name":  "",
			"cc-family-name":      family,
			"cc-number":           masked,
			"cc-exp-month":        c.ExpMonth,
			"cc-exp-year":         c.ExpYear,
			"cc-exp":              fmt.Sprintf("%d%02d", c.ExpYear, c.ExpMonth),
			"cc-type":             c.Network,
			"cc-number-encrypted": "", // OSKeyStore-encrypted; empty = masked-only record
			"billingAddressGUID":  c.BillingGUID,
		})
	}
	out := map[string]any{
		"version":     1,
		"addresses":   addresses,
		"creditCards": cards,
	}
	return writeJSON(filepath.Join(o.ProfileDir, "autofill-profiles.json"), out)
}

// last4 returns the final four characters of s.
func last4(s string) string {
	if len(s) <= 4 {
		return s
	}
	return s[len(s)-4:]
}

// ---------------------------------------------------------------------------
// Local Storage (ls/data.sqlite per origin)
// ---------------------------------------------------------------------------

// injectLocalStorage writes per-origin Firefox storage/default/<origin>/ls/data.sqlite.
func injectLocalStorage(o Options) error {
	// Firefox stores per-origin data in storage/default/<origin>/ls/data.sqlite.
	// Create one origin directory per login origin with the standard schema.
	origins := map[string]bool{}
	for _, l := range o.Dataset.Logins {
		origins[l.Origin] = true
	}
	now := time.Now().UnixMilli()
	for origin := range origins {
		dir := filepath.Join(o.ProfileDir, "storage", "default", sanitizeOrigin(origin), "ls")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		dbPath := filepath.Join(dir, "data.sqlite")
		db, err := sqlite.OpenOrCreate(dbPath)
		if err != nil {
			return err
		}
		const schema = `CREATE TABLE IF NOT EXISTS data (key TEXT PRIMARY KEY, value BLOB, utf16_length INTEGER, conversion_type INTEGER);`
		if _, err := db.Exec(schema); err != nil {
			db.Close()
			return err
		}
		db.Exec(`DELETE FROM data`)
		kv := map[string]string{
			"session_token": "tok_" + hex.EncodeToString(make([]byte, 12)),
			"pref_theme":    "dark",
		}
		for k, v := range kv {
			// conversion_type 1 == UTF-8 (Chromium/Firefox "conversion_type" enum).
			_, _ = db.Exec(`INSERT OR REPLACE INTO data(key,value,utf16_length,conversion_type) VALUES(?,?,?,1)`,
				k, []byte(v), len([]rune(v)))
		}
		db.Close()
		_ = now
	}
	return nil
}

// sanitizeOrigin formats an origin for Firefox's storage directory naming.
func sanitizeOrigin(origin string) string {
	// e.g. https://mail.example.com -> https+++mail.example.com
	out := ""
	for i := 0; i < len(origin); i++ {
		switch origin[i] {
		case ':':
			out += "+"
		case '/':
			out += "+"
		default:
			out += string(origin[i])
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// insertRow inserts only the columns that actually exist in table.
func insertRow(db *sql.DB, table string, row map[string]any, cols map[string]bool) error {
	return insertRowReturningIDErr(db, table, row, cols)
}

// insertRowReturningIDErr inserts a row and discards the assigned rowid.
func insertRowReturningIDErr(db *sql.DB, table string, row map[string]any, cols map[string]bool) error {
	var names, ph []string
	var vals []any
	for k, v := range row {
		if !cols[k] {
			continue
		}
		names = append(names, k)
		ph = append(ph, "?")
		vals = append(vals, v)
	}
	if len(names) == 0 {
		return fmt.Errorf("no matching columns for %s", table)
	}
	q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", table, join(names, ", "), join(ph, ", "))
	_, err := db.Exec(q, vals...)
	return err
}

// insertRowReturningID inserts a row and returns its rowid (0 on error).
func insertRowReturningID(db *sql.DB, table string, row map[string]any, cols map[string]bool) int64 {
	var names, ph []string
	var vals []any
	for k, v := range row {
		if !cols[k] {
			continue
		}
		names = append(names, k)
		ph = append(ph, "?")
		vals = append(vals, v)
	}
	q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", table, join(names, ", "), join(ph, ", "))
	res, err := db.Exec(q, vals...)
	if err != nil {
		return 0
	}
	id, _ := res.LastInsertId()
	return id
}

// join concatenates xs with sep between elements.
func join(xs []string, sep string) string {
	out := ""
	for i, x := range xs {
		if i > 0 {
			out += sep
		}
		out += x
	}
	return out
}

// boolInt maps a bool to SQLite's 0/1 integer representation.
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// randomGUID returns a random UUID-shaped identifier for Firefox sync fields.
func randomGUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// writeJSON marshals v with indentation and writes it to path.
func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
