package chromium

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/syndtr/goleveldb/leveldb"

	"bdi/internal/fakedata"
	"bdi/internal/sqlite"
)

// randRead fills b with cryptographic random bytes.
func randRead(b []byte) {
	if _, err := rand.Read(b); err != nil {
		for i := range b {
			b[i] = byte(time.Now().UnixNano() >> uint(i%8*8))
		}
	}
}

// ---------------------------------------------------------------------------
// History
// ---------------------------------------------------------------------------

const historySchema = `
CREATE TABLE IF NOT EXISTS meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
INSERT OR IGNORE INTO meta(key,value) VALUES('version','68');
CREATE TABLE IF NOT EXISTS urls(
  id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR,
  visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER DEFAULT 0 NOT NULL,
  last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL
);
CREATE TABLE IF NOT EXISTS visits(
  id INTEGER PRIMARY KEY AUTOINCREMENT, url INTEGER NOT NULL,
  visit_time INTEGER NOT NULL, from_visit INTEGER,
  external_referrer_url TEXT, transition INTEGER DEFAULT 0 NOT NULL,
  segment_id INTEGER, visit_duration INTEGER DEFAULT 0 NOT NULL,
  incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL,
  opener_visit INTEGER, is_known_to_sync BOOLEAN DEFAULT FALSE NOT NULL,
  consider_for_ntp_most_visited BOOLEAN DEFAULT FALSE NOT NULL,
  visited_link_id INTEGER DEFAULT 0 NOT NULL, app_id TEXT
);
CREATE INDEX IF NOT EXISTS visits_url_index ON visits (url);
CREATE INDEX IF NOT EXISTS visits_time_index ON visits (visit_time);
CREATE TABLE IF NOT EXISTS keyword_search_terms(
  keyword_id INTEGER NOT NULL, url_id INTEGER NOT NULL,
  term LONGVARCHAR NOT NULL, normalized_term LONGVARCHAR NOT NULL
);
`

// injectHistory writes the Chromium History SQLite database.
func injectHistory(o Options) error {
	path := filepath.Join(o.ProfileDir, "History")
	create := historySchema
	if _, err := os.Stat(path); err == nil {
		create = ""
	}
	db, err := openAndInit(path, create)
	if err != nil {
		return err
	}
	defer db.Close()

	cols, err := sqlite.ColumnNames(db, "urls")
	if err != nil {
		return err
	}
	urlSet := toSet(cols)
	vcols, err := sqlite.ColumnNames(db, "visits")
	if err != nil {
		return err
	}
	visitSet := toSet(vcols)

	for _, h := range o.Dataset.History {
		// Dedupe by URL: skip if this URL already has a row.
		var existingID int64
		err := db.QueryRow(`SELECT id FROM urls WHERE url=?`, h.URL).Scan(&existingID)
		if err == nil && existingID > 0 {
			continue
		}
		last := h.VisitTime
		if last.IsZero() {
			last = time.Now().Add(-24 * time.Hour)
		}
		visitCount := h.VisitCount
		if visitCount == 0 {
			visitCount = 1
		}
		row := map[string]any{
			"url":             h.URL,
			"title":           h.Title,
			"visit_count":     visitCount,
			"typed_count":     h.TypedCount,
			"last_visit_time": ChromeTime(last),
			"hidden":          0,
		}
		if err := upsert(db, "urls", row, urlSet, []string{"url"}); err != nil {
			return err
		}
		if err := db.QueryRow(`SELECT id FROM urls WHERE url=?`, h.URL).Scan(&existingID); err != nil {
			continue
		}
		transition := h.Transition
		if transition == 0 {
			transition = 805306368 // LINK
		}
		vrow := map[string]any{
			"url":                             existingID,
			"visit_time":                      ChromeTime(last),
			"from_visit":                      0,
			"transition":                      transition,
			"visit_duration":                  int64(30 * 1e6),
			"incremented_omnibox_typed_score": 0,
			"is_known_to_sync":                false,
			"consider_for_ntp_most_visited":   false,
			"visited_link_id":                 0,
		}
		if err := upsert(db, "visits", vrow, visitSet, nil); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Bookmarks
// ---------------------------------------------------------------------------

const (
	bookmarkRootUUID   = "2509a7dc-215d-52f7-a429-8d80431c6c75"
	bookmarkBarUUID    = "0bc5d13f-2cba-5d74-951f-3f233fe6c908"
	bookmarkOtherUUID  = "82b081ec-3dd3-529c-8475-ab6c344590dd"
	bookmarkMobileUUID = "4cf2e351-0e85-532b-bb37-df045d8f8d0f"
)

type bmNode struct {
	Children     []*bmNode
	DateAdded    string
	DateLastUsed string
	DateModified string // folders only
	Guid         string
	ID           string
	Name         string
	Type         string // "url" or "folder"
	URL          string
}

// bookmarkChecksum replicates Chromium's MD5 bookmark checksum: pre-order
// traversal feeding id, title, type and (for URLs) url through MD5.
func bookmarkChecksum(nodes []*bmNode) string {
	h := md5.New()
	var walk func(n *bmNode)
	walk = func(n *bmNode) {
		if n.Type == "folder" {
			// Folders hash themselves, then their children, pre-order.
			h.Write([]byte(n.ID))
			h.Write([]byte(n.Name))
			h.Write([]byte(n.Type))
			for _, c := range n.Children {
				walk(c)
			}
			return
		}
		h.Write([]byte(n.ID))
		h.Write([]byte(n.Name))
		h.Write([]byte(n.Type))
		h.Write([]byte(n.URL))
	}
	for _, n := range nodes {
		walk(n)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// injectBookmarks writes the Chromium Bookmarks JSON file.
func injectBookmarks(o Options) error {
	path := filepath.Join(o.ProfileDir, "Bookmarks")
	now := time.Now()

	// Group generated bookmarks by folder name; the folder lives under the
	// bookmark bar.
	folderMap := map[string][]fakedata.Bookmark{}
	var folderOrder []string
	for _, bm := range o.Dataset.Bookmarks {
		name := bm.Folder
		if name == "" {
			name = "Bookmarks"
		}
		if _, ok := folderMap[name]; !ok {
			folderOrder = append(folderOrder, name)
		}
		folderMap[name] = append(folderMap[name], bm)
	}

	nextID := 5 // 1=root, 2=bar, 3=other, 4=mobile
	node := func(name, typ, url string, added time.Time, children []*bmNode) *bmNode {
		nextID++
		g := newGUID()
		n := &bmNode{
			ID:        fmt.Sprintf("%d", nextID),
			Guid:      g,
			Name:      name,
			Type:      typ,
			URL:       url,
			Children:  children,
			DateAdded: fmt.Sprintf("%d", ChromeTime(added)),
		}
		if typ == "folder" {
			n.DateModified = n.DateAdded
			n.DateLastUsed = "0"
		}
		return n
	}

	var barChildren []*bmNode
	for _, fname := range folderOrder {
		var kids []*bmNode
		for i, bm := range folderMap[fname] {
			added := bm.AddedAt
			if added.IsZero() {
				added = now.Add(-time.Duration(i+1) * 24 * time.Hour)
			}
			kids = append(kids, node(bm.Title, "url", bm.URL, added, nil))
		}
		barChildren = append(barChildren, node(fname, "folder", "", now.Add(-7*24*time.Hour), kids))
	}

	bar := &bmNode{
		ID: "2", Guid: bookmarkBarUUID, Name: "Bookmarks bar", Type: "folder",
		DateAdded:    fmt.Sprintf("%d", ChromeTime(now.Add(-30*24*time.Hour))),
		DateModified: fmt.Sprintf("%d", ChromeTime(now.Add(-7*24*time.Hour))),
		DateLastUsed: "0",
		Children:     barChildren,
	}
	other := &bmNode{
		ID: "3", Guid: bookmarkOtherUUID, Name: "Other bookmarks", Type: "folder",
		DateAdded:    fmt.Sprintf("%d", ChromeTime(now.Add(-30*24*time.Hour))),
		DateModified: fmt.Sprintf("%d", ChromeTime(now.Add(-30*24*time.Hour))),
		DateLastUsed: "0",
	}
	mobile := &bmNode{
		ID: "4", Guid: bookmarkMobileUUID, Name: "Mobile bookmarks", Type: "folder",
		DateAdded:    fmt.Sprintf("%d", ChromeTime(now.Add(-30*24*time.Hour))),
		DateModified: fmt.Sprintf("%d", ChromeTime(now.Add(-30*24*time.Hour))),
		DateLastUsed: "0",
	}

	allRoots := []*bmNode{bar, other, mobile}
	checksum := bookmarkChecksum(allRoots)

	out := map[string]any{
		"checksum": checksum,
		"roots": map[string]any{
			"bookmark_bar": encodeNode(bar),
			"other":        encodeNode(other),
			"synced":       encodeNode(mobile),
		},
		"version": 1,
	}
	return writeJSON(path, out)
}

// encodeNode recursively converts a bookmark tree node to its JSON shape.
func encodeNode(n *bmNode) map[string]any {
	// Field order is irrelevant to Chrome's JSON parser, but we mirror the
	// canonical structure Chromium writes.
	m := map[string]any{
		"date_added":     n.DateAdded,
		"date_last_used": n.DateLastUsed,
		"guid":           n.Guid,
		"id":             n.ID,
		"name":           n.Name,
		"type":           n.Type,
	}
	if n.Type == "folder" {
		kids := make([]any, 0, len(n.Children))
		for _, c := range n.Children {
			kids = append(kids, encodeNode(c))
		}
		m["children"] = kids
		m["date_modified"] = n.DateModified
	} else {
		m["url"] = n.URL
	}
	return m
}

// ---------------------------------------------------------------------------
// Local Storage (LevelDB)
// ---------------------------------------------------------------------------

// injectLocalStorage writes per-origin Chromium local storage LevelDB stores.
func injectLocalStorage(o Options) error {
	root := filepath.Join(o.ProfileDir, "Local Storage")
	ldb := filepath.Join(root, "leveldb")
	if err := os.MkdirAll(ldb, 0o755); err != nil {
		return err
	}
	db, err := leveldb.OpenFile(ldb, nil)
	if err != nil {
		return err
	}
	defer db.Close()

	// VERSION key is written by Chromium on schema changes.
	db.Put([]byte("VERSION"), []byte("1"), nil)

	now := time.Now()
	// Per-origin (storage key) metadata + values. Format used by Chromium:
	//   META:<origin>            -> protobuf { last_modified (1), size_bytes (2) }
	//   METAACCESS:<origin>      -> protobuf { last_accessed (1) }
	//   _<origin>\x00\x01<key>   -> \x01<value>  (UTF-16 for non-Latin1 keys)
	//   _<origin>\x00\x00<key>   -> \x00<raw value>  (when value is not Latin1 UTF-8)
	origins := map[string]map[string]string{}
	for _, l := range o.Dataset.Logins {
		if origins[l.Origin] == nil {
			origins[l.Origin] = map[string]string{}
		}
		origins[l.Origin]["session_token"] = "tok_" + pseudoRandom(24)
		origins[l.Origin]["pref_theme"] = "dark"
	}
	for _, c := range o.Dataset.Cookies {
		scheme := "https://"
		host := strings.TrimPrefix(c.Host, ".")
		orig := scheme + host
		if origins[orig] == nil {
			origins[orig] = map[string]string{}
		}
		origins[orig]["cookie_pref"] = c.Value
	}
	for orig, kv := range origins {
		var total int
		for k, v := range kv {
			key := "_" + orig + "\x00\x01" + k
			val := append([]byte{0x01}, []byte(v)...)
			if err := db.Put([]byte(key), val, nil); err != nil {
				return err
			}
			total += len(k) + len(v)
		}
		metaVal := append(append([]byte{0x08}, encodeVarint(uint64(ChromeTime(now)))...), 0x10)
		metaVal = append(metaVal, encodeVarint(uint64(total))...)
		if err := db.Put([]byte("META:"+orig), metaVal, nil); err != nil {
			return err
		}
		accVal := append([]byte{0x08}, encodeVarint(uint64(ChromeTime(now)))...)
		if err := db.Put([]byte("METAACCESS:"+orig), accVal, nil); err != nil {
			return err
		}
	}
	return nil
}

// encodeVarint encodes a protobuf-style varint.
func encodeVarint(v uint64) []byte {
	var out []byte
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

// pseudoRandom returns n characters of synthetic hex-like filler.
func pseudoRandom(n int) string {
	b := make([]byte, n)
	randRead(b)
	return hex.EncodeToString(b)[:n]
}

// jsonMarshal marshals v with two-space indentation for Chromium JSON files.
func jsonMarshal(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// Keep sha256 import available for future checksums.
var _ = sha256.Sum256

// ---------------------------------------------------------------------------
// Top Sites
// ---------------------------------------------------------------------------

const topSitesSchema = `
CREATE TABLE IF NOT EXISTS meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
INSERT OR IGNORE INTO meta(key,value) VALUES('version','5');
CREATE TABLE IF NOT EXISTS top_sites(url TEXT NOT NULL PRIMARY KEY, url_rank INTEGER NOT NULL, title TEXT NOT NULL);
`

// injectTopSites writes the Chromium Top Sites SQLite database.
func injectTopSites(o Options) error {
	path := filepath.Join(o.ProfileDir, "Top Sites")
	create := topSitesSchema
	if _, err := os.Stat(path); err == nil {
		create = ""
	}
	db, err := openAndInit(path, create)
	if err != nil {
		return err
	}
	defer db.Close()
	cols, err := sqlite.ColumnNames(db, "top_sites")
	if err != nil {
		return err
	}
	set := toSet(cols)
	seen := map[string]bool{}
	rank := 0
	for _, h := range o.Dataset.History {
		if seen[h.URL] {
			continue
		}
		seen[h.URL] = true
		row := map[string]any{"url": h.URL, "url_rank": rank, "title": h.Title}
		if err := upsert(db, "top_sites", row, set, []string{"url"}); err != nil {
			return err
		}
		rank++
		if rank >= 12 {
			break
		}
	}
	return nil
}
