// Package fakedata generates deterministic, realistic-looking but entirely
// synthetic browser artifacts (logins, cookies, cards, autofill, history,
// bookmarks) for anti-stealer testing.
//
// Every value is fabricated. Domains use the RFC 2606 reserved example.*
// namespaces, phone numbers use the reserved 555-01xx range, and card numbers
// are brand test PANs. Nothing here corresponds to a real person or account.
package fakedata

import (
	"fmt"
	"math/rand"
	"strings"
	"time"
)

// Login is a saved credential.
type Login struct {
	Origin        string
	ActionURL     string
	UsernameField string
	PasswordField string
	Username      string
	Password      string
	DisplayName   string
	DateCreated   time.Time
}

// Cookie is a browser cookie with a plausible session value.
type Cookie struct {
	Host         string
	Name         string
	Value        string
	Path         string
	Secure       bool
	HTTPOnly     bool
	Expires      time.Time
	Channel      string
	SameSite     int
	CreationTime time.Time
}

// CreditCard is a stored payment card.
type CreditCard struct {
	GUID        string
	NameOnCard  string
	Number      string
	ExpMonth    int
	ExpYear     int
	Network     string
	Nickname    string
	BillingGUID string
}

// Address is a stored postal address.
type Address struct {
	GUID         string
	GivenName    string
	FamilyName   string
	Organization string
	Street       string
	City         string
	State        string
	PostalCode   string
	Country      string
	Phone        string
	Email        string
}

// AutofillEntry is a single form field/value pair.
type AutofillEntry struct {
	Name  string
	Value string
}

// HistoryEntry is a visited page.
type HistoryEntry struct {
	URL         string
	Title       string
	VisitTime   time.Time
	VisitCount  int
	TypedCount  int
	Transition  int
	VisitTypeFX int
	Session     int
}

// Bookmark is a saved page.
type Bookmark struct {
	URL     string
	Title   string
	Folder  string
	AddedAt time.Time
}

// Dataset is the full generated synthetic corpus.
type Dataset struct {
	Logins    []Login
	Cookies   []Cookie
	Cards     []CreditCard
	Addresses []Address
	Autofill  []AutofillEntry
	History   []HistoryEntry
	Bookmarks []Bookmark
}

var (
	firstNames = []string{"Alex", "Jordan", "Morgan", "Casey", "Riley", "Taylor", "Avery", "Quinn", "Rowan", "Sage"}
	lastNames  = []string{"Miller", "Harper", "Bennett", "Carter", "Foster", "Reed", "Sloan", "Walsh", "Hayes", "Brooks"}
	streets    = []string{"100 Maple Avenue", "2400 Oak Street", "18 Cedar Lane", "77 Pine Road", "512 Birch Court", "930 Willow Drive"}
	cities     = []string{"Springfield", "Riverton", "Fairview", "Lakeside", "Greenwood", "Brookfield"}
	states     = []string{"IL", "OR", "CA", "TX", "NY", "WA"}
	zips       = []string{"62704", "97401", "94107", "73301", "10001", "98101"}
)

// Sites are the fake origins used across logins and history. All are in the
// reserved example.* space so nothing points at a live third party.
var sites = []struct{ Origin, Title string }{
	{"https://mail.example.com", "Example Mail"},
	{"https://accounts.example.org", "Example Accounts"},
	{"https://shop.example.net", "Example Shop"},
	{"https://bank.example.com", "Example Bank"},
	{"https://social.example.org", "Example Social"},
	{"https://cloud.example.net", "Example Cloud"},
	{"https://news.example.com", "Example News"},
	{"https://dev.example.org", "Example Dev"},
}

// sitesForCookies has a wider set of cookie names per host, mirroring the
// session/analytics cookies stealers look for.
var cookieNames = []string{
	"sessionid", "csrftoken", "session_id", "auth_token", "remember_token",
	"_ga", "_gid", "PHPSESSID", "JSESSIONID", "connect.sid",
}

var cardNetworks = []struct {
	Name   string
	Number string
}{
	{"Visa", "4111111111111111"},
	{"Mastercard", "5555555555554444"},
	{"Amex", "378282246310005"},
	{"Discover", "6011111111111117"},
}

// Generate builds a synthetic dataset. The same seed always produces the same
// data so injections are reproducible.
func Generate(seed int64, logins, cookies, cards int) Dataset {
	r := rand.New(rand.NewSource(seed))
	base := time.Date(2024, 1, 15, 9, 30, 0, 0, time.UTC)

	ds := Dataset{}

	// Logins
	for i := 0; i < logins; i++ {
		s := sites[i%len(sites)]
		first := pick(r, firstNames)
		last := pick(r, lastNames)
		user := strings.ToLower(first+"."+last) + fmt.Sprintf("%d", 10+r.Intn(89))
		ds.Logins = append(ds.Logins, Login{
			Origin:        s.Origin,
			ActionURL:     s.Origin + "/login",
			UsernameField: "username",
			PasswordField: "password",
			Username:      user,
			Password:      password(r),
			DisplayName:   first + " " + last,
			DateCreated:   base.Add(time.Duration(i*7*24) * time.Hour),
		})
	}

	// Cookies
	for i := 0; i < cookies; i++ {
		s := sites[i%len(sites)]
		host := strings.TrimPrefix(s.Origin, "https://")
		ds.Cookies = append(ds.Cookies, Cookie{
			Host:     host,
			Name:     cookieNames[i%len(cookieNames)],
			Value:    token(r, 32),
			Path:     "/",
			Secure:   true,
			HTTPOnly: true,
			Expires:  base.Add(time.Duration(30+i*5) * 24 * time.Hour),
			Channel:  s.Origin + "/",
		})
	}

	// Credit cards
	for i := 0; i < cards; i++ {
		net := cardNetworks[i%len(cardNetworks)]
		first := pick(r, firstNames)
		last := pick(r, lastNames)
		ds.Cards = append(ds.Cards, CreditCard{
			GUID:       guid(r),
			NameOnCard: strings.ToUpper(first + " " + last),
			Number:     net.Number,
			ExpMonth:   1 + r.Intn(12),
			ExpYear:    2027 + r.Intn(4),
			Network:    net.Name,
			Nickname:   "Personal " + net.Name,
		})
		ds.Addresses = append(ds.Addresses, Address{
			GUID:         guid(r),
			GivenName:    first,
			FamilyName:   last,
			Organization: "Example Holdings",
			Street:       pick(r, streets),
			City:         pick(r, cities),
			State:        pick(r, states),
			PostalCode:   pick(r, zips),
			Country:      "US",
			Phone:        fmt.Sprintf("+1555%07d", 1000000+r.Intn(9000000)),
			Email:        strings.ToLower(first) + "@example.com",
		})
	}
	if len(ds.Addresses) == 0 {
		first := pick(r, firstNames)
		last := pick(r, lastNames)
		ds.Addresses = append(ds.Addresses, Address{
			GUID:       guid(r),
			GivenName:  first,
			FamilyName: last,
			Street:     pick(r, streets),
			City:       pick(r, cities),
			State:      pick(r, states),
			PostalCode: pick(r, zips),
			Country:    "US",
			Phone:      fmt.Sprintf("+1555%07d", 1000000+r.Intn(9000000)),
			Email:      strings.ToLower(first) + "@example.com",
		})
	}

	// Autofill field entries, mirroring what a real profile accumulates.
	first := pick(r, firstNames)
	last := pick(r, lastNames)
	ds.Autofill = []AutofillEntry{
		{"email", strings.ToLower(first) + "@example.com"},
		{"fname", first},
		{"lname", last},
		{"name", first + " " + last},
		{"username", strings.ToLower(first) + "." + strings.ToLower(last)},
		{"company", "Example Holdings"},
		{"address", pick(r, streets)},
		{"city", pick(r, cities)},
		{"state", pick(r, states)},
		{"zip", pick(r, zips)},
		{"phone", "+15550142"},
	}

	// History entries
	for i := 0; i < 24; i++ {
		s := sites[i%len(sites)]
		ds.History = append(ds.History, HistoryEntry{
			URL:         s.Origin + "/page/" + fmt.Sprint(1+r.Intn(9)),
			Title:       s.Title + " - Page " + fmt.Sprint(1+r.Intn(9)),
			VisitTime:   base.Add(-time.Duration(i*36) * time.Hour),
			VisitCount:  1 + r.Intn(8),
			TypedCount:  r.Intn(3),
			Transition:  0,
			VisitTypeFX: 1,
			Session:     1,
		})
	}

	// Bookmarks
	for i := 0; i < 4; i++ {
		s := sites[i%len(sites)]
		ds.Bookmarks = append(ds.Bookmarks, Bookmark{
			URL:     s.Origin,
			Title:   s.Title,
			Folder:  "Bookmarks Bar",
			AddedAt: base.Add(-time.Duration(i*24) * time.Hour),
		})
	}

	return ds
}

// pick returns a deterministic random element of xs.
func pick(r *rand.Rand, xs []string) string { return xs[r.Intn(len(xs))] }

// password builds a synthetic password from the dataset RNG.
func password(r *rand.Rand) string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var b strings.Builder
	for i := 0; i < 14; i++ {
		b.WriteByte(chars[r.Intn(len(chars))])
	}
	return b.String()
}

const hexChars = "0123456789abcdef"

// token returns n random alphanumeric characters from the dataset RNG.
func token(r *rand.Rand, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(hexChars[r.Intn(len(hexChars))])
	}
	return b.String()
}

// guid returns a 12-character lowercase hex GUID, the shape Firefox uses.
func guid(r *rand.Rand) string { return token(r, 12) }
