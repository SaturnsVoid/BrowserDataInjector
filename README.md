# BrowserDataInjector (`bdi`)

A small Go tool that generates **realistic-looking but entirely fake** browser artifacts;
saved logins, cookies, credit cards, autofill addresses, history, bookmarks, form history
and local storage and injects them into real Chrome-family and Firefox profiles.

It exists so **anti-stealer / browser-protection products can be tested against profiles
that look exactly like an infected machine**, without touching real credentials.

> **All data is synthetic.** Hosts use the RFC 2606 reserved `example.*` domains, phone
> numbers use the reserved `555-01xx` range, and card numbers are brand test PANs that
> fail Luhn validation. Nothing generated corresponds to a real person or account.
> Use it only on profiles and machines you own or are authorized to test.

---

## Features

- **Chrome, Chromium, Edge, Brave, Vivaldi, Opera** (Chromium family)
  - `Login Data` (SQLite, encrypted `password_value`)
  - `Cookies` (SQLite, encrypted `encrypted_value` with the SHA-256 host prefix)
  - `Web Data` (credit cards, addresses, autofill entries)
  - `History` (visits + downloads)
  - `Bookmarks` (JSON)
  - `Local Storage` (LevelDB per origin)
  - `Preferences` (profile metadata)
- **Firefox**
  - `key4.db` (NSS key database, modern 192-column `nssPrivate` schema)
  - `logins.json` (PBE/PBES2-encrypted usernames/passwords)
  - `cookies.sqlite` (schema version 16, millisecond expiry)
  - `places.sqlite` (schema version 82, history + bookmarks + `moz_origins`)
  - `formhistory.sqlite` (schema version 6, indexes)
  - `autofill-profiles.json` (addresses + credit cards)
  - `storage/default/<origin>/ls/data.sqlite` (local storage)
- **Correct crypto per platform**
  - Linux/macOS Chromium: legacy `v10` AES-128-CBC (`peanuts` PBKDF2 key)
  - Windows Chromium: `v10` AES-256-GCM with the key stored in `Local State`
    (`os_crypt.encrypted_key`) and wrapped with **DPAPI**
  - Firefox: NSS PBE-SHA1-3DES for `key4.db` metadata, PBES2 (PBKDF2-HMAC-SHA256 +
    AES-256-CBC) for the master key, and matching encryption for `logins.json`
- **Deterministic output** from a single `--seed`, so tests are reproducible
- **Profile auto-discovery** for common browser install locations on Linux and Windows

---

## Build

Requires **Go 1.26+**. No CGO or external tools.

```bash
# current platform
go build -o bdi ./cmd/bdi

# Windows 64-bit release binary
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bdi.exe ./cmd/bdi

# all platforms
GOOS=linux   GOARCH=amd64 go build -o dist/bdi-linux-amd64   ./cmd/bdi
GOOS=windows GOARCH=amd64 go build -o dist/bdi-windows-amd64.exe ./cmd/bdi
GOOS=darwin  GOARCH=arm64 go build -o dist/bdi-darwin-arm64 ./cmd/bdi
```

Run the tests:

```bash
go test ./...
```

---

## Usage

```text
bdi detect                 List detected browsers and their profile directories
bdi inject [flags]         Inject generated fake data into one or more profiles
bdi dump [flags]           Write the generated dataset as JSON instead of injecting
bdi version                Print version
```

### Detect browsers

```bash
bdi detect
```

### Inject

```bash
# Every detected profile (close the browsers first)
bdi inject --all --verbose

# A single browser, case-insensitive name match
bdi inject --browser chrome

# A specific profile directory (browser kind is auto-detected)
bdi inject --profile "$HOME/.config/google-chrome/Default"
bdi inject --profile "/home/me/.mozilla/firefox/ab12cd34.default-release"

# Preview without writing
bdi inject --all --dry-run

# Reproducible dataset with explicit sizes
bdi inject --all --seed 7 --logins 8 --cookies 20 --cards 2
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--all` | `false` | Inject into every detected browser profile |
| `--browser NAME` | â€” | Restrict `--all` to browsers whose name contains `NAME` |
| `--profile DIR` | â€” | Inject into a specific profile dir (repeatable) |
| `--seed N` | `1` | Deterministic dataset seed |
| `--logins N` | `5` | Number of logins to generate |
| `--cookies N` | `10` | Number of cookies to generate |
| `--cards N` | `2` | Number of credit cards to generate |
| `--master-key HEX` | random per run | 32-byte Firefox master key (64 hex chars) |
| `--dry-run` | `false` | Report what would be written without writing |
| `--verbose` | `false` | Log each artifact written |

### Dump the dataset

```bash
bdi dump --seed 1 --logins 3 --cookies 10 --cards 2 --out dataset.json
```

---

## How it works

1. **`internal/fakedata`** builds a deterministic `Dataset` for a seed: logins, cookies,
   cards, addresses, autofill entries, history and bookmarks, all with reserved/synthetic
   values.
2. **`internal/browsers`** locates installed browser profiles (Linux `.config`/`snap`
   paths and Windows `AppData\Local`/`AppData\Roaming` paths).
3. **`internal/chromium`** and **`internal/firefox`** write each artifact using the real
   on-disk formats and encryption schemes, creating tables/databases when missing and
   merging into existing ones when present.
4. **`internal/cryptoutil`** implements the exact key derivation and cipher modes so the
   written blobs decrypt with the same tools a real infostealer would use â€” that is what
   makes the test meaningful.

### Notes on format fidelity

- Chromium cookie/login blobs are `"v10" || ciphertext`; the 16-byte IV is the fixed
  scheme constant and is **not** stored in the blob.
- Firefox cookie `expiry` is milliseconds (schema 16); `creationTime`/`lastAccessed` are
  in microseconds, as Firefox writes them.
- Firefox `key4.db` uses the current 192-column `nssPrivate` layout; the PBES2 IV is
  `0x04 0x0e` followed by 14 random bytes, of which only the 14 are stored.
- Firefox `cc-number-encrypted` is left empty; cards are written as masked numbers
  (`************1234`). This is a valid masked-only record and is sufficient for
  stealer testing.

---

## Project layout

```text
cmd/bdi/                 CLI entry point
internal/browsers/       Profile discovery (Linux + Windows)
internal/fakedata/       Deterministic synthetic dataset generation
internal/chromium/       Chromium artifact writers + platform sealers
internal/firefox/        Firefox artifact writers
internal/cryptoutil/     Browser-compatible crypto primitives
internal/sqlite/         SQLite open/query helpers
```

---

## Limitations

- Windows DPAPI sealing compiles and is implemented, but has not been exercised on a
  real Windows host in this repository's development environment.
- Firefox `prefs.js` / `profiles.ini` are not created; inject into an existing profile.
- Firefox `cc-number-encrypted` (OSKeyStore) is not populated â€” masked numbers only.

---

## Legal / authorized use

This tool is intended for **defensive security testing** validating that anti-stealer,
EDR or browser-protection software detects and blocks credential theft on machines you
own. Injecting into profiles you do not own or lack written authorization to test may
violate law. The authors accept no liability for misuse.

## License

MIT
