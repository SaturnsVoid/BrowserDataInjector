// Command bdi generates realistic-looking fake browser data and injects it
// into Chrome-family and Firefox profiles so anti-stealer defences can be
// exercised against artifacts that look like a real infected profile.
//
// Every generated value is synthetic (example.* hosts, reserved phones and
// test card PANs). Use it only on profiles and machines you own.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"bdi/internal/browsers"
	"bdi/internal/chromium"
	"bdi/internal/fakedata"
	"bdi/internal/firefox"
)

const version = "0.1.0"

// main dispatches the CLI subcommand and exits non-zero on failure.
func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "detect", "list":
		if err := cmdDetect(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "bdi:", err)
			os.Exit(1)
		}
	case "inject":
		if err := cmdInject(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "bdi:", err)
			os.Exit(1)
		}
	case "dump":
		if err := cmdDump(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "bdi:", err)
			os.Exit(1)
		}
	case "version", "-v", "--version":
		fmt.Println("bdi", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "bdi: unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

// usage prints the top-level command help to stderr.
func usage() {
	fmt.Fprintf(os.Stderr, `bdi %s - fake browser data injector for anti-stealer testing

Usage:
  bdi detect                         List detected browsers and profiles
  bdi inject [flags]                 Inject generated data into profiles
  bdi dump [flags]                   Write the generated dataset as JSON
  bdi version                        Print version

Inject flags:
  --all                 Inject into every detected browser profile
  --profile DIR         Inject into a specific profile dir (repeatable)
  --browser NAME        Only inject into detected browsers matching NAME
  --seed N              Deterministic seed (default 1)
  --logins N            Number of logins to generate (default 5)
  --cookies N           Number of cookies to generate (default 10)
  --cards N             Number of credit cards to generate (default 2)
  --master-key HEX      32-byte (64 hex chars) Firefox master key (optional)
  --dry-run             Show what would be written without writing
  --verbose             Log each artifact written
`, version)
}

// ---------------------------------------------------------------------------
// detect
// ---------------------------------------------------------------------------

// cmdDetect implements "bdi detect".
func cmdDetect(args []string) error {
	fs := flag.NewFlagSet("detect", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	list := browsers.Detect()
	if len(list) == 0 {
		fmt.Println("no browsers detected")
		return nil
	}
	for _, b := range list {
		fmt.Printf("%s (%s)\n", b.Name, b.Kind)
		for _, p := range b.Profiles {
			fmt.Printf("  %s\n", p)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// inject
// ---------------------------------------------------------------------------

type stringList []string

// stringList is a flag.Value that accumulates repeated string flags.
func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// cmdInject implements "bdi inject".
func cmdInject(args []string) error {
	fs := flag.NewFlagSet("inject", flag.ExitOnError)
	all := fs.Bool("all", false, "inject into every detected browser profile")
	browser := fs.String("browser", "", "only inject into detected browsers matching NAME")
	seed := fs.Int64("seed", 1, "deterministic dataset seed")
	nLogins := fs.Int("logins", 5, "number of logins")
	nCookies := fs.Int("cookies", 10, "number of cookies")
	nCards := fs.Int("cards", 2, "number of credit cards")
	masterKeyHex := fs.String("master-key", "", "32-byte Firefox master key as hex")
	dryRun := fs.Bool("dry-run", false, "report without writing")
	verbose := fs.Bool("verbose", false, "log each artifact written")
	var profiles stringList
	fs.Var(&profiles, "profile", "profile dir to inject (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if !*all && len(profiles) == 0 && *browser == "" {
		return fmt.Errorf("nothing to do: pass --all, --browser NAME, or --profile DIR")
	}

	var masterKey []byte
	if *masterKeyHex != "" {
		k, err := hex.DecodeString(strings.TrimSpace(*masterKeyHex))
		if err != nil {
			return fmt.Errorf("--master-key: %w", err)
		}
		if len(k) != 32 {
			return fmt.Errorf("--master-key must be 32 bytes (64 hex chars), got %d bytes", len(k))
		}
		masterKey = k
	}

	ds := fakedata.Generate(*seed, *nLogins, *nCookies, *nCards)

	var logf func(string, ...any)
	if *verbose {
		logf = func(format string, a ...any) { fmt.Printf("  "+format+"\n", a...) }
	}

	var targets []target
	if *all || *browser != "" {
		for _, b := range browsers.Detect() {
			if *browser != "" {
				if !strings.Contains(strings.ToLower(b.Name), strings.ToLower(*browser)) {
					continue
				}
			}
			for _, p := range b.Profiles {
				targets = append(targets, target{Name: b.Name, Kind: b.Kind, ProfileDir: p})
			}
		}
	}
	for _, p := range profiles {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		targets = append(targets, target{Name: "custom", Kind: detectKind(abs), ProfileDir: abs})
	}
	if len(targets) == 0 {
		return fmt.Errorf("no matching browser profiles found")
	}

	failed := 0
	for _, t := range targets {
		fmt.Printf("%s [%s] %s\n", t.Name, t.Kind, t.ProfileDir)
		if *dryRun {
			fmt.Printf("  (dry-run) would write %d logins, %d cookies, %d cards\n",
				len(ds.Logins), len(ds.Cookies), len(ds.Cards))
			continue
		}
		var err error
		switch t.Kind {
		case "firefox":
			err = firefox.Inject(firefox.Options{
				ProfileDir: t.ProfileDir,
				Dataset:    &ds,
				MasterKey:  masterKey,
				Log:        logf,
			})
		default:
			err = chromium.Inject(chromium.Options{
				ProfileDir:  t.ProfileDir,
				UserDataDir: filepath.Dir(t.ProfileDir),
				Dataset:     &ds,
				Log:         logf,
			})
		}
		if err != nil {
			fmt.Printf("  FAILED: %v\n", err)
			failed++
			continue
		}
		fmt.Println("  ok")
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d profiles failed", failed, len(targets))
	}
	return nil
}

type target struct {
	Name       string
	Kind       string
	ProfileDir string
}

// detectKind guesses whether a profile dir belongs to Firefox or a Chromium
// browser so --profile works without the user naming the browser.
func detectKind(dir string) string {
	for _, f := range []string{"prefs.js", "logins.json", "key4.db", "cookies.sqlite"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			return "firefox"
		}
	}
	return "chromium"
}

// ---------------------------------------------------------------------------
// dump
// ---------------------------------------------------------------------------

// cmdDump implements "bdi dump".
func cmdDump(args []string) error {
	fs := flag.NewFlagSet("dump", flag.ExitOnError)
	out := fs.String("out", "-", "output file (\"-\" for stdout)")
	seed := fs.Int64("seed", 1, "deterministic dataset seed")
	nLogins := fs.Int("logins", 5, "number of logins")
	nCookies := fs.Int("cookies", 10, "number of cookies")
	nCards := fs.Int("cards", 2, "number of credit cards")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ds := fakedata.Generate(*seed, *nLogins, *nCookies, *nCards)
	b, err := jsonMarshal(ds)
	if err != nil {
		return err
	}
	if *out == "-" {
		_, err = os.Stdout.Write(b)
		return err
	}
	return os.WriteFile(*out, b, 0o644)
}

// jsonMarshal marshals v with two-space indentation.
func jsonMarshal(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
