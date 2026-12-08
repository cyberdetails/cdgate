// Package ignore reads a .cdgateignore file: findings the team has reviewed and
// accepted, each with a written reason and optionally an expiry date.
//
// An accepted finding is not hidden. It no longer fails the build, and the
// report lists it with its reason. An exception whose date has passed stops
// applying by itself, so a forgotten exception cannot stay forever.
//
// Format, one exception per line:
//
//	# comment
//	CVE-2026-11856  reason="Debian ships no fix; we do not use Digest auth"  expires=2027-01-03
//	GHSA-xxxx-xxxx-xxxx  package=lodash  reason="dev-only, never bundled"
//
// The identifier (CVE, GHSA or another advisory id) comes first. reason= is
// required. expires=YYYY-MM-DD (the exception holds through that day, UTC) and
// package= (exact package name, case-insensitive) are optional.
package ignore

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// DefaultFile is read from the working directory when no file is named.
const DefaultFile = ".cdgateignore"

const (
	maxBytes  = 1 << 20
	maxRules  = 1000
	maxReason = 300
)

var (
	idPattern  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,15}-[A-Za-z0-9._:-]{1,64}$`)
	pkgPattern = regexp.MustCompile(`^[^\s"=]{1,214}$`)
)

// Rule is one exception line.
type Rule struct {
	ID      string
	Package string
	Reason  string
	Expires *time.Time // last day the rule holds (UTC), nil = no expiry
	Line    int

	source         string
	used           bool
	matchedExpired bool
}

// Accepted is what a finding carries in the report and the JSON output.
type Accepted struct {
	Rule    string `json:"rule"`
	Reason  string `json:"reason"`
	Expires string `json:"expires,omitempty"`
	Source  string `json:"source"`
}

// List is a parsed file. A nil *List accepts nothing.
type List struct {
	Path  string
	Rules []*Rule
}

// Load reads path. With explicit false a missing file is not an error (nil, nil):
// the default file is optional, a file the user named is not.
func Load(path string, explicit bool) (*List, error) {
	f, err := os.Open(path)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("exception file %s could not be read: %w", path, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("exception file %s could not be read: %w", path, err)
	}
	if len(b) > maxBytes {
		return nil, fmt.Errorf("exception file %s is larger than %d KiB", path, maxBytes>>10)
	}
	return Parse(b, path)
}

// Parse reads the file contents. Any malformed line is an error: a typo must
// neither accept the wrong finding nor silently accept nothing.
func Parse(b []byte, path string) (*List, error) {
	l := &List{Path: path}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 4096), maxBytes)
	n := 0
	for sc.Scan() {
		n++
		toks, err := tokens(sc.Text())
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %s", path, n, err)
		}
		if len(toks) == 0 {
			continue
		}
		r, err := rule(toks)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %s", path, n, err)
		}
		r.Line = n
		r.source = fmt.Sprintf("%s:%d", path, n)
		if len(l.Rules) == maxRules {
			return nil, fmt.Errorf("%s: more than %d exceptions", path, maxRules)
		}
		l.Rules = append(l.Rules, r)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %s", path, err)
	}
	return l, nil
}

// tokens splits a line on whitespace, keeping double-quoted values whole and
// dropping a comment that starts a token.
func tokens(line string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inQuote, inToken := false, false
	for _, ch := range line {
		switch {
		case inQuote:
			if ch == '"' {
				inQuote = false
			} else {
				cur.WriteRune(ch)
			}
		case ch == '"':
			inQuote, inToken = true, true
		case ch == '#' && !inToken:
			return out, nil
		case unicode.IsSpace(ch):
			if inToken {
				out = append(out, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(ch)
			inToken = true
		}
	}
	if inQuote {
		return nil, errors.New("unclosed quote")
	}
	if inToken {
		out = append(out, cur.String())
	}
	return out, nil
}

func rule(toks []string) (*Rule, error) {
	r := &Rule{ID: toks[0]}
	if !idPattern.MatchString(r.ID) {
		return nil, fmt.Errorf("%q is not an advisory identifier (CVE-…, GHSA-…)", clip(r.ID))
	}
	seen := map[string]bool{}
	for _, t := range toks[1:] {
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			return nil, fmt.Errorf("%q: expected key=value (reason=, expires=, package=)", clip(t))
		}
		if seen[k] {
			return nil, fmt.Errorf("%s= given twice", k)
		}
		seen[k] = true
		switch k {
		case "reason":
			v = strings.TrimSpace(v)
			if v == "" {
				return nil, errors.New("reason= is empty")
			}
			if len([]rune(v)) > maxReason {
				return nil, fmt.Errorf("reason= is longer than %d characters", maxReason)
			}
			for _, ch := range v {
				if unicode.IsControl(ch) || unicode.Is(unicode.Cf, ch) {
					return nil, errors.New("reason= contains a control or formatting character")
				}
			}
			r.Reason = v
		case "expires":
			d, err := time.Parse("2006-01-02", v)
			if err != nil {
				return nil, fmt.Errorf("expires=%q is not a date (YYYY-MM-DD)", clip(v))
			}
			r.Expires = &d
		case "package":
			if !pkgPattern.MatchString(v) {
				return nil, fmt.Errorf("package=%q is not a package name", clip(v))
			}
			r.Package = v
		default:
			return nil, fmt.Errorf("unknown key %q (reason=, expires=, package=)", clip(k))
		}
	}
	if r.Reason == "" {
		return nil, errors.New("reason= is required: write down why the finding is accepted")
	}
	return r, nil
}

func clip(s string) string {
	if r := []rune(s); len(r) > 40 {
		return string(r[:40]) + "…"
	}
	return s
}

// Expired reports whether the rule's last day is before today (UTC).
func (r *Rule) Expired(today time.Time) bool {
	if r.Expires == nil {
		return false
	}
	y, m, d := today.UTC().Date()
	return r.Expires.Before(time.Date(y, m, d, 0, 0, 0, 0, time.UTC))
}

// Accepted is the record a matched finding carries.
func (r *Rule) Accepted() *Accepted {
	a := &Accepted{Rule: r.ID, Reason: r.Reason, Source: r.source}
	if r.Expires != nil {
		a.Expires = r.Expires.Format("2006-01-02")
	}
	return a
}

// Match returns the first rule that accepts a finding with these identifiers
// in this package. An expired rule never accepts; it is remembered so the
// report can say why the finding is back.
func (l *List) Match(ids []string, pkg string, today time.Time) *Rule {
	if l == nil {
		return nil
	}
	for _, r := range l.Rules {
		if r.Package != "" && !strings.EqualFold(r.Package, pkg) {
			continue
		}
		if !anyEqualFold(ids, r.ID) {
			continue
		}
		if r.Expired(today) {
			r.matchedExpired = true
			continue
		}
		r.used = true
		return r
	}
	return nil
}

func anyEqualFold(xs []string, x string) bool {
	for _, y := range xs {
		if strings.EqualFold(y, x) {
			return true
		}
	}
	return false
}

// Notes are the report lines about the file itself: expired exceptions
// (matched ones first: their finding counts again) and exceptions that
// matched nothing.
func (l *List) Notes(today time.Time) []string {
	if l == nil {
		return nil
	}
	var back, stale, unused []string
	for _, r := range l.Rules {
		switch {
		case r.matchedExpired:
			back = append(back, fmt.Sprintf("NOTE — exception %s (%s) expired on %s; its finding counts again.",
				r.ID, r.source, r.Expires.Format("2006-01-02")))
		case r.Expired(today):
			stale = append(stale, fmt.Sprintf("NOTE — exception %s (%s) expired on %s and matched nothing; remove it.",
				r.ID, r.source, r.Expires.Format("2006-01-02")))
		case !r.used:
			unused = append(unused, fmt.Sprintf("NOTE — exception %s (%s) matched no finding.", r.ID, r.source))
		}
	}
	return append(append(back, stale...), unused...)
}
