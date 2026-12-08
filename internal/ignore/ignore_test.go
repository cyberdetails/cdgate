package ignore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var today = time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)

func TestParse(t *testing.T) {
	l, err := Parse([]byte(`# accepted findings
CVE-2026-11856  reason="Debian ships no fix; we do not use Digest auth"  expires=2027-01-03

GHSA-ab12-cd34-ef56 package=lodash reason=dev-only   # trailing comment
RHSA-2023:1234 reason="a#b is not a comment inside quotes"
`), ".cdgateignore")
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Rules) != 3 {
		t.Fatalf("rules: %d", len(l.Rules))
	}
	r := l.Rules[0]
	if r.ID != "CVE-2026-11856" || r.Reason != "Debian ships no fix; we do not use Digest auth" ||
		r.Expires.Format("2006-01-02") != "2027-01-03" || r.Line != 2 || r.Package != "" {
		t.Errorf("rule 0: %+v", r)
	}
	if l.Rules[1].Package != "lodash" || l.Rules[1].Reason != "dev-only" || l.Rules[1].Expires != nil || l.Rules[1].Line != 4 {
		t.Errorf("rule 1: %+v", l.Rules[1])
	}
	if l.Rules[2].Reason != "a#b is not a comment inside quotes" {
		t.Errorf("rule 2: %+v", l.Rules[2])
	}
	if a := r.Accepted(); a.Source != ".cdgateignore:2" || a.Expires != "2027-01-03" {
		t.Errorf("accepted: %+v", a)
	}
}

func TestParseErrorsNameTheLine(t *testing.T) {
	for in, want := range map[string]string{
		"CVE-2026-1\n":                                       ":1: reason= is required",
		"CVE-2026-1 reason=\"\"\n":                           ":1: reason= is empty",
		"\nCVE-2026-1 reason=x expires=03.01.2027\n":         ":2: expires=",
		"CVE-2026-1 reason=x until=2027-01-03\n":             ":1: unknown key",
		"CVE-2026-1 reason=x reason=y\n":                     ":1: reason= given twice",
		"CVE-2026-1 reason=\"open\n":                         ":1: unclosed quote",
		"lodash reason=x\n":                                  ":1: \"lodash\" is not an advisory identifier",
		"CVE-2026-1 because\n":                               ":1: \"because\": expected key=value",
		"CVE-2026-1 reason=\"bidi \u202e here\"\n":           ":1: reason= contains a control",
		"CVE-2026-1 reason=x package=\"two words\"\n":        ":1: package=",
		"CVE-2026-1 reason=" + strings.Repeat("x", 301) + "": ":1: reason= is longer than 300",
	} {
		_, err := Parse([]byte(in), "f")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want %q", in, err, want)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, ".cdgateignore")
	if l, err := Load(missing, false); l != nil || err != nil {
		t.Errorf("optional missing file: %v %v", l, err)
	}
	if _, err := Load(missing, true); err == nil {
		t.Error("a named file that does not exist must be an error")
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, []byte(strings.Repeat("#\n", maxBytes)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big, true); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized file: %v", err)
	}
}

func TestExpiryHoldsThroughTheLastDay(t *testing.T) {
	l, _ := Parse([]byte("CVE-2026-1 reason=x expires=2026-12-08\nCVE-2026-2 reason=x expires=2026-12-07\n"), "f")
	if l.Rules[0].Expired(today) || !l.Rules[0].Expired(today.AddDate(0, 0, 1)) {
		t.Error("expires=2026-12-08 must hold on 2026-12-08 and end on 2026-12-09")
	}
	if !l.Rules[1].Expired(today) {
		t.Error("expires=2026-12-07 must be over on 2026-12-08")
	}
}

func TestMatch(t *testing.T) {
	l, _ := Parse([]byte(`cve-2021-23337 package=Lodash reason=a
GHSA-ab12-cd34-ef56 reason=b
CVE-2020-1111 reason=c expires=2020-01-01
CVE-2025-5555 reason=d
`), "f")
	if r := l.Match([]string{"GHSA-x", "CVE-2021-23337"}, "lodash", today); r == nil || r.Reason != "a" {
		t.Errorf("case-insensitive id and package: %v", r)
	}
	if r := l.Match([]string{"CVE-2021-23337"}, "lodash-es", today); r != nil {
		t.Error("package= must restrict the rule to that package")
	}
	if r := l.Match([]string{"GHSA-ab12-cd34-ef56"}, "anything", today); r == nil {
		t.Error("an advisory id must match through the finding's ids")
	}
	if r := l.Match([]string{"CVE-2020-1111"}, "x", today); r != nil {
		t.Error("an expired rule must not accept")
	}
	if r := (*List)(nil).Match([]string{"CVE-2021-23337"}, "lodash", today); r != nil {
		t.Error("no file accepts nothing")
	}
	notes := strings.Join(l.Notes(today), "\n")
	for _, want := range []string{
		"exception CVE-2020-1111 (f:3) expired on 2020-01-01; its finding counts again.",
		"exception CVE-2025-5555 (f:4) matched no finding.",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes missing %q:\n%s", want, notes)
		}
	}
	if strings.Contains(notes, "CVE-2021-23337") || strings.Contains(notes, "GHSA-ab12") {
		t.Errorf("used rules must not be reported:\n%s", notes)
	}
	l2, _ := Parse([]byte("CVE-2019-1 reason=x expires=2019-01-01\n"), "f")
	if n := l2.Notes(today); len(n) != 1 || !strings.Contains(n[0], "matched nothing; remove it") {
		t.Errorf("stale rule note: %v", n)
	}
}
