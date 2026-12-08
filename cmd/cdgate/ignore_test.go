package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// exploitedServer answers every package with one blocked, known-exploited
// finding. It also sends an "accepted" field, which only the local exception
// file may set: the client must discard it.
func exploitedServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Packages []struct{ Ecosystem, Name, Version string } `json:"packages"`
		}
		_ = json.Unmarshal(b, &req)
		out := []map[string]any{}
		for _, p := range req.Packages {
			out = append(out, map[string]any{"ecosystem": p.Ecosystem, "name": p.Name, "version": p.Version,
				"arch": nil, "status": "vulnerable", "upgrade_to": "4.17.21", "findings": []any{map[string]any{
					"id": "GHSA-35jh-r3h4-6jhm", "aliases": []string{}, "cves": []string{"CVE-2021-23337"},
					"kind": "vulnerability", "match": "affected", "fixed_version": "4.17.21",
					"urgency": "known_exploited", "blocked": true, "reasons": []string{"Known exploited vulnerability (VulnCheck KEV)."},
					"path":     "/cve/CVE-2021-23337",
					"accepted": map[string]any{"rule": "CVE-2021-23337", "reason": "server said so", "source": "x:1"},
				}}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"packages": out})
	}))
}

func lodashDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	lock := `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"}}}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExceptionsAndModes(t *testing.T) {
	srv := exploitedServer(t)
	defer srv.Close()
	dir := lodashDir(t)
	conf := t.TempDir()
	scan := func(extra ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := run(append([]string{"scan", dir, "--api", srv.URL}, extra...), &out, &errb)
		return code, out.String(), errb.String()
	}

	// No exceptions: blocked, and the server's "accepted" did not unblock anything.
	jsonPath := filepath.Join(conf, "out.json")
	code, out, _ := scan("--json-out", jsonPath)
	if code != 1 || !strings.Contains(out, "RESULT: FAIL (1 blocked)") || strings.Contains(out, "server said so") {
		t.Fatalf("no exceptions: exit %d\n%s", code, out)
	}
	if b, _ := os.ReadFile(jsonPath); strings.Contains(string(b), `"accepted"`) {
		t.Errorf("a server-sent accepted field reached the JSON:\n%s", b)
	}

	// An active exception: the finding is accepted, shown with its reason, and passes.
	active := writeFile(t, conf, "active", `CVE-2021-23337 package=lodash reason="template() is never called with user input" expires=2099-01-01`+"\n")
	code, out, _ = scan("--ignore-file", active, "--json-out", jsonPath)
	if code != 0 || !strings.Contains(out, "RESULT: PASS") {
		t.Fatalf("active exception: exit %d\n%s", code, out)
	}
	for _, want := range []string{"exceptions: " + active + " (1)", "ACCEPTED (exceptions file) — 1 finding(s)",
		"accepted (until 2099-01-01, " + active + ":1): template() is never called with user input"} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "BLOCKED —") || strings.Contains(out, "REVIEW —") {
		t.Errorf("an accepted finding must be listed only as accepted:\n%s", out)
	}
	var j struct {
		Mode, Decision string
		Exceptions     string `json:"exceptions_file"`
		Packages       []struct {
			Result struct {
				Findings []struct {
					Blocked  bool
					Accepted *struct{ Rule, Reason, Expires, Source string }
				}
			}
		}
	}
	b, _ := os.ReadFile(jsonPath)
	if err := json.Unmarshal(b, &j); err != nil {
		t.Fatal(err)
	}
	f := j.Packages[0].Result.Findings[0]
	if j.Mode != "block" || j.Decision != "pass" || j.Exceptions != active || f.Blocked || f.Accepted == nil ||
		f.Accepted.Expires != "2099-01-01" || f.Accepted.Source != active+":1" {
		t.Errorf("json: %s", b)
	}

	// An expired exception no longer applies, and the report says why the finding is back.
	expired := writeFile(t, conf, "expired", "CVE-2021-23337 reason=old expires=2020-01-01\n")
	code, out, _ = scan("--ignore-file", expired)
	if code != 1 || !strings.Contains(out, "expired on 2020-01-01; its finding counts again") {
		t.Errorf("expired exception: exit %d\n%s", code, out)
	}

	// A rule for another package does not accept this one.
	other := writeFile(t, conf, "other", "CVE-2021-23337 package=lodash-es reason=x\n")
	if code, out, _ = scan("--ignore-file", other); code != 1 || !strings.Contains(out, "matched no finding") {
		t.Errorf("other package: exit %d\n%s", code, out)
	}

	// Warn mode: reported, not failed.
	code, out, _ = scan("--mode", "warn")
	if code != 0 || !strings.Contains(out, "RESULT: WARN (1 would block; --mode warn)") || !strings.Contains(out, "BLOCKED —") {
		t.Errorf("warn mode: exit %d\n%s", code, out)
	}
	if code, _, errs := scan("--mode", "soft"); code != 2 || !strings.Contains(errs, "--mode must be block or warn") {
		t.Errorf("bad mode: exit %d %s", code, errs)
	}

	// A malformed or missing named file stops the run (exit 2), it is never a pass.
	bad := writeFile(t, conf, "bad", "CVE-2021-23337\n")
	if code, _, errs := scan("--ignore-file", bad); code != 2 || !strings.Contains(errs, bad+":1: reason= is required") {
		t.Errorf("malformed file: exit %d %s", code, errs)
	}
	if code, _, _ := scan("--ignore-file", filepath.Join(conf, "nope")); code != 2 {
		t.Errorf("missing named file: exit %d", code)
	}
}

// Without --ignore-file, .cdgateignore in the working directory is read.
func TestDefaultExceptionFile(t *testing.T) {
	srv := exploitedServer(t)
	defer srv.Close()
	dir := lodashDir(t)
	wd, _ := os.Getwd()
	work := t.TempDir()
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	writeFile(t, work, ".cdgateignore", "CVE-2021-23337 reason=reviewed expires=2099-01-01\n")
	var out, errb bytes.Buffer
	if code := run([]string{"scan", dir, "--api", srv.URL}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "exceptions: .cdgateignore (1)") {
		t.Errorf("exit %d\n%s\n%s", code, out.String(), errb.String())
	}
	// gate mode does not apply it and says so.
	out.Reset()
	errb.Reset()
	report := writeFile(t, work, "trivy.json", `{"SchemaVersion":2,"Results":[]}`)
	run([]string{"gate", report, "--api", srv.URL}, &out, &errb)
	if !strings.Contains(errb.String(), ".cdgateignore is applied by scan, image, rootfs and sbom, not by gate") {
		t.Errorf("gate note missing: %s", errb.String())
	}
}
