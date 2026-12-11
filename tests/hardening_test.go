// Hardening tests beyond the doc 06 acceptance matrix: they pin behaviour that
// the first implementation got wrong or left unverified (version wiring,
// PurlDB checksum fallback, deterministic output, error paths).
package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The version flag must work in all documented spellings and exit 0.
func TestVersionFlag(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}, {"-version"}} {
		code, stdout, stderr := bridge(t, nil, args...)
		if code != 0 {
			t.Fatalf("version %v: exit=%d stderr=%s", args, code, stderr)
		}
		if !strings.Contains(stdout, "occtet-ocsf-bridge version ") {
			t.Errorf("version %v: unexpected stdout %q", args, stdout)
		}
		if stderr != "" {
			t.Errorf("version %v: diagnostics on stdout/stderr discipline: %q", args, stderr)
		}
	}
}

// --help must print usage and exit 0; an unknown flag must exit 1.
func TestHelpAndBadFlag(t *testing.T) {
	for _, a := range []string{"--help", "-h"} {
		code, _, stderr := bridge(t, nil, a)
		if code != 0 {
			t.Errorf("%s: want exit 0, got %d", a, code)
		}
		if !strings.Contains(stderr, "Usage: occtet-ocsf-bridge") {
			t.Errorf("%s: usage missing from stderr", a)
		}
	}
	code, stdout, _ := bridge(t, nil, "--definitely-not-a-flag")
	if code != 1 {
		t.Errorf("bad flag: want exit 1, got %d", code)
	}
	if stdout != "" {
		t.Errorf("bad flag: stdout must stay clean")
	}
}

// Output must be byte-identical across runs with the same --timestamp.
func TestDeterministicOutput(t *testing.T) {
	args := []string{
		"--sbom", fixtureSBOM(),
		"--offline-bundle", fixtureBundle(),
		"--enable-purldb",
		"--cra-json-out", "",
		"--timestamp", "2026-12-10T20:00:00Z",
	}
	code1, out1, err1 := bridge(t, nil, args...)
	code2, out2, _ := bridge(t, nil, args...)
	if code1 != 0 || code2 != 0 {
		t.Fatalf("determinism: exits %d/%d stderr=%s", code1, code2, err1)
	}
	if out1 != out2 {
		t.Errorf("determinism: two runs differ")
	}
}

// A malformed SBOM must exit 1 with a clear message and no stdout payload.
func TestMalformedSBOMExit1(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.cdx.json")
	if err := os.WriteFile(bad, []byte(`{"bomFormat":"CycloneDX",`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := bridge(t, nil, "--sbom", bad, "--offline-bundle", fixtureBundle())
	if code != 1 {
		t.Fatalf("malformed SBOM: want exit 1, got %d", code)
	}
	if stdout != "" {
		t.Errorf("malformed SBOM: stdout must stay clean, got %q", stdout)
	}
	if !strings.Contains(stderr, "malformed") {
		t.Errorf("malformed SBOM: stderr lacks a clear message: %q", stderr)
	}
}

// A non-CycloneDX document must be rejected as unsupported (exit 1).
func TestUnsupportedFormatExit1(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "notcdx.json")
	if err := os.WriteFile(p, []byte(`{"bomFormat":"SPDX","specVersion":"1.6"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := bridge(t, nil, "--sbom", p, "--offline-bundle", fixtureBundle())
	if code != 1 || !strings.Contains(stderr, "unsupported SBOM format") {
		t.Fatalf("unsupported format: exit=%d stderr=%q", code, stderr)
	}
}

// stdio SBOM input ("-") must work and be byte-bounded like a file.
func TestStdinSBOM(t *testing.T) {
	data, err := os.ReadFile(fixtureSBOM())
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binPath,
		"--sbom", "-",
		"--offline-bundle", fixtureBundle(),
		"--timestamp", "2026-12-10T20:00:00Z")
	cmd.Stdin = bytes.NewReader(data)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("stdin SBOM: %v stderr=%s", err, errb.String())
	}
	if got := len(parseNDJSON(t, out.String())); got != 2 {
		t.Errorf("stdin SBOM: want 2 findings, got %d", got)
	}

	// Over-limit stdin must abort with exit 1 before decoding.
	cmd = exec.Command(binPath,
		"--sbom", "-",
		"--offline-bundle", fixtureBundle(),
		"--max-sbom-bytes", "1024")
	cmd.Stdin = bytes.NewReader(data) // fixture is larger than 1 KiB
	var out2, errb2 bytes.Buffer
	cmd.Stdout = &out2
	cmd.Stderr = &errb2
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 {
		t.Fatalf("stdin over-limit: want exit 1, got %v", err)
	}
}

// PurlDB checksum fallback: a hash-only component resolved by PurlDB must
// become enrichable against VulnerableCode (doc 03 secondary fallback).
func TestPurlDBChecksumFallbackResolvesPURL(t *testing.T) {
	var vcPurls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/packages/filter_by_checksums/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `[{"purl":"pkg:golang/example/resolved@v1.2.3"}]`)
		case strings.HasSuffix(r.URL.Path, "/packages/") && r.Method == http.MethodPost:
			var body struct {
				Purls []string `json:"purls"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			vcPurls = append(vcPurls, body.Purls...)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `[{"purl":"pkg:golang/example/resolved@v1.2.3","affected_by_vulnerabilities":[{"vulnerability_id":"VCID-fallback-1","aliases":["CVE-2026-9999"],"summary":"Fallback-resolved finding.","references":[{"url":"https://example.invalid/x","scores":[{"scoring_system":"cvssv3.1","value":"9.8","scoring_elements":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}],"fixed_by_packages":[{"purl":"pkg:golang/example/resolved@v1.2.4"}]}]}]`)
		case strings.HasSuffix(r.URL.Path, "/packages/") && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"purl":"pkg:golang/example/resolved@v1.2.3","declared_license_expression":"mit"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	sbomPath := filepath.Join(dir, "hashonly.cdx.json")
	sbom := `{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "serialNumber": "urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "version": 1,
  "metadata": {"timestamp":"2026-12-10T18:00:00Z","component":{"type":"application","bom-ref":"app","name":"hash-app","version":"1.0.0"}},
  "components": [
    {"type":"file","bom-ref":"file-x","name":"resolved.bin","version":"1.2.3",
     "hashes":[{"alg":"SHA-256","content":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]}
  ]
}`
	if err := os.WriteFile(sbomPath, []byte(sbom), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := bridge(t, []string{
		"OCCTET_VC_URL=" + srv.URL + "/api/v3",
		"OCCTET_PURLDB_URL=" + srv.URL + "/api",
		"OCCTET_VC_TOKEN=test",
	}, "--sbom", sbomPath, "--enable-purldb", "--timestamp", "2026-12-10T20:00:00Z")
	if code != 0 {
		t.Fatalf("checksum fallback: exit=%d stderr=%s", code, stderr)
	}
	// The fallback-resolved purl must have been sent to VulnerableCode.
	found := false
	for _, p := range vcPurls {
		if p == "pkg:golang/example/resolved@v1.2.3" {
			found = true
		}
	}
	if !found {
		t.Errorf("checksum fallback: resolved purl never enriched; VC saw %v", vcPurls)
	}
	evs := parseNDJSON(t, stdout)
	if len(evs) != 1 {
		t.Fatalf("checksum fallback: want 1 finding, got %d", len(evs))
	}
	// Severity must be Critical (9.8) with a numeric severity field in the CRA view.
	if got := sev(evs[0]); got != 5 {
		t.Errorf("checksum fallback: want severity 5, got %d", got)
	}
}

// The CRA draft must carry structured severity strings and deterministic order.
func TestCRADraftStructure(t *testing.T) {
	dir := t.TempDir()
	j := filepath.Join(dir, "cra.json")
	code, _, stderr := bridge(t, nil,
		"--sbom", fixtureSBOM(), "--offline-bundle", fixtureBundle(),
		"--cra-json-out", j, "--timestamp", "2026-12-10T20:00:00Z")
	if code != 0 {
		t.Fatalf("cra: exit=%d stderr=%s", code, stderr)
	}
	b, err := os.ReadFile(j)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	obs, ok := d["observed_vulnerabilities"].([]any)
	if !ok || len(obs) != 2 {
		t.Fatalf("cra: expected 2 observed vulnerabilities, got %v", d["observed_vulnerabilities"])
	}
	first, _ := obs[0].(map[string]any)
	if first["severity"] != "Critical" {
		t.Errorf("cra: first observed severity = %v, want Critical", first["severity"])
	}
	counts, _ := d["summary_counts"].(map[string]any)
	by, _ := counts["by_severity"].(map[string]any)
	if by["critical"].(float64) != 1 || by["high"].(float64) != 1 {
		t.Errorf("cra: by_severity wrong: %v", by)
	}
	if !strings.Contains(strings.ToLower(string(b)), "pending_human_officer_entry") {
		t.Errorf("cra: missing human placeholders")
	}
}

// Golden output must remain byte-identical after refactors.
func TestGoldenBytesStable(t *testing.T) {
	code, stdout, stderr := bridge(t, nil,
		"--sbom", fixtureSBOM(), "--offline-bundle", fixtureBundle(),
		"--enable-purldb", "--timestamp", "2026-12-10T20:00:00Z")
	if code != 0 {
		t.Fatalf("golden: exit=%d stderr=%s", code, stderr)
	}
	want, err := os.ReadFile(fixtureGolden())
	if err != nil {
		t.Fatal(err)
	}
	if stdout != string(want) {
		t.Errorf("golden: stdout is not byte-identical to testdata/expected_ocsf.ndjson")
	}
}

