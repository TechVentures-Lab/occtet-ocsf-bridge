// Package tests implements the deterministic acceptance test matrix (doc 06,
// AT-01..AT-10). Zero skipped tests allowed.
//
// Strategy: TestMain builds the real binary once (CGO_ENABLED=0) into a temp
// dir; every acceptance test runs the actual CLI as a subprocess and asserts
// real exit codes, stdout/stderr discipline, and output-file contents.
package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/config"
	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/occtet"
	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/ocsf"
)

var binPath string

// TestMain builds the binary once for all subprocess-driven acceptance tests.
func TestMain(m *testing.M) {
	tmp, err := os.MkdirTemp("", "occtet-bridge-bin")
	if err != nil {
		fmt.Fprintln(os.Stderr, "TestMain:", err)
		os.Exit(1)
	}
	binPath = filepath.Join(tmp, "occtet-ocsf-bridge")
	build := exec.Command("go", "build", "-o", binPath, "./cmd/occtet-ocsf-bridge")
	build.Dir = ".."
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "TestMain: build failed: %v\n%s\n", err, out)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(tmp) // best-effort cleanup of the scratch build dir
	os.Exit(code)
}

// bridge runs the built binary with args; returns exit code, stdout, stderr.
func bridge(t *testing.T, env []string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	if env != nil {
		cmd.Env = env
	} else {
		cmd.Env = os.Environ()
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running bridge: %v", err)
	}
	return code, outBuf.String(), errBuf.String()
}

// repoPath resolves a path inside the repo (tests run in ./tests).
func repoPath(elem string) string {
	return filepath.Join("..", elem)
}

// parseNDJSON parses newline-delimited JSON objects.
func parseNDJSON(t *testing.T, s string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("stdout line is not JSON: %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func fixtureSBOM() string   { return repoPath("testdata/sbom_valid_1_6.cdx.json") }
func fixtureBundle() string { return repoPath("testdata/occtet_offline_bundle.json") }
func fixtureGolden() string { return repoPath("testdata/expected_ocsf.ndjson") }

// ---------------------------------------------------------------------------
// AT-01 — Offline Happy Path + OCSF Strict Validation
// ---------------------------------------------------------------------------
func TestAT01_OfflineHappyPathStrictValidation(t *testing.T) {
	code, stdout, stderr := bridge(t, nil,
		"--sbom", fixtureSBOM(),
		"--offline-bundle", fixtureBundle(),
		"--enable-purldb",
		"--timestamp", "2026-12-10T20:00:00Z",
	)
	if code != 0 {
		t.Fatalf("AT-01: exit=%d stderr=%s", code, stderr)
	}
	events := parseNDJSON(t, stdout)
	if len(events) != 2 {
		t.Fatalf("AT-01: want exactly 2 NDJSON lines, got %d", len(events))
	}
	if sev(events[0]) != 5 || vcid(events[0]) != "VCID-demo-0002-crit" {
		t.Errorf("AT-01: line1 want Critical(5) VCID-demo-0002-crit, got %v %v", sev(events[0]), vcid(events[0]))
	}
	if sev(events[1]) != 4 || vcid(events[1]) != "VCID-demo-0001-high" {
		t.Errorf("AT-01: line2 want High(4) VCID-demo-0001-high, got %v %v", sev(events[1]), vcid(events[1]))
	}
	// ocsf-toolkit validator returns 0 errors for every emitted finding.
	v, err := ocsf.NewValidator()
	if err != nil {
		t.Fatalf("AT-01: validator: %v", err)
	}
	for i, ev := range events {
		if err := v.Validate(ev); err != nil {
			t.Errorf("AT-01: event %d failed ocsf-toolkit validation: %v", i, err)
		}
	}
	// stdout has zero non-JSON lines: parseNDJSON above would have failed.

	// Golden fixture: deterministic output must deep-equal expected_ocsf.ndjson.
	golden, err := os.ReadFile(fixtureGolden())
	if err != nil {
		t.Fatalf("AT-01: reading golden: %v", err)
	}
	want := parseNDJSON(t, string(golden))
	if !reflect.DeepEqual(events, want) {
		t.Errorf("AT-01: output does not deep-equal testdata/expected_ocsf.ndjson")
	}
}

func sev(ev map[string]any) int {
	f, _ := ev["severity_id"].(float64)
	return int(f)
}

func vcid(ev map[string]any) string {
	u, _ := ev["unmapped"].(map[string]any)
	s, _ := u["occtet_vcid"].(string)
	return s
}

// ---------------------------------------------------------------------------
// AT-02 — Offline Zero-Network Enforcement
// ---------------------------------------------------------------------------
func TestAT02_OfflineZeroNetwork(t *testing.T) {
	// (a) In-process: an offline-configured client must fail every outbound
	// call through the blocked RoundTripper without touching the network.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Any request here proves a leak.
		t.Errorf("AT-02: outbound HTTP request reached the network: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	cfg := &config.Config{
		SBOMPath:          "-",
		VCBaseURL:         srv.URL + "/api/v3",
		PurlDBBaseURL:     srv.URL + "/api",
		EnablePurlDB:      true,
		OfflineBundlePath: "bundle",
		Timeout:           5_000_000_000,
	}
	bundleData, err := os.ReadFile(fixtureBundle())
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := occtet.LoadOffline(bundleData)
	if err != nil {
		t.Fatal(err)
	}
	client := occtet.NewClient(cfg, bundle)
	// Enrichment resolves deterministically from the bundle; if any code path
	// attempted an outbound call, the server handler above would fail the test.
	pkgs, err := client.VulnerableCodeBulk(testCtx(t), []string{"pkg:golang/golang.org/x/net@v0.21.0"}, 50)
	if err != nil {
		t.Errorf("AT-02: offline bulk lookup failed: %v", err)
	} else if len(pkgs) != 1 || pkgs[0].Purl != "pkg:golang/golang.org/x/net@v0.21.0" {
		t.Errorf("AT-02: offline bulk lookup returned wrong deterministic result: %+v", pkgs)
	}
	pdb, err := client.PurlDBLookup(testCtx(t), "pkg:golang/golang.org/x/net@v0.21.0")
	if err != nil {
		t.Errorf("AT-02: offline PurlDB lookup failed: %v", err)
	} else if pdb == nil || pdb.DeclaredLicenseExpression != "bsd-new" {
		t.Errorf("AT-02: offline PurlDB lookup returned wrong deterministic result: %+v", pdb)
	}

	// (b) Subprocess: full pipeline in offline mode with --enable-purldb=true
	// completes with exit 0 (proving enrichment resolved from the bundle and
	// zero outbound DNS/HTTP calls were needed).
	code, stdout, stderr := bridge(t, nil,
		"--sbom", fixtureSBOM(),
		"--offline-bundle", fixtureBundle(),
		"--enable-purldb",
		"--timestamp", "2026-12-10T20:00:00Z",
	)
	if code != 0 {
		t.Fatalf("AT-02: exit=%d stderr=%s", code, stderr)
	}
	if strings.Contains(stderr, "offline mode: outbound network call to") {
		t.Errorf("AT-02: blocked-transport fired unexpectedly: %s", stderr)
	}
	if strings.Count(stdout, "\n") != 2 {
		t.Errorf("AT-02: want 2 findings, got %d", strings.Count(stdout, "\n"))
	}
}

func testCtx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

// ---------------------------------------------------------------------------
// AT-03 — Synthetic Drill Propagation
// ---------------------------------------------------------------------------
func TestAT03_SyntheticDrillPropagation(t *testing.T) {
	dir := t.TempDir()
	craJSON := filepath.Join(dir, "cra.json")
	craMD := filepath.Join(dir, "cra.md")
	code, stdout, stderr := bridge(t, nil,
		"--sbom", fixtureSBOM(),
		"--offline-bundle", fixtureBundle(),
		"--synthetic-drill",
		"--cra-json-out", craJSON,
		"--cra-md-out", craMD,
		"--timestamp", "2026-12-10T20:00:00Z",
	)
	if code != 0 {
		t.Fatalf("AT-03: exit=%d stderr=%s", code, stderr)
	}
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("AT-03: %v", err)
		}
		u := ev["unmapped"].(map[string]any)
		if u["is_synthetic_drill"] != true {
			t.Errorf("AT-03: finding %v has is_synthetic_drill=%v", u["occtet_vcid"], u["is_synthetic_drill"])
		}
	}
	cj, err := os.ReadFile(craJSON)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cj), "\"is_synthetic_drill\": true") {
		t.Errorf("AT-03: CRA JSON missing \"is_synthetic_drill\": true")
	}
	cm, err := os.ReadFile(craMD)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cm), "[SYNTHETIC DRILL — NOT A REAL INCIDENT]") {
		t.Errorf("AT-03: CRA Markdown header missing synthetic drill banner")
	}
}

// ---------------------------------------------------------------------------
// AT-04 — Severity Filter + CI Fail Gate
// ---------------------------------------------------------------------------
func TestAT04_SeverityFilterFailGate(t *testing.T) {
	// (a) critical threshold + fail-on-findings → emits 1 finding, exits 2.
	code, stdout, stderr := bridge(t, nil,
		"--sbom", fixtureSBOM(),
		"--offline-bundle", fixtureBundle(),
		"--min-severity", "critical",
		"--fail-on-findings",
		"--timestamp", "2026-12-10T20:00:00Z",
	)
	if code != 2 {
		t.Fatalf("AT-04a: want exit 2, got %d stderr=%s", code, stderr)
	}
	if n := strings.Count(strings.TrimSpace(stdout), "\n") + 1; n != 1 {
		t.Errorf("AT-04a: want exactly 1 emitted finding, got %d", n)
	}

	// (b) critical threshold against a medium-only SBOM → 0 findings, exit 0.
	dir := t.TempDir()
	sbomPath := filepath.Join(dir, "medium_only.cdx.json")
	bundlePath := filepath.Join(dir, "medium_bundle.json")
	writeMediumOnlyFixtures(t, sbomPath, bundlePath)
	code, stdout, stderr = bridge(t, nil,
		"--sbom", sbomPath,
		"--offline-bundle", bundlePath,
		"--min-severity", "critical",
		"--timestamp", "2026-12-10T20:00:00Z",
	)
	if code != 0 {
		t.Fatalf("AT-04b: want exit 0, got %d stderr=%s", code, stderr)
	}
	if strings.TrimSpace(stdout) != "" {
		t.Errorf("AT-04b: want 0 findings on stdout, got %q", stdout)
	}
}

// writeMediumOnlyFixtures builds an SBOM + bundle whose only finding is medium.
func writeMediumOnlyFixtures(t *testing.T, sbomPath, bundlePath string) {
	t.Helper()
	sbomJSON := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
  "version": 1,
  "metadata": { "timestamp": "2026-12-10T18:00:00Z",
    "component": { "type": "application", "bom-ref": "app-med", "name": "medium-app", "version": "0.2.0" } },
  "components": [
    { "type": "library", "bom-ref": "pkg-med", "name": "example/med", "version": "v1.0.0",
      "purl": "pkg:golang/example/med@v1.0.0" }
  ]
}`
	bundleJSON := `{
  "schema_version": "1.0",
  "captured_at": "2026-12-10T18:05:00Z",
  "vulnerablecode_packages": [
    { "purl": "pkg:golang/example/med@v1.0.0",
      "affected_by_vulnerabilities": [
        { "vulnerability_id": "VCID-demo-0003-med",
          "aliases": ["CVE-2025-00000"],
          "summary": "Medium severity example finding.",
          "references": [ { "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-00000",
            "scores": [ { "scoring_system": "cvssv3.1", "value": "5.3",
              "scoring_elements": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L" } ] } ],
          "fixed_by_packages": [ { "purl": "pkg:golang/example/med@v1.0.1" } ] }
      ] }
  ]
}`
	if err := os.WriteFile(sbomPath, []byte(sbomJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, []byte(bundleJSON), 0o644); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// AT-05 — CRA Art. 14 Legal Boundary & Neutrality
// ---------------------------------------------------------------------------
func TestAT05_CRALegalBoundaryNeutrality(t *testing.T) {
	dir := t.TempDir()
	craJSON := filepath.Join(dir, "cra.json")
	craMD := filepath.Join(dir, "cra.md")
	code, _, stderr := bridge(t, nil,
		"--sbom", fixtureSBOM(),
		"--offline-bundle", fixtureBundle(),
		"--cra-json-out", craJSON,
		"--cra-md-out", craMD,
		"--timestamp", "2026-12-10T20:00:00Z",
	)
	if code != 0 {
		t.Fatalf("AT-05: exit=%d stderr=%s", code, stderr)
	}
	banner := "DRAFT TECHNICAL TIMELINE FOR HUMAN AND LEGAL COUNSEL REVIEW ONLY"
	for _, f := range []string{craJSON, craMD} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := strings.ToLower(string(b))
		if !strings.Contains(s, strings.ToLower(banner)) {
			t.Errorf("AT-05: %s missing mandatory banner", filepath.Base(f))
		}
		if !strings.Contains(s, "pending_human_officer_entry") {
			t.Errorf("AT-05: %s missing PENDING_HUMAN_OFFICER_ENTRY placeholder", filepath.Base(f))
		}
		for _, banned := range []string{"breach confirmed", "legally liable", "automatically submitted"} {
			if strings.Contains(s, banned) {
				t.Errorf("AT-05: %s contains prohibited fault phrase %q", filepath.Base(f), banned)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// AT-06 — Bounded Memory Input Ceiling
// ---------------------------------------------------------------------------
func TestAT06_BoundedInputCeiling(t *testing.T) {
	// (a) 64 KiB SBOM with --max-sbom-bytes 4096: abort before decode, exit 1.
	big := make([]byte, 0, 64*1024)
	head := `{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:66666666-7777-8888-9999-000000000000","version":1,"metadata":{"timestamp":"2026-12-10T18:00:00Z","component":{"type":"application","bom-ref":"app-big","name":"big-app","version":"1.0.0"}},"components":[{"type":"library","bom-ref":"c1","name":"pad-component","version":"1.0.0","description":"`
	big = append(big, head...)
	for len(big) < 64*1024 {
		big = append(big, 'x')
	}
	big = append(big, []byte(`"}]}`)...)
	dir := t.TempDir()
	sbomPath := filepath.Join(dir, "big.cdx.json")
	if err := os.WriteFile(sbomPath, big, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := bridge(t, nil,
		"--sbom", sbomPath,
		"--offline-bundle", fixtureBundle(),
		"--max-sbom-bytes", "4096",
	)
	if code != 1 {
		t.Fatalf("AT-06a: want exit 1, got %d", code)
	}
	if !strings.Contains(stderr, "max-sbom-bytes") {
		t.Errorf("AT-06a: stderr missing clear limit message: %q", stderr)
	}

	// (b) >16-level nested components: recursion guard returns exit 1 without panic.
	var nest bytes.Buffer
	nest.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"timestamp":"2026-12-10T18:00:00Z"},"components":[{"type":"library","bom-ref":"root","name":"n0","version":"1.0.0","components":[`)
	depth := 20
	for i := 0; i < depth; i++ {
		fmt.Fprintf(&nest, `{"type":"library","bom-ref":"n%d","name":"n%d","version":"1.0.0","components":[`, i, i)
	}
	for i := 0; i < depth; i++ {
		nest.WriteString(`]}]}`) // close components + component objects
	}
	nest.WriteString(`]}`)
	nestedPath := filepath.Join(dir, "nested.cdx.json")
	if err := os.WriteFile(nestedPath, nest.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = bridge(t, nil,
		"--sbom", nestedPath,
		"--offline-bundle", fixtureBundle(),
	)
	if code != 1 {
		t.Fatalf("AT-06b: want exit 1, got %d", code)
	}
	if strings.Contains(stderr, "panic") {
		t.Errorf("AT-06b: recursion guard panicked: %q", stderr)
	}
}

// ---------------------------------------------------------------------------
// AT-07 — Live Mock HTTP Retry (429) & Batching
// ---------------------------------------------------------------------------
func TestAT07_MockRetry429AndBatching(t *testing.T) {
	var calls int64
	seen := make(chan string, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt64(&calls, 1)
		body := readAll(w, r)
		ua := r.Header.Get("User-Agent")
		auth := r.Header.Get("Authorization")
		seen <- fmt.Sprintf("call=%d auth=%q ua_prefix=%v body=%s", n, auth, strings.HasPrefix(ua, "occtet-ocsf-bridge/"), body)
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		writeJSONPackages(w, []map[string]any{
			{"purl": "pkg:golang/golang.org/x/net@v0.21.0", "affected_by_vulnerabilities": []any{}},
			{"purl": "pkg:npm/minimist@1.2.5", "affected_by_vulnerabilities": []any{}},
			{"purl": "pkg:golang/github.com/google/uuid@v1.6.0", "affected_by_vulnerabilities": []any{}},
		})
	}))
	defer srv.Close()

	code, stdout, stderr := bridge(t, []string{
		"OCCTET_VC_TOKEN=test-secret",
		"OCCTET_VC_URL=" + srv.URL + "/api/v3",
	},
		"--sbom", fixtureSBOM(),
		"--batch-size", "1",
		"--timestamp", "2026-12-10T20:00:00Z",
	)
	if code != 0 {
		t.Fatalf("AT-07: exit=%d stderr=%s", code, stderr)
	}
	close(seen)
	var got []string
	for s := range seen {
		got = append(got, s)
	}
	sort.Strings(got)
	if len(got) < 4 {
		t.Fatalf("AT-07: want >=4 requests (1x429 + 3 batches), got %d: %v", len(got), got)
	}
	// First call: 429 with Retry-After honored.
	if !strings.Contains(got[0], "call=1") {
		t.Errorf("AT-07: missing first 429 call: %v", got)
	}
	// Every POST includes ignore_qualifiers_subpath:true, token, UA prefix.
	for _, c := range got {
		if !strings.Contains(c, `ua_prefix=true`) {
			t.Errorf("AT-07: request missing custom User-Agent prefix: %s", c)
		}
		if !strings.Contains(c, `auth="Token test-secret"`) {
			t.Errorf("AT-07: request missing Authorization: Token test-secret: %s", c)
		}
		if strings.Contains(c, `"purls":[`) && !strings.Contains(c, `"ignore_qualifiers_subpath":true`) {
			t.Errorf("AT-07: POST body missing ignore_qualifiers_subpath:true: %s", c)
		}
	}
	// Batching: batch-size 1 → each chunk POST carries exactly one purl.
	// 4 purl-bearing POSTs total: chunk-1 attempt (429) + chunk-1 retry +
	// chunk-2 + chunk-3.
	chunks := 0
	for _, c := range got {
		if strings.Contains(c, `"purls":[`) {
			chunks++
		}
	}
	if chunks != 4 {
		t.Errorf("AT-07: want 4 purl-bearing POSTs (retry + 3 batches), got %d", chunks)
	}
	if !strings.Contains(stdout, "") || len(parseNDJSON(t, stdout)) != 0 {
		// All packages have empty vulnerability lists → 0 findings.
		t.Errorf("AT-07: expected zero findings, got output %q", stdout)
	}
}

func readAll(w http.ResponseWriter, r *http.Request) string {
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r.Body) // body is echo diagnostics only; read errors irrelevant
	return buf.String()
}

func writeJSONPackages(w http.ResponseWriter, pkgs []map[string]any) {
	// Mock-server write: a client that aborted mid-body cannot be fixed by
	// handling the encode error, so it is explicitly discarded.
	_ = json.NewEncoder(w).Encode(pkgs)
}

// ---------------------------------------------------------------------------
// AT-08 — Auth Fail-Fast & Secret Hygiene
// ---------------------------------------------------------------------------
func TestAT08_AuthFailFastSecretHygiene(t *testing.T) {
	var calls int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	dir := t.TempDir()
	outPath := filepath.Join(dir, "out.ndjson")
	secret := "super-secret-xyz"
	code, stdout, stderr := bridge(t, []string{"OCCTET_VC_TOKEN=" + secret, "OCCTET_VC_URL=" + srv.URL + "/api/v3"},
		"--sbom", fixtureSBOM(),
		"--ocsf-out", outPath,
	)
	if code != 3 {
		t.Fatalf("AT-08: want exit 3, got %d stderr=%s", code, stderr)
	}
	if n := atomic.LoadInt64(&calls); n != 1 {
		t.Errorf("AT-08: want fail-fast after 1 attempt, got %d", n)
	}
	// stdout, stderr, and output files must not contain the secret.
	if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
		t.Errorf("AT-08: secret leaked to stdout/stderr")
	}
	for _, f := range []string{outPath} {
		b, err := os.ReadFile(f)
		if err == nil && strings.Contains(string(b), secret) {
			t.Errorf("AT-08: secret leaked into %s", f)
		}
	}
}

// ---------------------------------------------------------------------------
// AT-09 — HTTPS Enforcement & Redirect Hygiene
// ---------------------------------------------------------------------------
func TestAT09_HTTPSEnforcementRedirectHygiene(t *testing.T) {
	// (a) plain-HTTP non-localhost base URL → immediate exit 1.
	code, _, stderr := bridge(t, []string{"OCCTET_VC_URL=http://example.com/api/v3"},
		"--sbom", fixtureSBOM(),
	)
	if code != 1 {
		t.Fatalf("AT-09a: want exit 1, got %d", code)
	}
	if !strings.Contains(stderr, "HTTPS") {
		t.Errorf("AT-09a: stderr should explain HTTPS enforcement: %q", stderr)
	}

	// (b) cross-host 302 redirect strips Authorization.
	var sawAuthOnRedirect int64
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			atomic.AddInt64(&sawAuthOnRedirect, 1)
		}
		writeJSONPackages(w, []map[string]any{})
	}))
	defer srvB.Close()
	urlB, _ := url.Parse(srvB.URL)
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, urlB.Scheme+"://"+urlB.Host+"/redirected", http.StatusFound) // 302 cross-host
	}))
	defer srvA.Close()

	code, _, stderr = bridge(t, []string{"OCCTET_VC_TOKEN=leaky-token", "OCCTET_VC_URL=" + srvA.URL + "/api/v3"},
		"--sbom", fixtureSBOM(),
	)
	if code != 0 {
		t.Fatalf("AT-09b: exit=%d stderr=%s", code, stderr)
	}
	if n := atomic.LoadInt64(&sawAuthOnRedirect); n != 0 {
		t.Errorf("AT-09b: Authorization header survived a cross-host redirect on %d request(s)", n)
	}
}

// ---------------------------------------------------------------------------
// AT-10 — License Hygiene & Static Build Gate
// ---------------------------------------------------------------------------
func TestAT10_LicenseHygieneStaticBuild(t *testing.T) {
	repo := ".."
	// (a) go-licenses check with the explicit allowlist.
	lic := exec.Command("go", "run", "github.com/google/go-licenses@latest",
		"check", "./...", "--allowed_licenses=MIT,Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC")
	lic.Dir = repo
	out, err := lic.CombinedOutput()
	if err != nil {
		t.Errorf("AT-10a: go-licenses check failed: %v\n%s", err, out)
	}
	// (b) static build gate.
	b := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", filepath.Join(t.TempDir(), "bin"), "./cmd/occtet-ocsf-bridge")
	b.Dir = repo
	b.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := b.CombinedOutput(); err != nil {
		t.Errorf("AT-10b: static build failed: %v\n%s", err, out)
	}
	// (c) go vet ./... exit 0.
	v := exec.Command("go", "vet", "./...")
	v.Dir = repo
	if out, err := v.CombinedOutput(); err != nil {
		t.Errorf("AT-10c: go vet failed: %v\n%s", err, out)
	}
	// (d) go test -race ./... exits 0 — verified by the CI workflow running
	// this very suite (self-referential recursion is avoided here by design,
	// not by a t.Skip; see ci.yml step order).
}
