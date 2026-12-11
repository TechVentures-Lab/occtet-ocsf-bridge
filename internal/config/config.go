// Package config resolves runtime configuration from CLI flags with
// environment-variable fallbacks and enforces URL/security validation.
package config

import (
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// Version is the bridge version stamped into OCSF metadata and User-Agent.
// It is a variable so release builds can set it with
// -ldflags "-X github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/config.Version=<tag>".
var Version = "0.1.0"

// ProductVendor is the OCSF metadata.product.vendor_name.
const ProductVendor = "Tech Ventures R&D Lab"

// ProductUID is the OCSF metadata.product.uid.
const ProductUID = "urn:techventures:occtet-ocsf-bridge"

// Severity levels, ordered from least to most severe. SeverityUnknown (no
// score) filters as informational-or-below, i.e. it never passes a
// --min-severity threshold above "unknown".
type Severity int

const (
	SeverityUnknown Severity = 0
	SeverityInfo    Severity = 1
	SeverityLow     Severity = 2
	SeverityMedium  Severity = 3
	SeverityHigh    Severity = 4
	SeverityCrit    Severity = 5
)

// SeverityName maps severity_id to the OCSF severity caption.
func SeverityName(s Severity) string {
	switch s {
	case SeverityInfo:
		return "Informational"
	case SeverityLow:
		return "Low"
	case SeverityMedium:
		return "Medium"
	case SeverityHigh:
		return "High"
	case SeverityCrit:
		return "Critical"
	default:
		return "Unknown"
	}
}

// SeverityFromScore maps a CVSS v3/v4 base score (0.0-10.0) to the OCSF
// severity_id deterministically. ok=false means no score was available.
func SeverityFromScore(score float64, haveScore bool) (Severity, bool) {
	if !haveScore {
		return SeverityUnknown, false
	}
	switch {
	case score >= 9.0:
		return SeverityCrit, true
	case score >= 7.0:
		return SeverityHigh, true
	case score >= 4.0:
		return SeverityMedium, true
	case score > 0.0:
		return SeverityLow, true
	default:
		return SeverityInfo, true
	}
}

// ParseSeverity parses a --min-severity value.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(s) {
	case "informational":
		return SeverityInfo, nil
	case "low":
		return SeverityLow, nil
	case "medium":
		return SeverityMedium, nil
	case "high":
		return SeverityHigh, nil
	case "critical":
		return SeverityCrit, nil
	default:
		return SeverityUnknown, fmt.Errorf("invalid --min-severity %q (informational|low|medium|high|critical)", s)
	}
}

// Config is the fully resolved runtime configuration.
type Config struct {
	SBOMPath       string // "-" = bounded stdin
	OCSFOutPath    string // "" = stdout
	OCSFFormat     string // "ndjson" | "json"
	CRAMDOutPath   string // "" = disabled
	CRAJSONOutPath string // "" = disabled

	VCBaseURL     string
	VCToken       string
	PurlDBBaseURL string
	PurlDBToken   string
	EnablePurlDB  bool

	OfflineBundlePath string // "" = live mode

	MinSeverity    Severity
	BatchSize      int
	MaxSBOMBytes   int64
	Timeout        time.Duration
	StrictValidate bool
	FailOnFindings bool
	SyntheticDrill bool
	TimestampUTC   time.Time // deterministic run timestamp (OCSF time)
	ProductName    string    // "" = derive from SBOM metadata.component.name

	// ShowVersion is set when the user asked for --version.
	ShowVersion bool
}

// DefaultVCBaseURL is the public VulnerableCode v3 API.
const DefaultVCBaseURL = "https://public2.vulnerablecode.io/api/v3"

// DefaultPurlDBBaseURL is the public PurlDB API.
const DefaultPurlDBBaseURL = "https://public.purldb.io/api"

const defaultMaxSBOMBytes = 33554432 // 32 MiB

// envOr returns the environment variable value or fallback.
func envOr(env, fallback string) string {
	if v, ok := os.LookupEnv(env); ok && v != "" {
		return v
	}
	return fallback
}

// validateHTTPS enforces https:// for custom endpoint URLs, except plain HTTP
// on loopback hosts (127.0.0.1 / localhost / ::1) for local test mocks.
func validateHTTPS(kind, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid %s URL %q: %w", kind, raw, err)
	}
	host := u.Hostname()
	loopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if u.Scheme != "https" && !loopback {
		return "", fmt.Errorf(
			"%s %q is not HTTPS; plain HTTP is only allowed for 127.0.0.1/localhost test mocks (SSRF/secret hygiene)",
			kind, raw)
	}
	return raw, nil
}

// Flags registers config flags on fs (used by the bridge subcommand).
func Flags(fs *flag.FlagSet, c *Config) {
	fs.StringVar(&c.SBOMPath, "sbom", "", "Input CycloneDX v1.6 JSON file path, or - for bounded stdin (required)")
	fs.BoolVar(&c.ShowVersion, "version", false, "Print the bridge version and exit")
	fs.StringVar(&c.OCSFOutPath, "ocsf-out", "", "Output path for OCSF v1.3 findings (default stdout)")
	fs.StringVar(&c.OCSFFormat, "ocsf-format", "ndjson", "OCSF output format: ndjson or json")
	fs.StringVar(&c.CRAMDOutPath, "cra-md-out", "", "Optional path to write CRA Article 14 draft Markdown report")
	fs.StringVar(&c.CRAJSONOutPath, "cra-json-out", "", "Optional path to write CRA Article 14 draft structured JSON")
	fs.StringVar(&c.VCBaseURL, "vc-base-url", DefaultVCBaseURL, "VulnerableCode v3 API base URL")
	fs.StringVar(&c.VCToken, "vc-token", "", "VulnerableCode API key (Authorization: Token <key>); prefer OCCTET_VC_TOKEN env")
	fs.StringVar(&c.PurlDBBaseURL, "purldb-base-url", DefaultPurlDBBaseURL, "PurlDB API base URL")
	fs.StringVar(&c.PurlDBToken, "purldb-token", "", "Optional PurlDB API key; prefer OCCTET_PURLDB_TOKEN env")
	fs.BoolVar(&c.EnablePurlDB, "enable-purldb", false, "Opt-in PurlDB enrichment (license/source lineage, checksum-to-PURL fallback)")
	fs.StringVar(&c.OfflineBundlePath, "offline-bundle", "", "Local OCCTET response bundle JSON; disables all outbound network calls")
	fs.Var(severityFlag{&c.MinSeverity}, "min-severity", "Filter threshold: informational, low, medium, high, critical")
	fs.IntVar(&c.BatchSize, "batch-size", 50, "PURLs per VulnerableCode POST request (clamped 1..100)")
	fs.Int64Var(&c.MaxSBOMBytes, "max-sbom-bytes", defaultMaxSBOMBytes, "Hard input ceiling in bytes enforced via io.LimitReader")
	fs.Var(timeoutFlag{&c.Timeout}, "timeout", "Per-HTTP-request timeout (default 30s)")
	fs.BoolVar(&c.StrictValidate, "strict-validate", true, "Validate every emitted OCSF finding; abort on schema error")
	fs.BoolVar(&c.FailOnFindings, "fail-on-findings", false, "CI gate: exit 2 if >=1 finding meets --min-severity")
	fs.BoolVar(&c.SyntheticDrill, "synthetic-drill", false, "Mark emitted artifacts with is_synthetic_drill: true")
	fs.Var(timestampFlag{&c.TimestampUTC}, "timestamp", "RFC3339 run timestamp for deterministic output (default current UTC)")
	fs.StringVar(&c.ProductName, "product-name", "", "Override product name in OCSF metadata.product and CRA draft")
}

type severityFlag struct{ s *Severity }

func (f severityFlag) String() string { return "" }
func (f severityFlag) Set(v string) error {
	s, err := ParseSeverity(v)
	if err != nil {
		return err
	}
	*f.s = s
	return nil
}

type timeoutFlag struct{ d *time.Duration }

func (f timeoutFlag) String() string { return "" }
func (f timeoutFlag) Set(v string) error {
	d, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("invalid --timeout %q: %w", v, err)
	}
	if d <= 0 {
		return fmt.Errorf("--timeout must be positive")
	}
	*f.d = d
	return nil
}

type timestampFlag struct{ t *time.Time }

func (f timestampFlag) String() string { return "" }
func (f timestampFlag) Set(v string) error {
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return fmt.Errorf("invalid --timestamp %q: must be RFC3339 (e.g. 2026-12-10T20:00:00Z): %w", v, err)
	}
	*f.t = t.UTC()
	return nil
}

// Finalize applies env-var fallbacks, clamps values, validates URLs, and
// fills defaults. It returns user-facing configuration errors (exit 1).
func (c *Config) Finalize() error {
	c.VCBaseURL = envOr("OCCTET_VC_URL", c.VCBaseURL)
	if c.VCToken == "" {
		c.VCToken = os.Getenv("OCCTET_VC_TOKEN")
	}
	c.PurlDBBaseURL = envOr("OCCTET_PURLDB_URL", c.PurlDBBaseURL)
	if c.PurlDBToken == "" {
		c.PurlDBToken = os.Getenv("OCCTET_PURLDB_TOKEN")
	}

	if c.ShowVersion {
		return nil
	}
	if c.SBOMPath == "" {
		return fmt.Errorf("missing required --sbom <path> (- for bounded stdin)")
	}
	if c.OCSFFormat != "ndjson" && c.OCSFFormat != "json" {
		return fmt.Errorf("invalid --ocsf-format %q: must be ndjson or json", c.OCSFFormat)
	}
	if c.BatchSize < 1 {
		c.BatchSize = 1
	}
	if c.BatchSize > 100 {
		c.BatchSize = 100
	}
	if c.MaxSBOMBytes < 1 {
		return fmt.Errorf("--max-sbom-bytes must be >= 1")
	}
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
	var err error
	if c.VCBaseURL, err = validateHTTPS("VulnerableCode base URL", c.VCBaseURL); err != nil {
		return err
	}
	if c.EnablePurlDB || c.PurlDBToken != "" {
		if c.PurlDBBaseURL, err = validateHTTPS("PurlDB base URL", c.PurlDBBaseURL); err != nil {
			return err
		}
	}
	if c.TimestampUTC.IsZero() {
		c.TimestampUTC = time.Now().UTC()
	} else {
		c.TimestampUTC = c.TimestampUTC.UTC()
	}
	return nil
}
