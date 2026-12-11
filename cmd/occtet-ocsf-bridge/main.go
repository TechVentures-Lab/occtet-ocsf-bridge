// Command occtet-ocsf-bridge is a single-binary, strictly read-only Go CLI
// that ingests a CycloneDX v1.6 JSON SBOM, enriches components against EU
// OCCTET APIs (VulnerableCode v3, optional PurlDB), emits schema-validated
// OCSF v1.3 Vulnerability Findings (class_uid 2002) as NDJSON/JSON for SIEM
// ingestion, and renders a non-binding EU CRA Article 14 technical timeline
// draft (JSON + Markdown) for human and legal review.
//
// Deterministic exit codes (doc 03):
//
//	0 — success; 1 — usage/config/invalid input; 2 — policy gate
//	(--fail-on-findings); 3 — upstream API failure; 4 — OCSF validation.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/config"
	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/cra"
	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/occtet"
	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/ocsf"
	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/sbom"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// run executes the CLI and returns the process exit code.
func run(args []string) int {
	if len(args) > 0 && args[0] == "version" {
		fmt.Printf("occtet-ocsf-bridge version %s\n", config.Version)
		return 0
	}
	for _, a := range args {
		if a == "--version" || a == "-version" {
			fmt.Printf("occtet-ocsf-bridge version %s\n", config.Version)
			return 0
		}
	}
	// One root command with `bridge` as the (default) subcommand.
	if len(args) > 0 && args[0] == "bridge" {
		args = args[1:]
	}
	return cmdBridge(args)
}

// diag writes human diagnostics strictly to stderr.
func diag(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
}

func cmdBridge(args []string) int {
	fs := flag.NewFlagSet("occtet-ocsf-bridge", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: occtet-ocsf-bridge [bridge] [flags]")
		fmt.Fprintln(os.Stderr, "\nFlags:")
		fs.PrintDefaults()
	}
	var cfg config.Config
	config.Flags(fs, &cfg)
	if err := fs.Parse(args); err != nil {
		// `--help`/`-h` is a successful request for usage, not a CLI error.
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		diag("error: invalid CLI usage: %v", err)
		return 1
	}
	if cfg.ShowVersion {
		fmt.Printf("occtet-ocsf-bridge version %s\n", config.Version)
		return 0
	}
	if fs.NArg() > 0 {
		diag("error: unexpected positional arguments: %v", fs.Args())
		return 1
	}
	if err := cfg.Finalize(); err != nil {
		diag("error: %v", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 1. Load offline bundle if requested (air-gapped mode).
	var bundle *occtet.OfflineBundle
	if cfg.OfflineBundlePath != "" {
		data, err := os.ReadFile(cfg.OfflineBundlePath)
		if err != nil {
			diag("error: reading offline bundle: %v", err)
			return 1
		}
		bundle, err = occtet.LoadOffline(data)
		if err != nil {
			diag("error: %v", err)
			return 1
		}
		diag("offline mode: bundle %q loaded; all outbound network calls disabled", filepath.Base(cfg.OfflineBundlePath))
	}

	// 2. Bounded SBOM load (abort before decode when the ceiling is hit).
	warn := func(msg string) { diag("warning: %s", msg) }
	s, err := sbom.ReadSBOM(cfg.SBOMPath, cfg.MaxSBOMBytes, warn)
	if err != nil {
		diag("error: %v", err)
		return 1
	}
	diag("sbom: %d components parsed, %d unique purls, %d hash-only (skipped), %d no-purl-no-hash (skipped)",
		s.Stats.TotalComponentsParsed, s.Stats.UniquePURLsQueried, s.Stats.HashOnlyComponents, s.Stats.SkippedNoPurlNoHash)

	// 3. Enrichment.
	client := occtet.NewClient(&cfg, bundle)
	purldbInfo := map[string]occtet.PurlDBPackage{}
	if cfg.EnablePurlDB {
		// (a) Checksum-to-PURL fallback first so hash-only components that
		// PurlDB can identify are then enriched against VulnerableCode too
		// (doc 03 secondary fallback). Ambiguous matches stay hash-only.
		err := s.ResolveHashOnlyPURL(func(checksums []string) ([]string, error) {
			pkgs, err := client.PurlDBFilterByChecksums(ctx, checksums)
			if err != nil {
				return nil, err
			}
			out := make([]string, 0, len(pkgs))
			for _, p := range pkgs {
				if p.Purl != "" {
					out = append(out, p.Purl)
				}
			}
			return out, nil
		})
		if err != nil {
			diag("error: %v", err)
			return exitFor(err)
		}
		// (b) PurlDB license/source-lineage enrichment per unique purl.
		for _, p := range s.UniquePURLs() {
			pkg, err := client.PurlDBLookup(ctx, p)
			if err != nil {
				diag("error: %v", err)
				return exitFor(err)
			}
			if pkg != nil {
				purldbInfo[p] = *pkg
			}
		}
	}
	purls := s.UniquePURLs()
	vcPkgs, err := client.VulnerableCodeBulk(ctx, purls, cfg.BatchSize)
	if err != nil {
		diag("error: %v", err)
		return exitFor(err)
	}

	// 4. Map to OCSF v1.3 findings (deterministic sort).
	events, err := ocsf.Map(&ocsf.MapperInput{
		SBOM:       s,
		VCPackages: vcPkgs,
		PurlDBInfo: purldbInfo,
		Cfg:        &cfg,
	})
	if err != nil {
		diag("error: mapping: %v", err)
		return 1
	}

	// 5. Severity filter (--min-severity). --min-severity informational
	// includes everything (including unknown-severity findings); any named
	// threshold excludes unknown-severity (id 0) findings.
	filtered := make([]map[string]any, 0, len(events))
	for _, ev := range events {
		sev := ocsf.SeverityOf(ev)
		if cfg.MinSeverity == config.SeverityInfo || (sev > 0 && sev >= int(cfg.MinSeverity)) {
			filtered = append(filtered, ev)
		}
	}
	events = filtered

	// 6. Strict OCSF validation (ocsf-toolkit, embedded compiled 1.3.0 schema).
	if cfg.StrictValidate {
		v, err := ocsf.NewValidator()
		if err != nil {
			diag("error: %v", err)
			return 4
		}
		for _, ev := range events {
			if err := v.Validate(ev); err != nil {
				diag("error: %v", err)
				return 4
			}
		}
		diag("ocsf: %d findings validated (0 errors)", len(events))
	}

	// 7. Emit OCSF output (NDJSON default; JSON array with --ocsf-format json).
	out := os.Stdout
	if cfg.OCSFOutPath != "" {
		f, err := os.Create(cfg.OCSFOutPath)
		if err != nil {
			diag("error: opening --ocsf-out: %v", err)
			return 1
		}
		// Close errors on the emitted artifact are already surfaced by the
		// write errors handled above; explicitly discard the close error.
		defer func() { _ = f.Close() }()
		out = f
	}
	if err := writeFindings(out, events, cfg.OCSFFormat); err != nil {
		diag("error: writing findings: %v", err)
		// An unusable output stream is an environment failure, not a CLI
		// usage error: doc 03 maps output/I-O failures outside the explicit
		// 1/2/4 cases to exit 3.
		return 3
	}
	if cfg.OCSFOutPath != "" {
		diag("ocsf: %d findings written to %s (%s)", len(events), cfg.OCSFOutPath, cfg.OCSFFormat)
	}

	// 8. CRA Article 14 draft (JSON and/or Markdown).
	if cfg.CRAJSONOutPath != "" || cfg.CRAMDOutPath != "" {
		draft, err := cra.Build(&cra.Input{
			Cfg: &cfg,
			SBOM: &cra.SBOMView{
				ProductName:           s.AppName,
				ProductVersion:        s.AppVersion,
				BomSerialNumber:       s.SerialNumber,
				SBOMSHA256:            s.SHA256Hex(),
				TotalComponentsParsed: s.Stats.TotalComponentsParsed,
				UniquePURLsQueried:    s.Stats.UniquePURLsQueried,
			},
			Events: events,
		})
		if err != nil {
			diag("error: building CRA draft: %v", err)
			return 1
		}
		if cfg.CRAJSONOutPath != "" {
			b, err := json.MarshalIndent(draft, "", "  ")
			if err != nil {
				diag("error: encoding CRA JSON: %v", err)
				return 1
			}
			b = append(b, '\n')
			if err := os.WriteFile(cfg.CRAJSONOutPath, b, 0o644); err != nil {
				diag("error: writing CRA JSON: %v", err)
				return 1
			}
			diag("cra: JSON draft written to %s", cfg.CRAJSONOutPath)
		}
		if cfg.CRAMDOutPath != "" {
			md, err := cra.Markdown(draft, cfg.SyntheticDrill)
			if err != nil {
				diag("error: rendering CRA Markdown: %v", err)
				return 1
			}
			if err := os.WriteFile(cfg.CRAMDOutPath, []byte(md), 0o644); err != nil {
				diag("error: writing CRA Markdown: %v", err)
				return 1
			}
			diag("cra: Markdown draft written to %s", cfg.CRAMDOutPath)
		}
	}

	// 9. CI policy gate.
	if cfg.FailOnFindings && len(events) >= 1 {
		diag("policy gate: %d finding(s) met --min-severity with --fail-on-findings=true", len(events))
		return 2
	}
	return 0
}

// writeFindings emits events as NDJSON (one per line) or a JSON array.
func writeFindings(w io.Writer, events []map[string]any, format string) error {
	if format == "json" {
		b, err := json.MarshalIndent(events, "", "  ")
		if err != nil {
			return err
		}
		b = append(b, '\n')
		_, err = w.Write(b)
		return err
	}
	for _, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			return err
		}
	}
	return nil
}

// exitFor maps enrichment failures to deterministic exit codes.
func exitFor(err error) int {
	// Every upstream enrichment failure (auth, retries exhausted, TLS, network,
	// offline-block) is exit 3 per doc 03; report the actionable message.
	diag("error: %v", err)
	return 3
}
