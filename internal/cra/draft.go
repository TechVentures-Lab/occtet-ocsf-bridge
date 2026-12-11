// Package cra renders the non-binding EU CRA Article 14 technical timeline
// draft (JSON + Markdown) for human and legal review.
package cra

import (
	"bytes"
	_ "embed"
	"fmt"
	"strings"
	// nosemgrep: go.lang.security.audit.xss.import-text-template.import-text-template -- the template renders Markdown written to a .md file, never HTML served to a browser; HTML escaping would corrupt the output.
	"text/template"
	"time"

	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/config"
	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/ocsf"
)

//go:embed template.md.tmpl
var mdTemplate string

// Disclaimer is the mandatory verbatim banner.
const Disclaimer = "DRAFT TECHNICAL TIMELINE FOR HUMAN AND LEGAL COUNSEL REVIEW ONLY — NOT AN AUTOMATED REGULATORY SUBMISSION"

// SyntheticDrillBanner is the header marker required on synthetic drills.
const SyntheticDrillBanner = "[SYNTHETIC DRILL — NOT A REAL INCIDENT]"

// Draft JSON schema version.
const schemaVersion = "cra-art14-draft/v0.1"

// Input is everything needed to render the draft.
type Input struct {
	Cfg    *config.Config
	SBOM   *SBOMView
	Events []map[string]any // OCSF events (already severity-filtered)
}

// SBOMView carries SBOM identity into the draft JSON.
type SBOMView struct {
	ProductName           string
	ProductVersion        string
	BomSerialNumber       string
	SBOMSHA256            string
	TotalComponentsParsed int
	UniquePURLsQueried    int
}

// Build renders the CRA Art. 14 draft as a JSON object (and returns it for
// both JSON and Markdown rendering).
func Build(in *Input) (map[string]any, error) {
	counts := map[string]int{
		"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0, "unknown": 0,
	}
	type observed struct{}
	_ = observed{}

	var obs []map[string]any
	// Deterministic ordering: events arrive already sorted by
	// (severity_id DESC, vcid ASC, purl ASC) from the OCSF mapper; keep that
	// order in the draft rather than relying on map iteration.
	for _, ev := range in.Events {
		sev := strings.ToLower(config.SeverityName(config.Severity(ocsf.SeverityOf(ev))))
		counts[sev]++
		vulns, _ := ev["vulnerabilities"].([]any)
		var v0 map[string]any
		if len(vulns) > 0 {
			v0, _ = vulns[0].(map[string]any)
		}
		rec := map[string]any{
			"finding_uid":   uidOf(ev),
			"primary_id":    primaryIDOf(v0),
			"vcid":          vcidOf(ev),
			"purl":          purlOf(v0),
			"severity":      config.SeverityName(config.Severity(ocsf.SeverityOf(ev))),
			"fix_available": boolOf(v0, "is_fix_available"),
			"references":    refsOf(v0),
		}
		if score, vec, ok := cvssOf(v0); ok {
			rec["cvss_base_score"] = score
			rec["cvss_vector_string"] = vec
		}
		if fix, ok := v0["affected_packages"].([]any); ok && len(fix) > 0 {
			ap, _ := fix[0].(map[string]any)
			if fv, ok := ap["fixed_in_version"]; ok {
				rec["fixed_in_version"] = fv
			}
		}
		obs = append(obs, rec)
	}

	productName := in.Cfg.ProductName
	if productName == "" {
		productName = in.SBOM.ProductName
	}

	draft := map[string]any{
		"schema_version":     schemaVersion,
		"disclaimer":         Disclaimer,
		"is_synthetic_drill": in.Cfg.SyntheticDrill,
		"generated_at_utc":   in.Cfg.TimestampUTC.UTC().Format(time.RFC3339),
		"sbom_source": map[string]any{
			"product_name":      productName,
			"product_version":   in.SBOM.ProductVersion,
			"bom_serial_number": in.SBOM.BomSerialNumber,
			"sbom_sha256":       in.SBOM.SBOMSHA256,
		},
		"human_review_placeholders": map[string]any{
			"formal_awareness_timestamp_utc":          "PENDING_HUMAN_OFFICER_ENTRY",
			"early_warning_24h_deadline_utc":          "COMPUTED_FROM_FORMAL_AWARENESS",
			"technical_notification_72h_deadline_utc": "COMPUTED_FROM_FORMAL_AWARENESS",
			"actively_exploited_confirmed":            "UNVERIFIED_REQUIRES_HUMAN_ASSESSMENT",
			"designated_csirt_member_state":           "PENDING_HUMAN_ENTRY",
		},
		"summary_counts": map[string]any{
			"total_components_parsed": in.SBOM.TotalComponentsParsed,
			"unique_purls_queried":    in.SBOM.UniquePURLsQueried,
			"findings_total":          len(in.Events),
			"by_severity":             counts,
		},
		"observed_vulnerabilities": obs,
	}
	return draft, nil
}

// Markdown renders the neutral-language Markdown template with the mandatory
// banner. Synthetic drills get an explicit header banner.
func Markdown(draft map[string]any, synthetic bool) (string, error) {
	tmpl, err := template.New("cra14").Parse(mdTemplate)
	if err != nil {
		return "", fmt.Errorf("parsing CRA template: %w", err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, draft); err != nil {
		return "", fmt.Errorf("rendering CRA template: %w", err)
	}
	out := buf.String()
	if synthetic && !strings.Contains(out, SyntheticDrillBanner) {
		// Defensive: template must already show it; enforce regardless.
		out = SyntheticDrillBanner + "\n\n" + out
	}
	return out, nil
}

// --- small accessors over the OCSF event maps ---

func uidOf(ev map[string]any) string {
	if fi, ok := ev["finding_info"].(map[string]any); ok {
		if u, ok := fi["uid"].(string); ok {
			return u
		}
	}
	return ""
}

func vcidOf(ev map[string]any) string {
	if u, ok := ev["unmapped"].(map[string]any); ok {
		if s, ok := u["occtet_vcid"].(string); ok {
			return s
		}
	}
	return ""
}

func primaryIDOf(v0 map[string]any) string {
	if v0 == nil {
		return ""
	}
	if cve, ok := v0["cve"].(map[string]any); ok {
		if uid, ok := cve["uid"].(string); ok {
			return uid
		}
	}
	if adv, ok := v0["advisory"].(map[string]any); ok {
		if uid, ok := adv["uid"].(string); ok {
			return uid
		}
	}
	if t, ok := v0["title"].(string); ok {
		return t
	}
	return ""
}

func purlOf(v0 map[string]any) string {
	if v0 == nil {
		return ""
	}
	aps, ok := v0["affected_packages"].([]any)
	if !ok || len(aps) == 0 {
		return ""
	}
	ap, _ := aps[0].(map[string]any)
	s, _ := ap["purl"].(string)
	return s
}

func cvssOf(v0 map[string]any) (float64, string, bool) {
	if v0 == nil {
		return 0, "", false
	}
	cve, ok := v0["cve"].(map[string]any)
	if !ok {
		return 0, "", false
	}
	cvss, ok := cve["cvss"].([]any)
	if !ok || len(cvss) == 0 {
		return 0, "", false
	}
	// The mapper emits at most one CVSS entry per advisory, but be robust:
	// select the highest base score and carry its vector.
	var best float64
	var vec string
	found := false
	for _, c := range cvss {
		c0, ok := c.(map[string]any)
		if !ok {
			continue
		}
		f, ok := c0["base_score"].(float64)
		if !ok {
			if _, err := fmt.Sscanf(fmt.Sprint(c0["base_score"]), "%f", &f); err != nil {
				continue
			}
		}
		if !found || f > best {
			best = f
			vec, _ = c0["vector_string"].(string)
			found = true
		}
	}
	if !found {
		return 0, "", false
	}
	return best, vec, true
}

func boolOf(v0 map[string]any, key string) bool {
	if v0 == nil {
		return false
	}
	b, _ := v0[key].(bool)
	return b
}

func refsOf(v0 map[string]any) []string {
	if v0 == nil {
		return nil
	}
	rs, ok := v0["references"].([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, r := range rs {
		if s, ok := r.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
