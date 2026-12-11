package ocsf

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/config"
	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/occtet"
	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/sbom"
)

// Finding is one deterministic OCSF v1.3 Vulnerability Finding
// (class_uid 2002) event, plus the unmapped extension object.
type Finding struct {
	Event map[string]any `json:"-"` // full OCSF event (emitted as NDJSON/JSON)
}

// Input bundles everything the mapper needs for one SBOM run.
type MapperInput struct {
	SBOM       *sbom.SBOM
	VCPackages []occtet.VCPackage              // by canonical purl
	PurlDBInfo map[string]occtet.PurlDBPackage // by canonical purl (opt-in)
	Cfg        *config.Config
}

// CVEPrefix is the alias prefix treated as a CVE identifier.
const cvePrefix = "CVE-"

// GHSA prefix for advisory fallback.
const ghsaPrefix = "GHSA-"

// Map converts OCCTET enrichment into deterministically sorted OCSF events.
//
// One event per (affected_package_purl, vulnerability_id) pair, sorted by
// (severity_id DESC, vulnerability_id ASC, purl ASC).
func Map(in *MapperInput) ([]map[string]any, error) {
	vcByPurl := make(map[string]occtet.VCPackage, len(in.VCPackages))
	for _, p := range in.VCPackages {
		canonical, _, _, _, ok := sbom.CanonicalPURL(p.Purl)
		if !ok {
			canonical = p.Purl
		}
		vcByPurl[canonical] = p
	}

	timeMS := in.Cfg.TimestampUTC.UnixMilli()
	var events []map[string]any
	for _, comp := range in.SBOM.Components {
		if comp.Purl == "" {
			continue // hash-only components are not VC-enriched in Pass 1
		}
		pkg, ok := vcByPurl[comp.Purl]
		if !ok {
			continue
		}
		for _, vuln := range pkg.AffectedByVulnerabilities {
			ev := buildEvent(in, comp, vuln, timeMS)
			events = append(events, ev)
		}
	}

	sortEvents(events)
	return events, nil
}

// buildEvent constructs one OCSF event for a (purl, vulnerability) pair.
func buildEvent(in *MapperInput, comp *sbom.Component, vuln occtet.VCVulnerability, timeMS int64) map[string]any {
	cfg := in.Cfg

	// Severity from the best available CVSS score.
	sev, haveScore := severityFor(vuln)
	if !haveScore {
		sev = config.SeverityUnknown
	}

	// Alias selection: CVE alias if present; otherwise GHSA; otherwise VCID.
	var cveAlias, advisoryUID string
	for _, a := range vuln.Aliases {
		if strings.HasPrefix(a, cvePrefix) && cveAlias == "" {
			cveAlias = a
		}
		if strings.HasPrefix(a, ghsaPrefix) && advisoryUID == "" {
			advisoryUID = a
		}
	}
	if advisoryUID == "" && cveAlias == "" {
		advisoryUID = vuln.VulnerabilityID // VCID-only advisory
	}

	primaryID := vuln.VulnerabilityID
	if cveAlias != "" {
		primaryID = cveAlias
	} else if advisoryUID != "" {
		primaryID = advisoryUID
	}

	// Fix info from fixed_by_packages[0].
	fixAvailable := len(vuln.FixedByPackages) > 0
	fixedIn := ""
	if fixAvailable {
		fixedIn = fixedVersion(vuln.FixedByPackages[0].Purl)
	}

	// References (advisory URLs).
	var refs []string
	for _, r := range vuln.References {
		if r.URL != "" {
			refs = append(refs, r.URL)
		}
	}

	// Deterministic finding hash over stable identity fields.
	findingUID := findingHash(config.ProductUID, comp.Purl, vuln.VulnerabilityID, strconv.Itoa(int(sev)), fixedIn, strconv.FormatInt(timeMS, 10))

	// PurlDB license (opt-in).
	purldbLicense := ""
	if pkg, ok := in.PurlDBInfo[comp.Purl]; ok {
		purldbLicense = pkg.DeclaredLicenseExpression
	}

	productName := cfg.ProductName
	if productName == "" {
		productName = in.SBOM.AppName
	}

	title := fmt.Sprintf("%s affecting %s", primaryID, comp.Purl)

	// --- vulnerabilities[0] ---
	vulnObj := map[string]any{
		"title":       primaryID,
		"desc":        vuln.Summary,
		"severity":    config.SeverityName(sev),
		"vendor_name": "OCCTET VulnerableCode",
	}
	if len(refs) > 0 {
		vulnObj["references"] = refs
	}
	if cveAlias != "" {
		cveObj := map[string]any{"uid": cveAlias}
		if cvss, ok := cvssFor(vuln); ok {
			cveObj["cvss"] = cvss
		}
		vulnObj["cve"] = cveObj
	} else if advisoryUID != "" {
		// SPEC DEVIATION (recorded in IMPLEMENTATION-NOTES.md): doc 03
		// instructs populating vulnerabilities[].advisory.uid for
		// GHSA-only advisories, but the real OCSF v1.3.0 schema has no
		// "advisory" attribute on the vulnerability object (validation
		// reports it as unknown, and the at_least_one constraint requires
		// cve or cwe). The compiled 1.3.0 schema has no CVE uid regex, so
		// the advisory ID is carried in cve.uid to validate cleanly while
		// keeping the identifier structured and visible.
		cveObj := map[string]any{"uid": advisoryUID}
		if cvss, ok := cvssFor(vuln); ok {
			cveObj["cvss"] = cvss
		}
		vulnObj["cve"] = cveObj
	}
	affected := map[string]any{
		"name":    comp.PurlName,
		"version": comp.Version,
		"purl":    comp.Purl,
	}
	if comp.PurlType != "" {
		// OCSF affected_package.type is the sibling of the type_id enum;
		// source-specific package types map to type_id 99 (Other).
		affected["type_id"] = 99
		affected["type"] = comp.PurlType
	}
	if fixAvailable {
		affected["fixed_in_version"] = fixedIn
	}
	vulnObj["affected_packages"] = []any{affected}
	vulnObj["is_fix_available"] = fixAvailable
	if fixAvailable {
		vulnObj["remediation"] = map[string]any{
			"desc": fmt.Sprintf("Upgrade %s from %s to %s.", comp.Purl, comp.Version, fixedIn),
		}
	}

	event := map[string]any{
		"activity_id":   1,
		"activity_name": "Create",
		"category_uid":  2,
		"category_name": "Findings",
		"class_uid":     2002,
		"class_name":    "Vulnerability Finding",
		"type_uid":      200201,
		"type_name":     "Vulnerability Finding: Create",
		"time":          timeMS,
		"severity_id":   int(sev),
		"severity":      config.SeverityName(sev),
		"status_id":     1,
		"status":        "New",
		"metadata": map[string]any{
			"version": "1.3.0",
			"product": map[string]any{
				"name":        productName,
				"vendor_name": config.ProductVendor,
				"version":     config.Version,
				"uid":         config.ProductUID,
			},
			"profiles": []any{},
			"uid":      findingUID,
		},
		"finding_info": map[string]any{
			"uid":          findingUID,
			"title":        title,
			"desc":         vuln.Summary,
			"created_time": timeMS,
			"product_uid":  productUID(in.SBOM),
			"types":        []any{"Software Vulnerability"},
		},
		"vulnerabilities": []any{vulnObj},
		"unmapped": map[string]any{
			"occtet_vcid":        vuln.VulnerabilityID,
			"sbom_bom_refs":      bomRefs(comp),
			"sbom_sha256":        sbomSHA256(in.SBOM),
			"purldb_license":     purldbLicense,
			"is_synthetic_drill": cfg.SyntheticDrill,
		},
	}
	return event
}

// severityFor picks the best CVSS score for severity mapping.
func severityFor(v occtet.VCVulnerability) (config.Severity, bool) {
	score, ok := bestScore(v)
	if !ok {
		return config.SeverityUnknown, false
	}
	return config.SeverityFromScore(score, true)
}

// cvssFor builds the OCSF cve.cvss array from cvssv3.1 scores.
func cvssFor(v occtet.VCVulnerability) ([]any, bool) {
	var out []any
	for _, r := range v.References {
		for _, s := range r.Scores {
			if s.ScoringSystem == "cvssv3.1" {
				entry := map[string]any{
					"version":       "3.1",
					"vector_string": s.ScoringElements,
				}
				if f, err := strconv.ParseFloat(strings.TrimSpace(s.Value), 64); err == nil {
					entry["base_score"] = f
				} else {
					entry["base_score"] = s.Value
				}
				out = append(out, entry)
			}
		}
	}
	return out, len(out) > 0
}

// bestScore extracts the highest cvssv3.1 base score.
func bestScore(v occtet.VCVulnerability) (float64, bool) {
	var best float64
	found := false
	for _, r := range v.References {
		for _, s := range r.Scores {
			if s.ScoringSystem != "cvssv3.1" {
				continue
			}
			if f, err := strconv.ParseFloat(strings.TrimSpace(s.Value), 64); err == nil {
				if !found || f > best {
					best = f
					found = true
				}
			}
		}
	}
	return best, found
}

// fixedVersion extracts the version part of a fixed-by purl verbatim.
func fixedVersion(purl string) string {
	_, _, _, version, ok := sbom.CanonicalPURL(purl)
	if !ok {
		// Fall back to raw suffix after last '@'.
		if i := strings.LastIndex(purl, "@"); i >= 0 {
			return purl[i+1:]
		}
		return ""
	}
	return version
}

// productUID is urn:cdx:<serial-number> or urn:cdx:sha256:<hash> fallback.
func productUID(s *sbom.SBOM) string {
	if s.SerialNumber != "" {
		return "urn:cdx:" + strings.TrimPrefix(s.SerialNumber, "urn:uuid:")
	}
	return "urn:cdx:sha256:" + sbomSHA256(s)
}

// bomRefs returns the merged bom-ref list (never nil for JSON emission).
func bomRefs(c *sbom.Component) []string {
	if len(c.BomRefs) == 0 {
		return []string{}
	}
	return c.BomRefs
}

// sbomSHA256 is the sha256 of the raw SBOM input bytes.
func sbomSHA256(s *sbom.SBOM) string {
	sum := sha256.Sum256(s.Raw)
	return hex.EncodeToString(sum[:])
}

// findingHash derives the deterministic "sha256:..." finding UID.
func findingHash(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// sortEvents orders by (severity_id DESC, vulnerability_id ASC, purl ASC).
func sortEvents(events []map[string]any) {
	sort.SliceStable(events, func(i, j int) bool {
		si, sj := intOf(events[i]["severity_id"]), intOf(events[j]["severity_id"])
		if si != sj {
			return si > sj // DESC
		}
		vi := unmappedVulnID(events[i])
		vj := unmappedVulnID(events[j])
		if vi != vj {
			return vi < vj
		}
		return purlOf(events[i]) < purlOf(events[j])
	})
}

func intOf(v any) int {
	i, _ := strconv.Atoi(fmt.Sprint(v))
	return i
}

func unmappedVulnID(ev map[string]any) string {
	if u, ok := ev["unmapped"].(map[string]any); ok {
		s, _ := u["occtet_vcid"].(string)
		return s
	}
	return ""
}

func purlOf(ev map[string]any) string {
	vulns, _ := ev["vulnerabilities"].([]any)
	if len(vulns) == 0 {
		return ""
	}
	v0, _ := vulns[0].(map[string]any)
	aps, _ := v0["affected_packages"].([]any)
	if len(aps) == 0 {
		return ""
	}
	ap0, _ := aps[0].(map[string]any)
	s, _ := ap0["purl"].(string)
	return s
}

// SeverityOf returns the event's severity_id (0 when absent).
func SeverityOf(ev map[string]any) int {
	switch v := ev["severity_id"].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		i, _ := strconv.Atoi(fmt.Sprint(v))
		return i
	}
}

// MarshalFinding renders one event deterministically (sorted JSON keys).
func MarshalFinding(ev map[string]any) ([]byte, error) {
	return json.Marshal(ev)
}
