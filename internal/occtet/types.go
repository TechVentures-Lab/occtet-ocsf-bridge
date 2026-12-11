// Package occtet talks to the EU OCCTET upstream APIs (VulnerableCode v3,
// optional PurlDB) or a deterministic offline bundle.
package occtet

import (
	"encoding/json"
	"fmt"
)

// VCReference is one advisory reference with optional scores.
type VCReference struct {
	URL    string    `json:"url"`
	Scores []VCScore `json:"scores,omitempty"`
}

// VCScore is one score attached to a reference.
type VCScore struct {
	ScoringSystem   string `json:"scoring_system"`
	Value           string `json:"value"`
	ScoringElements string `json:"scoring_elements,omitempty"`
}

// VCVulnerability is one vulnerability that affects a package.
type VCVulnerability struct {
	VulnerabilityID string         `json:"vulnerability_id"`
	Aliases         []string       `json:"aliases,omitempty"`
	Summary         string         `json:"summary,omitempty"`
	References      []VCReference  `json:"references,omitempty"`
	FixedByPackages []VCFixedByPkg `json:"fixed_by_packages,omitempty"`
}

// VCFixedByPkg is a package version that fixes a vulnerability.
type VCFixedByPkg struct {
	Purl string `json:"purl"`
}

// VCPackage is one entry of the VulnerableCode POST /api/v3/packages/ response.
type VCPackage struct {
	Purl                      string            `json:"purl"`
	AffectedByVulnerabilities []VCVulnerability `json:"affected_by_vulnerabilities,omitempty"`
}

// PurlDBPackage is a PurlDB package object (license/source lineage).
type PurlDBPackage struct {
	Purl                      string `json:"purl"`
	DeclaredLicenseExpression string `json:"declared_license_expression,omitempty"`
	Copyright                 string `json:"copyright,omitempty"`
	HomepageURL               string `json:"homepage_url,omitempty"`
	RepositoryHomepageURL     string `json:"repository_homepage_url,omitempty"`
}

// OfflineBundle is the --offline-bundle schema (doc 03).
type OfflineBundle struct {
	SchemaVersion          string                   `json:"schema_version"`
	CapturedAt             string                   `json:"captured_at"`
	VulnerableCodePackages []VCPackage              `json:"vulnerablecode_packages"`
	PurlDBPackages         map[string]PurlDBPackage `json:"purldb_packages,omitempty"`
}

// vcBulkRequest is the POST /packages/ request body.
type vcBulkRequest struct {
	Purls                   []string `json:"purls"`
	IgnoreQualifiersSubpath bool     `json:"ignore_qualifiers_subpath"`
	Details                 bool     `json:"details"`
}

// ParseOfflineBundle parses a bundle file body.
func ParseOfflineBundle(data []byte) (*OfflineBundle, error) {
	var b OfflineBundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("malformed offline bundle JSON: %w", err)
	}
	if b.SchemaVersion != "1.0" {
		return nil, fmt.Errorf("offline bundle schema_version %q is not \"1.0\"", b.SchemaVersion)
	}
	return &b, nil
}
