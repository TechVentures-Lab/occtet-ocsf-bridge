package occtet

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
)

// queryEscape encodes a query parameter value.
func queryEscape(s string) string { return url.QueryEscape(s) }

// PurlDBLookup GETs {purldb}/packages/?purl=<purl> for license/source lineage
// (declared_license_expression, copyright, homepage_url,
// repository_homepage_url). Response bounded at 4 MiB.
func (c *Client) PurlDBLookup(ctx context.Context, purl string) (*PurlDBPackage, error) {
	if c.offline != nil {
		if pkg, ok := c.offline.PurlDBPackages[purl]; ok {
			return &pkg, nil
		}
		return nil, nil
	}
	url := fmt.Sprintf("%s/packages/?purl=%s", c.pdURL, queryEscape(purl))
	data, err := c.do(ctx, "PurlDB", "OCCTET_PURLDB_TOKEN", "GET", url, nil, c.pdToken, maxPurlDBResponseBytes)
	if err != nil {
		return nil, err
	}
	return parsePurlDBList(data)
}

// parsePurlDBList parses the GET /packages/ response (list or bare object).
func parsePurlDBList(data []byte) (*PurlDBPackage, error) {
	var list []PurlDBPackage
	if err := json.Unmarshal(data, &list); err == nil {
		if len(list) == 0 {
			return nil, nil
		}
		return &list[0], nil
	}
	var obj PurlDBPackage
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("parsing PurlDB response: %w", err)
	}
	if obj.Purl == "" {
		return nil, nil
	}
	return &obj, nil
}

// PurlDBFilterByChecksums POSTs {purldb}/packages/filter_by_checksums/ for
// hash-only SBOM components (checksum-to-PURL fallback, doc 03).
func (c *Client) PurlDBFilterByChecksums(ctx context.Context, checksums []string) ([]PurlDBPackage, error) {
	if c.offline != nil {
		return nil, nil // deterministic: offline bundles carry no checksum map
	}
	body, err := marshalBody(map[string]any{"checksums": checksums})
	if err != nil {
		return nil, err
	}
	data, err := c.do(ctx, "PurlDB", "OCCTET_PURLDB_TOKEN",
		"POST", c.pdURL+"/packages/filter_by_checksums/", body, c.pdToken, maxPurlDBResponseBytes)
	if err != nil {
		return nil, err
	}
	var pkgs []PurlDBPackage
	if err := json.Unmarshal(data, &pkgs); err != nil {
		return nil, fmt.Errorf("parsing PurlDB checksum response: %w", err)
	}
	return pkgs, nil
}
