package occtet

import (
	"context"
	"encoding/json"
	"fmt"
)

// VulnerableCodeBulk performs the chunked POST {vc}/packages/ bulk lookup.
// purls must already be canonical (qualifier-stripped). Returns the response
// package array in upstream order. Response bounded at 16 MiB.
func (c *Client) VulnerableCodeBulk(ctx context.Context, purls []string, batchSize int) ([]VCPackage, error) {
	if c.offline != nil {
		return c.offline.lookupVC(purls)
	}
	var out []VCPackage
	for start := 0; start < len(purls); start += batchSize {
		end := start + batchSize
		if end > len(purls) {
			end = len(purls)
		}
		body, err := marshalBody(vcBulkRequest{
			Purls:                   purls[start:end],
			IgnoreQualifiersSubpath: true,
			Details:                 true,
		})
		if err != nil {
			return nil, err
		}
		data, err := c.do(ctx, "VulnerableCode", "OCCTET_VC_TOKEN",
			"POST", c.vcURL+"/packages/", body, c.vcToken, maxVCResponseBytes)
		if err != nil {
			return nil, err
		}
		var packages []VCPackage
		if err := json.Unmarshal(data, &packages); err != nil {
			return nil, fmt.Errorf("parsing VulnerableCode response: %w", err)
		}
		out = append(out, packages...)
	}
	return out, nil
}

// lookupVC resolves purls against the offline bundle deterministically.
func (b *OfflineBundle) lookupVC(purls []string) ([]VCPackage, error) {
	index := make(map[string]VCPackage, len(b.VulnerableCodePackages))
	for _, p := range b.VulnerableCodePackages {
		index[p.Purl] = p
	}
	out := make([]VCPackage, 0, len(purls))
	for _, p := range purls {
		if pkg, ok := index[p]; ok {
			out = append(out, pkg)
		} else {
			// Unknown purl in offline mode: deterministic empty entry.
			out = append(out, VCPackage{Purl: p})
		}
	}
	return out, nil
}
