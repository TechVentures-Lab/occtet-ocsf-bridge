// Package sbom loads bounded CycloneDX v1.6 JSON SBOMs and extracts unique
// components deterministically.
package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/package-url/packageurl-go"
)

// Limits from the security checklist (doc 04).
const (
	// MaxDepth is the maximum component nesting depth (flattening recursion guard).
	MaxDepth = 16
	// MaxPURLs is the maximum number of unique PURLs per run.
	MaxPURLs = 50000
)

// ErrTooLarge is returned when input exceeds --max-sbom-bytes.
var ErrTooLarge = errors.New("input SBOM exceeds --max-sbom-bytes ceiling")

// ErrTooDeep is returned when component nesting exceeds the recursion guard.
var ErrTooDeep = errors.New("component nesting exceeds maximum depth 16 (recursion guard)")

// ErrTooManyPURLs is returned when the unique PURL count exceeds the cap.
var ErrTooManyPURLs = errors.New("unique PURL count exceeds 50000 cap")

// Hash is a component hash entry (only SHA-1/SHA-256 are retained).
type Hash struct {
	Alg     string // "SHA-1" | "SHA-256"
	Content string
}

// ChecksumRef returns the PurlDB checksum string ("sha1:<hex>" / "sha256:<hex>")
// for a hash entry, and ok=false for unsupported algorithms.
func (h Hash) ChecksumRef() (string, bool) {
	switch h.Alg {
	case "SHA-256":
		return "sha256:" + h.Content, true
	case "SHA-1":
		return "sha1:" + h.Content, true
	default:
		return "", false
	}
}

// Component is one unique SBOM component after flattening/deduplication.
type Component struct {
	BomRefs  []string // all bom-refs merged into this canonical component
	Purl     string   // canonicalized PURL ("" for hash-only components)
	PurlType string   // purl type (golang, npm, ...) or ""
	PurlName string   // purl name
	Version  string   // version as written in the purl ("" if absent)
	Hashes   []Hash   // SHA-1/SHA-256 hashes when no purl is present
}

// Stats summarizes a parsed SBOM for stderr diagnostics.
type Stats struct {
	TotalComponentsParsed int
	UniquePURLsQueried    int
	SkippedNoPurlNoHash   int
	HashOnlyComponents    int
}

// SBOM is the parsed input plus derived state.
type SBOM struct {
	Raw []byte // exact input bytes (for sha256)

	SerialNumber string
	AppName      string // metadata.component.name
	AppVersion   string // metadata.component.version

	Components []*Component // unique, deterministic order (first-seen)
	Stats      Stats
}

// reader is a bounded byte-counting reader.
type boundedReader struct {
	r         io.Reader
	max       int64
	n         int64
	overLimit bool
}

func (b *boundedReader) Read(p []byte) (int, error) {
	// Read at most one extra byte past the cap so we can report over-limit
	// cleanly without buffering the whole oversized input.
	remaining := b.max - b.n + 1
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := b.r.Read(p)
	b.n += int64(n)
	if b.n > b.max {
		b.overLimit = true
		return int(b.max-b.n) + n, ErrTooLarge
	}
	return n, err
}

// ReadSBOM reads input from path (or "-" for bounded stdin), enforces the
// byte ceiling BEFORE deserialization, and parses CycloneDX v1.6 JSON
// (tolerating specVersion 1.5 with a warning).
func ReadSBOM(path string, maxBytes int64, warn func(string)) (*SBOM, error) {
	var raw []byte
	if path == "-" {
		br := &boundedReader{r: io.Reader(os.Stdin), max: maxBytes}
		var err error
		raw, err = io.ReadAll(br)
		if err != nil {
			if br.overLimit {
				return nil, fmt.Errorf("%w (%d bytes)", ErrTooLarge, maxBytes)
			}
			return nil, fmt.Errorf("reading SBOM from stdin: %w", err)
		}
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("opening SBOM: %w", err)
		}
		// Read-only input: close errors cannot affect an already-read file.
		defer func() { _ = f.Close() }()
		br := &boundedReader{r: io.Reader(f), max: maxBytes}
		raw, err = io.ReadAll(br)
		if err != nil {
			if br.overLimit {
				return nil, fmt.Errorf("%w (%d bytes)", ErrTooLarge, maxBytes)
			}
			return nil, fmt.Errorf("reading SBOM: %w", err)
		}
	}

	// Structural gate before full decode: bomFormat must be CycloneDX.
	var probe struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("malformed SBOM JSON: %w", err)
	}
	if probe.BomFormat != "CycloneDX" {
		return nil, fmt.Errorf("unsupported SBOM format: bomFormat must be \"CycloneDX\", got %q", probe.BomFormat)
	}
	if probe.SpecVersion == "1.5" {
		warn("SBOM specVersion is 1.5; accepted for backwards compatibility but 1.6 is the contract")
	} else if probe.SpecVersion != "1.6" {
		return nil, fmt.Errorf("unsupported SBOM specVersion %q: only 1.6 (and tolerantly 1.5) are accepted", probe.SpecVersion)
	}

	bom := cyclonedx.NewBOM()
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(bom); err != nil {
		return nil, fmt.Errorf("malformed CycloneDX JSON: %w", err)
	}

	s := &SBOM{
		Raw:          raw,
		SerialNumber: string(bom.SerialNumber),
	}
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		s.AppName = bom.Metadata.Component.Name
		s.AppVersion = bom.Metadata.Component.Version
		if err := s.addComponent(bom.Metadata.Component, 0); err != nil {
			return nil, err
		}
	}
	for i := range *bom.Components {
		if err := s.addComponent(&(*bom.Components)[i], 0); err != nil {
			return nil, err
		}
	}
	s.Stats.UniquePURLsQueried = len(s.uniquePurls())
	return s, nil
}

// uniquePurls returns the distinct canonical purls in first-seen order.
func (s *SBOM) uniquePurls() []string {
	seen := make(map[string]bool, len(s.Components))
	var out []string
	for _, c := range s.Components {
		if c.Purl != "" && !seen[c.Purl] {
			seen[c.Purl] = true
			out = append(out, c.Purl)
		}
	}
	return out
}

// UniquePURLs returns the distinct canonical purls in first-seen order.
func (s *SBOM) UniquePURLs() []string { return s.uniquePurls() }

// SHA256Hex returns the hex sha256 of the raw SBOM input bytes.
func (s *SBOM) SHA256Hex() string {
	sum := sha256.Sum256(s.Raw)
	return hex.EncodeToString(sum[:])
}

// CanonicalPURL canonicalizes a PURL and strips qualifiers/subpath so that
// e.g. "pkg:golang/x@v1?type=module" matches "pkg:golang/x@v1".
func CanonicalPURL(p string) (canonical, ptype, name, version string, ok bool) {
	u, err := packageurl.FromString(p)
	if err != nil {
		return "", "", "", "", false
	}
	u.Qualifiers = nil
	u.Subpath = ""
	name = u.Name
	if u.Namespace != "" {
		name = u.Namespace + "/" + u.Name // e.g. golang "golang.org/x/net"
	}
	return u.String(), u.Type, name, u.Version, true
}

// addComponent flattens one component (recursively, depth-guarded) into the
// unique component set, merging duplicates while preserving bom-ref lists.
func (s *SBOM) addComponent(c *cyclonedx.Component, depth int) error {
	if depth > MaxDepth {
		return ErrTooDeep
	}
	s.Stats.TotalComponentsParsed++

	if c.PackageURL != "" {
		canonical, ptype, name, version, ok := CanonicalPURL(c.PackageURL)
		if !ok {
			return fmt.Errorf("invalid purl %q on component %q", c.PackageURL, c.BOMRef)
		}
		if len(s.Components)+1 > MaxPURLs {
			return ErrTooManyPURLs
		}
		var comp *Component
		for _, existing := range s.Components {
			if existing.Purl == canonical {
				if c.BOMRef != "" {
					existing.BomRefs = appendUnique(existing.BomRefs, c.BOMRef)
				}
				comp = existing
				break
			}
		}
		if comp == nil {
			comp = &Component{
				BomRefs:  refsOrEmpty(c.BOMRef),
				Purl:     canonical,
				PurlType: ptype,
				PurlName: name,
				Version:  version,
			}
			s.Components = append(s.Components, comp)
		}
	} else {
		// No PURL: keep first-seen hash-only or skip-with-stat components.
		var hashes []Hash
		if c.Hashes != nil {
			for _, h := range *c.Hashes {
				alg := string(h.Algorithm)
				if alg == "SHA-1" || alg == "SHA-256" {
					hashes = append(hashes, Hash{Alg: alg, Content: string(h.Value)})
				}
			}
		}
		if len(hashes) == 0 {
			s.Stats.SkippedNoPurlNoHash++
			return nil
		}
		s.Stats.HashOnlyComponents++
		s.Components = append(s.Components, &Component{
			BomRefs: refsOrEmpty(c.BOMRef),
			Hashes:  hashes,
		})
	}

	// Nested components (depth-guarded flattening).
	if c.Components != nil {
		for i := range *c.Components {
			if err := s.addComponent(&(*c.Components)[i], depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResolveHashOnlyPURL resolves a hash-only component's PURL from a PurlDB
// checksum lookup (doc 03 secondary fallback). lookup receives the component's
// checksum refs and returns the resolved packages. Resolution is deliberately
// conservative: a PURL is adopted only when the upstream returns exactly one
// candidate package; ambiguous multi-package answers leave the component
// hash-only (deterministic, no guessing).
func (s *SBOM) ResolveHashOnlyPURL(lookup func(checksums []string) ([]string, error)) error {
	if lookup == nil {
		return nil
	}
	for _, comp := range s.Components {
		if comp.Purl != "" || len(comp.Hashes) == 0 {
			continue
		}
		var refs []string
		for _, h := range comp.Hashes {
			if ref, ok := h.ChecksumRef(); ok {
				refs = append(refs, ref)
			}
		}
		if len(refs) == 0 {
			continue
		}
		purls, err := lookup(refs)
		if err != nil {
			return err
		}
		if len(purls) != 1 {
			continue
		}
		canonical, ptype, name, version, ok := CanonicalPURL(purls[0])
		if !ok {
			continue
		}
		comp.Purl = canonical
		comp.PurlType = ptype
		comp.PurlName = name
		comp.Version = version
		if s.Stats.HashOnlyComponents > 0 {
			s.Stats.HashOnlyComponents--
		}
	}
	s.Stats.UniquePURLsQueried = len(s.uniquePurls())
	return nil
}

func refsOrEmpty(ref string) []string {
	if ref == "" {
		return nil
	}
	return []string{string(ref)}
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
