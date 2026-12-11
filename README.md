# occtet-ocsf-bridge

Read-only Go CLI that enriches CycloneDX v1.6 SBOMs against EU OCCTET APIs
(VulnerableCode v3 and optional PurlDB) and emits schema-validated OCSF v1.3
Vulnerability Findings (class_uid 2002) as NDJSON/JSON for SIEM ingestion,
plus a non-binding EU CRA Article 14 technical timeline draft (JSON +
Markdown) for human and legal review.

## Design Guarantees

- **Strictly Read-Only:** Requires zero write credentials on endpoints,
  SIEMs, or cloud tenants.
- **Permissive License Hygiene:** MIT-licensed; all direct and transitive
  dependencies verified against `MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause,
  ISC` by a CI gate.
- **Bounded Execution:** Enforces hard byte limits (`--max-sbom-bytes`),
  bounded HTTP response reads (16 MiB / 4 MiB), component recursion capped at
  depth 16, and a 50,000 unique-PURL cap per run.
- **Air-Gap Ready:** `--offline-bundle` disables all outbound network calls
  (blocked transport; accidental traffic is impossible).

## 60-Second Quickstart

### Build

```bash
CGO_ENABLED=0 go build -trimpath -o occtet-ocsf-bridge ./cmd/occtet-ocsf-bridge
```

Cross-platform release builds are produced by `.github/workflows/release.yml`
(linux/amd64, linux/arm64, darwin/arm64, windows/amd64, static, with
`SHA256SUMS.txt` and a CycloneDX SBOM). The version stamped into binaries is
the release tag (`-X ...internal/config.Version=<tag>`).

### Offline Test Run (Zero API Keys Required)

```bash
./occtet-ocsf-bridge \
  --sbom testdata/sbom_valid_1_6.cdx.json \
  --offline-bundle testdata/occtet_offline_bundle.json \
  --enable-purldb \
  --cra-md-out /tmp/cra-draft.md \
  --ocsf-out /tmp/findings.ndjson
```

### Live OCCTET Enrichment

```bash
export OCCTET_VC_TOKEN="<your-vulnerablecode-token>"
./occtet-ocsf-bridge \
  --sbom ./app.cdx.json \
  --min-severity high \
  --fail-on-findings \
  --cra-json-out ./cra-art14-draft.json > ./ocsf-2002.ndjson
```

## Key Flags

| Flag | Env fallback | Default | Description |
|------|--------------|---------|-------------|
| `--sbom <path>` | — | required | Input CycloneDX v1.6 JSON file (`-` for bounded stdin) |
| `--version` | — | — | Print the bridge version and exit (`version` subcommand also works) |
| `--ocsf-out <path>` | — | stdout | Output path for OCSF v1.3 findings |
| `--ocsf-format <fmt>` | — | `ndjson` | `ndjson` (one finding per line) or `json` (array) |
| `--cra-md-out <path>` | — | `""` (disabled) | Write CRA Article 14 draft Markdown report |
| `--cra-json-out <path>` | — | `""` (disabled) | Write CRA Article 14 draft structured JSON |
| `--vc-base-url <url>` | `OCCTET_VC_URL` | `https://public2.vulnerablecode.io/api/v3` | VulnerableCode v3 API base URL |
| `--vc-token <token>` | `OCCTET_VC_TOKEN` | `""` | VulnerableCode API key (`Authorization: Token <key>`); prefer env |
| `--purldb-base-url <url>` | `OCCTET_PURLDB_URL` | `https://public.purldb.io/api` | PurlDB API base URL |
| `--purldb-token <token>` | `OCCTET_PURLDB_TOKEN` | `""` | Optional PurlDB API key |
| `--enable-purldb` | — | `false` | Opt-in PurlDB enrichment (license/source lineage, checksum fallback) |
| `--offline-bundle <path>` | — | `""` | Local OCCTET response bundle JSON; disables all outbound network calls |
| `--min-severity <lvl>` | — | `low` | Filter threshold: informational, low, medium, high, critical |
| `--batch-size <int>` | — | `50` | PURLs per VulnerableCode POST request (clamped 1..100) |
| `--max-sbom-bytes <int>` | — | `33554432` | Hard input ceiling enforced via `io.LimitReader` |
| `--timeout <duration>` | — | `30s` | Per-HTTP-request timeout |
| `--strict-validate` | — | `true` | Validate every emitted OCSF finding via ocsf-toolkit; abort on schema error |
| `--fail-on-findings` | — | `false` | CI gate: exit 2 if >=1 finding meets `--min-severity` |
| `--synthetic-drill` | — | `false` | Mark emitted artifacts `is_synthetic_drill: true` for SIEM pipeline tests |
| `--timestamp <RFC3339>` | — | current UTC | Deterministic run timestamp for reproducible output |
| `--product-name <str>` | — | (from SBOM) | Override product name in OCSF metadata.product and CRA draft |

## Exit Codes

- `0` — Success (valid OCSF findings emitted)
- `1` — Invalid CLI flags, malformed SBOM, or `--max-sbom-bytes` exceeded
- `2` — Findings met `--min-severity` with `--fail-on-findings=true`
- `3` — Upstream OCCTET API auth (401/403) or retry-exhausted network error
- `4` — OCSF v1.3 schema validation failure (`--strict-validate=true`)

## Development

```bash
go vet ./...            # static checks
go test -race ./...     # AT-01..AT-10 + hardening suite (zero skipped tests)
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o dist/occtet-ocsf-bridge ./cmd/occtet-ocsf-bridge
```

`tests/` runs the real binary as a subprocess (exit codes, stdout/stderr
discipline, golden byte-identity) and adds hardening coverage for version
wiring, stdin input, malformed/unsupported SBOMs, PurlDB checksum-to-PURL
fallback, CRA draft structure, and run-to-run determinism.

The embedded compiled OCSF v1.3.0 schema (`internal/ocsf/schema/`) is
Apache-2.0 data from the OCSF project (see NOTICE). Validation is delegated
entirely to the official `ocsf-toolkit` eventpipeline — no reinvented
validator logic.

## Install

```bash
go install github.com/TechVentures-Studio/occtet-ocsf-bridge/cmd/occtet-ocsf-bridge@v0.1.0
```

Prebuilt static binaries (linux/amd64, linux/arm64, darwin/arm64,
windows/amd64) with `SHA256SUMS.txt` and a CycloneDX v1.6 SBOM are attached to
each [release](https://github.com/TechVentures-Studio/occtet-ocsf-bridge/releases).

## License

MIT — see [LICENSE](LICENSE). Third-party attributions in [NOTICE](NOTICE).
