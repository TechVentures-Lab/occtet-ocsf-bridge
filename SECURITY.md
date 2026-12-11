# Security Policy — occtet-ocsf-bridge

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | yes       |

## Coordinated vulnerability disclosure

Tech Ventures R&D Lab operates a **private, coordinated disclosure** process
aligned with EU Cyber Resilience Act security-by-design expectations:

1. **Report privately** — do not open a public GitHub issue for
   vulnerability reports. Send a report to the private disclosure contact
   below, encrypted if possible.
2. **Acknowledgment** within 3 business days.
3. **Triage and severity assessment** (CVSS v3.1) within 7 days.
4. **Fix and coordinated release** targeting a **90-day** maximum
   disclosure window from the initial report, in line with our coordinated
   disclosure SLA. The reporter is credited (or kept anonymous, at their
   choice) in the release notes.

**Private disclosure contact:** security@techventures.systems

If you receive no acknowledgment within 7 days, escalation contact is the
same address with subject "ESCALATION".

## Scope

In scope: this repository's Go code, embedded schema data, CI workflows, and
the distributed binaries. Out of scope: the upstream OCCTET services
(VulnerableCode, PurlDB) — report those to their respective operators.

## Security-by-design properties of this tool

- **Strictly read-only:** the binary performs zero writes against upstream
  endpoints, SIEMs, or cloud tenants. No write credentials are embedded or
  expected.
- **Bounded memory:** SBOM input is capped by `--max-sbom-bytes` (32 MiB
  default) enforced via `io.LimitReader` before deserialization; HTTP
  response bodies are bounded (16 MiB / 4 MiB); component nesting recursion
  is capped at depth 16; unique PURLs per run are capped at 50,000.
- **Zero telemetry:** no analytics, no phone-home beacons, no crash reporting.
- **Secret hygiene:** API tokens are never written to stdout, stderr, OCSF
  output, CRA drafts, or logs. Cross-host HTTP redirects strip the
  `Authorization` header. Plain-HTTP endpoints are refused except loopback
  test mocks.
- **Air-gap ready:** `--offline-bundle` installs a blocked transport so
  outbound network traffic is impossible.
