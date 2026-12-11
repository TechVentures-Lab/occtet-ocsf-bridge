package occtet

// This file (offline.go) hosts the offline-bundle loader entry point used by
// the bridge pipeline. Types live in types.go, lookup helpers in
// vulnerablecode.go and purldb.go; keeping the loader here documents the
// air-gapped execution contract in one visible place.
//
// Contract (doc 03): --offline-bundle <path> installs a blocked
// http.RoundTripper so accidental outbound traffic is impossible, and all
// enrichment results are resolved deterministically from the bundle.
