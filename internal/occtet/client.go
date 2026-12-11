// Package occtet talks to the EU OCCTET upstream APIs (VulnerableCode v3,
// optional PurlDB) or a deterministic offline bundle. Strictly read-only:
// only GET/POST queries, no writes, no telemetry.
package occtet

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/TechVentures-Studio/occtet-ocsf-bridge/internal/config"
)

// Response size ceilings (doc 04).
const (
	maxVCResponseBytes     = 16 << 20 // 16 MiB
	maxPurlDBResponseBytes = 4 << 20  // 4 MiB
)

// maxRedirects caps redirect following.
const maxRedirects = 10

// maxRetryAfter caps a 429 Retry-After honor at 30s.
const maxRetryAfter = 30 * time.Second

// maxRetries is the retry budget for 429/502/503/504/transient network.
const maxRetries = 3

// AuthError marks an upstream 401/403 fail-fast (exit code 3).
type AuthError struct {
	Endpoint string // human-facing endpoint name; never any token value
	EnvVar   string // which env var to set
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("upstream %s rejected authentication (HTTP 401/403); set %s (token values are never echoed)", e.Endpoint, e.EnvVar)
}

// OfflineBlockedError marks an attempted outbound call in offline mode.
type OfflineBlockedError struct{ Endpoint string }

func (e *OfflineBlockedError) Error() string {
	return fmt.Sprintf("offline mode: outbound network call to %s is impossible (blocked RoundTripper)", e.Endpoint)
}

// blockedTransport is installed in offline mode so accidental outbound
// traffic is impossible: every RoundTrip fails without touching the network.
type blockedTransport struct{}

func (blockedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, &OfflineBlockedError{Endpoint: "any endpoint"}
}

// Client is a read-only OCCTET HTTP client.
type Client struct {
	hc      *http.Client
	offline *OfflineBundle
	vcURL   string
	vcToken string
	pdURL   string
	pdToken string
}

// NewClient builds the HTTP client. When bundle is non-nil, live mode is
// disabled entirely (blocked RoundTripper; zero outbound traffic).
func NewClient(cfg *config.Config, bundle *OfflineBundle) *Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	if bundle != nil {
		tr = nil // not used; hc.Transport set to blockedTransport below
	}
	hc := &http.Client{Timeout: cfg.Timeout}
	if bundle != nil {
		hc.Transport = blockedTransport{}
	} else {
		hc.Transport = tr
	}
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		// Cross-host redirect: strip Authorization (secret hygiene, doc 04).
		if len(via) > 0 && req.URL.Host != via[0].URL.Host {
			req.Header.Del("Authorization")
		}
		return nil
	}
	return &Client{
		hc:      hc,
		offline: bundle,
		vcURL:   strings.TrimRight(cfg.VCBaseURL, "/"),
		vcToken: cfg.VCToken,
		pdURL:   strings.TrimRight(cfg.PurlDBBaseURL, "/"),
		pdToken: cfg.PurlDBToken,
	}
}

// userAgent is the contract-mandated User-Agent (doc 03).
func userAgent() string {
	return "occtet-ocsf-bridge/" + config.Version + " (+https://github.com/TechVentures-Studio/occtet-ocsf-bridge)"
}

// do issues one logical request with bounded response reads, retries on
// 429/502/503/504/transient network errors (max 3, exponential backoff with
// ±20% jitter, Retry-After honored on 429 capped at 30s), fails fast on
// 401/403, and never follows redirect chains with credentials intact.
func (c *Client) do(ctx context.Context, endpoint, envVar, method, url string, body []byte, token string, maxBytes int64) ([]byte, error) {
	var resp *http.Response
	var err error
	backoff := 1 * time.Second
	for attempt := 0; ; attempt++ {
		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}
		req, rerr := http.NewRequestWithContext(ctx, method, url, bodyReader)
		if rerr != nil {
			return nil, fmt.Errorf("building request for %s: %w", endpoint, rerr)
		}
		req.Header.Set("User-Agent", userAgent())
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Token "+token)
		}

		resp, err = c.hc.Do(req)
		if err != nil {
			// Offline block or transport error: offline block is fatal.
			var blocked *OfflineBlockedError
			if errors.As(err, &blocked) {
				return nil, blocked
			}
			if attempt >= maxRetries || !isTransientNet(err) {
				return nil, fmt.Errorf("upstream %s request failed: %w", endpoint, err)
			}
			// transient network error: backoff and retry
			if werr := sleepBackoff(ctx, backoff); werr != nil {
				return nil, werr
			}
			backoff *= 2
			continue
		}

		code := resp.StatusCode
		if code == http.StatusUnauthorized || code == http.StatusForbidden {
			drain(resp)
			return nil, &AuthError{Endpoint: endpoint, EnvVar: envVar}
		}

		retryable := code == http.StatusTooManyRequests ||
			code == http.StatusBadGateway ||
			code == http.StatusServiceUnavailable ||
			code == http.StatusGatewayTimeout

		var retryAfter time.Duration
		if code == http.StatusTooManyRequests {
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if d, ok := parseRetryAfter(ra); ok {
					retryAfter = d
				}
			}
		}
		if retryable {
			drain(resp)
			if attempt >= maxRetries {
				return nil, fmt.Errorf("upstream %s returned HTTP %d after %d retries", endpoint, code, maxRetries)
			}
			wait := retryAfter
			if wait == 0 {
				wait = jitter(backoff)
			}
			if wait > maxRetryAfter {
				wait = maxRetryAfter
			}
			if werr := sleep(ctx, wait); werr != nil {
				return nil, werr
			}
			backoff *= 2
			continue
		}

		if code < 200 || code >= 300 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close() // error-path close; status code is what matters
			return nil, fmt.Errorf("upstream %s returned HTTP %d: %s", endpoint, code, strings.TrimSpace(string(b)))
		}

		// 2xx: bounded read. Body close errors are irrelevant after a
		// successful full read; the read errors themselves are handled above.
		defer func() { _ = resp.Body.Close() }()
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if rerr != nil {
			return nil, fmt.Errorf("reading %s response: %w", endpoint, rerr)
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("%s response exceeds %d-byte ceiling", endpoint, maxBytes)
		}
		return data, nil
	}
}

// sleepBackoff sleeps with ±20% jitter.
func sleepBackoff(ctx context.Context, base time.Duration) error {
	return sleep(ctx, jitter(base))
}

// jitter returns base ± 20%.
func jitter(base time.Duration) time.Duration {
	f := 1 + (cryptoFloat64()*0.4 - 0.2)
	return time.Duration(float64(base) * f)
}

// cryptoFloat64 returns a uniformly distributed float64 in [0,1) from
// crypto/rand, keeping request jitter unpredictable without pulling in a
// math/rand seed (gosec/semgrep clean).
func cryptoFloat64() float64 {
	const scale = 1 << 53
	n, err := rand.Int(rand.Reader, big.NewInt(scale))
	if err != nil {
		return 0.5 // deterministic fallback; jitter of 0 is still correct
	}
	return float64(n.Int64()) / scale
}

// sleep waits or aborts on context cancellation.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("canceled during backoff: %w", ctx.Err())
	case <-t.C:
		return nil
	}
}

// parseRetryAfter parses a seconds-based Retry-After header value.
func parseRetryAfter(v string) (time.Duration, bool) {
	var secs int
	if _, err := fmt.Sscanf(strings.TrimSpace(v), "%d", &secs); err != nil || secs < 0 {
		return 0, false
	}
	return time.Duration(secs) * time.Second, true
}

// isTransientNet reports whether err is a network-level transient error.
func isTransientNet(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	var oe *net.OpError
	if errors.As(err, &oe) {
		return true
	}
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
}

// drain discards a bounded remainder of an error-path response body and
// closes it. Close/copy errors are irrelevant here: the caller is already
// handling a failure and the status code is what matters.
func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

// marshalBody marshals a JSON request body.
func marshalBody(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return b, nil
}
