package urlguard

import (
	"context"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestValidatePublicHTTPSURL_Valid(t *testing.T) {
	t.Parallel()

	cases := []struct {
		input    string
		wantHost string
		wantNorm string
	}{
		{
			input:    "https://example.com",
			wantHost: "example.com",
			wantNorm: "https://example.com/",
		},
		{
			input:    "https://API.Example.ORG:443/v1/items?page=2",
			wantHost: "api.example.org",
			wantNorm: "https://api.example.org/v1/items?page=2",
		},
		{
			input:    "https://93.184.216.34/status",
			wantHost: "93.184.216.34",
			wantNorm: "https://93.184.216.34/status",
		},
		{
			input:    "https://[2606:2800:220:1:248:1893:25c8:1946]:443/health",
			wantHost: "2606:2800:220:1:248:1893:25c8:1946",
			wantNorm: "https://[2606:2800:220:1:248:1893:25c8:1946]/health",
		},
	}

	for _, tc := range cases {
		got, err := ValidatePublicHTTPSURL(tc.input)
		if err != nil {
			t.Fatalf("expected valid URL %q, got error: %v", tc.input, err)
		}
		if got.Host != tc.wantHost {
			t.Errorf("host mismatch for %q: got %q, want %q", tc.input, got.Host, tc.wantHost)
		}
		if got.NormalizedURL != tc.wantNorm {
			t.Errorf("normalized mismatch for %q: got %q, want %q", tc.input, got.NormalizedURL, tc.wantNorm)
		}
		if got.Port != AllowedPort {
			t.Errorf("port mismatch for %q: got %d, want %d", tc.input, got.Port, AllowedPort)
		}
	}
}

func TestValidatePublicHTTPSURL_Blocked(t *testing.T) {
	t.Parallel()

	blocked := []string{
		"",
		"http://example.com/",
		"file:///etc/passwd",
		"gopher://127.0.0.1:70/",
		"https://127.0.0.1/",
		"https://10.0.0.1/internal",
		"https://172.16.5.4/internal",
		"https://192.168.1.10/admin",
		"https://100.64.0.1/cgnat",
		"https://100.127.255.254/cgnat",
		"https://169.254.169.254/latest/meta-data/",
		"https://0.0.0.0/",
		"https://[::1]/",
		"https://[::ffff:127.0.0.1]/",
		"https://[::ffff:100.64.0.1]/",
		"https://[::ffff:169.254.169.254]/",
		"https://[fe80::1]/",
		"https://[fe80::1%25eth0]/",
		"https://[fc00::1]/",
		"https://[64:ff9b::127.0.0.1]/",
		"https://[2002:7f00:0001::1]/",
		"https://0177.0.0.1/",
		"https://0x7f000001/",
		"https://2130706433/",
		"https://127.1/",
		"https://example.com:8080/",
		"https://example.com:8443/",
		"https://example.com:/",
		"https://user:@example.com/",
		"https://token:secret@93.184.216.34/",
		"https://localhost/admin",
		"https://service.internal/metrics",
		"https://metadata.google.internal/",
		"https://example.com./trailing-dot",
		"https://example.com/../../etc/passwd",
		"https://example.com/%2e%2e/secret",
		"https://example.com/%252e%252e/secret",
		"https://example.com/a%2fb",
		"https://example.com/a%00b",
		"https://example.com\\@127.0.0.1/",
		"https://example.com/\u202esafe",
		"https://example.com/line\r\ninjected",
	}

	for _, raw := range blocked {
		if got, err := ValidatePublicHTTPSURL(raw); err == nil {
			t.Errorf("expected URL %q to be blocked, but accepted as %+v", raw, got)
		}
	}
}

func TestValidatePublicHTTPSURLWithLookup_DNSRebindingGuard(t *testing.T) {
	t.Parallel()

	privateLookup := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, err := ValidatePublicHTTPSURLWithLookup(context.Background(), "https://example.com/hook", privateLookup); err == nil {
		t.Fatal("expected DNS resolution to loopback IP to be rejected")
	}

	cgnatLookup := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("100.64.10.5")}, nil
	}
	if _, err := ValidatePublicHTTPSURLWithLookup(context.Background(), "https://example.com/hook", cgnatLookup); err == nil {
		t.Fatal("expected DNS resolution to CGNAT IP to be rejected")
	}

	publicLookup := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	got, err := ValidatePublicHTTPSURLWithLookup(context.Background(), "https://example.com/hook", publicLookup)
	if err != nil {
		t.Fatalf("expected public DNS resolution to succeed, got: %v", err)
	}
	if len(got.ResolvedIPs) != 1 || got.ResolvedIPs[0].String() != "93.184.216.34" {
		t.Fatalf("unexpected resolved IPs: %+v", got.ResolvedIPs)
	}
}

func TestValidateEgressBinding_Valid(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		rawURL     string
		hostHeader string
		tlsSNI     string
		wantHeader string
		wantSNI    string
	}{
		{
			name:       "defaults from canonical URL",
			rawURL:     "https://API.Example.ORG:443/v1/status",
			hostHeader: "",
			tlsSNI:     "",
			wantHeader: "api.example.org",
			wantSNI:    "api.example.org",
		},
		{
			name:       "matching mixed-case Host with 443 and matching SNI",
			rawURL:     "https://api.example.org/v1/status",
			hostHeader: "API.Example.ORG:443",
			tlsSNI:     "API.Example.ORG",
			wantHeader: "api.example.org",
			wantSNI:    "api.example.org",
		},
		{
			name:       "public IPv4 literal with matching Host and omitted SNI",
			rawURL:     "https://93.184.216.34/status",
			hostHeader: "93.184.216.34:443",
			tlsSNI:     "",
			wantHeader: "93.184.216.34",
			wantSNI:    "",
		},
		{
			name:       "public IPv6 literal with matching bracketed Host and omitted SNI",
			rawURL:     "https://[2606:2800:220:1:248:1893:25c8:1946]/health",
			hostHeader: "[2606:2800:220:1:248:1893:25c8:1946]:443",
			tlsSNI:     "",
			wantHeader: "[2606:2800:220:1:248:1893:25c8:1946]",
			wantSNI:    "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateEgressBinding(context.Background(), tc.rawURL, tc.hostHeader, tc.tlsSNI, nil)
			if err != nil {
				t.Fatalf("expected valid egress binding, got error: %v", err)
			}
			if got.HostHeader != tc.wantHeader {
				t.Errorf("HostHeader = %q, want %q", got.HostHeader, tc.wantHeader)
			}
			if got.TLSSNI != tc.wantSNI {
				t.Errorf("TLSSNI = %q, want %q", got.TLSSNI, tc.wantSNI)
			}
		})
	}
}

func TestValidateEgressBinding_Blocked(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		rawURL     string
		hostHeader string
		tlsSNI     string
		wantCode   string
	}{
		{
			name:       "mismatched HTTP Host header (domain fronting)",
			rawURL:     "https://api.example.org/v1/status",
			hostHeader: "internal-admin.example.org",
			tlsSNI:     "api.example.org",
			wantCode:   "host_header_mismatch",
		},
		{
			name:       "mismatched TLS SNI ServerName",
			rawURL:     "https://api.example.org/v1/status",
			hostHeader: "api.example.org",
			tlsSNI:     "cdn-edge.example.org",
			wantCode:   "tls_sni_mismatch",
		},
		{
			name:       "non-443 port in HTTP Host header",
			rawURL:     "https://api.example.org/v1/status",
			hostHeader: "api.example.org:8443",
			tlsSNI:     "api.example.org",
			wantCode:   "host_header_port_not_443",
		},
		{
			name:       "CRLF injection in HTTP Host header",
			rawURL:     "https://api.example.org/v1/status",
			hostHeader: "api.example.org\r\nX-Injected: 1",
			tlsSNI:     "api.example.org",
			wantCode:   "host_header_control_char",
		},
		{
			name:       "trailing dot in HTTP Host header",
			rawURL:     "https://api.example.org/v1/status",
			hostHeader: "api.example.org.",
			tlsSNI:     "api.example.org",
			wantCode:   "trailing_dot_host",
		},
		{
			name:       "port included in TLS SNI",
			rawURL:     "https://api.example.org/v1/status",
			hostHeader: "api.example.org",
			tlsSNI:     "api.example.org:443",
			wantCode:   "invalid_tls_sni",
		},
		{
			name:       "non-empty SNI on IP literal URL (shared-IP routing bypass)",
			rawURL:     "https://93.184.216.34/status",
			hostHeader: "93.184.216.34",
			tlsSNI:     "hidden.example.org",
			wantCode:   "sni_forbidden_for_ip_literal",
		},
		{
			name:       "mismatched Host header on IP literal URL",
			rawURL:     "https://93.184.216.34/status",
			hostHeader: "hidden.example.org",
			tlsSNI:     "",
			wantCode:   "host_header_mismatch",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateEgressBinding(context.Background(), tc.rawURL, tc.hostHeader, tc.tlsSNI, nil)
			if err == nil {
				t.Fatalf("expected error %q, but accepted binding %+v", tc.wantCode, got)
			}
			vErr, ok := err.(*ValidationError)
			if !ok {
				t.Fatalf("expected *ValidationError, got %T: %v", err, err)
			}
			if vErr.Code != tc.wantCode {
				t.Errorf("error code = %q, want %q (%v)", vErr.Code, tc.wantCode, err)
			}
		})
	}
}

func FuzzValidateEgressBinding(f *testing.F) {
	f.Add("https://api.example.org/v1/status", "api.example.org", "api.example.org")
	f.Add("https://api.example.org/v1/status", "other.example.org", "api.example.org")
	f.Add("https://api.example.org/v1/status", "api.example.org", "other.example.org")
	f.Add("https://93.184.216.34/status", "93.184.216.34", "hidden.example.org")
	f.Add("https://93.184.216.34/status", "93.184.216.34:443", "")

	f.Fuzz(func(t *testing.T, rawURL, hostHeader, tlsSNI string) {
		res, err := ValidateEgressBinding(context.Background(), rawURL, hostHeader, tlsSNI, nil)
		if err != nil {
			return
		}
		_, ipErr := netip.ParseAddr(res.URL.Host)
		isIP := ipErr == nil
		expectedHeader := res.URL.Host
		if strings.ContainsRune(res.URL.Host, ':') {
			expectedHeader = "[" + res.URL.Host + "]"
		}
		if res.HostHeader != expectedHeader {
			t.Fatalf("HostHeader mismatch: got %q want %q", res.HostHeader, expectedHeader)
		}
		if isIP && res.TLSSNI != "" {
			t.Fatalf("expected empty TLSSNI for IP literal %q, got %q", res.URL.Host, res.TLSSNI)
		}
		if !isIP && res.TLSSNI != res.URL.Host {
			t.Fatalf("TLSSNI mismatch: got %q want %q", res.TLSSNI, res.URL.Host)
		}
	})
}

func FuzzValidatePublicHTTPSURL(f *testing.F) {
	seeds := []string{
		"https://example.com/v1/health",
		"https://93.184.216.34:443/status",
		"https://[2606:2800:220:1:248:1893:25c8:1946]/",
		"http://example.com/",
		"https://127.0.0.1/",
		"https://100.64.0.1/",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::ffff:127.0.0.1]/",
		"https://[64:ff9b::10.0.0.1]/",
		"https://0177.0.0.1/",
		"https://0x7f000001/",
		"https://2130706433/",
		"https://127.1/",
		"https://user:@example.com/",
		"https://example.com:8443/v1",
		"https://example.com/%2e%2e/secret",
		"https://example.com/%252e%252e/secret",
		"https://example.com/\u202eoverride",
		"https://example.com\\@127.0.0.1/",
		"https://localhost/",
		"https://metadata.google.internal/",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		res, err := ValidatePublicHTTPSURL(raw)
		if err != nil {
			return
		}

		// Invariant 1: Scheme and port strictly pinned.
		if res.Scheme != AllowedScheme || res.Port != AllowedPort {
			t.Fatalf("invariant violation: scheme=%q port=%d for %q", res.Scheme, res.Port, raw)
		}

		// Invariant 2: No userinfo, backslash, control/BiDi chars, or traversal.
		parsed, parseErr := url.Parse(res.NormalizedURL)
		if parseErr != nil {
			t.Fatalf("normalized URL failed url.Parse: %v (%q)", parseErr, res.NormalizedURL)
		}
		if parsed.User != nil || strings.ContainsRune(parsed.Host, '@') {
			t.Fatalf("userinfo leaked into accepted URL: %q", res.NormalizedURL)
		}
		if strings.ContainsRune(res.NormalizedURL, '\\') {
			t.Fatalf("backslash leaked into accepted URL: %q", res.NormalizedURL)
		}
		for _, seg := range strings.Split(res.Path, "/") {
			if seg == "." || seg == ".." {
				t.Fatalf("path traversal segment leaked into accepted URL: %q", res.NormalizedURL)
			}
		}

		// Invariant 3: Any IP literal host must pass ValidatePublicIP.
		if addr, ipErr := netip.ParseAddr(res.Host); ipErr == nil {
			if pubErr := ValidatePublicIP(addr); pubErr != nil {
				t.Fatalf("non-public IP %q bypassed guard for input %q: %v", res.Host, raw, pubErr)
			}
		}

		// Invariant 4: Idempotency on normalized output.
		second, secondErr := ValidatePublicHTTPSURL(res.NormalizedURL)
		if secondErr != nil {
			t.Fatalf("normalized URL rejected on re-validation: %q -> %v", res.NormalizedURL, secondErr)
		}
		if second.NormalizedURL != res.NormalizedURL {
			t.Fatalf("non-idempotent normalization: %q vs %q", res.NormalizedURL, second.NormalizedURL)
		}
	})
}
