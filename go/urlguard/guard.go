// Package urlguard implements a zero-dependency public-HTTPS URL and SSRF
// validator suitable for outbound HTTP clients, webhook dispatchers, and
// API/MCP egress boundaries.
package urlguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

const (
	// MaxURLLength caps untrusted input size before parsing.
	MaxURLLength = 2048
	// AllowedScheme restricts egress strictly to HTTPS.
	AllowedScheme = "https"
	// AllowedPort restricts egress strictly to TCP port 443.
	AllowedPort = 443
)

// ValidationError describes a rejected URL with a machine-readable reason code.
type ValidationError struct {
	Code    string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

// ValidatedURL represents a normalized, verified public-HTTPS URL.
type ValidatedURL struct {
	NormalizedURL string
	Scheme        string
	Host          string
	Port          int
	Path          string
	ResolvedIPs   []netip.Addr
}

// ValidatedEgressBinding binds a verified public-HTTPS URL to its canonical
// HTTP Host header and TLS SNI ServerName to block shared-IP domain fronting
// and Host/SNI mismatch egress bypasses.
type ValidatedEgressBinding struct {
	URL        ValidatedURL
	HostHeader string
	TLSSNI     string
}

// LookupFunc resolves a hostname to IP addresses for DNS-rebinding protection.
type LookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

var (
	blockedPrefixes = []netip.Prefix{
		// IPv4 non-public and special-use ranges
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
		netip.MustParsePrefix("127.0.0.0/8"),     // Loopback
		netip.MustParsePrefix("169.254.0.0/16"),  // Link-local / cloud metadata
		netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("224.0.0.0/4"),     // Multicast
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / broadcast
		// IPv6 non-public and special-use ranges
		netip.MustParsePrefix("::/128"),          // Unspecified
		netip.MustParsePrefix("::1/128"),         // Loopback
		netip.MustParsePrefix("100::/64"),        // Discard-only
		netip.MustParsePrefix("2001:db8::/32"),   // Documentation
		netip.MustParsePrefix("fc00::/7"),        // Unique local (ULA)
		netip.MustParsePrefix("fe80::/10"),       // Link-local
		netip.MustParsePrefix("fec0::/10"),       // Deprecated site-local
		netip.MustParsePrefix("ff00::/8"),        // Multicast
	}

	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalUse  = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPref  = netip.MustParsePrefix("2002::/16")
	teredoPrefix   = netip.MustParsePrefix("2001:0000::/32")

	blockedExactHosts = map[string]struct{}{
		"localhost":                {},
		"localhost.localdomain":    {},
		"ip6-localhost":            {},
		"ip6-loopback":             {},
		"metadata":                 {},
		"metadata.google.internal": {},
		"instance-data":            {},
	}

	blockedHostSuffixes = []string{
		".localhost",
		".local",
		".localdomain",
		".internal",
		".home.arpa",
		".lan",
		".corp",
		".intranet",
	}
)

func isBiDiOrFormat(r rune) bool {
	switch r {
	case '\u061C', '\u200E', '\u200F',
		'\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
		'\u2066', '\u2067', '\u2068', '\u2069':
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

func checkRawChars(raw string) error {
	if raw == "" {
		return &ValidationError{Code: "empty_url", Message: "URL must be non-empty"}
	}
	if len(raw) > MaxURLLength {
		return &ValidationError{Code: "url_too_long", Message: "URL exceeds maximum length"}
	}
	if strings.TrimSpace(raw) != raw {
		return &ValidationError{Code: "outer_whitespace", Message: "URL must not have leading or trailing whitespace"}
	}
	if strings.ContainsRune(raw, '\\') {
		return &ValidationError{Code: "backslash_forbidden", Message: "Backslash characters are forbidden in URLs"}
	}
	for _, r := range raw {
		if r <= 0x1F || r == 0x7F || unicode.IsControl(r) {
			return &ValidationError{Code: "control_char", Message: "Control characters are forbidden in URLs"}
		}
		if isBiDiOrFormat(r) {
			return &ValidationError{Code: "bidi_char", Message: "Unicode BiDi/format control characters are forbidden"}
		}
	}
	return nil
}

// ValidatePublicIP rejects any non-public, loopback, CGNAT, link-local, private,
// reserved, zoned, or embedded-private-IPv4 address.
func ValidatePublicIP(addr netip.Addr) error {
	if !addr.IsValid() {
		return &ValidationError{Code: "invalid_ip", Message: "IP address is invalid"}
	}
	if addr.Zone() != "" {
		return &ValidationError{Code: "ipv6_zone_id", Message: "IPv6 zone identifiers are forbidden"}
	}

	// Unwrap IPv4-mapped IPv6 (e.g., ::ffff:127.0.0.1)
	if addr.Is4In6() {
		return ValidatePublicIP(addr.Unmap())
	}

	// Check embedded IPv4 in transition prefixes (NAT64, 6to4, Teredo)
	if addr.Is6() {
		b := addr.As16()
		if nat64WellKnown.Contains(addr) || nat64LocalUse.Contains(addr) {
			embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if err := ValidatePublicIP(embedded); err != nil {
				return err
			}
		}
		if sixToFourPref.Contains(addr) {
			embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			if err := ValidatePublicIP(embedded); err != nil {
				return err
			}
		}
		if teredoPrefix.Contains(addr) {
			server := netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]})
			client := netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff})
			if err := ValidatePublicIP(server); err != nil {
				return err
			}
			if err := ValidatePublicIP(client); err != nil {
				return err
			}
		}
	}

	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return &ValidationError{Code: "blocked_non_public_ip", Message: "Non-public IP address is blocked"}
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(addr) {
			return &ValidationError{Code: "blocked_ip_range", Message: fmt.Sprintf("IP address falls in blocked range %s", prefix)}
		}
	}
	if !addr.IsGlobalUnicast() {
		return &ValidationError{Code: "non_global_ip", Message: "IP address is not global unicast"}
	}
	return nil
}

func isNumericOrHexLabel(label string) bool {
	if label == "" {
		return false
	}
	lower := strings.ToLower(label)
	if strings.HasPrefix(lower, "0x") {
		if len(lower) == 2 {
			return false
		}
		for i := 2; i < len(lower); i++ {
			c := lower[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(lower); i++ {
		if lower[i] < '0' || lower[i] > '9' {
			return false
		}
	}
	return true
}

func isObfuscatedIPv4(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) == 0 {
		return false
	}
	for _, lbl := range labels {
		if !isNumericOrHexLabel(lbl) {
			return false
		}
	}
	if len(labels) != 4 {
		return true
	}
	for _, lbl := range labels {
		lower := strings.ToLower(lbl)
		if strings.HasPrefix(lower, "0x") {
			return true
		}
		if len(lbl) > 1 && lbl[0] == '0' {
			return true
		}
	}
	return false
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func isValidAlphaTLD(tld string) bool {
	if strings.HasPrefix(tld, "xn--") && len(tld) > 4 {
		return isValidDNSLabel(tld)
	}
	if len(tld) < 2 || len(tld) > 63 {
		return false
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	return true
}

func validateHost(host string, isBracketedV6 bool) (string, error) {
	if host == "" {
		return "", &ValidationError{Code: "empty_host", Message: "URL host must not be empty"}
	}
	if strings.ContainsRune(host, '%') {
		return "", &ValidationError{Code: "percent_in_host", Message: "Percent-encoding or zone IDs in host are forbidden"}
	}
	if strings.HasSuffix(host, ".") {
		return "", &ValidationError{Code: "trailing_dot_host", Message: "Trailing dot in hostname is forbidden"}
	}
	for _, r := range host {
		if unicode.IsSpace(r) {
			return "", &ValidationError{Code: "whitespace_in_host", Message: "Whitespace in host is forbidden"}
		}
	}

	lower := strings.ToLower(host)

	if isBracketedV6 || strings.ContainsRune(lower, ':') {
		addr, err := netip.ParseAddr(lower)
		if err != nil || !addr.Is6() {
			return "", &ValidationError{Code: "invalid_ipv6", Message: "Bracketed host must be a valid public IPv6 literal"}
		}
		if err := ValidatePublicIP(addr); err != nil {
			return "", err
		}
		return addr.String(), nil
	}

	if isObfuscatedIPv4(lower) {
		return "", &ValidationError{Code: "obfuscated_ipv4", Message: "Obfuscated IPv4 literals (octal/hex/dword/shorthand) are blocked"}
	}

	if addr, err := netip.ParseAddr(lower); err == nil && addr.Is4() {
		if err := ValidatePublicIP(addr); err != nil {
			return "", err
		}
		return addr.String(), nil
	}

	if _, blocked := blockedExactHosts[lower]; blocked {
		return "", &ValidationError{Code: "blocked_hostname", Message: "Local or internal hostname is blocked"}
	}
	for _, suffix := range blockedHostSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return "", &ValidationError{Code: "blocked_hostname", Message: "Local or internal hostname suffix is blocked"}
		}
	}

	if len(lower) > 253 || !strings.ContainsRune(lower, '.') {
		return "", &ValidationError{Code: "invalid_hostname", Message: "Hostname must be a valid public FQDN"}
	}
	labels := strings.Split(lower, ".")
	for _, lbl := range labels {
		if !isValidDNSLabel(lbl) {
			return "", &ValidationError{Code: "invalid_hostname_label", Message: "Hostname contains an invalid DNS label"}
		}
	}
	if !isValidAlphaTLD(labels[len(labels)-1]) {
		return "", &ValidationError{Code: "invalid_tld", Message: "Hostname TLD must be alphabetic or valid punycode"}
	}

	return lower, nil
}

func containsForbiddenPercentSequence(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "%00") ||
		strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c")
}

func validatePathAndQuery(rawPath, rawQuery string) (string, error) {
	if containsForbiddenPercentSequence(rawPath) || containsForbiddenPercentSequence(rawQuery) {
		return "", &ValidationError{Code: "encoded_separator_or_null", Message: "Encoded null bytes or path separators are forbidden"}
	}

	candidate := rawPath
	if candidate == "" {
		candidate = "/"
	}
	for pass := 0; pass < 3; pass++ {
		if strings.ContainsRune(candidate, '\\') || strings.ContainsRune(candidate, '\x00') {
			return "", &ValidationError{Code: "path_traversal", Message: "Forbidden character in decoded path"}
		}
		for _, seg := range strings.Split(candidate, "/") {
			if seg == "." || seg == ".." {
				return "", &ValidationError{Code: "path_traversal", Message: "Dot-segment path traversal is forbidden"}
			}
		}
		decoded, err := url.PathUnescape(candidate)
		if err != nil {
			return "", &ValidationError{Code: "invalid_percent_encoding", Message: "Invalid percent-encoding in path"}
		}
		if decoded == candidate {
			break
		}
		candidate = decoded
	}

	if rawPath == "" {
		return "/", nil
	}
	return rawPath, nil
}

// ValidatePublicHTTPSURL validates an untrusted outbound URL against SSRF,
// transport, port, authority, character, and path-traversal invariants.
func ValidatePublicHTTPSURL(rawURL string) (ValidatedURL, error) {
	return ValidatePublicHTTPSURLWithLookup(context.Background(), rawURL, nil)
}

// ValidatePublicHTTPSURLWithLookup validates the URL and, when lookup is non-nil,
// resolves the host and verifies every returned IP passes ValidatePublicIP.
func ValidatePublicHTTPSURLWithLookup(ctx context.Context, rawURL string, lookup LookupFunc) (ValidatedURL, error) {
	if err := checkRawChars(rawURL); err != nil {
		return ValidatedURL{}, err
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ValidatedURL{}, &ValidationError{Code: "parse_error", Message: "Malformed URL"}
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != AllowedScheme {
		return ValidatedURL{}, &ValidationError{Code: "scheme_not_https", Message: "Only https:// URLs are permitted"}
	}
	if parsed.Host == "" {
		return ValidatedURL{}, &ValidationError{Code: "missing_authority", Message: "URL must include a non-empty authority"}
	}
	if parsed.User != nil || strings.ContainsRune(parsed.Host, '@') {
		return ValidatedURL{}, &ValidationError{Code: "userinfo_forbidden", Message: "Embedded credentials or '@' in authority are forbidden"}
	}

	authority := parsed.Host
	isBracketedV6 := strings.HasPrefix(authority, "[")
	var hostPart string
	portNum := AllowedPort

	if isBracketedV6 {
		closeIdx := strings.IndexByte(authority, ']')
		if closeIdx == -1 {
			return ValidatedURL{}, &ValidationError{Code: "malformed_ipv6", Message: "Unclosed IPv6 bracket in authority"}
		}
		hostPart = authority[1:closeIdx]
		rest := authority[closeIdx+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || len(rest) == 1 {
				return ValidatedURL{}, &ValidationError{Code: "invalid_port", Message: "Malformed port after IPv6 host"}
			}
			p, convErr := strconv.Atoi(rest[1:])
			if convErr != nil {
				return ValidatedURL{}, &ValidationError{Code: "invalid_port", Message: "Non-numeric port after IPv6 host"}
			}
			portNum = p
		}
	} else {
		if strings.Count(authority, ":") > 1 {
			return ValidatedURL{}, &ValidationError{Code: "invalid_authority", Message: "Multiple colons in non-bracketed authority"}
		}
		if colonIdx := strings.IndexByte(authority, ':'); colonIdx != -1 {
			hostPart = authority[:colonIdx]
			portStr := authority[colonIdx+1:]
			if portStr == "" {
				return ValidatedURL{}, &ValidationError{Code: "invalid_port", Message: "Empty port in authority"}
			}
			p, convErr := strconv.Atoi(portStr)
			if convErr != nil {
				return ValidatedURL{}, &ValidationError{Code: "invalid_port", Message: "Non-numeric port in authority"}
			}
			portNum = p
		} else {
			hostPart = authority
		}
	}

	if portNum != AllowedPort {
		return ValidatedURL{}, &ValidationError{Code: "port_not_443", Message: "Only port 443 is permitted"}
	}

	normalizedHost, err := validateHost(hostPart, isBracketedV6)
	if err != nil {
		return ValidatedURL{}, err
	}

	rawPath := parsed.EscapedPath()
	normalizedPath, err := validatePathAndQuery(rawPath, parsed.RawQuery)
	if err != nil {
		return ValidatedURL{}, err
	}

	var resolved []netip.Addr
	if lookup != nil {
		ips, lookupErr := lookup(ctx, normalizedHost)
		if lookupErr != nil {
			return ValidatedURL{}, &ValidationError{Code: "dns_resolution_failed", Message: lookupErr.Error()}
		}
		if len(ips) == 0 {
			return ValidatedURL{}, &ValidationError{Code: "dns_empty", Message: "DNS lookup returned no IP addresses"}
		}
		for _, ip := range ips {
			if err := ValidatePublicIP(ip); err != nil {
				return ValidatedURL{}, err
			}
			resolved = append(resolved, ip)
		}
	}

	formattedHost := normalizedHost
	if strings.ContainsRune(normalizedHost, ':') {
		formattedHost = "[" + normalizedHost + "]"
	}
	normalized := "https://" + formattedHost + normalizedPath
	if parsed.RawQuery != "" {
		normalized += "?" + parsed.RawQuery
	}

	return ValidatedURL{
		NormalizedURL: normalized,
		Scheme:        AllowedScheme,
		Host:          normalizedHost,
		Port:          AllowedPort,
		Path:          normalizedPath,
		ResolvedIPs:   resolved,
	}, nil
}

// DefaultLookup adapts Go's standard net.DefaultResolver to LookupFunc.
func DefaultLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	rawIPs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(rawIPs) == 0 {
		return nil, errors.New("no addresses returned")
	}
	out := make([]netip.Addr, 0, len(rawIPs))
	for _, ipAddr := range rawIPs {
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			continue
		}
		if ipAddr.Zone != "" {
			addr = addr.WithZone(ipAddr.Zone)
		}
		out = append(out, addr)
	}
	return out, nil
}

func checkHeaderTokenChars(raw, fieldName string) error {
	if raw == "" {
		return &ValidationError{Code: "empty_" + fieldName, Message: fieldName + " must be non-empty"}
	}
	if len(raw) > 260 {
		return &ValidationError{Code: fieldName + "_too_long", Message: fieldName + " exceeds maximum length"}
	}
	if strings.TrimSpace(raw) != raw {
		return &ValidationError{Code: fieldName + "_outer_whitespace", Message: fieldName + " must not have leading or trailing whitespace"}
	}
	for _, r := range raw {
		if r <= 0x1F || r == 0x7F || unicode.IsControl(r) {
			return &ValidationError{Code: fieldName + "_control_char", Message: "Control characters are forbidden in " + fieldName}
		}
		if isBiDiOrFormat(r) {
			return &ValidationError{Code: fieldName + "_bidi_char", Message: "Unicode BiDi/format characters are forbidden in " + fieldName}
		}
		if unicode.IsSpace(r) || r == '\\' || r == '@' || r == '/' || r == '?' || r == '#' {
			return &ValidationError{Code: "invalid_" + fieldName + "_chars", Message: fieldName + " contains forbidden delimiter or whitespace characters"}
		}
	}
	return nil
}

func parseHostHeader(raw string) (string, error) {
	if err := checkHeaderTokenChars(raw, "host_header"); err != nil {
		return "", err
	}
	isBracketedV6 := strings.HasPrefix(raw, "[")
	var hostPart string
	portNum := AllowedPort

	if isBracketedV6 {
		closeIdx := strings.IndexByte(raw, ']')
		if closeIdx == -1 {
			return "", &ValidationError{Code: "malformed_host_header", Message: "Unclosed IPv6 bracket in Host header"}
		}
		hostPart = raw[1:closeIdx]
		rest := raw[closeIdx+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || len(rest) == 1 {
				return "", &ValidationError{Code: "host_header_port_not_443", Message: "Malformed port in Host header"}
			}
			p, err := strconv.Atoi(rest[1:])
			if err != nil {
				return "", &ValidationError{Code: "host_header_port_not_443", Message: "Non-numeric port in Host header"}
			}
			portNum = p
		}
	} else {
		if strings.Count(raw, ":") > 1 {
			return "", &ValidationError{Code: "malformed_host_header", Message: "Multiple colons in non-bracketed Host header"}
		}
		if colonIdx := strings.IndexByte(raw, ':'); colonIdx != -1 {
			hostPart = raw[:colonIdx]
			portStr := raw[colonIdx+1:]
			if portStr == "" {
				return "", &ValidationError{Code: "host_header_port_not_443", Message: "Empty port in Host header"}
			}
			p, err := strconv.Atoi(portStr)
			if err != nil {
				return "", &ValidationError{Code: "host_header_port_not_443", Message: "Non-numeric port in Host header"}
			}
			portNum = p
		} else {
			hostPart = raw
		}
	}

	if portNum != AllowedPort {
		return "", &ValidationError{Code: "host_header_port_not_443", Message: "HTTP Host header port must be 443 when specified"}
	}
	return validateHost(hostPart, isBracketedV6)
}

func parseTLSSNI(raw string) (string, error) {
	if err := checkHeaderTokenChars(raw, "tls_sni"); err != nil {
		return "", err
	}
	if strings.ContainsAny(raw, ":[]") {
		return "", &ValidationError{Code: "invalid_tls_sni", Message: "TLS SNI ServerName must be a bare DNS hostname without ports or brackets"}
	}
	normalized, err := validateHost(raw, false)
	if err != nil {
		return "", err
	}
	if _, ipErr := netip.ParseAddr(normalized); ipErr == nil {
		return "", &ValidationError{Code: "sni_ip_literal_forbidden", Message: "RFC 6066 forbids IP address literals in TLS SNI ServerName"}
	}
	return normalized, nil
}

// ValidateEgressBinding validates rawURL (optionally resolving DNS via lookup)
// and enforces that any caller-supplied HTTP Host header and TLS SNI ServerName
// bind strictly to the validated URL host. Empty hostHeader or tlsSNI values
// default to the canonical URL host, except TLS SNI is omitted for IP literals
// per RFC 6066 and any non-empty SNI on an IP literal is rejected.
//
// Callers must still pin resolved IPs at socket dial time and enforce peer TLS
// certificate SAN verification at the transport layer to close shared-IP
// virtual-host routing and TOCTOU DNS rebinding completely.
func ValidateEgressBinding(
	ctx context.Context,
	rawURL string,
	hostHeader string,
	tlsSNI string,
	lookup LookupFunc,
) (ValidatedEgressBinding, error) {
	validated, err := ValidatePublicHTTPSURLWithLookup(ctx, rawURL, lookup)
	if err != nil {
		return ValidatedEgressBinding{}, err
	}

	_, isIP := netip.ParseAddr(validated.Host)
	isIPLiteral := isIP == nil

	canonicalHostHeader := validated.Host
	if strings.ContainsRune(validated.Host, ':') {
		canonicalHostHeader = "[" + validated.Host + "]"
	}

	if hostHeader != "" {
		normalizedHeader, err := parseHostHeader(hostHeader)
		if err != nil {
			return ValidatedEgressBinding{}, err
		}
		if normalizedHeader != validated.Host {
			return ValidatedEgressBinding{}, &ValidationError{
				Code:    "host_header_mismatch",
				Message: "HTTP Host header must match the validated URL host",
			}
		}
	}

	var boundSNI string
	if isIPLiteral {
		if tlsSNI != "" {
			return ValidatedEgressBinding{}, &ValidationError{
				Code:    "sni_forbidden_for_ip_literal",
				Message: "TLS SNI must be omitted when connecting to an IP literal",
			}
		}
		boundSNI = ""
	} else if tlsSNI == "" {
		boundSNI = validated.Host
	} else {
		normalizedSNI, err := parseTLSSNI(tlsSNI)
		if err != nil {
			return ValidatedEgressBinding{}, err
		}
		if normalizedSNI != validated.Host {
			return ValidatedEgressBinding{}, &ValidationError{
				Code:    "tls_sni_mismatch",
				Message: "TLS SNI ServerName must match the validated URL host",
			}
		}
		boundSNI = normalizedSNI
	}

	return ValidatedEgressBinding{
		URL:        validated,
		HostHeader: canonicalHostHeader,
		TLSSNI:     boundSNI,
	}, nil
}
