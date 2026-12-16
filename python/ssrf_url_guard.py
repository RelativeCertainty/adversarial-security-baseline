#!/usr/bin/env python3
"""Hardened public-HTTPS URL and SSRF validator (zero third-party dependencies).

Defense-in-depth egress URL guard for outbound HTTP clients, webhook dispatchers,
and agent tool gateways. Blocks:
- Non-HTTPS schemes and non-443 ports
- Embedded credentials / `@` authority confusion
- Backslashes, ASCII control chars, and Unicode BiDi/format control chars
- Path traversal (`..`, `.`, `%2e%2e`, double-encoded `%252e`, `%2f`, `%5c`, `%00`)
- Obfuscated IPv4 literals (decimal dword, hex, octal, shorthand `127.1`)
- Private, loopback, link-local/cloud metadata, CGNAT (`100.64.0.0/10`), ULA,
  multicast, reserved, documentation, benchmarking, and unspecified IP ranges
- IPv4-mapped IPv6 (`::ffff:127.0.0.1`), NAT64 (`64:ff9b::/96`), 6to4, Teredo,
  and IPv6 zone identifiers (`%eth0`)
- Localhost / `.local` / `.internal` / metadata hostnames and trailing dots
"""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from dataclasses import dataclass
from typing import Callable, Iterable
from urllib.parse import unquote, urlsplit

MAX_URL_LENGTH = 2048
ALLOWED_SCHEME = "https"
ALLOWED_PORT = 443

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
ResolverFn = Callable[[str, int], Iterable[str]]

CGNAT_IPV4_NETWORK = ipaddress.ip_network("100.64.0.0/10")  # RFC 6598

BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    CGNAT_IPV4_NETWORK,
    ipaddress.ip_network("127.0.0.0/8"),  # Loopback
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),  # RFC 1918
    ipaddress.ip_network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),  # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),  # RFC 1918
    ipaddress.ip_network("198.18.0.0/15"),  # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),  # Multicast
    ipaddress.ip_network("240.0.0.0/4"),  # Reserved / broadcast
)

BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("::/128"),  # Unspecified
    ipaddress.ip_network("::1/128"),  # Loopback
    ipaddress.ip_network("100::/64"),  # Discard-only
    ipaddress.ip_network("2001:db8::/32"),  # Documentation
    ipaddress.ip_network("fc00::/7"),  # Unique local (ULA)
    ipaddress.ip_network("fe80::/10"),  # Link-local
    ipaddress.ip_network("fec0::/10"),  # Deprecated site-local
    ipaddress.ip_network("ff00::/8"),  # Multicast
)

NAT64_WELL_KNOWN_PREFIX = ipaddress.ip_network("64:ff9b::/96")
NAT64_LOCAL_USE_PREFIX = ipaddress.ip_network("64:ff9b:1::/48")

BLOCKED_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)
BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".lan",
    ".corp",
    ".intranet",
)

BIDI_CHARS = frozenset(
    {
        "\u061c",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

_RE_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_RE_ALPHA_TLD = re.compile(r"^[a-z]{2,63}$")
_RE_NUMERIC_OR_HEX_LABEL = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)$", re.IGNORECASE)
_RE_ENCODED_FORBIDDEN = re.compile(r"%(?:00|2f|5c)", re.IGNORECASE)


class URLValidationError(ValueError):
    """Structured error raised when a URL violates SSRF or parser invariants."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ValidatedURL:
    """Normalized, verified public-HTTPS URL."""

    normalized_url: str
    scheme: str
    host: str
    port: int
    path: str
    resolved_ips: tuple[str, ...] = ()


def _check_raw_characters(raw_url: str) -> None:
    if not isinstance(raw_url, str) or not raw_url:
        raise URLValidationError("empty_url", "URL must be a non-empty string.")
    if len(raw_url) > MAX_URL_LENGTH:
        raise URLValidationError("url_too_long", "URL exceeds maximum length.")
    if raw_url != raw_url.strip():
        raise URLValidationError("outer_whitespace", "URL must not have leading/trailing whitespace.")
    if "\\" in raw_url:
        raise URLValidationError("backslash_forbidden", "Backslash characters are forbidden in URLs.")

    for ch in raw_url:
        codepoint = ord(ch)
        if codepoint <= 0x1F or codepoint == 0x7F or unicodedata.category(ch) == "Cc":
            raise URLValidationError("control_char", "Control characters are forbidden in URLs.")
        if ch in BIDI_CHARS or unicodedata.category(ch) == "Cf":
            raise URLValidationError("bidi_char", "Unicode BiDi/format control characters are forbidden.")


def _unwrap_embedded_ipv4(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    embedded: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        embedded.append(ip.ipv4_mapped)
    if ip.sixtofour is not None:
        embedded.append(ip.sixtofour)
    if ip.teredo is not None:
        server_v4, client_v4 = ip.teredo
        embedded.append(server_v4)
        embedded.append(client_v4)
    if ip in NAT64_WELL_KNOWN_PREFIX or ip in NAT64_LOCAL_USE_PREFIX:
        packed = ip.packed
        embedded.append(ipaddress.IPv4Address(packed[12:16]))
    return embedded


def validate_public_ip(raw_ip: str) -> IPAddress:
    """Validate that an IP literal is globally routable and not in any blocked range."""
    if "%" in raw_ip:
        raise URLValidationError("ipv6_zone_id", "IPv6 zone identifiers are forbidden.")
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise URLValidationError("invalid_ip", f"Malformed IP address: {exc}") from exc

    if isinstance(ip, ipaddress.IPv4Address):
        if ip in CGNAT_IPV4_NETWORK:
            raise URLValidationError("blocked_cgnat", "RFC 6598 CGNAT IPv4 addresses are blocked.")
        if ip.is_loopback:
            raise URLValidationError("blocked_loopback", "Loopback IPv4 addresses are blocked.")
        if ip.is_link_local or ip.is_private or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise URLValidationError("blocked_non_public_ip", "Non-public IPv4 address is blocked.")
        for net in BLOCKED_IPV4_NETWORKS:
            if ip in net:
                raise URLValidationError("blocked_ip_range", f"IPv4 address falls in blocked range {net}.")
        if not ip.is_global:
            raise URLValidationError("non_global_ip", "IPv4 address is not globally routable.")
        return ip

    # IPv6 validation including embedded IPv4 transition mechanisms
    if ip.is_loopback:
        raise URLValidationError("blocked_loopback", "Loopback IPv6 addresses are blocked.")
    for embedded_v4 in _unwrap_embedded_ipv4(ip):
        validate_public_ip(str(embedded_v4))
    if ip.is_link_local or ip.is_private or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        raise URLValidationError("blocked_non_public_ip", "Non-public IPv6 address is blocked.")
    for net in BLOCKED_IPV6_NETWORKS:
        if ip in net:
            raise URLValidationError("blocked_ip_range", f"IPv6 address falls in blocked range {net}.")
    if not ip.is_global:
        raise URLValidationError("non_global_ip", "IPv6 address is not globally routable.")
    return ip


def _is_obfuscated_ipv4(host: str) -> bool:
    """Detect octal, hexadecimal, integer dword, or shorthand IPv4 literals."""
    labels = host.split(".")
    if not labels:
        return False
    if all(_RE_NUMERIC_OR_HEX_LABEL.match(lbl) is not None for lbl in labels):
        # Strictly four decimal octets without leading zeros are handled by standard IPv4 parser.
        if len(labels) != 4:
            return True
        for lbl in labels:
            lower = lbl.lower()
            if lower.startswith("0x"):
                return True
            if len(lbl) > 1 and lbl.startswith("0"):
                return True
        return False
    return False


def _validate_hostname_or_ip(host: str, is_bracketed_v6: bool) -> str:
    if not host:
        raise URLValidationError("empty_host", "URL host must not be empty.")
    if "%" in host:
        raise URLValidationError("percent_in_host", "Percent-encoding or zone IDs in host are forbidden.")
    if host.endswith("."):
        raise URLValidationError("trailing_dot_host", "Trailing dot in hostname is forbidden.")
    if any(ch.isspace() for ch in host):
        raise URLValidationError("whitespace_in_host", "Whitespace in host is forbidden.")

    lower_host = host.lower()

    if is_bracketed_v6 or ":" in lower_host:
        ip = validate_public_ip(lower_host)
        if not isinstance(ip, ipaddress.IPv6Address):
            raise URLValidationError("invalid_ipv6", "Bracketed host must be a valid public IPv6 literal.")
        return ip.compressed

    if _is_obfuscated_ipv4(lower_host):
        raise URLValidationError("obfuscated_ipv4", "Obfuscated IPv4 literals (octal/hex/dword/shorthand) are blocked.")

    # Check standard dotted-quad IPv4 literal
    try:
        ip = ipaddress.IPv4Address(lower_host)
    except ValueError:
        ip = None

    if ip is not None:
        validate_public_ip(str(ip))
        return str(ip)

    if lower_host in BLOCKED_EXACT_HOSTS or lower_host.endswith(BLOCKED_HOST_SUFFIXES):
        raise URLValidationError("blocked_hostname", "Local or internal hostname is blocked.")

    try:
        ascii_host = lower_host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLValidationError("invalid_idna_host", f"Invalid IDNA hostname: {exc}") from exc

    if ascii_host in BLOCKED_EXACT_HOSTS or ascii_host.endswith(BLOCKED_HOST_SUFFIXES):
        raise URLValidationError("blocked_hostname", "Local or internal hostname is blocked.")
    if len(ascii_host) > 253 or "." not in ascii_host:
        raise URLValidationError("invalid_hostname", "Hostname must be a valid public FQDN.")

    labels = ascii_host.split(".")
    for lbl in labels:
        if not _RE_DNS_LABEL.match(lbl):
            raise URLValidationError("invalid_hostname_label", "Hostname contains an invalid DNS label.")
    tld = labels[-1]
    if not (_RE_ALPHA_TLD.match(tld) or tld.startswith("xn--")):
        raise URLValidationError("invalid_tld", "Hostname TLD must be alphabetic or valid punycode.")

    return ascii_host


def _validate_path_and_query(raw_path: str, raw_query: str) -> str:
    for part in (raw_path, raw_query):
        if _RE_ENCODED_FORBIDDEN.search(part):
            raise URLValidationError(
                "encoded_separator_or_null",
                "Percent-encoded null bytes or path separators are forbidden.",
            )

    # Check raw, single-decoded, and double-decoded path segments for traversal.
    candidate = raw_path or "/"
    for _ in range(3):
        if "\\" in candidate or "\x00" in candidate:
            raise URLValidationError("path_traversal", "Invalid path character detected.")
        segments = candidate.split("/")
        if any(seg in {".", ".."} for seg in segments):
            raise URLValidationError("path_traversal", "Dot-segment path traversal is forbidden.")
        decoded = unquote(candidate)
        if decoded == candidate:
            break
        candidate = decoded

    return raw_path if raw_path else "/"


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            addr = str(sockaddr[0])
            if addr not in ips:
                ips.append(addr)
    return ips


def validate_public_https_url(
    raw_url: str,
    *,
    resolve_dns: bool = False,
    resolver: ResolverFn | None = None,
) -> ValidatedURL:
    """Validate and normalize an untrusted outbound URL against SSRF & parser invariants."""
    _check_raw_characters(raw_url)

    parsed = urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    if scheme != ALLOWED_SCHEME:
        raise URLValidationError("scheme_not_https", "Only https:// URLs are permitted.")

    if not parsed.netloc:
        raise URLValidationError("missing_authority", "URL must specify a valid authority.")

    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise URLValidationError("userinfo_forbidden", "Embedded credentials or '@' in authority are forbidden.")

    # Validate explicit port syntax cleanly (reject empty ':' port or non-443 ports)
    netloc = parsed.netloc
    is_bracketed_v6 = netloc.startswith("[")
    host_part = ""
    port_num = ALLOWED_PORT

    if is_bracketed_v6:
        close_idx = netloc.find("]")
        if close_idx == -1:
            raise URLValidationError("malformed_ipv6", "Unclosed IPv6 bracket in authority.")
        host_part = netloc[1:close_idx]
        remainder = netloc[close_idx + 1 :]
        if remainder:
            if not remainder.startswith(":") or len(remainder) == 1 or not remainder[1:].isdigit():
                raise URLValidationError("invalid_port", "Malformed port after IPv6 host.")
            port_num = int(remainder[1:])
    else:
        if netloc.count(":") > 1:
            raise URLValidationError("invalid_authority", "Unbracketed IPv6 or multiple colons in authority.")
        if ":" in netloc:
            host_part, port_str = netloc.split(":", 1)
            if not port_str or not port_str.isdigit():
                raise URLValidationError("invalid_port", "Malformed port in URL authority.")
            port_num = int(port_str)
        else:
            host_part = netloc

    if port_num != ALLOWED_PORT:
        raise URLValidationError("port_not_443", "Only port 443 is permitted.")

    normalized_host = _validate_hostname_or_ip(host_part, is_bracketed_v6=is_bracketed_v6)
    normalized_path = _validate_path_and_query(parsed.path, parsed.query)

    resolved_ips: tuple[str, ...] = ()
    if resolve_dns:
        lookup = resolver or _default_resolver
        try:
            candidates = list(lookup(normalized_host, ALLOWED_PORT))
        except OSError as exc:
            raise URLValidationError("dns_resolution_failed", f"DNS lookup failed: {exc}") from exc
        if not candidates:
            raise URLValidationError("dns_empty", "DNS lookup returned no IP addresses.")
        verified: list[str] = []
        for candidate_ip in candidates:
            validated_ip = validate_public_ip(candidate_ip)
            verified.append(str(validated_ip))
        resolved_ips = tuple(verified)

    formatted_host = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    query_suffix = f"?{parsed.query}" if parsed.query else ""
    normalized_url = f"https://{formatted_host}{normalized_path}{query_suffix}"

    return ValidatedURL(
        normalized_url=normalized_url,
        scheme=ALLOWED_SCHEME,
        host=normalized_host,
        port=ALLOWED_PORT,
        path=normalized_path,
        resolved_ips=resolved_ips,
    )
