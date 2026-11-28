package monitors

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	// ErrSSRFBlocked is returned when a target URL or resolved IP targets loopback, private, link-local, or metadata ranges.
	ErrSSRFBlocked = errors.New("monitors: SSRF blocked")
	// ErrHostNotAllowed is returned when a target host violates monitors.allowed_hosts policy.
	ErrHostNotAllowed = errors.New("monitors: host not allowed")

	cgnatCIDR   = mustParseCIDR("100.64.0.0/10")
	rfc1918A    = mustParseCIDR("10.0.0.0/8")
	rfc1918B    = mustParseCIDR("172.16.0.0/12")
	rfc1918C    = mustParseCIDR("192.168.0.0/16")
	ipv4LinkLoc = mustParseCIDR("169.254.0.0/16")
	ipv6ULA     = mustParseCIDR("fc00::/7")
	ipv6LinkLoc = mustParseCIDR("fe80::/10")
)

func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// IsDisallowedIP reports whether ip falls into loopback, unspecified, RFC1918 private,
// CGNAT, link-local / cloud metadata, multicast, or IPv6 ULA ranges (RFC-0031 Invariant M2).
func IsDisallowedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	return rfc1918A.Contains(ip) || rfc1918B.Contains(ip) || rfc1918C.Contains(ip) ||
		ipv4LinkLoc.Contains(ip) || cgnatCIDR.Contains(ip) ||
		ipv6ULA.Contains(ip) || ipv6LinkLoc.Contains(ip)
}

// ValidatePublicHTTPSURL validates URL scheme, absence of embedded credentials, and host syntax.
// When allowTestLoopback is true, http://127.0.0.1 or http://[::1] is allowed strictly for local tests.
func ValidatePublicHTTPSURL(rawURL string, allowTestLoopback bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("monitor URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid monitor URL %q: %w", trimmed, err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded URL credentials are forbidden", ErrSSRFBlocked)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return nil, fmt.Errorf("monitor URL missing host")
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if allowTestLoopback && (scheme == "http" || scheme == "https") {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return u, nil
		}
		if host == "localhost" {
			return u, nil
		}
	}
	if scheme != "https" {
		return nil, fmt.Errorf("%w: monitor URL must use https:// (got %q)", ErrSSRFBlocked, u.Scheme)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return nil, fmt.Errorf("%w: local/internal hostname %q is forbidden", ErrSSRFBlocked, host)
	}
	if ip := net.ParseIP(host); ip != nil && IsDisallowedIP(ip) {
		return nil, fmt.Errorf("%w: IP address %s is in a disallowed private/loopback/metadata range", ErrSSRFBlocked, ip.String())
	}
	return u, nil
}

// HostMatchesAllowlist matches host against exact hosts or leading-wildcard patterns ("*.statuspage.io").
func HostMatchesAllowlist(host string, patterns []string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		if p == h {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
				return true
			}
		}
	}
	return false
}

// CheckHostPolicy enforces RFC-0031 Q3 Asymmetric Host Allowlist + M2 SSRF URL validation:
// - Untainted owner-interactive sessions may arm any public https:// host directly unless monitors.allowed_hosts is non-empty.
// - Unattended auto sessions ALWAYS require monitors.allowed_hosts to explicitly match the host (fail-closed).
func CheckHostPolicy(cfg Config, rawURL string, isUnattendedAuto bool, allowTestLoopback bool) error {
	u, err := ValidatePublicHTTPSURL(rawURL, allowTestLoopback)
	if err != nil {
		return err
	}
	if allowTestLoopback {
		if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	if len(cfg.AllowedHosts) > 0 {
		if !HostMatchesAllowlist(u.Hostname(), cfg.AllowedHosts) {
			return fmt.Errorf("%w: host %q is not in monitors.allowed_hosts", ErrHostNotAllowed, u.Hostname())
		}
		return nil
	}
	if isUnattendedAuto {
		return fmt.Errorf("%w: unattended_auto sessions require host %q to be explicitly listed in monitors.allowed_hosts", ErrHostNotAllowed, u.Hostname())
	}
	return nil
}

// NewSafeHTTPClient builds a pure-Go net/http Client with post-DNS IP firewall (blocks DNS rebinding)
// and hop-by-hop redirect validation (max 3 redirects).
func NewSafeHTTPClient(timeout time.Duration, allowTestLoopback bool) *http.Client {
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 nil, // never bypass SSRF check via ambient proxy
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("monitors: DNS lookup returned no addresses for %q", host)
			}
			var safeIP net.IP
			for _, ipAddr := range ips {
				if allowTestLoopback && ipAddr.IP.IsLoopback() {
					safeIP = ipAddr.IP
					break
				}
				if IsDisallowedIP(ipAddr.IP) {
					return nil, fmt.Errorf("%w: host %q resolved to disallowed IP %s", ErrSSRFBlocked, host, ipAddr.IP.String())
				}
				if safeIP == nil {
					safeIP = ipAddr.IP
				}
			}
			if safeIP == nil {
				return nil, fmt.Errorf("%w: no permitted IP address for %q", ErrSSRFBlocked, host)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(safeIP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("%w: too many redirects (max 3)", ErrSSRFBlocked)
			}
			if _, err := ValidatePublicHTTPSURL(req.URL.String(), allowTestLoopback); err != nil {
				return err
			}
			return nil
		},
	}
}
