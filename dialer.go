package unblock

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// ErrPrivateAddress is returned by PublicDialer when a target hostname or
// redirect target resolves to a loopback, private, link-local, shared, or
// reserved IP address.
var ErrPrivateAddress = errors.New("unblock: non-public destination address")

// IANA allocates public IPv6 global unicast addresses exclusively out of 2000::/3.
// Requiring it rejects deprecated IPv4-compatible (::/96), SIIT (::ffff:0:0:0/96),
// deprecated site-local (fec0::/10), NAT64, SRv6, and unallocated IETF blocks.
var ipv6PublicUnicast = netip.MustParsePrefix("2000::/3")

// Special-purpose non-public ranges inside otherwise-routable IPv4 or 2000::/3
// IPv6 space (IANA IPv4/IPv6 Special-Purpose Address Registries).
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 791 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT / shared space
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved + broadcast
	netip.MustParsePrefix("2001::/23"),       // RFC 2928 IETF protocol / Teredo / benchmarking
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
	netip.MustParsePrefix("3fff::/20"),       // RFC 9637 documentation
}

// PublicDialer returns a *net.Dialer whose Control hook refuses connections to
// loopback, RFC 1918 private, link-local (including 169.254.169.254 cloud
// metadata), CGNAT (100.64.0.0/10), NAT64, 6to4, multicast, and reserved IPs.
//
// Pass it as Options.Dialer when fetching user-supplied URLs. Because QUIC does
// not use net.Dialer, Client and Ladder automatically disable HTTP/3 racing
// when Dialer is set. When ProxyURL is also set, the proxy resolves the target
// host, so SSRF filtering must be enforced by the proxy itself.
func PublicDialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: %v", ErrPrivateAddress, err)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil || !isPublicAddr(addr) {
				return fmt.Errorf("%w: %s", ErrPrivateAddress, host)
			}
			return nil
		},
	}
}

func isPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if !addr.IsGlobalUnicast() ||
		addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	if addr.Is6() && !ipv6PublicUnicast.Contains(addr) {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}
