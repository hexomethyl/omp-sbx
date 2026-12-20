// Package scope parses and validates engagement scope files. It is pure apart
// from the injectable resolver and host-address lookups in Options.
package scope

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
)

// Options configures validation. RunNet and EgressNet are the omp-sbx
// internal /16 networks.
type Options struct {
	RunNet, EgressNet netip.Prefix
	Resolve           func(name string) []netip.Addr // nil: getent ahostsv4
	HostAddrs         func() []netip.Addr            // nil: all host interface IPv4s
}

// Entry is one accepted scope line.
type Entry struct {
	Line  int
	Raw   string
	Host  string         // hostname entries only
	CIDRs []netip.Prefix // normalized; resolved /32s for hostnames
}

// Result is a parsed scope.
type Result struct {
	Entries []Entry
}

// CIDRs returns every allowed prefix, de-duplicated, in file order.
func (r *Result) CIDRs() []netip.Prefix {
	var out []netip.Prefix
	for _, e := range r.Entries {
		for _, p := range e.CIDRs {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// Hosts returns a hostname -> IP pair for every address a hostname resolved
// to, for --add-host pinning: the agent sees the same addresses the
// firewall allows.
func (r *Result) Hosts() [][2]string {
	var out [][2]string
	for _, e := range r.Entries {
		if e.Host != "" {
			for _, p := range e.CIDRs {
				out = append(out, [2]string{e.Host, p.Addr().String()})
			}
		}
	}
	return out
}

// Lines renders the result as `host <name> <ip>` and `cidr <CIDR>` lines.
func (r *Result) Lines() []string {
	var out []string
	for _, e := range r.Entries {
		for _, p := range e.CIDRs {
			if e.Host != "" {
				out = append(out, fmt.Sprintf("host %s %s", e.Host, p.Addr()))
			}
		}
		for _, p := range e.CIDRs {
			out = append(out, "cidr "+p.String())
		}
	}
	return out
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

const (
	minBits     = 8
	errInvalid  = "invalid address"
	errIPv6     = "IPv6 scope is not supported"
	errInternal = "overlaps omp-sbx internal networks; set OMP_SBX_RUN_NET/OMP_SBX_EGRESS_NET in config.env"
	errReserved = "reserved range"
	errNoResolv = "hostname does not resolve"
	errHostAddr = "host address; the host is never reachable from the sandbox"
	errEntry    = "invalid entry (want IPv4, IPv4 CIDR, or hostname)"
)

// Parse reads a scope file. On invalid entries it returns an error whose
// message has one `scope.txt:<line>: <reason>` line per problem.
func Parse(r io.Reader, opt Options) (*Result, error) {
	if !opt.RunNet.IsValid() || !opt.EgressNet.IsValid() {
		return nil, errors.New("scope: internal networks not set")
	}
	internal := []netip.Prefix{opt.RunNet, opt.EgressNet}
	resolve := opt.Resolve
	if resolve == nil {
		resolve = ResolveHost
	}
	hostAddrs := opt.HostAddrs
	if hostAddrs == nil {
		hostAddrs = HostAddrs
	}
	host := hostAddrs()

	// check validates a well-formed IPv4 prefix against the policy rules.
	check := func(p netip.Prefix) string {
		for _, n := range internal {
			if p.Overlaps(n) {
				return errInternal
			}
		}
		for _, n := range reserved {
			if p.Overlaps(n) {
				return errReserved
			}
		}
		if p.IsSingleIP() && slices.Contains(host, p.Addr()) {
			return errHostAddr
		}
		return ""
	}

	res := &Result{}
	var problems []string
	sc := bufio.NewScanner(r)
	for ln := 1; sc.Scan(); ln++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		e, reason := parseEntry(line, check, resolve)
		if reason != "" {
			problems = append(problems, fmt.Sprintf("scope.txt:%d: %s", ln, reason))
			continue
		}
		e.Line = ln
		res.Entries = append(res.Entries, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "\n"))
	}
	return res, nil
}

func parseEntry(s string, check func(netip.Prefix) string, resolve func(string) []netip.Addr) (Entry, string) {
	switch {
	case strings.ContainsRune(s, ':'):
		return Entry{}, errIPv6
	case isNumeric(s):
		p, reason := parseIPv4(s)
		if reason == "" {
			reason = check(p)
		}
		return Entry{Raw: s, CIDRs: []netip.Prefix{p}}, reason
	case ValidHostname(s):
		addrs := resolve(s)
		if len(addrs) == 0 {
			return Entry{}, errNoResolv
		}
		e := Entry{Raw: s, Host: s}
		for _, a := range addrs {
			if !a.Is4() {
				return Entry{}, errInvalid
			}
			p := netip.PrefixFrom(a, 32)
			if reason := check(p); reason != "" {
				return Entry{}, fmt.Sprintf("%s (resolves to %s)", reason, a)
			}
			e.CIDRs = append(e.CIDRs, p)
		}
		return e, ""
	default:
		return Entry{}, errEntry
	}
}

// isNumeric reports whether s consists only of digits, dots and slashes,
// i.e. it can only be meant as an address. Such strings never fall through
// to the resolver, where inet_aton would accept forms like "1.2.3".
func isNumeric(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && c != '.' && c != '/' {
			return false
		}
	}
	return true
}

// parseIPv4 parses an address or CIDR with netip (strict dotted-quad: no
// leading zeros, octets <= 255) and returns the masked prefix.
func parseIPv4(s string) (netip.Prefix, string) {
	var p netip.Prefix
	if strings.ContainsRune(s, '/') {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return p, errInvalid
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return p, errInvalid
		}
		p = netip.PrefixFrom(a, 32)
	}
	if !p.Addr().Is4() {
		return p, errInvalid
	}
	if p.Bits() < minBits {
		return p, fmt.Sprintf("scope too broad (/%d)", p.Bits())
	}
	return p.Masked(), ""
}

// ValidHostname checks RFC 1123 syntax: dot-separated labels of 1-63 ASCII
// letters, digits and inner hyphens, 253 bytes total, no trailing dot. The
// last label must not be all digits, so address-like names are rejected.
func ValidHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := range len(l) {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	for i := range len(last) {
		if last[i] < '0' || last[i] > '9' {
			return true
		}
	}
	return false
}

// ResolveHost returns the sorted unique IPv4s of name via the host's NSS
// (`getent ahostsv4`), matching what other host tools resolve.
func ResolveHost(name string) []netip.Addr {
	if !ValidHostname(name) {
		return nil
	}
	b, err := exec.CommandContext(context.Background(), "getent", "ahostsv4", "--", name).Output()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if a, err := netip.ParseAddr(f[0]); err == nil && a.Is4() && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// HostAddrs returns the host's own interface IPv4 addresses.
func HostAddrs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}
