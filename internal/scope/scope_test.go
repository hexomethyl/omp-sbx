package scope

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func opts(resolve map[string][]string, host ...string) Options {
	return Options{
		RunNet:    netip.MustParsePrefix("10.231.0.0/16"),
		EgressNet: netip.MustParsePrefix("10.230.0.0/16"),
		Resolve: func(name string) []netip.Addr {
			var out []netip.Addr
			for _, s := range resolve[name] {
				out = append(out, netip.MustParseAddr(s))
			}
			return out
		},
		HostAddrs: func() []netip.Addr {
			var out []netip.Addr
			for _, s := range host {
				out = append(out, netip.MustParseAddr(s))
			}
			return out
		},
	}
}

func TestParseAccepts(t *testing.T) {
	cases := []struct {
		name, in string
		o        Options
		want     []string
	}{
		{"cidr", "10.10.0.0/16\n", opts(nil), []string{"cidr 10.10.0.0/16"}},
		{"bare ip", "192.168.1.5\n", opts(nil), []string{"cidr 192.168.1.5/32"}},
		{"host bits masked", "192.168.1.77/24\n", opts(nil), []string{"cidr 192.168.1.0/24"}},
		{"comments and blanks", "# header\n\n   \n10.10.0.0/16  # lab\n", opts(nil), []string{"cidr 10.10.0.0/16"}},
		{"hostname", "target.lab\n", opts(map[string][]string{"target.lab": {"10.50.0.7"}}),
			[]string{"host target.lab 10.50.0.7", "cidr 10.50.0.7/32"}},
		{"hostname, two addresses", "target.lab\n", opts(map[string][]string{"target.lab": {"10.50.0.7", "10.50.0.8"}}),
			[]string{"host target.lab 10.50.0.7", "host target.lab 10.50.0.8", "cidr 10.50.0.7/32", "cidr 10.50.0.8/32"}},
		{"cidr containing host addr", "192.168.1.0/24\n", opts(nil, "192.168.1.10"), []string{"cidr 192.168.1.0/24"}},
		{"empty", "# nothing\n", opts(nil), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := Parse(strings.NewReader(c.in), c.o)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := r.Lines(); !slices.Equal(got, c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestParseRejects(t *testing.T) {
	cases := []struct {
		name, in string
		o        Options
		want     string // full first error line
	}{
		{"everything", "0.0.0.0/0", opts(nil), "scope.txt:1: scope too broad (/0)"},
		{"slash 7", "10.0.0.0/7", opts(nil), "scope.txt:1: scope too broad (/7)"},
		{"run net", "10.231.5.0/24", opts(nil), "scope.txt:1: overlaps omp-sbx internal networks"},
		{"supernet of internal", "10.0.0.0/8", opts(nil), "scope.txt:1: overlaps omp-sbx internal networks"},
		{"loopback", "127.0.0.1", opts(nil), "scope.txt:1: reserved range"},
		{"metadata", "169.254.169.254", opts(nil), "scope.txt:1: reserved range"},
		{"multicast", "224.0.0.1", opts(nil), "scope.txt:1: reserved range"},
		{"ipv6", "fe80::1", opts(nil), "scope.txt:1: IPv6 scope is not supported"},
		{"octet", "300.1.1.1", opts(nil), "scope.txt:1: invalid address"},
		{"prefix", "10.1.1.1/33", opts(nil), "scope.txt:1: invalid address"},
		{"short dotted", "1.2.3", opts(nil), "scope.txt:1: invalid address"},
		{"unresolvable", "target.lab", opts(nil), "scope.txt:1: hostname does not resolve"},
		{"hostname to internal", "evil.lab", opts(map[string][]string{"evil.lab": {"10.231.1.2"}}),
			"scope.txt:1: overlaps omp-sbx internal networks"},
		{"host address", "192.168.1.10", opts(nil, "192.168.1.10"), "scope.txt:1: host address"},
		{"leading zero octet", "010.1.1.1", opts(nil), "scope.txt:1: invalid address"},
		{"numeric last label", "foo.123", opts(nil), "scope.txt:1: invalid entry"},
		{"label hyphen", "-foo.lab", opts(nil), "scope.txt:1: invalid entry"},
		{"line numbers", "# c\n\n10.10.0.0/16\n127.0.0.1\n", opts(nil), "scope.txt:4: reserved range"},
		{"garbage", "a_b!", opts(nil), "scope.txt:1: invalid entry"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := Parse(strings.NewReader(c.in), c.o)
			if err == nil {
				t.Fatalf("accepted: %q", r.Lines())
			}
			if !strings.HasPrefix(err.Error(), c.want) {
				t.Fatalf("got %q, want prefix %q", err, c.want)
			}
		})
	}
}

func TestParseReportsEveryBadLine(t *testing.T) {
	_, err := Parse(strings.NewReader("300.1.1.1\n10.10.0.0/16\nfe80::1\n"), opts(nil))
	want := "scope.txt:1: invalid address\nscope.txt:3: IPv6 scope is not supported"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}
