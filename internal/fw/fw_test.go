package fw

import (
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func TestRunRules(t *testing.T) {
	scope := netip.MustParsePrefix("192.0.2.0/24")
	rules := runRules([]netip.Prefix{scope}, false, 4096)
	if !slices.Equal(rules[0], establishedRT) {
		t.Errorf("rule 0 = %v, want the established RETURN", rules[0])
	}
	limit := []string{"-m", "conntrack", "--ctstate", "NEW", "-m", "connlimit", "--connlimit-above", "4096",
		"--connlimit-mask", "32", "--connlimit-saddr", "-j", logDrop}
	if !slices.Equal(rules[1], limit) {
		t.Errorf("rule 1 = %v, want the connection cap before any ACCEPT", rules[1])
	}
	if want := []string{"-d", "192.0.2.0/24", "-j", "ACCEPT"}; !slices.Equal(rules[2], want) {
		t.Errorf("rule 2 = %v, want %v", rules[2], want)
	}
	if len(rules) != 4 || !slices.Equal(rules[3], []string{"-j", logDrop}) {
		t.Errorf("scope-only chain = %v, want it to end in the log-drop after the scope accept", rules)
	}
	internet := runRules(nil, true, 4096)
	if !slices.Equal(internet[1], limit) || !slices.Equal(internet[len(internet)-1], []string{"-j", logDrop}) {
		t.Errorf("internet chain = %v", internet)
	}
}

func TestSpoofRules(t *testing.T) {
	got := spoofRules(netip.MustParseAddr("10.231.7.10"), netip.MustParseAddr("10.231.7.2"))
	want := [][]string{
		{"-s", "10.231.7.10/32", "-j", "RETURN"},
		{"-s", "10.231.7.2/32", "-p", "tcp", "--sport", "4000", "-j", "RETURN"},
		{"-m", "addrtype", "--src-type", "LOCAL", "--dst-type", "MULTICAST", "-j", "RETURN"},
		{"-j", "DROP"},
	}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("spoofRules = %v, want %v", got, want)
	}
}

func ipNet(s string) net.Addr {
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	n.IP = ip
	return n
}

func TestGateway(t *testing.T) {
	gw, err := gateway([]net.Addr{ipNet("fe80::1/64"), ipNet("10.231.7.1/24")}, "osbx-r7", 7)
	if err != nil || gw != netip.MustParseAddr("10.231.7.1") {
		t.Errorf("gateway = %v, %v; want 10.231.7.1", gw, err)
	}
	if a := withHost(gw, 10); a != netip.MustParseAddr("10.231.7.10") {
		t.Errorf("withHost = %v, want 10.231.7.10", a)
	}
	for name, addrs := range map[string][]net.Addr{
		"other slot":     {ipNet("10.231.8.1/24")},
		"not gateway":    {ipNet("10.231.7.5/24")},
		"wrong mask":     {ipNet("10.231.7.1/16")},
		"no addresses":   nil,
		"not an IP net":  {&net.IPAddr{IP: net.ParseIP("10.231.7.1")}},
		"IPv6 /24 match": {ipNet("::a00:701/24")},
	} {
		if _, err := gateway(addrs, "osbx-r7", 7); err == nil {
			t.Errorf("%s: accepted %v", name, addrs)
		}
	}
}

func TestRunSpecValidate(t *testing.T) {
	ok := func() RunSpec {
		return RunSpec{
			Slot: 7, RunID: "20261220-101500-a1b2c3",
			RunNet: netip.MustParsePrefix("10.231.0.0/16"), EgressNet: netip.MustParsePrefix("10.230.0.0/16"),
			Scope:    []netip.Prefix{netip.MustParsePrefix("192.168.56.0/24")},
			Upstream: netip.MustParseAddr("203.0.113.9"), MaxConns: 65536,
		}
	}
	s := ok()
	if err := s.validate(); err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}
	for name, mutate := range map[string]func(*RunSpec){
		// The helper must not let one run's scope reach other runs' networks.
		"scope overlaps run net":    func(s *RunSpec) { s.Scope = []netip.Prefix{netip.MustParsePrefix("10.231.9.0/24")} },
		"scope covers egress net":   func(s *RunSpec) { s.Scope = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")} },
		"upstream in egress net":    func(s *RunSpec) { s.Upstream = netip.MustParseAddr("10.230.1.2") },
		"public run net":            func(s *RunSpec) { s.RunNet = netip.MustParsePrefix("44.231.0.0/16") },
		"run net not a /16":         func(s *RunSpec) { s.RunNet = netip.MustParsePrefix("10.231.0.0/24") },
		"internal nets overlap":     func(s *RunSpec) { s.EgressNet = s.RunNet },
		"missing internal net":      func(s *RunSpec) { s.EgressNet = netip.Prefix{} },
		"bad run id":                func(s *RunSpec) { s.RunID = "../../etc" },
		"missing run id":            func(s *RunSpec) { s.RunID = "" },
		"slot out of range":         func(s *RunSpec) { s.Slot = 255 },
		"max conns below the floor": func(s *RunSpec) { s.MaxConns = 512 },
	} {
		s := ok()
		mutate(&s)
		if err := s.validate(); err == nil {
			t.Errorf("%s: accepted %+v", name, s)
		}
	}
}

func TestSlotRecordConflict(t *testing.T) {
	pfx := netip.MustParsePrefix
	active := &slotRecord{
		RunID: "20261220-101500-a1b2c3", RunNet: pfx("10.231.0.0/16"), EgressNet: pfx("10.230.0.0/16"),
		Scope: []netip.Prefix{pfx("10.232.0.0/16")}, Upstream: netip.MustParseAddr("203.0.113.9"),
	}
	spec := func(run, egress string, scope ...string) *RunSpec {
		s := &RunSpec{RunNet: pfx(run), EgressNet: pfx(egress), Upstream: netip.MustParseAddr("198.51.100.7")}
		for _, p := range scope {
			s.Scope = append(s.Scope, pfx(p))
		}
		return s
	}
	for name, s := range map[string]*RunSpec{
		// Another config's internal network inside the active run's scope
		// would let the active agent reach the new run.
		"new internal net in active scope": spec("10.232.0.0/16", "10.233.0.0/16"),
		"new scope covers active run net":  spec("10.241.0.0/16", "10.240.0.0/16", "10.231.4.0/24"),
		"new scope covers active egress":   spec("10.241.0.0/16", "10.240.0.0/16", "10.230.0.0/15"),
	} {
		if c := active.conflict(s); c == "" {
			t.Errorf("%s: no conflict reported", name)
		}
	}
	// Same internal networks, disjoint scopes: the normal concurrent case.
	if c := active.conflict(spec("10.231.0.0/16", "10.230.0.0/16", "192.168.56.0/24")); c != "" {
		t.Errorf("same-config run rejected: %s", c)
	}
	up := spec("10.241.0.0/16", "10.240.0.0/16")
	up.Upstream = netip.MustParseAddr("10.231.9.9")
	if active.conflict(up) == "" {
		t.Error("upstream inside an active run's network accepted")
	}
}

func TestParseSlotRecord(t *testing.T) {
	const id = "20261220-101500-a1b2c3"
	rec := &slotRecord{RunID: id, RunNet: netip.MustParsePrefix("10.231.0.0/16"), Bridges: [2]int{41, 42}}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := parseSlotRecord(b); err != nil || got.RunID != id || got.Bridges != rec.Bridges || got.RunNet != rec.RunNet {
		t.Errorf("round trip: %+v, %v", got, err)
	}
	// Protocol 2 wrote the run id alone; it must still name the owner, so
	// fw-down and clean keep working across the upgrade.
	if got, err := parseSlotRecord([]byte(id + "\n")); err != nil || got.RunID != id || got.Bridges != [2]int{} {
		t.Errorf("protocol 2 record: %+v, %v", got, err)
	}
	for _, bad := range []string{"", "../x\n", `{"run_id":"x"}`, `{"run_id":`} {
		if _, err := parseSlotRecord([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestInternetBlockedSpecialUse(t *testing.T) {
	for _, a := range []string{"192.0.0.8", "192.0.2.1", "192.88.99.1", "198.18.0.1", "198.19.255.254",
		"198.51.100.1", "203.0.113.1", "10.1.2.3", "169.254.169.254"} {
		if !InternetBlocked(netip.MustParseAddr(a)) {
			t.Errorf("%s is reachable under --allow-internet", a)
		}
	}
	for _, a := range []string{"1.1.1.1", "9.9.9.9", "198.20.0.1"} {
		if InternetBlocked(netip.MustParseAddr(a)) {
			t.Errorf("public %s is blocked", a)
		}
	}
}

func TestSumPackets(t *testing.T) {
	rows := [][]string{
		{"5", "300", logDrop, "all", "--", "*", "*", "0.0.0.0/0", "0.0.0.0/0", ""},
		{"7", "420", "ACCEPT", "all", "--", "*", "*", "0.0.0.0/0", "192.0.2.0/24", ""},
		{"11", "660", logDrop, "all", "--", "*", "*", "0.0.0.0/0", "10.0.0.0/8", ""},
	}
	if n, err := sumPackets(rows, logDrop); err != nil || n != 16 {
		t.Errorf("sumPackets = %d, %v; want 16", n, err)
	}
	if n, err := sumPackets(rows, "DROP"); err != nil || n != 0 {
		t.Errorf("sumPackets(DROP) = %d, %v; want 0", n, err)
	}
	if _, err := sumPackets([][]string{{"1K", "0", logDrop}}, logDrop); err == nil {
		t.Error("accepted a non-numeric packet counter")
	}
}

func TestLogDropBudgetPerSource(t *testing.T) {
	r := logDropRules[0]
	i := slices.Index(r, "--hashlimit-mode")
	if i < 0 || i+1 >= len(r) || r[i+1] != "srcip" {
		t.Errorf("log rule %v does not budget per source address", r)
	}
}
