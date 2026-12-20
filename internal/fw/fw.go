// Package fw manages the omp-sbx iptables rules through go-iptables. It runs
// only inside the root helper (cmd/omp-sbx-priv).
//
// Layout (Docker's iptables backend):
//
//	raw PREROUTING  1: -i osbx-rN -j OSBX-SN              source validation on the agent bridge
//	OSBX-SN      -s <agent> RETURN                        the agent's own address
//	             -s <proxy> -p tcp --sport 4000 RETURN    proxy replies (only if bridged through netfilter)
//	             src-type LOCAL dst-type MULTICAST RETURN host's own multicast looping back (INPUT drops it)
//	             DROP                                     forged sources (counted, unlogged)
//	INPUT        1: -i osbx+ -j OSBX-INPUT
//	OSBX-INPUT   ESTABLISHED,RELATED ACCEPT               replies to host-initiated health checks
//	             src-type LOCAL DROP                      host's own multicast looping back (unlogged)
//	             -j OSBX-LOGDROP                          the host is never reachable from a sandbox
//	DOCKER-USER  -i osbx-rN ! -o osbx-rN -j OSBX-RN       agent egress: scope only (+public with --allow-internet)
//	             -i osbx-eN ! -o osbx-eN -j OSBX-EN       proxy egress: pinned upstream IP, tcp/443 only
//	OSBX-RN      ESTABLISHED,RELATED RETURN, then NEW beyond the per-run connection cap -> OSBX-LOGDROP,
//	             then scope / internet rules
//	OSBX-LOGDROP LOG at most 20/min (burst 40) per source address, then DROP
//	ip6tables    INPUT, FORWARD: -i osbx+ DROP            the networks are IPv4-only
//
// Allowed traffic is ACCEPTed in DOCKER-USER, which also skips Docker's
// inter-bridge isolation so in-scope targets on other local bridges remain
// reachable. NAT (masquerade) does not depend on the filter verdict.
//
// Ownership: each slot with rules up has a root-owned record naming its run,
// what it may reach and the identity of its bridges (layout.SlotOwnerPath).
// Rules are removed only for that run and replaced only once its bridges are
// gone, and never while a container is attached to the slot's bridges, so
// neither a stray fw-run nor another account's clean can open a live run.
// The records also let fw-run keep any two active runs, whatever their
// configs, from reaching each other's internal networks.
package fw

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/coreos/go-iptables/iptables"

	"omp-sbx/internal/layout"
)

const (
	filter     = "filter"
	raw        = "raw"
	logDrop    = "OSBX-LOGDROP"
	inputChain = "OSBX-INPUT"
	dockerUser = "DOCKER-USER"

	// MinMaxConns and MaxMaxConns bound the per-run connection cap.
	MinMaxConns = 1024
	MaxMaxConns = 1048576
)

var (
	logDropRules = [][]string{
		// Per source address, so one run's drop flood cannot exhaust the
		// log budget of another run.
		{"-m", "hashlimit", "--hashlimit-upto", "20/min", "--hashlimit-burst", "40",
			"--hashlimit-mode", "srcip", "--hashlimit-name", "osbx-drop",
			"-j", "LOG", "--log-prefix", layout.DropLogPrefix, "--log-level", "4"},
		{"-j", "DROP"},
	}
	inputRules = [][]string{
		{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		// The host's own multicast (e.g. mDNS) loops back on the bridges;
		// drop it without spending the shared log budget.
		{"-m", "addrtype", "--src-type", "LOCAL", "-j", "DROP"},
		{"-j", logDrop},
	}
	inputJump     = []string{"-i", "osbx+", "-j", inputChain}
	v6DropRule    = []string{"-i", "osbx+", "-j", "DROP"}
	establishedRT = []string{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"}

	// Blocked under --allow-internet unless explicitly in scope: private,
	// shared, link-local, loopback, multicast and the other IANA
	// special-use ranges (protocol assignments, documentation, 6to4 relay,
	// benchmarking).
	privateNets = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	}
	// The ranges the internal /16s must come from. All are in privateNets,
	// which keeps one run's agent away from other runs' networks.
	internalAllowed = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
	}
	// Never valid as scope or upstream.
	neverAllowed = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
)

// Firewall wraps the IPv4 and IPv6 iptables handles.
type Firewall struct {
	v4, v6 *iptables.IPTables
	lock   *os.File
}

// New takes the host-wide firewall lock and opens the iptables handles.
// Each iptables command is atomic, but the check-then-change sequences here
// are not: without the lock, concurrent helpers repair the same chain at once
// and can leave it half-built. The lock is held until Unlock or process exit.
func New() (*Firewall, error) {
	lock, err := os.OpenFile(layout.FwLockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("firewall lock: %w", err)
	}
	f := &Firewall{lock: lock}
	if err := f.Lock(); err != nil {
		lock.Close()
		return nil, err
	}
	if f.v4, err = iptables.New(iptables.IPFamily(iptables.ProtocolIPv4), iptables.Timeout(10)); err != nil {
		return nil, err
	}
	if f.v6, err = iptables.New(iptables.IPFamily(iptables.ProtocolIPv6), iptables.Timeout(10)); err != nil {
		return nil, err
	}
	return f, nil
}

// Lock takes the host-wide firewall lock.
func (f *Firewall) Lock() error {
	if err := syscall.Flock(int(f.lock.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("firewall lock: %w", err)
	}
	return nil
}

// Unlock releases the host-wide firewall lock, so a long-lived helper does
// not block every other run while it only waits.
func (f *Firewall) Unlock() error {
	if err := syscall.Flock(int(f.lock.Fd()), syscall.LOCK_UN); err != nil {
		return fmt.Errorf("firewall unlock: %w", err)
	}
	return nil
}

// ValidScope checks a scope prefix independently of the CLI's validation.
func ValidScope(p netip.Prefix) error {
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() {
		return fmt.Errorf("scope %s: want a masked IPv4 prefix", p)
	}
	if p.Bits() < 8 {
		return fmt.Errorf("scope %s: too broad", p)
	}
	for _, n := range neverAllowed {
		if p.Overlaps(n) {
			return fmt.Errorf("scope %s: reserved range", p)
		}
	}
	return nil
}

// ValidUpstream checks the pinned provider address.
func ValidUpstream(a netip.Addr) error {
	if !a.IsValid() || !a.Is4() {
		return fmt.Errorf("upstream %s: want IPv4", a)
	}
	for _, n := range neverAllowed {
		if n.Contains(a) {
			return fmt.Errorf("upstream %s: reserved range", a)
		}
	}
	return nil
}

// ValidInternal checks an omp-sbx internal network: a masked IPv4 /16
// inside a private range.
func ValidInternal(p netip.Prefix) error {
	if !p.IsValid() || !p.Addr().Is4() || p.Bits() != 16 || p != p.Masked() {
		return fmt.Errorf("internal network %s: want a masked IPv4 /16", p)
	}
	for _, a := range internalAllowed {
		if a.Contains(p.Addr()) {
			return nil
		}
	}
	return fmt.Errorf("internal network %s: must be inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10", p)
}

// InternetBlocked reports whether --allow-internet blocks a unless it is in scope.
func InternetBlocked(a netip.Addr) bool {
	return slices.ContainsFunc(privateNets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// RunSpec is one run's firewall, as fw-run receives it.
type RunSpec struct {
	Slot          int
	RunID         string
	RunNet        netip.Prefix // internal /16 of the agent networks
	EgressNet     netip.Prefix // internal /16 of the proxy egress networks
	Scope         []netip.Prefix
	AllowInternet bool
	Upstream      netip.Addr
	MaxConns      int
}

// validate checks the spec on its own; RunUp also checks it against the host.
func (s *RunSpec) validate() error {
	if !layout.ValidSlot(s.Slot) {
		return fmt.Errorf("invalid slot %d", s.Slot)
	}
	if !layout.ValidRunID(s.RunID) {
		return fmt.Errorf("invalid run id %q", s.RunID)
	}
	internal := []netip.Prefix{s.RunNet, s.EgressNet}
	for _, p := range internal {
		if err := ValidInternal(p); err != nil {
			return err
		}
	}
	if s.RunNet.Overlaps(s.EgressNet) {
		return fmt.Errorf("run network %s and egress network %s overlap", s.RunNet, s.EgressNet)
	}
	for _, p := range s.Scope {
		if err := ValidScope(p); err != nil {
			return err
		}
		for _, n := range internal {
			if p.Overlaps(n) {
				return fmt.Errorf("scope %s overlaps internal network %s", p, n)
			}
		}
	}
	if err := ValidUpstream(s.Upstream); err != nil {
		return err
	}
	for _, n := range internal {
		if n.Contains(s.Upstream) {
			return fmt.Errorf("upstream %s is inside internal network %s", s.Upstream, n)
		}
	}
	if s.MaxConns < MinMaxConns || s.MaxConns > MaxMaxConns {
		return fmt.Errorf("max-conns %d out of range", s.MaxConns)
	}
	return nil
}

// Check verifies the Docker-managed DOCKER-USER chain exists.
func (f *Firewall) Check() error {
	ok, err := f.v4.ChainExists(filter, dockerUser)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("DOCKER-USER chain missing (Docker nftables firewall backend is unsupported)")
	}
	return nil
}

// EnsureBase installs the shared LOGDROP and INPUT chains and the
// host-protection jump at INPUT position 1.
func (f *Firewall) EnsureBase() error {
	if err := f.Check(); err != nil {
		return err
	}
	if err := f.ensureChain(f.v4, filter, logDrop, logDropRules); err != nil {
		return err
	}
	if err := f.ensureChain(f.v4, filter, inputChain, inputRules); err != nil {
		return err
	}
	if err := f.ensureFirst(f.v4, "INPUT", inputJump); err != nil {
		return err
	}
	for _, chain := range []string{"INPUT", "FORWARD"} {
		if err := f.ensureFirst(f.v6, chain, v6DropRule); err != nil {
			return err
		}
	}
	return nil
}

// BaseDown removes the shared rules. It refuses while any slot has rules:
// they jump to OSBX-LOGDROP, which iptables flushes before it fails to
// delete a referenced chain, so their final drop would fall through. It also
// refuses while a container is attached to any omp-sbx bridge, whose host
// protection is the INPUT jump.
func (f *Firewall) BaseDown() error {
	slots, err := f.Slots()
	if err != nil {
		return err
	}
	if len(slots) > 0 {
		return fmt.Errorf("slots %v still have rules", slots)
	}
	busy, err := busyBridges()
	if err != nil {
		return err
	}
	if len(busy) > 0 {
		return fmt.Errorf("containers are still attached to %s", strings.Join(busy, ", "))
	}
	return errors.Join(
		f.deleteAll(f.v4, "INPUT", inputJump),
		f.dropChain(f.v4, filter, inputChain),
		f.dropChain(f.v4, filter, logDrop),
		f.deleteAll(f.v6, "INPUT", v6DropRule),
		f.deleteAll(f.v6, "FORWARD", v6DropRule),
	)
}

// ensureChain creates a chain with exactly rules, or repairs it in place.
// Repair is fail-closed: a temporary DROP sits at the top while the chain
// is rewritten, so packets are never passed through a half-built chain.
func (f *Firewall) ensureChain(t *iptables.IPTables, table, chain string, rules [][]string) error {
	exists, err := t.ChainExists(table, chain)
	if err != nil {
		return err
	}
	if !exists {
		return f.newChainOn(t, table, chain, rules)
	}
	if ok, err := f.chainHasExactly(t, table, chain, rules); err != nil || ok {
		return err
	}
	if err := t.Insert(table, chain, 1, "-j", "DROP"); err != nil {
		return err
	}
	for {
		n, err := f.ruleCount(t, table, chain)
		if err != nil {
			return err
		}
		if n <= 1 {
			break
		}
		if err := t.DeleteById(table, chain, 2); err != nil {
			return err
		}
	}
	for _, r := range rules {
		if err := t.Append(table, chain, r...); err != nil {
			return err
		}
	}
	return t.DeleteById(table, chain, 1)
}

// chainHasExactly compares chain with rules, order included. iptables
// normalizes rules when it prints them, so the expected listing comes from a
// scratch chain built from rules and printed the same way.
func (f *Firewall) chainHasExactly(t *iptables.IPTables, table, chain string, rules [][]string) (bool, error) {
	have, err := t.List(table, chain)
	if err != nil || len(have)-1 != len(rules) {
		return false, err
	}
	scratch := chain + "-CHK"
	if err := f.dropChain(t, table, scratch); err != nil {
		return false, err
	}
	err = f.newChainOn(t, table, scratch, rules)
	var want []string
	if err == nil {
		want, err = t.List(table, scratch)
	}
	if derr := f.dropChain(t, table, scratch); err == nil {
		err = derr
	}
	if err != nil || len(want) != len(have) {
		return false, err
	}
	// Line 0 is the chain's -N line.
	for i := 1; i < len(have); i++ {
		if strings.TrimPrefix(have[i], "-A "+chain+" ") != strings.TrimPrefix(want[i], "-A "+scratch+" ") {
			return false, nil
		}
	}
	return true, nil
}

// ruleCount counts the rules in a chain (List's first line is the chain/policy line).
func (f *Firewall) ruleCount(t *iptables.IPTables, table, chain string) (int, error) {
	lines, err := t.List(table, chain)
	if err != nil {
		return 0, err
	}
	return len(lines) - 1, nil
}

// ensureFirst makes rule the first rule of chain, inserting before removing
// any other copy so the chain is never without it.
func (f *Firewall) ensureFirst(t *iptables.IPTables, chain string, rule []string) error {
	want := "-A " + chain + " " + joinRule(rule)
	// List's first line is the policy line, so lines[i] is rule i.
	lines, err := t.List(filter, chain)
	if err != nil {
		return err
	}
	if len(lines) > 1 && lines[1] == want {
		return nil
	}
	if err := t.Insert(filter, chain, 1, rule...); err != nil {
		return err
	}
	// The old copies moved down by one; remove them bottom-up so ids stay
	// valid. Chains like INPUT are shared with other firewall managers, so
	// re-read each rule right before deleting it by index.
	for id := len(lines) - 1; id >= 1; id-- {
		if lines[id] != want {
			continue
		}
		if cur, err := t.ListById(filter, chain, id+1); err != nil || cur != want {
			continue
		}
		if err := t.DeleteById(filter, chain, id+1); err != nil {
			return err
		}
	}
	return nil
}

func (f *Firewall) deleteAll(t *iptables.IPTables, chain string, rule []string) error {
	for {
		ok, err := t.Exists(filter, chain, rule...)
		if err != nil || !ok {
			return err
		}
		if err := t.Delete(filter, chain, rule...); err != nil {
			return err
		}
	}
}

func jump(bridge, chain string) []string {
	return []string{"-i", bridge, "!", "-o", bridge, "-j", chain}
}

func spoofJump(n int) []string {
	return []string{"-i", layout.RunBridge(n), "-j", layout.SpoofChain(n)}
}

// gateway finds slot n's gateway among bridge br's addresses: the address
// <net>.<n>.GatewayHost/24.
func gateway(addrs []net.Addr, br string, n int) (netip.Addr, error) {
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipn.IP.To4()
		ones, bits := ipn.Mask.Size()
		if ip4 == nil || ones != 24 || bits != 32 || int(ip4[2]) != n || int(ip4[3]) != layout.GatewayHost {
			continue
		}
		return netip.AddrFrom4([4]byte(ip4)), nil
	}
	return netip.Addr{}, fmt.Errorf("bridge %s: no IPv4 /24 gateway address for slot %d", br, n)
}

// bridgeGateway returns bridge br's slot-n gateway address and its ifindex.
// The kernel never reuses an ifindex soon, so the index tells a recreated
// bridge from the one a run created.
func bridgeGateway(br string, n int) (netip.Addr, int, error) {
	ifc, err := net.InterfaceByName(br)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return netip.Addr{}, 0, err
	}
	gw, err := gateway(addrs, br, n)
	return gw, ifc.Index, err
}

// withHost returns a with its last octet replaced by host.
func withHost(a netip.Addr, host int) netip.Addr {
	b := a.As4()
	b[3] = byte(host)
	return netip.AddrFrom4(b)
}

// bridgePorts lists the ports attached to bridge br; a missing bridge has none.
func bridgePorts(br string) ([]string, error) {
	ents, err := os.ReadDir("/sys/class/net/" + br + "/brif")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := make([]string, len(ents))
	for i, e := range ents {
		names[i] = e.Name()
	}
	return names, nil
}

// slotIdle fails while a container is attached to either of slot n's bridges.
func slotIdle(n int) error {
	for _, br := range []string{layout.RunBridge(n), layout.EgressBridge(n)} {
		ports, err := bridgePorts(br)
		if err != nil {
			return err
		}
		if len(ports) > 0 {
			return fmt.Errorf("slot %d is in use: %s has %s attached", n, br, strings.Join(ports, ", "))
		}
	}
	return nil
}

// osbxIfaces lists the host's omp-sbx bridges, of every account and config.
func osbxIfaces() ([]net.Interface, error) {
	ifcs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(ifcs, func(i net.Interface) bool { return !strings.HasPrefix(i.Name, "osbx-") }), nil
}

// busyBridges lists the omp-sbx bridges with containers attached.
func busyBridges() ([]string, error) {
	ifcs, err := osbxIfaces()
	if err != nil {
		return nil, err
	}
	var busy []string
	for _, ifc := range ifcs {
		ports, err := bridgePorts(ifc.Name)
		if err != nil {
			return nil, err
		}
		if len(ports) > 0 {
			busy = append(busy, ifc.Name)
		}
	}
	return busy, nil
}

// osbxSubnets lists the IPv4 subnets of the host's omp-sbx bridges, including
// those of runs configured with other internal networks.
func osbxSubnets() ([]netip.Prefix, error) {
	ifcs, err := osbxIfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, ifc := range ifcs {
		addrs, err := ifc.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip, ok := netip.AddrFromSlice(ipn.IP.To4()); ok {
				ones, _ := ipn.Mask.Size()
				out = append(out, netip.PrefixFrom(ip, ones).Masked())
			}
		}
	}
	return out, nil
}

// slotRecord is a slot's owner record: the run, what its rules let it
// reach, and the ifindexes of the bridges it was set up on.
type slotRecord struct {
	RunID     string         `json:"run_id"`
	RunNet    netip.Prefix   `json:"run_net"`
	EgressNet netip.Prefix   `json:"egress_net"`
	Scope     []netip.Prefix `json:"scope"`
	Upstream  netip.Addr     `json:"upstream"`
	Bridges   [2]int         `json:"bridge_ifindexes"` // run, egress
}

// conflict reports how a run with spec s and an active run rec could reach
// each other's internal networks, or "" if they cannot.
func (rec *slotRecord) conflict(s *RunSpec) string {
	for _, own := range []netip.Prefix{rec.RunNet, rec.EgressNet} {
		for _, p := range s.Scope {
			if p.Overlaps(own) {
				return fmt.Sprintf("scope %s overlaps internal network %s of active run %s", p, own, rec.RunID)
			}
		}
		if own.Contains(s.Upstream) {
			return fmt.Sprintf("upstream %s is inside internal network %s of active run %s", s.Upstream, own, rec.RunID)
		}
	}
	for _, own := range []netip.Prefix{s.RunNet, s.EgressNet} {
		for _, p := range rec.Scope {
			if p.Overlaps(own) {
				return fmt.Sprintf("internal network %s overlaps scope %s of active run %s", own, p, rec.RunID)
			}
		}
		if own.Contains(rec.Upstream) {
			return fmt.Sprintf("internal network %s holds upstream %s of active run %s", own, rec.Upstream, rec.RunID)
		}
	}
	return ""
}

// slotRecord returns slot n's owner record, or nil if there is none.
func (f *Firewall) slotRecord(n int) (*slotRecord, error) {
	p := layout.SlotOwnerPath(n)
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec, err := parseSlotRecord(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return rec, nil
}

func parseSlotRecord(b []byte) (*slotRecord, error) {
	if id := strings.TrimSuffix(string(b), "\n"); layout.ValidRunID(id) {
		// Written by a protocol 2 helper: the run id alone. Without bridge
		// ifindexes it never blocks a replacement, as protocol 2 never did.
		return &slotRecord{RunID: id}, nil
	}
	var rec slotRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, err
	}
	if !layout.ValidRunID(rec.RunID) {
		return nil, fmt.Errorf("invalid run id %q", rec.RunID)
	}
	return &rec, nil
}

// SlotOwner returns the run that owns slot n's rules, or "" if none is recorded.
func (f *Firewall) SlotOwner(n int) (string, error) {
	rec, err := f.slotRecord(n)
	if rec == nil || err != nil {
		return "", err
	}
	return rec.RunID, nil
}

func (f *Firewall) setSlotRecord(n int, rec *slotRecord) error {
	if err := os.MkdirAll(layout.SlotOwnerDir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	p := layout.SlotOwnerPath(n)
	if err := os.WriteFile(p+".tmp", append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// spoofRules admit only the run's own addresses from its bridge.
func spoofRules(agent, proxy netip.Addr) [][]string {
	return [][]string{
		{"-s", netip.PrefixFrom(agent, 32).String(), "-j", "RETURN"},
		{"-s", netip.PrefixFrom(proxy, 32).String(), "-p", "tcp", "--sport", strconv.Itoa(layout.ProxyPort), "-j", "RETURN"},
		// The host's own multicast loops back with a local source (see
		// inputRules); OSBX-INPUT drops it. Counting it would blur the
		// spoofed-packet counter.
		{"-m", "addrtype", "--src-type", "LOCAL", "--dst-type", "MULTICAST", "-j", "RETURN"},
		{"-j", "DROP"},
	}
}

// runRules is the agent egress chain: established traffic, the per-run cap
// on new connections, then the scope (and, with allowInternet, public) rules.
func runRules(scope []netip.Prefix, allowInternet bool, maxConns int) [][]string {
	rules := [][]string{
		establishedRT,
		{"-m", "conntrack", "--ctstate", "NEW", "-m", "connlimit", "--connlimit-above", strconv.Itoa(maxConns),
			"--connlimit-mask", "32", "--connlimit-saddr", "-j", logDrop},
	}
	for _, p := range scope {
		rules = append(rules, []string{"-d", p.String(), "-j", "ACCEPT"})
	}
	if allowInternet {
		for _, p := range privateNets {
			rules = append(rules, []string{"-d", p.String(), "-j", logDrop})
		}
		rules = append(rules, []string{"-j", "ACCEPT"})
	}
	return append(rules, []string{"-j", logDrop})
}

// egressRules is the proxy egress chain: the pinned upstream on tcp/443 only.
func egressRules(upstream netip.Addr) [][]string {
	return [][]string{
		establishedRT,
		{"-d", netip.PrefixFrom(upstream, 32).String(), "-p", "tcp", "--dport", "443", "-j", "ACCEPT"},
		{"-j", logDrop},
	}
}

// RunUp installs a run's chains and jumps, then re-verifies the jumps.
// Nothing may start before this returns nil (fail closed). Both bridges must
// already exist, inside the spec's internal networks, with nothing attached:
// source validation is derived from the run bridge's address, and any rules
// left in the slot by a crashed run are replaced. On failure after that
// point it removes what it installed.
func (f *Firewall) RunUp(s RunSpec) (err error) {
	if err := s.validate(); err != nil {
		return err
	}
	n := s.Slot
	// Other accounts' runs may use other internal networks. Neither run may
	// reach the other's: check both directions against every active run's
	// record, and the new run's destinations against every omp-sbx bridge
	// (which also covers rules without a record).
	slots, err := f.Slots()
	if err != nil {
		return err
	}
	for _, m := range slots {
		if m == n {
			continue
		}
		rec, err := f.slotRecord(m)
		if err != nil {
			return err
		}
		if rec != nil {
			if c := rec.conflict(&s); c != "" {
				return errors.New(c)
			}
		}
	}
	live, err := osbxSubnets()
	if err != nil {
		return err
	}
	for _, l := range live {
		for _, p := range s.Scope {
			if p.Overlaps(l) {
				return fmt.Errorf("scope %s overlaps omp-sbx network %s", p, l)
			}
		}
		if l.Contains(s.Upstream) {
			return fmt.Errorf("upstream %s is inside omp-sbx network %s", s.Upstream, l)
		}
	}
	if err := slotIdle(n); err != nil {
		return err
	}
	runGW, runIdx, err := bridgeGateway(layout.RunBridge(n), n)
	if err != nil {
		return err
	}
	if !s.RunNet.Contains(runGW) {
		return fmt.Errorf("bridge %s address %s is outside run network %s", layout.RunBridge(n), runGW, s.RunNet)
	}
	egressGW, egressIdx, err := bridgeGateway(layout.EgressBridge(n), n)
	if err != nil {
		return err
	}
	if !s.EgressNet.Contains(egressGW) {
		return fmt.Errorf("bridge %s address %s is outside egress network %s", layout.EgressBridge(n), egressGW, s.EgressNet)
	}
	bridges := [2]int{runIdx, egressIdx}
	// Another run's rules are replaced only once its bridges are gone: the
	// same bridges mean its networks, and so possibly the run, still exist.
	prev, err := f.slotRecord(n)
	if err != nil {
		return err
	}
	if prev != nil && prev.RunID != s.RunID && prev.Bridges == bridges {
		return fmt.Errorf("slot %d belongs to run %s, whose bridges still exist; remove it first (fw-down)", n, prev.RunID)
	}
	if err := f.EnsureBase(); err != nil {
		return err
	}
	if err := f.RunDown(n); err != nil { // stale state from a crashed run in this slot
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, f.RunDown(n))
		}
	}()
	if err := f.setSlotRecord(n, &slotRecord{
		RunID: s.RunID, RunNet: s.RunNet, EgressNet: s.EgressNet,
		Scope: s.Scope, Upstream: s.Upstream, Bridges: bridges,
	}); err != nil {
		return err
	}
	agent, proxy := withHost(runGW, layout.AgentHost), withHost(runGW, layout.ProxyHost)
	if err := f.newChainOn(f.v4, raw, layout.SpoofChain(n), spoofRules(agent, proxy)); err != nil {
		return err
	}
	if err := f.newChainOn(f.v4, filter, layout.RunChain(n), runRules(s.Scope, s.AllowInternet, s.MaxConns)); err != nil {
		return err
	}
	if err := f.newChainOn(f.v4, filter, layout.EgressChain(n), egressRules(s.Upstream)); err != nil {
		return err
	}
	if err := f.v4.Insert(raw, "PREROUTING", 1, spoofJump(n)...); err != nil {
		return err
	}
	if ok, err := f.v4.Exists(raw, "PREROUTING", spoofJump(n)...); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("firewall verification failed: raw PREROUTING jump %v missing", spoofJump(n))
	}
	jumps := [][]string{jump(layout.RunBridge(n), layout.RunChain(n)), jump(layout.EgressBridge(n), layout.EgressChain(n))}
	for _, j := range jumps {
		if err := f.v4.Insert(filter, dockerUser, 1, j...); err != nil {
			return err
		}
	}
	for _, j := range jumps {
		ok, err := f.v4.Exists(filter, dockerUser, j...)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("firewall verification failed: DOCKER-USER jump %v missing", j)
		}
	}
	return nil
}

// deleteJumps removes every copy of jump rule j from table/chain.
func (f *Firewall) deleteJumps(table, chain string, j []string) []error {
	for {
		ok, err := f.v4.Exists(table, chain, j...)
		if err != nil {
			// Exists errors when the jump target chain is gone; nothing can reference it then.
			if ok2, _ := f.v4.ChainExists(table, j[len(j)-1]); ok2 {
				return []error{err}
			}
			return nil
		}
		if !ok {
			return nil
		}
		if err := f.v4.Delete(table, chain, j...); err != nil {
			return []error{err}
		}
	}
}

// Down removes slot n's rules for run id. It refuses while they belong to
// another run, or while a container is still attached to the slot's bridges
// (removing the rules would open its egress). A slot without an owner record
// accepts any id, layout.NoOwner included.
func (f *Firewall) Down(n int, id string) error {
	if !layout.ValidSlot(n) {
		return fmt.Errorf("invalid slot %d", n)
	}
	owner, err := f.SlotOwner(n)
	if err != nil {
		return err
	}
	if owner != "" && owner != id {
		return fmt.Errorf("slot %d belongs to run %s, not %s", n, owner, id)
	}
	// Removed containers' ports can take a moment to leave the bridge.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		err := slotIdle(n)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return err
		}
	}
	return f.RunDown(n)
}

// RunDown removes a slot's jumps, chains and owner record, whoever owns
// them; safe to call repeatedly. The owner record goes last, so a partial
// failure keeps the slot's rules tied to their run.
func (f *Firewall) RunDown(n int) error {
	if !layout.ValidSlot(n) {
		return fmt.Errorf("invalid slot %d", n)
	}
	var errs []error
	errs = append(errs, f.deleteJumps(raw, "PREROUTING", spoofJump(n))...)
	for _, j := range [][]string{jump(layout.RunBridge(n), layout.RunChain(n)), jump(layout.EgressBridge(n), layout.EgressChain(n))} {
		errs = append(errs, f.deleteJumps(filter, dockerUser, j)...)
	}
	errs = append(errs,
		f.dropChain(f.v4, raw, layout.SpoofChain(n)),
		f.dropChain(f.v4, filter, layout.RunChain(n)),
		f.dropChain(f.v4, filter, layout.EgressChain(n)))
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if err := os.Remove(layout.SlotOwnerPath(n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// sumPackets sums the packet counters of the iptables Stats rows that jump
// to target.
func sumPackets(rows [][]string, target string) (uint64, error) {
	var sum uint64
	for _, row := range rows {
		if len(row) < 3 || row[2] != target {
			continue
		}
		n, err := strconv.ParseUint(row[0], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("packet counter %q: %w", row[0], err)
		}
		sum += n
	}
	return sum, nil
}

// DropCounts returns the packets a run's chains dropped: agent egress, proxy
// egress, and forged sources on the agent bridge.
func (f *Firewall) DropCounts(n int) (agent, proxy, spoofed uint64, err error) {
	if !layout.ValidSlot(n) {
		return 0, 0, 0, fmt.Errorf("invalid slot %d", n)
	}
	for _, c := range []struct {
		table, chain, target string
		dst                  *uint64
	}{
		{filter, layout.RunChain(n), logDrop, &agent},
		{filter, layout.EgressChain(n), logDrop, &proxy},
		{raw, layout.SpoofChain(n), "DROP", &spoofed},
	} {
		rows, err := f.v4.Stats(c.table, c.chain)
		if err != nil {
			return 0, 0, 0, err
		}
		if *c.dst, err = sumPackets(rows, c.target); err != nil {
			return 0, 0, 0, err
		}
	}
	return agent, proxy, spoofed, nil
}

// Slots lists slots that still have OSBX-R/E/S chains.
func (f *Firewall) Slots() ([]int, error) {
	var out []int
	for _, tp := range []struct {
		table    string
		prefixes []string
	}{
		{filter, []string{"OSBX-R", "OSBX-E"}},
		{raw, []string{"OSBX-S"}},
	} {
		chains, err := f.v4.ListChains(tp.table)
		if err != nil {
			return nil, err
		}
		for _, c := range chains {
			for _, p := range tp.prefixes {
				if n, ok := layout.SlotSuffix(c, p); ok && !slices.Contains(out, n) {
					out = append(out, n)
				}
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

func (f *Firewall) newChainOn(t *iptables.IPTables, table, chain string, rules [][]string) error {
	if err := t.NewChain(table, chain); err != nil {
		return err
	}
	for _, rule := range rules {
		if err := t.Append(table, chain, rule...); err != nil {
			return err
		}
	}
	return nil
}

func (f *Firewall) dropChain(t *iptables.IPTables, table, chain string) error {
	ok, err := t.ChainExists(table, chain)
	if err != nil || !ok {
		return err
	}
	return t.ClearAndDeleteChain(table, chain)
}

// joinRule renders a rule of plain tokens (no quoting needed) as iptables -S does.
func joinRule(rule []string) string {
	return strings.Join(rule, " ")
}
