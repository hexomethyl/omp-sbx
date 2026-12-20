package sbx

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-systemd/v22/dbus"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"omp-sbx/internal/layout"
)

type doctor struct {
	failed bool
}

func (dr *doctor) report(level, check, format string, a ...any) {
	if level == "FAIL" {
		dr.failed = true
	}
	fmt.Printf("%-4s %s: %s\n", level, check, fmt.Sprintf(format, a...))
}

// Doctor checks host hygiene; it returns an error if any check fails.
func Doctor(ctx context.Context, cfg *Config) error {
	dr := &doctor{}
	d, err := newDocker()
	if err != nil {
		return err
	}
	defer d.Close()

	dr.cmdline()
	dr.runsc(ctx, d, cfg)
	dr.dockerAPI(ctx, d)
	dr.dockerUser(ctx)
	dr.addressConflicts(cfg)
	dr.kernel()
	dr.cpuVulns()
	dr.unattended(ctx)
	imagesOK := dr.images(ctx, d, cfg)
	dr.listeners()
	if imagesOK {
		dr.gvisor(ctx, d, cfg)
	} else {
		dr.report("WARN", "gVisor", "skipped (images missing)")
	}
	if dr.failed {
		return errors.New("doctor found failures")
	}
	return nil
}

func (dr *doctor) cmdline() {
	b, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		dr.report("WARN", "/proc/cmdline", "%v", err)
		return
	}
	if slices.Contains(strings.Fields(string(b)), "mitigations=off") {
		dr.report("FAIL", "/proc/cmdline", "mitigations=off disables CPU vulnerability mitigations")
		return
	}
	dr.report("PASS", "/proc/cmdline", "mitigations enabled")
}

func (dr *doctor) runsc(ctx context.Context, d *Docker, cfg *Config) {
	res, err := d.c.Info(ctx, client.InfoOptions{})
	if err != nil {
		dr.report("FAIL", "runsc", "docker info: %v", err)
		return
	}
	if err := checkRuntime(res.Info, cfg.Runtime); err != nil {
		dr.report("FAIL", "runsc", "%v", err)
		return
	}
	rt := res.Info.Runtimes[cfg.Runtime]
	ver, err := dpkgVersion("runsc")
	if err != nil {
		dr.report("WARN", "runsc", "registered (%s); version unknown: %v", rt.Path, err)
		return
	}
	date, _, _ := strings.Cut(ver, ".")
	released, err := time.Parse("20060102", date)
	if err != nil {
		dr.report("WARN", "runsc", "version %s: cannot read release date", ver)
		return
	}
	if age := time.Since(released); age > 45*24*time.Hour {
		dr.report("WARN", "runsc", "release %s is %d days old; update gVisor", ver, int(age.Hours()/24))
		return
	}
	dr.report("PASS", "runsc", "release %s, runtime %s registered", ver, cfg.Runtime)
}

func (dr *doctor) dockerAPI(ctx context.Context, d *Docker) {
	var exposed []string
	if b, err := os.ReadFile(layout.DaemonJSON); err == nil {
		var dj struct {
			Hosts []string `json:"hosts"`
		}
		if err := json.Unmarshal(b, &dj); err != nil {
			dr.report("FAIL", "Docker API exposure", "%s: %v", layout.DaemonJSON, err)
			return
		}
		for _, h := range dj.Hosts {
			if strings.HasPrefix(h, "tcp://") {
				exposed = append(exposed, layout.DaemonJSON+": "+h)
			}
		}
	}
	argv, err := unitExecStart(ctx, "docker.service")
	if err != nil {
		dr.report("WARN", "Docker API exposure", "cannot read docker.service ExecStart: %v", err)
	}
	for _, a := range argv {
		if strings.Contains(a, "tcp://") {
			exposed = append(exposed, "docker.service: "+a)
		}
	}
	if len(exposed) > 0 {
		dr.report("FAIL", "Docker API exposure", "TCP listener configured: %s", strings.Join(exposed, ", "))
		return
	}
	if res, err := d.c.Info(ctx, client.InfoOptions{}); err == nil { // an Info error is reported under runsc
		if err := checkFirewallBackend(res.Info); err != nil {
			dr.report("FAIL", "Docker API exposure", "%v", err)
			return
		}
	}
	dr.report("PASS", "Docker API exposure", "unix socket only")
}

// unitExecStart returns every argv element of a unit's ExecStart (drop-ins included).
func unitExecStart(ctx context.Context, unit string) ([]string, error) {
	conn, err := dbus.NewSystemConnectionContext(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	p, err := conn.GetUnitTypePropertyContext(ctx, unit, "Service", "ExecStart")
	if err != nil {
		return nil, err
	}
	// D-Bus type a(sasbttttuii): (path, argv, ignore_errors, ...).
	entries, ok := p.Value.Value().([][]any)
	if !ok {
		return nil, fmt.Errorf("unexpected ExecStart type %s", p.Value.Signature())
	}
	var argv []string
	for _, e := range entries {
		if len(e) > 1 {
			if args, ok := e[1].([]string); ok {
				argv = append(argv, args...)
			}
		}
	}
	return argv, nil
}

func (dr *doctor) dockerUser(ctx context.Context) {
	if err := checkHelper(); err != nil {
		dr.report("FAIL", "DOCKER-USER chain", "%v", err)
		return
	}
	if err := checkNoNewPrivs(); err != nil {
		dr.report("WARN", "DOCKER-USER chain", "%v", err)
		return
	}
	// -k ignores a cached credential, so this succeeds only under a NOPASSWD rule.
	if exec.CommandContext(ctx, "sudo", "-k", "-n", layout.HelperPath, "fw-slots").Run() == nil {
		dr.report("FAIL", "sudo password", "the helper runs without a password, so any process of yours can rewrite a live run's firewall; remove the NOPASSWD rule (omp-sbx setup deletes %s)", layout.LegacySudoersPath)
	} else {
		dr.report("PASS", "sudo password", "the helper requires a password")
	}
	if err := sudoAuth(ctx); err != nil {
		dr.report("WARN", "DOCKER-USER chain", "cannot check without sudo: %v", err)
		return
	}
	if err := checkHelperProtocol(ctx); err != nil {
		dr.report("FAIL", "helper protocol", "%v", err)
		return
	}
	dr.report("PASS", "helper protocol", "%s", layout.HelperProtocol)
	if _, err := priv(ctx, "fw-check"); err != nil {
		dr.report("FAIL", "DOCKER-USER chain", "%v", err)
		return
	}
	dr.report("PASS", "DOCKER-USER chain", "present")
}

func (dr *doctor) addressConflicts(cfg *Config) {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		dr.report("WARN", "address conflicts", "route list: %v", err)
		return
	}
	var conflicts []string
	for _, r := range routes {
		if r.Dst == nil {
			continue // default route (older kernels/netlink)
		}
		dst, ok := netipPrefix(r.Dst)
		if !ok || dst.Bits() == 0 || !(dst.Overlaps(cfg.RunNet) || dst.Overlaps(cfg.EgressNet)) {
			continue
		}
		name := fmt.Sprintf("ifindex %d", r.LinkIndex)
		if l, err := netlink.LinkByIndex(r.LinkIndex); err == nil {
			name = l.Attrs().Name
		}
		if !strings.HasPrefix(name, "osbx-") {
			conflicts = append(conflicts, dst.String()+" dev "+name)
		}
	}
	if len(conflicts) > 0 {
		dr.report("FAIL", "address conflicts", "routes overlap %s/%s: %s (set OMP_SBX_RUN_NET/OMP_SBX_EGRESS_NET)",
			cfg.RunNet, cfg.EgressNet, strings.Join(conflicts, ", "))
		return
	}
	dr.report("PASS", "address conflicts", "%s and %s are free", cfg.RunNet, cfg.EgressNet)
}

func netipPrefix(n *net.IPNet) (netip.Prefix, bool) {
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	bits, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), bits), true
}

func (dr *doctor) kernel() {
	var uts unix.Utsname
	_ = unix.Uname(&uts)
	running := unix.ByteSliceToString(uts.Release[:])
	var warns []string
	if b, err := os.ReadFile("/var/run/reboot-required.pkgs"); err == nil {
		warns = append(warns, "reboot required by: "+strings.Join(strings.Fields(string(b)), " "))
	} else if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		warns = append(warns, "reboot required")
	}
	if target, err := os.Readlink("/boot/vmlinuz"); err == nil {
		if installed := strings.TrimPrefix(filepath.Base(target), "vmlinuz-"); installed != running {
			warns = append(warns, fmt.Sprintf("newest installed kernel %s is not running", installed))
		}
	}
	if len(warns) > 0 {
		dr.report("WARN", "kernel", "running %s; %s", running, strings.Join(warns, "; "))
		return
	}
	dr.report("PASS", "kernel", "running %s, no reboot pending", running)
}

func (dr *doctor) cpuVulns() {
	dir := "/sys/devices/system/cpu/vulnerabilities"
	entries, err := os.ReadDir(dir)
	if err != nil {
		dr.report("WARN", "CPU vulnerabilities", "%v", err)
		return
	}
	var vuln []string
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err == nil && strings.HasPrefix(string(b), "Vulnerable") {
			vuln = append(vuln, e.Name())
		}
	}
	if len(vuln) > 0 {
		dr.report("WARN", "CPU vulnerabilities", "vulnerable: %s", strings.Join(vuln, ", "))
		return
	}
	dr.report("PASS", "CPU vulnerabilities", "none reported vulnerable")
}

func (dr *doctor) unattended(ctx context.Context) {
	state, err := unitFileState(ctx, "unattended-upgrades.service")
	if err != nil {
		dr.report("WARN", "unattended upgrades", "%v", err)
		return
	}
	if state != "enabled" {
		dr.report("WARN", "unattended upgrades", "unattended-upgrades.service is %q", state)
		return
	}
	dr.report("PASS", "unattended upgrades", "enabled")
}

func unitFileState(ctx context.Context, unit string) (string, error) {
	conn, err := dbus.NewSystemConnectionContext(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	p, err := conn.GetUnitPropertyContext(ctx, unit, "UnitFileState")
	if err != nil {
		return "", err
	}
	s, ok := p.Value.Value().(string)
	if !ok {
		return "", fmt.Errorf("unexpected UnitFileState type %s", p.Value.Signature())
	}
	return s, nil
}

func (dr *doctor) images(ctx context.Context, d *Docker, cfg *Config) bool {
	ok := true
	for _, ref := range []string{cfg.AgentImage, cfg.ProxyImage} {
		info, err := d.inspectImage(ctx, ref)
		switch {
		case err != nil:
			dr.report("WARN", "images", "%s: %v", ref, err)
			ok = false
		case info == nil:
			dr.report("WARN", "images", "%s missing (run: omp-sbx build)", ref)
			ok = false
		case time.Since(info.Created) > 7*24*time.Hour:
			dr.report("WARN", "images", "%s is %d days old (run: omp-sbx build)", ref, int(time.Since(info.Created).Hours()/24))
		default:
			dr.report("PASS", "images", "%s built %s", ref, info.Created.Local().Format(time.DateTime))
		}
	}
	return ok
}

// listeners reports TCP listeners not bound to loopback, from /proc/net/tcp{,6}.
func (dr *doctor) listeners() {
	var found []string
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		addrs, err := procNetListeners(f)
		if err != nil {
			dr.report("WARN", "host listeners", "%s: %v", f, err)
			continue
		}
		for _, ap := range addrs {
			if !ap.Addr().IsLoopback() {
				found = append(found, ap.String())
			}
		}
	}
	slices.Sort(found)
	found = slices.Compact(found)
	if len(found) == 0 {
		dr.report("PASS", "host listeners", "none beyond loopback")
		return
	}
	dr.report("INFO", "host listeners", "%s (unreachable from sandboxes: INPUT drop)", strings.Join(found, ", "))
}

// procNetListeners parses LISTEN sockets (state 0A) from a /proc/net/tcp file.
func procNetListeners(path string) ([]netip.AddrPort, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []netip.AddrPort
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		hexAddr, hexPort, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		raw, err := hex.DecodeString(hexAddr)
		if err != nil || (len(raw) != 4 && len(raw) != 16) {
			continue
		}
		// The kernel prints each 32-bit word in host (little-endian) byte order.
		for i := 0; i < len(raw); i += 4 {
			binary.BigEndian.PutUint32(raw[i:], binary.LittleEndian.Uint32(raw[i:]))
		}
		port, err := hex.DecodeString(hexPort)
		if err != nil || len(port) != 2 {
			continue
		}
		a, _ := netip.AddrFromSlice(raw)
		out = append(out, netip.AddrPortFrom(a.Unmap(), binary.BigEndian.Uint16(port)))
	}
	return out, sc.Err()
}

func (dr *doctor) gvisor(ctx context.Context, d *Docker, cfg *Config) {
	probe := func(cmd ...string) (string, bool) {
		out, code, err := d.runCapture(ctx, &container.Config{Image: cfg.ProxyImage, Cmd: cmd, Entrypoint: []string{}},
			&container.HostConfig{Runtime: cfg.Runtime, NetworkMode: "none", CapDrop: []string{"ALL"}})
		return out, err == nil && code == 0
	}
	out, ok := probe("dmesg")
	if !ok {
		out, ok = probe("cat", "/proc/version")
	}
	if ok && strings.Contains(strings.ToLower(out), "gvisor") {
		dr.report("PASS", "gVisor", "container kernel is gVisor")
		return
	}
	dr.report("FAIL", "gVisor", "runtime %s did not start a gVisor sandbox: %q", cfg.Runtime, strings.TrimSpace(out))
}

// dpkgVersion returns the installed version of a package from dpkg's status
// database (deb822 stanzas).
func dpkgVersion(pkg string) (string, error) {
	b, err := os.ReadFile("/var/lib/dpkg/status")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", errors.New("not a dpkg system")
		}
		return "", err
	}
	for stanza := range strings.SplitSeq(string(b), "\n\n") {
		fields := map[string]string{}
		for line := range strings.SplitSeq(stanza, "\n") {
			if line == "" || line[0] == ' ' || line[0] == '\t' {
				continue // continuation lines
			}
			if k, v, ok := strings.Cut(line, ":"); ok {
				fields[k] = strings.TrimSpace(v)
			}
		}
		if fields["Package"] == pkg && strings.HasSuffix(fields["Status"], " installed") {
			return fields["Version"], nil
		}
	}
	return "", fmt.Errorf("package %s not installed", pkg)
}
