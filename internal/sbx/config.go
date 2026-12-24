// Package sbx implements the omp-sbx commands: gVisor setup, image builds,
// the provider key store, and the per-run sandbox lifecycle.
package sbx

import (
	"bufio"
	"bytes"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	units "github.com/docker/go-units"

	"omp-sbx/internal/fw"
)

// Config holds host settings. Precedence: environment, then
// $XDG_CONFIG_HOME/omp-sbx/config.env (KEY=VALUE, parsed, never executed), then defaults.
type Config struct {
	Home          string       // OMP_SBX_HOME: key store and per-run temp state
	Provider      string       // OMP_SBX_PROVIDER
	Runtime       string       // OMP_SBX_RUNTIME: Docker runtime name for gVisor
	RunNet        netip.Prefix // OMP_SBX_RUN_NET (first two octets): agent networks, one /24 per run
	EgressNet     netip.Prefix // OMP_SBX_EGRESS_NET (first two octets): proxy egress networks
	DNS           netip.Addr   // OMP_SBX_DNS: agent resolver with --allow-internet
	MemoryBytes   int64        // OMP_SBX_MEMORY, e.g. 8g
	NanoCPUs      int64        // OMP_SBX_CPUS, e.g. 4 or 1.5
	Pids          int64        // OMP_SBX_PIDS
	MaxTime       int          // OMP_SBX_MAX_TIME, seconds
	IdleTimeout   int          // OMP_SBX_IDLE_TIMEOUT, seconds; 0 = off
	MaxConns      int          // OMP_SBX_MAX_CONNS: per-run cap on concurrent agent connections
	AuditMaxBytes int64        // OMP_SBX_AUDIT_MAX: per audit file
	AgentImage    string
	ProxyImage    string
	ExtraPackages string // OMP_SBX_EXTRA_PACKAGES: appended to the agent image's apt install
	ConfigDir     string
}

func (c *Config) KeysDir() string   { return filepath.Join(c.Home, "keys") }
func (c *Config) RunsDir() string   { return filepath.Join(c.Home, "runs") }
func (c *Config) RepairDir() string { return filepath.Join(c.Home, "repair") }

// debPackage matches one OMP_SBX_EXTRA_PACKAGES entry: a Debian package name
// with optional :arch and =version. The value lands in a shell command of the
// image build, so nothing else may pass.
var debPackage = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+(:[a-z0-9-]+)?(=[0-9][A-Za-z0-9.+~:-]*)?$`)

// LoadConfig resolves settings and creates the 0700 state directories.
func LoadConfig() (*Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	xdg := os.Getenv("XDG_CONFIG_HOME")
	if xdg == "" {
		xdg = filepath.Join(home, ".config")
	}
	cfgDir := filepath.Join(xdg, "omp-sbx")
	vals := map[string]string{
		"OMP_SBX_HOME":           filepath.Join(home, ".local", "share", "omp-sbx"),
		"OMP_SBX_PROVIDER":       "cynos",
		"OMP_SBX_RUNTIME":        "runsc-sbx",
		"OMP_SBX_RUN_NET":        "10.231",
		"OMP_SBX_EGRESS_NET":     "10.230",
		"OMP_SBX_DNS":            "9.9.9.9",
		"OMP_SBX_MEMORY":         "8g",
		"OMP_SBX_CPUS":           "4",
		"OMP_SBX_PIDS":           "4096",
		"OMP_SBX_MAX_TIME":       "4h",
		"OMP_SBX_IDLE_TIMEOUT":   "",
		"OMP_SBX_MAX_CONNS":      "65536",
		"OMP_SBX_AUDIT_MAX":      "1g",
		"OMP_SBX_AGENT_IMAGE":    "omp-sbx/agent:latest",
		"OMP_SBX_PROXY_IMAGE":    "omp-sbx/proxy:latest",
		"OMP_SBX_EXTRA_PACKAGES": "",
	}
	path := filepath.Join(cfgDir, "config.env")
	if data, err := os.ReadFile(path); err == nil {
		kv, err := parseKV(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for k, v := range kv {
			if _, ok := vals[k]; !ok {
				Warnf("%s: unknown setting %s ignored", path, k)
				continue
			}
			vals[k] = v
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	for k := range vals {
		if v := os.Getenv(k); v != "" {
			vals[k] = v
		}
	}
	c := &Config{
		Home: vals["OMP_SBX_HOME"], Provider: vals["OMP_SBX_PROVIDER"], Runtime: vals["OMP_SBX_RUNTIME"],
		AgentImage: vals["OMP_SBX_AGENT_IMAGE"], ProxyImage: vals["OMP_SBX_PROXY_IMAGE"], ConfigDir: cfgDir,
	}
	pkgs := strings.Fields(vals["OMP_SBX_EXTRA_PACKAGES"])
	for _, p := range pkgs {
		if !debPackage.MatchString(p) {
			return nil, fmt.Errorf("OMP_SBX_EXTRA_PACKAGES: %q is not a Debian package name (name[:arch][=version])", p)
		}
	}
	c.ExtraPackages = strings.Join(pkgs, " ")
	if c.RunNet, err = parseNet16("OMP_SBX_RUN_NET", vals["OMP_SBX_RUN_NET"]); err != nil {
		return nil, err
	}
	if c.EgressNet, err = parseNet16("OMP_SBX_EGRESS_NET", vals["OMP_SBX_EGRESS_NET"]); err != nil {
		return nil, err
	}
	if c.RunNet.Overlaps(c.EgressNet) {
		return nil, fmt.Errorf("OMP_SBX_RUN_NET and OMP_SBX_EGRESS_NET must differ")
	}
	if c.DNS, err = netip.ParseAddr(vals["OMP_SBX_DNS"]); err != nil || !c.DNS.Is4() {
		return nil, fmt.Errorf("OMP_SBX_DNS=%q: want an IPv4 address", vals["OMP_SBX_DNS"])
	}
	if c.MemoryBytes, err = units.RAMInBytes(vals["OMP_SBX_MEMORY"]); err != nil || c.MemoryBytes < 256<<20 {
		return nil, fmt.Errorf("OMP_SBX_MEMORY=%q: want a size of at least 256m, e.g. 8g", vals["OMP_SBX_MEMORY"])
	}
	cpus, err := strconv.ParseFloat(vals["OMP_SBX_CPUS"], 64)
	// At least Docker's minimum of 0.01: NanoCPUs 0 would mean no CPU limit.
	if err != nil || !(cpus >= 0.01 && cpus <= 1024) { // also rejects NaN
		return nil, fmt.Errorf("OMP_SBX_CPUS=%q: want a number from 0.01 to 1024", vals["OMP_SBX_CPUS"])
	}
	c.NanoCPUs = int64(cpus * 1e9)
	if c.Pids, err = strconv.ParseInt(vals["OMP_SBX_PIDS"], 10, 64); err != nil || c.Pids < 64 {
		return nil, fmt.Errorf("OMP_SBX_PIDS=%q: want an integer >= 64", vals["OMP_SBX_PIDS"])
	}
	if c.MaxTime, err = ParseDuration(vals["OMP_SBX_MAX_TIME"]); err != nil {
		return nil, fmt.Errorf("OMP_SBX_MAX_TIME: %w", err)
	}
	if c.IdleTimeout, err = parseIdleTimeout(vals["OMP_SBX_IDLE_TIMEOUT"]); err != nil {
		return nil, fmt.Errorf("OMP_SBX_IDLE_TIMEOUT: %w", err)
	}
	if c.MaxConns, err = strconv.Atoi(vals["OMP_SBX_MAX_CONNS"]); err != nil || c.MaxConns < fw.MinMaxConns || c.MaxConns > fw.MaxMaxConns {
		return nil, fmt.Errorf("OMP_SBX_MAX_CONNS=%q: want an integer in [%d, %d]", vals["OMP_SBX_MAX_CONNS"], fw.MinMaxConns, fw.MaxMaxConns)
	}
	if c.AuditMaxBytes, err = units.RAMInBytes(vals["OMP_SBX_AUDIT_MAX"]); err != nil || c.AuditMaxBytes < 1<<20 {
		return nil, fmt.Errorf("OMP_SBX_AUDIT_MAX=%q: want a size >= 1m", vals["OMP_SBX_AUDIT_MAX"])
	}
	if !filepath.IsAbs(c.Home) {
		return nil, fmt.Errorf("OMP_SBX_HOME must be an absolute path: %q", c.Home)
	}
	for _, d := range []string{c.Home, c.KeysDir(), c.RunsDir(), c.RepairDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// parseNet16 turns "a.b" into the prefix a.b.0.0/16, which must be private
// (fw.ValidInternal, which the helper checks too).
func parseNet16(name, v string) (netip.Prefix, error) {
	a, err := netip.ParseAddr(v + ".0.0")
	if err != nil || !a.Is4() || strings.Count(v, ".") != 1 {
		return netip.Prefix{}, fmt.Errorf("%s=%q: want the first two octets of a /16, e.g. 10.231", name, v)
	}
	p := netip.PrefixFrom(a, 16)
	if err := fw.ValidInternal(p); err != nil {
		return netip.Prefix{}, fmt.Errorf("%s=%q: %w", name, v, err)
	}
	return p, nil
}

// netAddr returns base.<n>.<host> for a per-run /24 inside a /16.
func netAddr(base netip.Prefix, n, host int) netip.Addr {
	b := base.Addr().As4()
	b[2], b[3] = byte(n), byte(host)
	return netip.AddrFrom4(b)
}

// netSubnet returns base.<n>.0/24.
func netSubnet(base netip.Prefix, n int) netip.Prefix {
	return netip.PrefixFrom(netAddr(base, n, 0), 24)
}

func validEnvKey(k string) bool {
	if k == "" || k[0] >= '0' && k[0] <= '9' {
		return false
	}
	for i := range len(k) {
		c := k[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// parseKV parses env-file lines: '#' comments, optional `export `, values
// bare or wrapped in matching single/double quotes, trailing ` # comment`.
// Values are taken literally: no expansion, no command execution.
func parseKV(data []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for ln := 1; sc.Scan(); ln++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok || !validEnvKey(k) {
			return nil, fmt.Errorf("line %d: want KEY=VALUE", ln)
		}
		v = strings.TrimSpace(v)
		if v != "" && (v[0] == '"' || v[0] == '\'') {
			end := strings.IndexByte(v[1:], v[0])
			if end < 0 {
				return nil, fmt.Errorf("line %d: unterminated quote", ln)
			}
			if rest := strings.TrimSpace(v[end+2:]); rest != "" && rest[0] != '#' {
				return nil, fmt.Errorf("line %d: trailing text after quoted value", ln)
			}
			v = v[1 : end+1]
		} else if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		} else if i := strings.Index(v, "\t#"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		out[k] = v
	}
	return out, sc.Err()
}

// ParseDuration accepts bare seconds ("3600") or a Go duration ("4h",
// "30m", "90s", "1h30m") and returns whole positive seconds, at most
// math.MaxInt32 so later arithmetic in time.Duration cannot overflow.
func ParseDuration(s string) (int, error) {
	if n, err := strconv.ParseUint(s, 10, 31); err == nil {
		if n == 0 {
			return 0, fmt.Errorf("duration must be positive")
		}
		return int(n), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q (use e.g. 4h, 30m, 90s, 3600)", s)
	}
	if d <= 0 || d%time.Second != 0 {
		return 0, fmt.Errorf("duration %q must be a positive whole number of seconds", s)
	}
	if d > math.MaxInt32*time.Second {
		return 0, fmt.Errorf("duration %q is too long", s)
	}
	return int(d / time.Second), nil
}

// parseIdleTimeout is ParseDuration, except that "", "0" and "off" mean off (0).
func parseIdleTimeout(s string) (int, error) {
	if s == "" || s == "0" || s == "off" {
		return 0, nil
	}
	return ParseDuration(s)
}

// Logf and Warnf write prefixed diagnostics to stderr.
func Logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "omp-sbx: "+format+"\n", a...)
}

func Warnf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "omp-sbx: warning: "+format+"\n", a...)
}
