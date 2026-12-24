package sbx

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"golang.org/x/term"

	ompsbx "omp-sbx"
	"omp-sbx/internal/fw"
	"omp-sbx/internal/layout"
	"omp-sbx/internal/scope"
)

// RunOptions are the `omp-sbx run` flags.
type RunOptions struct {
	Provider      string
	Model         string
	Headless      bool
	AllowInternet bool
	RawNet        bool
	Pcap          bool
	SharedWork    bool     // mount <eng>/work instead of a fresh <eng>/runs/<id>/work
	MaxTime       string   // empty: config default
	IdleTimeout   string   // empty: config default; "0" or "off" disables
	Cmd           []string // non-nil: run this instead of omp
}

type runState struct {
	cfg        *Config
	o          RunOptions
	prov       *Provider
	d          *Docker
	eng        string // absolute engagement dir
	id         string // set once this process created tmp and out (claimID)
	tmp        string // $OMP_SBX_HOME/runs/<id>: key-bearing, host-only, removed at teardown
	out        string // <eng>/runs/<id>
	work       string // mounted at /work
	agentImage string // image IDs inspected at preflight and recorded in meta.json
	proxyImage string
	start      time.Time
	n          int // allocated slot; 0 = none
	uid        int
	gid        int

	active       *os.File // state.lock held shared for the run's lifetime (see locks.go)
	lock         *os.File // runs/<id>/lock; `clean` treats runs with a free lock as orphans
	strayNets    []string // IDs of networks allocate created but could not remove
	proxyCreated bool
	agentCreated bool
	rawNetMarked bool // the repair marker exists (see repairMarker)
	watchdog     *time.Timer
	idleSecs     int          // interactive omp sessions only; 0 = off
	modelSeen    atomic.Int64 // UnixNano of the last captured model-channel frame
	idleExpired  atomic.Bool
	deadline     bool // the out-of-process deadline timer is armed (deadline.go)
	fw           *fwHold
	drops        *stream
	dropFiles    []*os.File
	pcap         *stream
	pcapFile     *os.File
	model        *stream // model-channel capture: audit/model.pcap and the honeytoken tripwire
	modelFile    *os.File
	modelPipe    *io.PipeWriter
	modelDone    chan struct{} // closed when the tripwire has drained the stream
	honeytokens  []string
	tripOnce     sync.Once
	tripped      string // honeytokenPlaces entry of the token seen; written before modelDone closes
	fragmented   bool   // fragmented TCP seen on the model channel; written before modelDone closes
	proxyLogFile *os.File
	proxyLogDone chan struct{}
	caps         map[string]*capWriter // by audit file name
	dropCounts   *dropCounts
	exitCode     int
	once         sync.Once
}

// boundedLogs caps what Docker itself keeps of a run container's output.
var boundedLogs = container.LogConfig{Type: "json-file", Config: map[string]string{"max-size": "16m", "max-file": "2"}}

// capped bounds the audit file name at OMP_SBX_AUDIT_MAX; teardown reports
// what was dropped.
func (rs *runState) capped(name string, w io.Writer) io.Writer {
	c := newCapWriter(w, rs.cfg.AuditMaxBytes)
	if rs.caps == nil {
		rs.caps = map[string]*capWriter{}
	}
	rs.caps[name] = c
	return c
}

// rawNetState, in a run's repair marker, names the directories its root
// agent may leave root-owned, and the agent image ID the repair runs in.
type rawNetState struct {
	Work  string `json:"work"`
	Logs  string `json:"logs"`
	Image string `json:"image"`
}

func (rs *runState) labels() map[string]string {
	return map[string]string{runLabel: rs.id, homeLabel: rs.cfg.Home, uidLabel: strconv.Itoa(rs.uid)}
}

func (rs *runState) agentName() string { return "omp-sbx-agent-" + rs.id }
func (rs *runState) proxyName() string { return "omp-sbx-proxy-" + rs.id }
func (rs *runState) audit(name string) string {
	return filepath.Join(rs.out, "audit", name)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails on Linux
	return hex.EncodeToString(b)
}

func bind(src, dst string, ro bool) mount.Mount {
	return mount.Mount{Type: mount.TypeBind, Source: src, Target: dst, ReadOnly: ro}
}

// Run executes one sandboxed run and returns the agent's exit code.
func Run(ctx context.Context, cfg *Config, engArg string, o RunOptions) (int, error) {
	rs := &runState{cfg: cfg, uid: os.Getuid(), gid: os.Getgid()}
	var err error
	if rs.eng, err = filepath.Abs(engArg); err != nil {
		return 1, err
	}
	if st, err := os.Stat(rs.eng); err != nil || !st.IsDir() {
		return 1, fmt.Errorf("engagement directory %s not found (create one with: omp-sbx new <dir>)", rs.eng)
	}
	if o.Headless && o.Cmd != nil {
		return 1, errors.New("--headless and -- CMD are mutually exclusive")
	}
	idleSecs := cfg.IdleTimeout
	if o.IdleTimeout != "" {
		if idleSecs, err = parseIdleTimeout(o.IdleTimeout); err != nil {
			return 1, fmt.Errorf("--idle-timeout: %w", err)
		}
		if idleSecs > 0 && (o.Headless || o.Cmd != nil) {
			return 1, errors.New("--idle-timeout applies to interactive sessions only")
		}
	}
	if o.Headless || o.Cmd != nil {
		idleSecs = 0
	}
	rs.idleSecs = idleSecs
	if o.Provider == "" {
		o.Provider = cfg.Provider
	}
	if rs.prov, err = LoadProvider(cfg, o.Provider); err != nil {
		return 1, err
	}
	if o.Model == "" {
		o.Model = rs.prov.DefaultModel
	}
	if !strings.HasPrefix(o.Model, rs.prov.ID+"/") {
		return 1, fmt.Errorf("model %q must start with %q (one provider per run)", o.Model, rs.prov.ID+"/")
	}
	maxSecs := cfg.MaxTime
	if o.MaxTime != "" {
		if maxSecs, err = ParseDuration(o.MaxTime); err != nil {
			return 1, fmt.Errorf("--max-time: %w", err)
		}
	}
	rs.o = o

	// Preflight.
	if rs.d, err = newDocker(); err != nil {
		return 1, err
	}
	defer rs.d.Close()
	if err := rs.d.checkDaemon(ctx, cfg.Runtime); err != nil {
		return 1, err
	}
	agentImg, err := rs.d.inspectImage(ctx, cfg.AgentImage)
	if err != nil {
		return 1, err
	}
	proxyImg, err := rs.d.inspectImage(ctx, cfg.ProxyImage)
	if err != nil {
		return 1, err
	}
	if agentImg == nil || proxyImg == nil {
		return 1, errors.New("images missing; run: omp-sbx build")
	}
	if agentImg.Labels["org.omp-sbx.agent-uid"] != strconv.Itoa(rs.uid) {
		return 1, errors.New("agent image was built for another uid; rebuild: omp-sbx build")
	}
	// Containers are created from these IDs, so a concurrent rebuild cannot
	// swap the image meta.json records.
	rs.agentImage, rs.proxyImage = agentImg.ID, proxyImg.ID
	for ref, info := range map[string]*imageInfo{cfg.AgentImage: agentImg, cfg.ProxyImage: proxyImg} {
		if age := time.Since(info.Created); age > 7*24*time.Hour {
			Warnf("%s is %d days old; rebuild with: omp-sbx build", ref, int(age.Hours()/24))
		}
	}
	key, err := readKey(cfg, rs.prov.ID)
	if err != nil {
		return 1, err
	}
	sc, scopeFile, err := parseScopeFile(cfg, filepath.Join(rs.eng, "scope.txt"))
	if err != nil {
		return 1, err
	}
	if len(sc.Entries) == 0 && !o.AllowInternet && o.Cmd == nil {
		return 1, errors.New("scope.txt has no entries")
	}
	if o.AllowInternet && fw.InternetBlocked(cfg.DNS) &&
		!slices.ContainsFunc(sc.CIDRs(), func(p netip.Prefix) bool { return p.Contains(cfg.DNS) }) {
		return 1, fmt.Errorf("OMP_SBX_DNS %s is in a range --allow-internet blocks; add it to scope.txt or use a public resolver", cfg.DNS)
	}
	brief, err := os.ReadFile(filepath.Join(rs.eng, "brief.md"))
	if err != nil && !(errors.Is(err, fs.ErrNotExist) && !o.Headless) {
		return 1, fmt.Errorf("brief.md: %w", err)
	}
	roeTmpl, err := loadROE(rs.eng)
	if err != nil {
		return 1, err
	}
	if err := ensureSudo(ctx); err != nil {
		return 1, err
	}
	upIP, err := resolveUpstream(cfg, rs.prov.UpstreamHost)
	if err != nil {
		return 1, err
	}

	// Run state. Teardown is registered before anything is created, and
	// removes only what this process created.
	rs.start = time.Now()
	token := randHex(32)
	defer rs.teardown()
	if rs.active, err = lockActive(ctx, cfg); err != nil {
		return 1, err
	}
	if err := rs.claimID(); err != nil {
		return 1, err
	}
	if rs.lock, err = lockRun(rs.tmp); err != nil {
		return 1, err
	}
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{filepath.Join(rs.tmp, "proxy"), 0o700}, {filepath.Join(rs.tmp, "agent"), 0o700},
		{filepath.Join(rs.out, "engagement"), 0o755}, {filepath.Join(rs.out, "logs"), 0o755},
		{filepath.Join(rs.out, "audit"), 0o700}, {rs.work, 0o755},
	} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return 1, err
		}
	}
	if rs.honeytokens, err = loadHoneytokens(cfg); err != nil {
		return 1, fmt.Errorf("honeytokens: %w", err)
	}
	Logf("run %s (output: %s)", rs.id, rs.out)

	if err := rs.allocate(ctx); err != nil {
		return 1, err
	}
	if err := rs.startMonitors(); err != nil {
		return 1, err
	}
	args := []string{
		"--slot", strconv.Itoa(rs.n), "--run-id", rs.id,
		"--run-net", cfg.RunNet.String(), "--egress-net", cfg.EgressNet.String(),
		"--upstream", upIP.String(), "--max-conns", strconv.Itoa(cfg.MaxConns),
	}
	if o.AllowInternet {
		args = append(args, "--allow-internet")
	}
	for _, p := range sc.CIDRs() {
		args = append(args, "--scope", p.String())
	}
	if rs.fw, err = startFirewall(args...); err != nil {
		return 1, err
	}
	if err := rs.startProxy(ctx, token, key, upIP); err != nil {
		return 1, err
	}
	if err := rs.startModelTap(); err != nil {
		return 1, err
	}
	if err := rs.writeAgentFiles(sc, scopeFile, string(brief), roeTmpl, maxSecs); err != nil {
		return 1, err
	}
	if err := rs.writeMeta(ctx, sc, upIP, maxSecs); err != nil {
		return 1, err
	}
	if o.RawNet {
		// Outlives the run's temp dir until ownership repair succeeds, so
		// `clean` can retry it after a crash or a failed repair.
		if err := writeJSON(repairMarker(cfg, rs.id), rawNetState{rs.work, filepath.Join(rs.out, "logs"), rs.agentImage}); err != nil {
			return 1, err
		}
		rs.rawNetMarked = true
	}
	rs.watchdog = time.AfterFunc(time.Duration(maxSecs+60)*time.Second, func() {
		Logf("max time reached; killing agent")
		_ = rs.d.kill(context.Background(), rs.agentName(), "KILL")
	})
	if err := armDeadline(rs.id, maxSecs+deadlineGrace); err != nil {
		Warnf("no deadline outside this process (%v); if omp-sbx dies, the agent runs until: omp-sbx clean", err)
	} else {
		rs.deadline = true
	}
	code, err := rs.runAgent(ctx, sc, token, maxSecs)
	rs.exitCode = code
	return code, err
}

// claimID picks a run id whose temp and output directories this process
// creates itself, so teardown never touches another run's state.
func (rs *runState) claimID() error {
	if err := os.MkdirAll(filepath.Join(rs.eng, "runs"), 0o755); err != nil {
		return err
	}
	for range 8 {
		id := time.Now().Format("20060102-150405") + "-" + randHex(3)
		tmp, out := filepath.Join(rs.cfg.RunsDir(), id), filepath.Join(rs.eng, "runs", id)
		if err := os.Mkdir(tmp, 0o700); errors.Is(err, fs.ErrExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := os.Mkdir(out, 0o755); err != nil {
			_ = os.Remove(tmp)
			if errors.Is(err, fs.ErrExist) {
				continue
			}
			return err
		}
		rs.id, rs.tmp, rs.out = id, tmp, out
		rs.work = filepath.Join(out, "work")
		if rs.o.SharedWork {
			rs.work = filepath.Join(rs.eng, "work")
		}
		return nil
	}
	return errors.New("could not pick an unused run id")
}

// parseScopeFile also returns the file's bytes: the run keeps that exact copy
// of the scope its firewall enforces.
func parseScopeFile(cfg *Config, path string) (*scope.Result, []byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	sc, err := scope.Parse(bytes.NewReader(b), scope.Options{RunNet: cfg.RunNet, EgressNet: cfg.EgressNet})
	return sc, b, err
}

// resolveUpstream pins the first IPv4 of the provider host for the run.
func resolveUpstream(cfg *Config, host string) (netip.Addr, error) {
	addrs := scope.ResolveHost(host)
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("cannot resolve upstream %s", host)
	}
	a := addrs[0]
	if err := fw.ValidUpstream(a); err != nil {
		return netip.Addr{}, err
	}
	if cfg.RunNet.Contains(a) || cfg.EgressNet.Contains(a) {
		return netip.Addr{}, fmt.Errorf("upstream %s resolves into the omp-sbx internal networks (%s)", host, a)
	}
	return a, nil
}

// allocate claims the first free slot by creating both run networks.
func (rs *runState) allocate(ctx context.Context) error {
	var lastErr error
	for n := layout.MinSlot; n <= layout.MaxSlot; n++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		runID, err := rs.d.createNetwork(ctx, layout.RunNetwork(n), netSubnet(rs.cfg.RunNet, n), layout.RunBridge(n), rs.labels())
		if err == nil {
			_, err = rs.d.createNetwork(ctx, layout.EgressNetwork(n), netSubnet(rs.cfg.EgressNet, n), layout.EgressBridge(n), rs.labels())
			if err != nil {
				if rerr := rs.d.removeNetwork(context.WithoutCancel(ctx), runID); rerr != nil {
					Warnf("remove network %s: %v", layout.RunNetwork(n), rerr)
					rs.strayNets = append(rs.strayNets, runID)
				}
			}
		}
		if err == nil {
			rs.n = n
			return nil
		}
		lastErr = err
	}
	return fmt.Errorf("no free network slot (last error: %v)", lastErr)
}

// dropDemux routes helper drop-log lines to the agent or proxy file.
type dropDemux struct {
	agentNeedle []byte
	agent       io.Writer
	proxy       io.Writer
	pending     []byte
}

func (dm *dropDemux) Write(p []byte) (int, error) {
	dm.pending = append(dm.pending, p...)
	for {
		i := bytes.IndexByte(dm.pending, '\n')
		if i < 0 {
			return len(p), nil
		}
		line := dm.pending[:i+1]
		w := dm.proxy
		if bytes.Contains(line, dm.agentNeedle) {
			w = dm.agent
		}
		if _, err := w.Write(line); err != nil {
			return len(p), err
		}
		dm.pending = dm.pending[i+1:]
	}
}

func (rs *runState) startMonitors() error {
	var files []*os.File
	for _, name := range []string{"egress-drops.log", "proxy-egress-drops.log"} {
		f, err := os.OpenFile(rs.audit(name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	rs.dropFiles = files
	var err error
	rs.drops, err = startStream("drops", rs.n, &dropDemux{
		agentNeedle: []byte("IN=" + layout.RunBridge(rs.n) + " "),
		agent:       rs.capped("egress-drops.log", files[0]),
		proxy:       rs.capped("proxy-egress-drops.log", files[1]),
	})
	if err != nil {
		return err
	}
	if rs.o.Pcap {
		if rs.pcapFile, err = os.OpenFile(rs.audit("traffic.pcap"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err != nil {
			return err
		}
		if rs.pcap, err = startStream("pcap", rs.n, rs.capped("traffic.pcap", rs.pcapFile)); err != nil {
			return err
		}
	}
	return nil
}

// startModelTap records the model channel host-side in audit/model.pcap and
// feeds it to the honeytoken tripwire. It runs while the proxy is the run
// bridge's only port and returns once the capture is bound, so the agent's
// first frame is already seen.
func (rs *runState) startModelTap() error {
	f, err := os.OpenFile(rs.audit("model.pcap"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	rs.modelFile = f
	pr, pw := io.Pipe()
	rs.modelPipe, rs.modelDone = pw, make(chan struct{})
	ready := make(chan error, 1)
	tw := newTripwire(rs.honeytokens, rs.tripHoneytoken, rs.tripFragment)
	go func() {
		defer close(rs.modelDone)
		tw.watch(pr, ready)
	}()
	if rs.model, err = startStream("model", rs.n, io.MultiWriter(rs.capped("model.pcap", f), pw, activityWriter{&rs.modelSeen})); err != nil {
		return err
	}
	select {
	case err := <-ready:
		if err != nil {
			return fmt.Errorf("model-channel capture: %w", err)
		}
		return nil
	case <-rs.model.done:
		return errors.New("model-channel capture exited before it started")
	case <-time.After(15 * time.Second):
		return errors.New("model-channel capture did not start")
	}
}

// activityWriter records when it was last written to.
type activityWriter struct{ last *atomic.Int64 }

func (w activityWriter) Write(p []byte) (int, error) {
	w.last.Store(time.Now().UnixNano())
	return len(p), nil
}

// watchIdle calls expire (which kills the agent) once the model channel has
// been silent for rs.idleSecs. It stops when stop closes; the returned channel
// closes when it has.
func (rs *runState) watchIdle(stop <-chan struct{}, expire func()) <-chan struct{} {
	done := make(chan struct{})
	idle := time.Duration(rs.idleSecs) * time.Second
	rs.modelSeen.Store(time.Now().UnixNano())
	go func() {
		defer close(done)
		t := time.NewTicker(min(max(idle/4, time.Second), 30*time.Second))
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if time.Since(time.Unix(0, rs.modelSeen.Load())) >= idle {
					Logf("no model traffic for %s; ending the session (--idle-timeout)", fmtDuration(rs.idleSecs))
					rs.idleExpired.Store(true)
					expire()
					return
				}
			}
		}
	}()
	return done
}

// tripHoneytoken kills the agent the first time a honeytoken appears in its
// model traffic, then rotates the tokens: the agent may have carried them
// out, and rotating now also covers a CLI that dies before teardown. The
// request carrying the token may still reach the provider.
func (rs *runState) tripHoneytoken(i int) {
	rs.tripOnce.Do(func() {
		rs.tripped = honeytokenPlaces[i]
		Warnf("honeytoken from %s seen in a model request: the agent read past its sandbox boundary; killing it", rs.tripped)
		if err := rs.d.kill(context.Background(), rs.agentName(), "KILL"); err != nil {
			Warnf("kill agent: %v", err)
		}
		if err := rotateHoneytokens(rs.cfg, rs.honeytokens); err != nil {
			Warnf("rotate honeytokens: %v", err)
		}
	})
}

// tripFragment kills the agent when its model traffic is IP-fragmented:
// network stacks on the run bridge never fragment TCP, only a raw socket
// does, and fragments would split a honeytoken past the scan.
func (rs *runState) tripFragment() {
	rs.tripOnce.Do(func() {
		rs.fragmented = true
		Warnf("fragmented IPv4 TCP on the model channel, which would hide requests from the honeytoken scan; killing the agent")
		if err := rs.d.kill(context.Background(), rs.agentName(), "KILL"); err != nil {
			Warnf("kill agent: %v", err)
		}
	})
}

func (rs *runState) startProxy(ctx context.Context, token, key string, upIP netip.Addr) error {
	conf, err := rs.prov.NginxConf(token, key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(rs.tmp, "proxy", "sbx.conf"), []byte(conf), 0o600); err != nil {
		return err
	}
	if err := writeDecoyKey(filepath.Join(rs.tmp, "proxy"), rs.prov.KeyPrefix, rs.honeytokens[honeyProxyDir]); err != nil {
		return err
	}
	emptyResolv := filepath.Join(rs.tmp, "empty-resolv.conf")
	if err := os.WriteFile(emptyResolv, []byte("# omp-sbx: DNS disabled\n"), 0o644); err != nil {
		return err
	}
	gw := netAddr(rs.cfg.RunNet, rs.n, layout.ProxyHost)
	pids := int64(64)
	egressNet := layout.EgressNetwork(rs.n)
	if _, err := rs.d.c.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: rs.proxyName(),
		Config: &container.Config{
			Image: rs.proxyImage, User: fmt.Sprintf("%d:%d", rs.uid, rs.gid),
			Entrypoint: []string{"nginx"}, Cmd: []string{"-g", "daemon off;"},
			Labels: rs.labels(),
		},
		HostConfig: &container.HostConfig{
			Runtime: rs.cfg.Runtime, NetworkMode: container.NetworkMode(egressNet), ReadonlyRootfs: true,
			Tmpfs:   map[string]string{"/tmp": "rw,nosuid,nodev,size=64m"},
			CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges"}, LogConfig: boundedLogs,
			Resources:  container.Resources{Memory: 256 << 20, NanoCPUs: 1e9, PidsLimit: &pids},
			ExtraHosts: []string{rs.prov.UpstreamHost + ":" + upIP.String()},
			Mounts: []mount.Mount{
				bind(emptyResolv, "/etc/resolv.conf", true),
				bind(filepath.Join(rs.tmp, "proxy"), "/etc/nginx/conf.d", true),
			},
		},
		NetworkingConfig: &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{egressNet: {}}},
	}); err != nil {
		return fmt.Errorf("create proxy: %w", err)
	}
	rs.proxyCreated = true // only now: a name clash must not remove another run's proxy
	// gVisor cannot hot-plug NICs: connect the run network before start. The
	// egress network keeps the default route (gw-priority -1 here).
	if _, err := rs.d.c.NetworkConnect(ctx, layout.RunNetwork(rs.n), client.NetworkConnectOptions{
		Container:      rs.proxyName(),
		EndpointConfig: &network.EndpointSettings{GwPriority: -1, IPAMConfig: &network.EndpointIPAMConfig{IPv4Address: gw}},
	}); err != nil {
		return fmt.Errorf("connect proxy: %w", err)
	}
	if _, err := rs.d.c.ContainerStart(ctx, rs.proxyName(), client.ContainerStartOptions{}); err != nil {
		return fmt.Errorf("start proxy: %w", err)
	}
	rs.streamProxyLog(ctx)

	base := "http://" + gw.String() + ":" + strconv.Itoa(layout.ProxyPort)
	httpc := healthClient()
	httpc.Timeout = 3 * time.Second
	deadline := time.Now().Add(30 * time.Second)
	for {
		if status, _ := httpStatus(ctx, httpc, base+"/healthz", ""); status == http.StatusOK {
			break
		}
		if state := rs.d.containerState(ctx, rs.proxyName()); state != "running" || time.Now().After(deadline) {
			return fmt.Errorf("proxy did not become healthy\n%s", rs.d.logsTail(ctx, rs.proxyName()))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	route, _, err := rs.d.exec(ctx, rs.proxyName(), "ip", "-4", "route", "show", "default")
	if err != nil {
		return err
	}
	if want := netAddr(rs.cfg.EgressNet, rs.n, layout.GatewayHost); !defaultRouteVia(route, want) {
		return fmt.Errorf("proxy default route is %q, want via %s (egress bridge)", strings.TrimSpace(route), want)
	}
	httpc.Timeout = 15 * time.Second
	status, err := httpStatus(ctx, httpc, base+rs.prov.HealthPath, "Bearer "+token)
	if status != http.StatusOK {
		return fmt.Errorf("provider rejected key or upstream unreachable (status %d, %v)\n%s", status, err, rs.d.logsTail(ctx, rs.proxyName()))
	}
	return nil
}

// streamProxyLog follows the proxy's output into audit/proxy.log as it is
// written, capped like every audit file. Docker keeps only a bounded copy.
func (rs *runState) streamProxyLog(ctx context.Context) {
	f, err := os.OpenFile(rs.audit("proxy.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		Warnf("proxy.log: %v", err)
		return
	}
	rs.proxyLogFile = f
	rc, err := rs.d.c.ContainerLogs(context.WithoutCancel(ctx), rs.proxyName(),
		client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Follow: true})
	if err != nil {
		fmt.Fprintf(f, "(proxy logs unavailable: %v)\n", err)
		return
	}
	w := rs.capped("proxy.log", f)
	rs.proxyLogDone = make(chan struct{})
	go func() {
		_, _ = stdcopy.StdCopy(w, w, rc)
		rc.Close()
		close(rs.proxyLogDone)
	}()
}

// healthClient talks to the run's proxy directly: never through an
// environment proxy (HTTP_PROXY would receive the run token), and without
// following redirects away from it.
func healthClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// defaultRouteVia checks `ip -4 route show default` output: exactly one
// default route whose "via" field is gw.
func defaultRouteVia(out string, gw netip.Addr) bool {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 1 {
		return false
	}
	f := strings.Fields(lines[0])
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "via" {
			a, err := netip.ParseAddr(f[i+1])
			return err == nil && a == gw
		}
	}
	return false
}

func httpStatus(ctx context.Context, c *http.Client, url, auth string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	return resp.StatusCode, nil
}

func fmtDuration(secs int) string {
	switch {
	case secs%3600 == 0:
		return strconv.Itoa(secs/3600) + "h"
	case secs%60 == 0:
		return strconv.Itoa(secs/60) + "m"
	default:
		return strconv.Itoa(secs) + "s"
	}
}

// roePlaceholders are the run values `run` fills into ROE.md.
var roePlaceholders = []string{"{{RUN_ID}}", "{{SCOPE}}", "{{EGRESS}}", "{{WORK}}", "{{MAX_TIME}}", "{{BRIEF}}"}

type roeValues struct{ RunID, Scope, Egress, Work, MaxTime, Brief string }

// renderROE fills tmpl's placeholders in one pass: inserted values are never re-expanded.
func renderROE(tmpl string, v roeValues) string {
	return strings.NewReplacer("{{RUN_ID}}", v.RunID, "{{SCOPE}}", v.Scope, "{{EGRESS}}", v.Egress,
		"{{WORK}}", v.Work, "{{MAX_TIME}}", v.MaxTime, "{{BRIEF}}", v.Brief).Replace(tmpl)
}

// roeMissing returns the placeholders tmpl lacks, in roePlaceholders order.
func roeMissing(tmpl string) []string {
	var missing []string
	for _, p := range roePlaceholders {
		if !strings.Contains(tmpl, p) {
			missing = append(missing, p)
		}
	}
	return missing
}

// loadROE returns the engagement's ROE.md, or the embedded templates/ROE.md
// for engagements scaffolded before ROE.md existed.
func loadROE(eng string) (string, error) {
	path := filepath.Join(eng, "ROE.md")
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		b, err = fs.ReadFile(ompsbx.Assets, "templates/ROE.md")
		return string(b), err
	}
	if err != nil {
		return "", fmt.Errorf("ROE.md: %w", err)
	}
	// omp ignores an empty RULES.md: the agent would get neither the rules nor the brief.
	if strings.TrimSpace(string(b)) == "" {
		return "", fmt.Errorf("%s is empty; delete it to use the built-in rules", path)
	}
	if missing := roeMissing(string(b)); len(missing) > 0 {
		Warnf("%s has no %s: the agent's rules won't carry those run values (to start from the current template, move it aside and run: omp-sbx new %s)",
			path, strings.Join(missing, ", "), eng)
	}
	return string(b), nil
}

func (rs *runState) writeAgentFiles(sc *scope.Result, scopeFile []byte, brief, roeTmpl string, maxSecs int) error {
	models := rs.prov.ModelsYML("http://omp-gateway:" + strconv.Itoa(layout.ProxyPort) + rs.prov.AgentBasePath)
	if err := os.WriteFile(filepath.Join(rs.tmp, "agent", "models.yml"), []byte(models), 0o644); err != nil {
		return err
	}
	resolv := "# omp-sbx: DNS disabled\n"
	egress := "Scope only: no DNS, no internet."
	if rs.o.AllowInternet {
		resolv = "nameserver " + rs.cfg.DNS.String() + "\n"
		egress = "Public internet allowed for research and downloads (documentation, packages, public sources); private ranges outside scope are blocked."
	}
	if err := os.WriteFile(filepath.Join(rs.tmp, "agent", "resolv.conf"), []byte(resolv), 0o644); err != nil {
		return err
	}
	var scopeList strings.Builder
	for _, e := range sc.Entries {
		fmt.Fprintf(&scopeList, "- `%s`", e.Raw)
		if len(e.CIDRs) != 1 || e.CIDRs[0].String() != e.Raw {
			cidrs := make([]string, len(e.CIDRs))
			for i, p := range e.CIDRs {
				cidrs[i] = p.String()
			}
			fmt.Fprintf(&scopeList, " (%s)", strings.Join(cidrs, ", "))
		}
		scopeList.WriteByte('\n')
	}
	if len(sc.Entries) == 0 {
		scopeList.WriteString("- No targets are in scope for this run.\n")
	}
	if strings.TrimSpace(brief) == "" {
		brief = "(no brief provided)"
	}
	work := "It is this run's `runs/" + rs.id + "/work/` in the engagement directory, starts empty (earlier runs' files are not available), and is your working directory."
	if rs.o.SharedWork {
		work = "It is the engagement's shared `work/` directory and holds files from earlier runs; treat them as untrusted. Your working directory is `/logs`, which starts empty."
	}
	roe := renderROE(roeTmpl, roeValues{RunID: rs.id, Scope: strings.TrimRight(scopeList.String(), "\n"), Egress: egress,
		Work: work, MaxTime: fmtDuration(maxSecs), Brief: strings.TrimSpace(brief)})
	dir := filepath.Join(rs.out, "engagement")
	if err := os.WriteFile(filepath.Join(dir, "ROE.md"), []byte(roe), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "brief.md"), []byte(brief), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "scope.txt"), scopeFile, 0o644)
}

type runMeta struct {
	RunID         string   `json:"run_id"`
	StartedAt     string   `json:"started_at"`
	EndedAt       string   `json:"ended_at,omitempty"`
	ExitCode      *int     `json:"exit_code,omitempty"`
	Provider      string   `json:"provider"`
	Model         string   `json:"model"`
	UpstreamHost  string   `json:"upstream_host"`
	UpstreamIP    string   `json:"upstream_ip"`
	AllowInternet bool     `json:"allow_internet"`
	RawNet        bool     `json:"raw_net"`
	SharedWork    bool     `json:"shared_work"`
	Headless      bool     `json:"headless"`
	Command       []string `json:"command,omitempty"`
	MaxTime       string   `json:"max_time"`
	IdleTimeout   string   `json:"idle_timeout,omitempty"`
	Slot          int      `json:"slot"`
	ScopeEntries  []string `json:"scope_entries"`
	ScopeCIDRs    []string `json:"scope_cidrs"`
	AgentImageID  string   `json:"agent_image_id"`
	ProxyImageID  string   `json:"proxy_image_id"`
	RunscVersion  string   `json:"runsc_version"`
	OmpVersion    string   `json:"omp_version"`
	// Packets the run's firewall chains dropped (host-bound drops in the
	// shared OSBX-INPUT chain are not per run and not counted).
	DroppedAgent   *uint64 `json:"dropped_packets_agent,omitempty"`
	DroppedProxy   *uint64 `json:"dropped_packets_proxy,omitempty"`
	DroppedSpoofed *uint64 `json:"dropped_packets_spoofed,omitempty"`
	// Bytes dropped from each audit file at the OMP_SBX_AUDIT_MAX cap.
	Truncated map[string]int64 `json:"truncated,omitempty"`
	// Frames each packet capture reported the kernel dropped before it read
	// them; missing when the capture did not report.
	CaptureDropped map[string]uint64 `json:"capture_dropped_frames,omitempty"`
	// Where the honeytoken seen in the agent's model traffic was planted.
	HoneytokenTripped string `json:"honeytoken_tripped,omitempty"`
	// The agent was killed for fragmenting its model traffic.
	ModelFragmented bool `json:"model_channel_fragmented,omitempty"`
	// The agent was killed after --idle-timeout without model traffic.
	IdleExpired bool `json:"idle_expired,omitempty"`
}

func (rs *runState) writeMeta(ctx context.Context, sc *scope.Result, upIP netip.Addr, maxSecs int) error {
	m := runMeta{
		RunID: rs.id, StartedAt: rs.start.UTC().Format(time.RFC3339), Provider: rs.prov.ID, Model: rs.o.Model,
		UpstreamHost: rs.prov.UpstreamHost, UpstreamIP: upIP.String(), AllowInternet: rs.o.AllowInternet,
		RawNet: rs.o.RawNet, SharedWork: rs.o.SharedWork, Headless: rs.o.Headless, Command: rs.o.Cmd, MaxTime: fmtDuration(maxSecs), Slot: rs.n,
		ScopeEntries: []string{}, ScopeCIDRs: []string{}, AgentImageID: rs.agentImage, ProxyImageID: rs.proxyImage,
	}
	if rs.idleSecs > 0 {
		m.IdleTimeout = fmtDuration(rs.idleSecs)
	}
	for _, e := range sc.Entries {
		m.ScopeEntries = append(m.ScopeEntries, e.Raw)
	}
	for _, p := range sc.CIDRs() {
		m.ScopeCIDRs = append(m.ScopeCIDRs, p.String())
	}
	if v, err := dpkgVersion("runsc"); err == nil {
		m.RunscVersion = v
	}
	if v, code, err := rs.d.runCapture(ctx, &container.Config{
		Image: rs.agentImage, Cmd: []string{"cat", "/home/agent/.omp/omp-version"},
	}, &container.HostConfig{Runtime: rs.cfg.Runtime, NetworkMode: "none", CapDrop: []string{"ALL"}}); err == nil && code == 0 {
		m.OmpVersion = strings.TrimSpace(v)
	}
	return writeJSON(rs.audit("meta.json"), m)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// agentCwd is the agent's working directory, which omp treats as its project:
// it loads extensions, hooks, MCP servers, settings, skills and context files
// from there at startup, before the brief. It must start empty each run, so a
// shared /work is never the working directory.
func (rs *runState) agentCwd() string {
	if rs.o.SharedWork {
		return "/logs"
	}
	return "/work"
}

func (rs *runState) agentCmd(maxSecs int) []string {
	if rs.o.Cmd != nil {
		return rs.o.Cmd
	}
	cmd := []string{"omp", "--model", rs.o.Model, "--session-dir", "/logs/sessions", "--max-time", strconv.Itoa(maxSecs)}
	// --offline restricts omp's auxiliary services to the model provider, which
	// breaks web_search; --allow-internet already permits its keyless engines.
	if !rs.o.AllowInternet {
		cmd = append(cmd, "--offline")
	}
	if rs.o.Headless {
		cmd = append(cmd, "-p", "@/engagement/brief.md")
	}
	return cmd
}

func (rs *runState) runAgent(ctx context.Context, sc *scope.Result, token string, maxSecs int) (int, error) {
	cfg := rs.cfg
	stdinFd, stdoutFd := int(os.Stdin.Fd()), int(os.Stdout.Fd())
	tty := !rs.o.Headless && term.IsTerminal(stdinFd) && term.IsTerminal(stdoutFd)
	attachStdin := !rs.o.Headless

	hosts := []string{"omp-gateway:" + netAddr(cfg.RunNet, rs.n, layout.ProxyHost).String()}
	for _, h := range sc.Hosts() {
		hosts = append(hosts, h[0]+":"+h[1])
	}
	user := fmt.Sprintf("%d:%d", rs.uid, rs.gid)
	var capAdd []string
	if rs.o.RawNet {
		// Root without DAC_OVERRIDE could not write the agent's home or /work.
		user, capAdd = "0:0", []string{"NET_RAW", "DAC_OVERRIDE"}
	}
	env := []string{"OMP_SBX_PROXY_TOKEN=" + token, "OMP_SBX_RUN_ID=" + rs.id}
	if t := os.Getenv("TERM"); t != "" {
		env = append(env, "TERM="+t)
	}
	runNet := layout.RunNetwork(rs.n)
	hc := &container.HostConfig{
		Runtime: cfg.Runtime, NetworkMode: container.NetworkMode(runNet), ExtraHosts: hosts,
		CapDrop: []string{"ALL"}, CapAdd: capAdd, SecurityOpt: []string{"no-new-privileges"}, LogConfig: boundedLogs,
		Resources: container.Resources{Memory: cfg.MemoryBytes, MemorySwap: cfg.MemoryBytes, NanoCPUs: cfg.NanoCPUs, PidsLimit: &cfg.Pids},
		Mounts: []mount.Mount{
			bind(filepath.Join(rs.tmp, "agent", "resolv.conf"), "/etc/resolv.conf", true),
			bind(rs.work, "/work", false),
			bind(filepath.Join(rs.out, "logs"), "/logs", false),
			bind(filepath.Join(rs.tmp, "agent", "models.yml"), "/home/agent/.omp/agent/models.yml", true),
			bind(filepath.Join(rs.out, "engagement"), "/engagement", true),
			// omp's user-level sticky rule: the main session and its task subagents load it (--append-system-prompt never reaches subagents).
			bind(filepath.Join(rs.out, "engagement", "ROE.md"), "/home/agent/.omp/agent/RULES.md", true),
		},
	}
	if tty {
		if w, h, err := term.GetSize(stdoutFd); err == nil {
			hc.ConsoleSize = [2]uint{uint(h), uint(w)}
		}
	}
	bg := context.WithoutCancel(ctx)
	if _, err := rs.d.c.ContainerCreate(bg, client.ContainerCreateOptions{
		Name: rs.agentName(),
		Config: &container.Config{
			Image: rs.agentImage, User: user, Hostname: "sbx-" + rs.id, Env: env, Cmd: rs.agentCmd(maxSecs),
			WorkingDir: rs.agentCwd(), Labels: rs.labels(),
			Tty: tty, OpenStdin: attachStdin, StdinOnce: attachStdin, AttachStdin: attachStdin,
			AttachStdout: true, AttachStderr: true,
		},
		HostConfig: hc,
		NetworkingConfig: &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{
			runNet: {IPAMConfig: &network.EndpointIPAMConfig{IPv4Address: netAddr(cfg.RunNet, rs.n, layout.AgentHost)}},
		}},
	}); err != nil {
		return 1, fmt.Errorf("create agent: %w", err)
	}
	rs.agentCreated = true
	att, err := rs.d.c.ContainerAttach(bg, rs.agentName(), client.ContainerAttachOptions{
		Stream: true, Stdin: attachStdin, Stdout: true, Stderr: true,
	})
	if err != nil {
		return 1, fmt.Errorf("attach agent: %w", err)
	}
	defer att.Close()

	var stdout io.Writer = os.Stdout
	if rs.o.Headless {
		f, err := os.OpenFile(rs.audit("output.txt"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return 1, err
		}
		defer f.Close()
		stdout = io.MultiWriter(os.Stdout, rs.capped("output.txt", f))
	}
	if tty {
		state, err := term.MakeRaw(stdinFd)
		if err != nil {
			return 1, err
		}
		defer func() { _ = term.Restore(stdinFd, state) }()
	}
	if _, err := rs.d.c.ContainerStart(bg, rs.agentName(), client.ContainerStartOptions{}); err != nil {
		return 1, fmt.Errorf("start agent: %w", err)
	}

	stop := make(chan struct{})
	var idleDone <-chan struct{}
	defer func() {
		close(stop)
		if idleDone != nil {
			<-idleDone // no kill after the run ends
		}
	}()
	if rs.idleSecs > 0 {
		idleDone = rs.watchIdle(stop, func() { _ = rs.d.kill(context.Background(), rs.agentName(), "KILL") })
	}
	if tty {
		resize := func() {
			if w, h, err := term.GetSize(stdoutFd); err == nil {
				_, _ = rs.d.c.ContainerResize(bg, rs.agentName(), client.ContainerResizeOptions{Height: uint(h), Width: uint(w)})
			}
		}
		resize()
		winch := make(chan os.Signal, 1)
		signal.Notify(winch, syscall.SIGWINCH)
		go func() {
			defer signal.Stop(winch)
			for {
				select {
				case <-winch:
					resize()
				case <-stop:
					return
				}
			}
		}()
	}
	// SIGINT/SIGTERM/SIGHUP to omp-sbx: ask the agent to stop, then force it.
	go func() {
		select {
		case <-ctx.Done():
			Logf("signal received; stopping agent")
			_ = rs.d.kill(bg, rs.agentName(), "TERM")
			select {
			case <-time.After(10 * time.Second):
				_ = rs.d.kill(bg, rs.agentName(), "KILL")
			case <-stop:
			}
		case <-stop:
		}
	}()
	if attachStdin {
		go func() {
			_, _ = io.Copy(att.Conn, os.Stdin)
			_ = att.CloseWrite()
		}()
	}
	if tty {
		_, err = io.Copy(stdout, att.Reader)
	} else {
		_, err = stdcopy.StdCopy(stdout, os.Stderr, att.Reader)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		Warnf("agent output: %v", err)
	}
	return rs.d.waitExit(bg, rs.agentName())
}

// fixScript runs as root in a throwaway container with work and logs
// mounted; $1 is uid:gid. It never follows symlinks: find does not by
// default, -xdev keeps it on the bind mount, and chown -h changes the links.
const fixScript = `set -e
find /work /logs -xdev ! -type l -perm /6000 -exec chmod ug-s {} +
find /work /logs -xdev -type d ! -perm -u=rwx -exec chmod u+rwx {} +
chown -R -h "$1" /work /logs
`

// fixOwnership hands everything under work and logs back to uid:gid after a
// --raw-net run: it clears setuid/setgid bits, makes directories traversable
// by their owner, and chowns without following symlinks. It runs in image,
// the agent image ID the run used.
func fixOwnership(ctx context.Context, d *Docker, cfg *Config, image, work, logs string, uid, gid int) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	out, code, err := d.runCapture(ctx, &container.Config{
		Image: image, User: "0:0",
		Cmd: []string{"sh", "-c", fixScript, "sh", fmt.Sprintf("%d:%d", uid, gid)},
	}, &container.HostConfig{
		Runtime: cfg.Runtime, NetworkMode: "none", CapDrop: []string{"ALL"},
		CapAdd: []string{"CHOWN", "FOWNER", "DAC_READ_SEARCH"},
		Mounts: []mount.Mount{bind(work, "/work", false), bind(logs, "/logs", false)},
	})
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("exit %d: %s", code, strings.TrimSpace(out))
	}
	return nil
}

// teardown removes everything the run created; idempotent and best effort,
// except that the proxy's key-bearing config is always removed. The
// firewall rules, networks, ownership repair and the rest of the temp dir
// wait for both containers to be confirmed gone; otherwise `clean` finishes
// them.
func (rs *runState) teardown() {
	rs.once.Do(func() {
		ctx := context.Background()
		if rs.watchdog != nil {
			rs.watchdog.Stop()
		}
		gone := true
		if rs.agentCreated {
			if err := rs.d.removeContainer(ctx, rs.agentName()); err != nil {
				Warnf("remove agent: %v", err)
				gone = false
			}
		}
		if rs.proxyCreated {
			if err := rs.d.removeContainer(ctx, rs.proxyName()); err != nil {
				Warnf("remove proxy: %v", err)
				gone = false
			}
		}
		if rs.tmp != "" {
			// The proxy config holds the provider key; nothing reads it from here on.
			if err := os.RemoveAll(filepath.Join(rs.tmp, "proxy")); err != nil {
				Warnf("could not remove %s (holds the provider key): %v", filepath.Join(rs.tmp, "proxy"), err)
			}
		}
		if rs.proxyLogDone != nil {
			select {
			case <-rs.proxyLogDone:
			case <-time.After(10 * time.Second):
				Warnf("proxy log stream did not end")
			}
		}
		if rs.proxyLogFile != nil {
			rs.proxyLogFile.Close()
		}
		if gone && rs.deadline {
			disarmDeadline(rs.id) // kept while the agent remains: it still kills it
		}
		if gone {
			var err error
			if rs.dropCounts, err = rs.fw.down(); err != nil {
				Warnf("firewall teardown: %v (run: omp-sbx clean)", err)
			}
			if rs.dropCounts == nil && rs.fw != nil {
				Warnf("firewall drop counters unavailable")
			}
		} else if rs.id != "" {
			Warnf("run %s: a container remains, so its firewall rules, networks and ownership repair are left for: omp-sbx clean", rs.id)
			rs.fw.abandon()
		}
		rs.drops.stop()
		rs.pcap.stop()
		rs.model.stop()
		if rs.modelPipe != nil {
			rs.modelPipe.Close()
			<-rs.modelDone
		}
		for _, f := range append(rs.dropFiles, rs.pcapFile, rs.modelFile) {
			if f != nil {
				f.Close()
			}
		}
		captureDropped := map[string]uint64{}
		for name, s := range map[string]*stream{"traffic.pcap": rs.pcap, "model.pcap": rs.model} {
			if n, ok := s.captureDropped(); ok {
				captureDropped[name] = n
			}
		}
		if n := captureDropped["model.pcap"]; n > 0 {
			Warnf("model-channel capture dropped %d frames: model.pcap and the honeytoken tripwire did not see them", n)
		}
		if gone && rs.n > 0 {
			for _, name := range []string{layout.RunNetwork(rs.n), layout.EgressNetwork(rs.n)} {
				if err := rs.d.removeNetwork(ctx, name); err != nil {
					Warnf("remove network %s: %v", name, err)
				}
			}
		}
		for _, id := range rs.strayNets {
			if err := rs.d.removeNetwork(ctx, id); err != nil {
				Warnf("remove network %s: %v", id, err)
			}
		}
		if gone && rs.rawNetMarked {
			if err := repairRawNet(ctx, rs.d, rs.cfg, rs.id); err != nil {
				Warnf("%v (omp-sbx clean retries it)", err)
			}
		}
		truncated := map[string]int64{}
		for _, name := range slices.Sorted(maps.Keys(rs.caps)) {
			if c := rs.caps[name]; c.dropped > 0 {
				truncated[name] = c.dropped
				Warnf("audit/%s truncated at %d bytes (%d dropped)", name, rs.cfg.AuditMaxBytes, c.dropped)
			}
		}
		if b, err := os.ReadFile(rs.audit("meta.json")); rs.id != "" && err == nil {
			var m runMeta
			if json.Unmarshal(b, &m) == nil {
				code := rs.exitCode
				m.EndedAt, m.ExitCode = time.Now().UTC().Format(time.RFC3339), &code
				if dc := rs.dropCounts; dc != nil {
					m.DroppedAgent, m.DroppedProxy, m.DroppedSpoofed = &dc.Agent, &dc.Proxy, &dc.Spoofed
				}
				if len(truncated) > 0 {
					m.Truncated = truncated
				}
				if len(captureDropped) > 0 {
					m.CaptureDropped = captureDropped
				}
				m.HoneytokenTripped, m.ModelFragmented, m.IdleExpired = rs.tripped, rs.fragmented, rs.idleExpired.Load()
				if err := writeJSON(rs.audit("meta.json"), m); err != nil {
					Warnf("meta.json: %v", err)
				}
			}
		}
		// While a container remains, its mounts (resolv.conf, models.yml)
		// stay; the key went with proxy/ above, and `clean` removes the rest
		// with the containers.
		if rs.tmp != "" && gone {
			if err := os.RemoveAll(rs.tmp); err != nil {
				Warnf("could not remove %s: %v", rs.tmp, err)
			}
		}
		if rs.lock != nil {
			rs.lock.Close() // releases the run's ownership lock
		}
		if rs.active != nil {
			rs.active.Close() // last: clean may garbage-collect from here on
		}
		if rs.id != "" {
			Logf("run %s torn down; audit: %s", rs.id, filepath.Join(rs.out, "audit"))
		}
	})
}
