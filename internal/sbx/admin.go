package sbx

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/moby/moby/client"

	ompsbx "omp-sbx"
	"omp-sbx/internal/layout"
)

type runNet struct {
	name, id string
	n        int
	home     string // the owner's OMP_SBX_HOME, from the network's labels
	uid      string // the owner's uid, from the network's labels
}

// ownedBy reports whether rn belongs to this account and OMP_SBX_HOME, the
// only runs whose lock clean can see. A network from before runs were
// labelled is ours only if our home holds its run's temp dir.
func (rn runNet) ownedBy(cfg *Config) bool {
	if rn.home == "" && rn.uid == "" {
		_, err := os.Lstat(filepath.Join(cfg.RunsDir(), rn.id))
		return err == nil
	}
	return rn.home == cfg.Home && rn.uid == strconv.Itoa(os.Getuid())
}

func (d *Docker) listRunNets(ctx context.Context) ([]runNet, error) {
	res, err := d.c.NetworkList(ctx, client.NetworkListOptions{Filters: make(client.Filters).Add("label", runLabel)})
	if err != nil {
		return nil, err
	}
	var nets []runNet
	for _, nw := range res.Items {
		id := nw.Labels[runLabel]
		n, ok := layout.SlotSuffix(nw.Name, "omp-sbx-r")
		if !ok {
			n, ok = layout.SlotSuffix(nw.Name, "omp-sbx-e")
		}
		if !ok || !layout.ValidRunID(id) {
			Warnf("ignoring unexpected network %q (run %q)", nw.Name, id)
			continue
		}
		nets = append(nets, runNet{nw.Name, id, n, nw.Labels[homeLabel], nw.Labels[uidLabel]})
	}
	slices.SortFunc(nets, func(a, b runNet) int { return strings.Compare(a.name, b.name) })
	return nets, nil
}

func netNames(nets []runNet) string {
	names := make([]string, len(nets))
	for i, rn := range nets {
		names[i] = rn.name
	}
	return strings.Join(names, " ")
}

// repairMarker records a --raw-net run's work and logs directories, which
// its root agent may leave root-owned, until ownership repair succeeds.
func repairMarker(cfg *Config, id string) string {
	return filepath.Join(cfg.RepairDir(), id+".json")
}

// repairRawNet hands run id's work and logs directories back to the
// operator, using its repair marker, and removes the marker on success. The
// run's agent must be gone.
func repairRawNet(ctx context.Context, d *Docker, cfg *Config, id string) error {
	p := repairMarker(cfg, id)
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	var st rawNetState
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	for _, dir := range []string{st.Work, st.Logs} {
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
			return fmt.Errorf("%s: invalid path %q", p, dir)
		}
	}
	image := st.Image
	if image == "" { // markers written before the image ID was recorded
		image = cfg.AgentImage
	}
	if err := fixOwnership(ctx, d, cfg, image, st.Work, st.Logs, os.Getuid(), os.Getgid()); err != nil {
		return fmt.Errorf("fixing ownership of %s and %s: %w", st.Work, st.Logs, err)
	}
	return os.Remove(p)
}

// repairPending retries the ownership repair of every finished --raw-net
// run that still has a marker: nothing holds its lock and its agent
// container is gone.
func repairPending(ctx context.Context, d *Docker, cfg *Config) {
	entries, err := os.ReadDir(cfg.RepairDir())
	if err != nil {
		Warnf("%v", err)
		return
	}
	for _, e := range entries {
		// A crash inside writeJSON leaves <id>.json.tmp; the run's own
		// write is in flight only while it holds its lock.
		if id, ok := strings.CutSuffix(e.Name(), ".json.tmp"); ok && layout.ValidRunID(id) {
			if !runOwned(filepath.Join(cfg.RunsDir(), id)) {
				if err := os.Remove(filepath.Join(cfg.RepairDir(), e.Name())); err != nil {
					Warnf("%v", err)
				}
			}
			continue
		}
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !layout.ValidRunID(id) {
			continue
		}
		if runOwned(filepath.Join(cfg.RunsDir(), id)) {
			continue
		}
		// Only a container Docker reports missing is gone; "unknown" is not.
		if st := d.containerState(ctx, "omp-sbx-agent-"+id); st != "absent" {
			Warnf("run %s: agent container is %s; ownership repair deferred", id, st)
			continue
		}
		Logf("repairing ownership after run %s", id)
		if err := repairRawNet(ctx, d, cfg, id); err != nil {
			Warnf("%v (retry: omp-sbx clean)", err)
		}
	}
}

// cleanRun reaps a run whose process is gone. Its firewall rules, networks
// and temp dir go only once both containers are confirmed gone: an agent
// that is still running keeps its rules and the files mounted into it. Only
// the proxy's key-bearing config goes regardless; nginx has already read it.
func cleanRun(ctx context.Context, d *Docker, cfg *Config, id string, nets []runNet) {
	n := nets[0].n
	tmp := filepath.Join(cfg.RunsDir(), id) // id passed ValidRunID
	Logf("cleaning run %s (slot %d)", id, n)
	for _, c := range []string{"omp-sbx-agent-" + id, "omp-sbx-proxy-" + id} {
		if err := d.removeContainer(ctx, c); err != nil {
			Warnf("remove %s: %v; leaving run %s's firewall rules, networks and temp dir in place (retry: omp-sbx clean)", c, err, id)
			if err := os.RemoveAll(filepath.Join(tmp, "proxy")); err != nil {
				Warnf("could not remove %s (holds the provider key): %v", filepath.Join(tmp, "proxy"), err)
			}
			return
		}
	}
	disarmDeadline(id)
	if _, err := priv(ctx, "fw-down", "--slot", strconv.Itoa(n), "--run-id", id); err != nil {
		Warnf("%v", err)
	}
	for _, rn := range nets {
		if err := d.removeNetwork(ctx, rn.name); err != nil {
			Warnf("remove network %s: %v", rn.name, err)
		}
	}
	if err := os.RemoveAll(tmp); err != nil {
		Warnf("%v", err)
	}
}

// Clean reaps this account's runs whose omp-sbx process is gone (networks
// exist but nobody holds runs/<id>/lock), including orphaned agents that
// would otherwise keep running without the watchdog, and retries pending
// --raw-net ownership repairs. Runs of other accounts or OMP_SBX_HOMEs are
// skipped: their locks are not visible here. Runs take their lock before
// creating any network, so this is safe while other runs are active.
// Garbage collection of firewall slots without networks, the firewall base
// and stray run dirs only happens when no run of this home is active (see
// locks.go); the helper refuses to remove rules a live run still needs.
func Clean(ctx context.Context, cfg *Config) error {
	d, err := newDocker()
	if err != nil {
		return err
	}
	defer d.Close()
	if err := ensureSudo(ctx); err != nil {
		return err
	}
	nets, err := d.listRunNets(ctx)
	if err != nil {
		return err
	}
	byRun := map[string][]runNet{}
	var ids []string
	for _, rn := range nets {
		if _, seen := byRun[rn.id]; !seen {
			ids = append(ids, rn.id)
		}
		byRun[rn.id] = append(byRun[rn.id], rn)
	}
	for _, id := range ids {
		rns := byRun[id]
		if !rns[0].ownedBy(cfg) {
			if rns[0].home == "" && rns[0].uid == "" {
				Logf("skipping run %[1]s (slot %[2]d): unlabelled network from an older omp-sbx, and %[3]s has no temp dir for it; once its agent is gone, remove it with: docker rm -f omp-sbx-agent-%[1]s omp-sbx-proxy-%[1]s; docker network rm %[4]s",
					id, rns[0].n, cfg.RunsDir(), netNames(rns))
			} else {
				Logf("skipping run %s (slot %d): it belongs to uid %q, OMP_SBX_HOME %q", id, rns[0].n, rns[0].uid, rns[0].home)
			}
			continue
		}
		if !runOwned(filepath.Join(cfg.RunsDir(), id)) {
			cleanRun(ctx, d, cfg, id, rns)
		}
	}
	repairPending(ctx, d, cfg)

	idle, ok, err := lockIdle(cfg)
	if err != nil {
		return err
	}
	if !ok {
		Logf("other runs are active; skipped firewall and temp-dir garbage collection")
		return nil
	}
	defer idle.Close()
	// No run is active: every per-run temp dir is stale, and may hold a key.
	// A dead run whose containers could not be removed still has networks;
	// its agent may still read the files mounted from its temp dir.
	surviving, err := d.listRunNets(ctx)
	if err != nil {
		return err
	}
	if entries, err := os.ReadDir(cfg.RunsDir()); err == nil {
		for _, e := range entries {
			if slices.ContainsFunc(surviving, func(rn runNet) bool { return rn.id == e.Name() }) {
				continue
			}
			if err := os.RemoveAll(filepath.Join(cfg.RunsDir(), e.Name())); err != nil {
				Warnf("%v", err)
			}
		}
	}
	// Chains whose networks are gone (e.g. a crash between steps). The slots
	// are read before the networks: a run that claims a slot creates its
	// networks before its rules, so a slot owned by a live run always has
	// networks in the later listing.
	slots, err := priv(ctx, "fw-slots")
	if err != nil {
		return err
	}
	remaining, err := d.listRunNets(ctx)
	if err != nil {
		return err
	}
	for line := range strings.Lines(slots) {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		n, err := strconv.Atoi(f[0])
		if err != nil || !layout.ValidSlot(n) {
			continue
		}
		owner := f[1]
		if slices.ContainsFunc(remaining, func(rn runNet) bool {
			return rn.id == owner || owner == layout.NoOwner && rn.n == n
		}) {
			continue
		}
		if _, err := priv(ctx, "fw-down", "--slot", f[0], "--run-id", owner); err != nil {
			Warnf("%v", err)
		}
	}
	if len(remaining) == 0 {
		if _, err := priv(ctx, "fw-base-down"); err != nil {
			Warnf("%v", err)
		}
	}
	return nil
}

// Status prints runtime, images, stored keys and active runs.
func Status(ctx context.Context, cfg *Config) error {
	d, err := newDocker()
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.checkDaemon(ctx, cfg.Runtime); err != nil {
		fmt.Printf("runtime  %s: %v\n", cfg.Runtime, err)
	} else {
		fmt.Printf("runtime  %s: registered\n", cfg.Runtime)
	}
	if err := checkHelper(); err != nil {
		fmt.Printf("helper   %v\n", err)
	} else {
		fmt.Printf("helper   %s\n", layout.HelperPath)
	}
	for _, ref := range []string{cfg.AgentImage, cfg.ProxyImage} {
		res, err := d.c.ImageList(ctx, client.ImageListOptions{Filters: make(client.Filters).Add("reference", repoOf(ref))})
		if err != nil || len(res.Items) == 0 {
			fmt.Printf("image    %s: missing (run: omp-sbx build)\n", ref)
			continue
		}
		for _, im := range res.Items {
			created := time.Unix(im.Created, 0).Format(time.DateTime)
			for _, tag := range im.RepoTags {
				fmt.Printf("image    %s  created %s\n", tag, created)
			}
		}
	}
	entries, _ := os.ReadDir(cfg.KeysDir())
	var keys []string
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".key"); ok && validName(name) {
			keys = append(keys, name)
		}
	}
	if len(keys) == 0 {
		fmt.Println("keys     none (run: omp-sbx key set <provider>)")
	} else {
		fmt.Printf("keys     %s\n", strings.Join(keys, ", "))
	}
	nets, err := d.listRunNets(ctx)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, rn := range nets {
		if seen[rn.id] {
			continue
		}
		seen[rn.id] = true
		fmt.Printf("run      %s  slot %d  agent %s\n", rn.id, rn.n, d.containerState(ctx, "omp-sbx-agent-"+rn.id))
	}
	if len(seen) == 0 {
		fmt.Println("runs     none active")
	}
	return nil
}

// New scaffolds an engagement directory. It creates only the files that are
// missing, so it also completes an existing engagement, and never overwrites
// one.
func New(dir string) error {
	for _, d := range []string{dir, filepath.Join(dir, "work"), filepath.Join(dir, "runs")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	var created, kept []string
	for _, name := range []string{"scope.txt", "brief.md", "ROE.md"} {
		b, err := fs.ReadFile(ompsbx.Assets, "templates/"+name)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if errors.Is(err, fs.ErrExist) {
			kept = append(kept, name)
			continue
		}
		if err != nil {
			return err
		}
		_, err = f.Write(b)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		created = append(created, name)
	}
	if len(kept) == 0 {
		Logf("created engagement %s: edit scope.txt, brief.md and ROE.md, then: omp-sbx run %s", dir, dir)
	} else {
		Logf("engagement %s: kept existing %s; created %s", dir, strings.Join(kept, ", "), cmp.Or(strings.Join(created, ", "), "nothing"))
	}
	return nil
}
