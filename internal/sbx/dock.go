package sbx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/api/types/system"
	"github.com/moby/moby/client"

	"omp-sbx/internal/layout"
)

// Labels on a run's networks and containers. Docker objects are host-wide,
// but run locks live under the owner's OMP_SBX_HOME: clean acts only on runs
// whose home and uid labels are its own.
const (
	runLabel  = "org.omp-sbx.run"
	homeLabel = "org.omp-sbx.home"
	uidLabel  = "org.omp-sbx.uid"
)

// Docker wraps the Engine API client.
type Docker struct {
	c *client.Client
}

func newDocker() (*Docker, error) {
	c, err := client.New(client.FromEnv)
	if err != nil {
		return nil, fmt.Errorf("docker client: %w", err)
	}
	if err := checkLocalDaemon(c.DaemonHost()); err != nil {
		_ = c.Close()
		return nil, err
	}
	return &Docker{c}, nil
}

// localDockerSocket is where the host's rootful dockerd listens
// (/var/run/docker.sock resolves to it).
const localDockerSocket = "/run/docker.sock"

// checkLocalDaemon accepts only the host daemon's own socket, root-owned. The
// helper's firewall protects containers of this host's rootful daemon; a
// remote daemon (DOCKER_HOST=tcp:// or ssh://, a socket forwarded from
// elsewhere) or a rootless one would run the sandboxes outside it.
func checkLocalDaemon(host string) error {
	path, ok := strings.CutPrefix(host, "unix://")
	if !ok {
		return fmt.Errorf("Docker endpoint %s is not a local unix socket; omp-sbx's firewall applies only to this host's daemon (unset DOCKER_HOST)", host)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("Docker socket: %w", err)
	}
	if real != localDockerSocket {
		return fmt.Errorf("Docker socket %s is not the host daemon's %s; omp-sbx's firewall applies only to that daemon (unset DOCKER_HOST)", path, localDockerSocket)
	}
	fi, err := os.Stat(real)
	if err != nil {
		return fmt.Errorf("Docker socket: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if fi.Mode().Type() != fs.ModeSocket || !ok || st.Uid != 0 {
		return fmt.Errorf("Docker socket %s is not a root-owned socket; omp-sbx needs this host's rootful daemon", real)
	}
	return nil
}

func (d *Docker) Close() { _ = d.c.Close() }

// checkDaemon verifies what a run's isolation relies on in the daemon: the
// gVisor runtime with exactly layout.RunscArgs, and the iptables firewall
// backend that the helper's rules hook into.
func (d *Docker) checkDaemon(ctx context.Context, runtime string) error {
	res, err := d.c.Info(ctx, client.InfoOptions{})
	if err != nil {
		return fmt.Errorf("docker info: %w", err)
	}
	return errors.Join(checkRuntime(res.Info, runtime), checkFirewallBackend(res.Info))
}

func checkRuntime(info system.Info, name string) error {
	rt, ok := info.Runtimes[name]
	if !ok {
		return fmt.Errorf("runtime %s is not registered with Docker; run: omp-sbx setup", name)
	}
	if !slices.Equal(rt.Args, layout.RunscArgs) {
		return fmt.Errorf("runtime %s has args %v, want %v; run: omp-sbx setup", name, rt.Args, layout.RunscArgs)
	}
	return nil
}

func checkFirewallBackend(info system.Info) error {
	if fb := info.FirewallBackend; fb != nil && fb.Driver != "iptables" {
		return fmt.Errorf("Docker firewall backend %q is unsupported (need iptables)", fb.Driver)
	}
	return nil
}

type imageInfo struct {
	ID      string
	Created time.Time
	Labels  map[string]string
}

// inspectImage returns nil, nil when the image does not exist.
func (d *Docker) inspectImage(ctx context.Context, ref string) (*imageInfo, error) {
	res, err := d.c.ImageInspect(ctx, ref)
	if errdefs.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect image %s: %w", ref, err)
	}
	info := &imageInfo{ID: res.ID}
	if res.Created != "" {
		if info.Created, err = time.Parse(time.RFC3339Nano, res.Created); err != nil {
			return nil, fmt.Errorf("image %s: created time: %w", ref, err)
		}
	}
	if res.Config != nil {
		info.Labels = res.Config.Labels
	}
	return info, nil
}

// createNetwork returns the new network's ID.
func (d *Docker) createNetwork(ctx context.Context, name string, subnet netip.Prefix, bridge string, labels map[string]string) (string, error) {
	no := false
	res, err := d.c.NetworkCreate(ctx, name, client.NetworkCreateOptions{
		Driver:     "bridge",
		EnableIPv6: &no,
		IPAM:       &network.IPAM{Config: []network.IPAMConfig{{Subnet: subnet}}},
		Options:    map[string]string{"com.docker.network.bridge.name": bridge},
		Labels:     labels,
	})
	return res.ID, err
}

// removeNetwork removes a network by name or ID; a missing one is not an error.
func (d *Docker) removeNetwork(ctx context.Context, name string) error {
	_, err := d.c.NetworkRemove(ctx, name, client.NetworkRemoveOptions{})
	if errdefs.IsNotFound(err) {
		return nil
	}
	return err
}

// removeContainer force-removes a container; a missing one is not an error.
func (d *Docker) removeContainer(ctx context.Context, name string) error {
	_, err := d.c.ContainerRemove(ctx, name, client.ContainerRemoveOptions{Force: true})
	if errdefs.IsNotFound(err) {
		return nil
	}
	return err
}

func (d *Docker) kill(ctx context.Context, name, signal string) error {
	_, err := d.c.ContainerKill(ctx, name, client.ContainerKillOptions{Signal: signal})
	return err
}

// containerState returns the container's status, "absent" only when Docker
// reports it does not exist, or "unknown" when Docker cannot tell.
func (d *Docker) containerState(ctx context.Context, name string) string {
	res, err := d.c.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if errdefs.IsNotFound(err) {
		return "absent"
	}
	if err != nil || res.Container.State == nil {
		return "unknown"
	}
	return string(res.Container.State.Status)
}

// logsTo copies a container's stdout and stderr into w.
func (d *Docker) logsTo(ctx context.Context, name string, w io.Writer, tail string) error {
	rc, err := d.c.ContainerLogs(ctx, name, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Tail: tail})
	if err != nil {
		return err
	}
	defer rc.Close()
	_, err = stdcopy.StdCopy(w, w, rc)
	return err
}

func (d *Docker) logsTail(ctx context.Context, name string) string {
	var b bytes.Buffer
	if err := d.logsTo(ctx, name, &b, "20"); err != nil {
		return "(no logs: " + err.Error() + ")"
	}
	return strings.TrimSpace(b.String())
}

// exec runs cmd in a running container and returns its stdout and exit code.
func (d *Docker) exec(ctx context.Context, name string, cmd ...string) (string, int, error) {
	ex, err := d.c.ExecCreate(ctx, name, client.ExecCreateOptions{AttachStdout: true, AttachStderr: true, Cmd: cmd})
	if err != nil {
		return "", 0, err
	}
	att, err := d.c.ExecAttach(ctx, ex.ID, client.ExecAttachOptions{})
	if err != nil {
		return "", 0, err
	}
	defer att.Close()
	var stdout, stderr bytes.Buffer
	if _, err := stdcopy.StdCopy(&stdout, &stderr, att.Reader); err != nil {
		return "", 0, err
	}
	ins, err := d.c.ExecInspect(ctx, ex.ID, client.ExecInspectOptions{})
	if err != nil {
		return "", 0, err
	}
	if ins.ExitCode != 0 {
		return stdout.String(), ins.ExitCode, fmt.Errorf("exec %v: exit %d: %s", cmd, ins.ExitCode, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), 0, nil
}

// runCapture runs a one-shot container to completion and returns its
// combined output and exit code. The container is always removed.
func (d *Docker) runCapture(ctx context.Context, cfg *container.Config, hc *container.HostConfig) (string, int, error) {
	cfg.AttachStdout, cfg.AttachStderr = true, true
	created, err := d.c.ContainerCreate(ctx, client.ContainerCreateOptions{Config: cfg, HostConfig: hc})
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = d.removeContainer(context.WithoutCancel(ctx), created.ID) }()
	att, err := d.c.ContainerAttach(ctx, created.ID, client.ContainerAttachOptions{Stream: true, Stdout: true, Stderr: true})
	if err != nil {
		return "", 0, err
	}
	defer att.Close()
	if _, err := d.c.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
		return "", 0, err
	}
	var buf bytes.Buffer
	if _, err := stdcopy.StdCopy(&buf, &buf, att.Reader); err != nil {
		return buf.String(), 0, err
	}
	code, err := d.waitExit(ctx, created.ID)
	return buf.String(), code, err
}

// waitExit waits for a started container to stop and returns its exit code.
func (d *Docker) waitExit(ctx context.Context, id string) (int, error) {
	w := d.c.ContainerWait(ctx, id, client.ContainerWaitOptions{Condition: container.WaitConditionNotRunning})
	select {
	case res := <-w.Result:
		if res.Error != nil && res.Error.Message != "" {
			return int(res.StatusCode), errors.New(res.Error.Message)
		}
		return int(res.StatusCode), nil
	case err := <-w.Error:
		return 0, err
	}
}
