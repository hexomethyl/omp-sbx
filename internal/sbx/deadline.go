package sbx

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/client"

	"omp-sbx/internal/layout"
)

// The watchdog lives in the omp-sbx process. A transient systemd user timer
// is its out-of-process backstop: it kills the run's agent deadlineGrace
// seconds past the time limit (the watchdog fires at 60) even if omp-sbx was
// SIGKILLed. It needs Docker access only, no sudo; the run's firewall rules
// stay until `clean`. A deadline inside the sandbox is no alternative:
// gVisor lets the agent SIGSTOP its sandbox's PID 1.
const deadlineGrace = 90

func deadlineUnit(id string) string { return "omp-sbx-deadline-" + id }

// armDeadline starts run id's deadline timer, firing after secs. It fails
// when no systemd user manager is reachable.
func armDeadline(id string, secs int) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	out, err := exec.Command("systemd-run", "--user", "--quiet", "--collect",
		"--unit", deadlineUnit(id), "--on-active", strconv.Itoa(secs)+"s",
		"--timer-property=AccuracySec=1s", self, "expire", id).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// disarmDeadline stops run id's deadline timer; a missing timer is fine.
func disarmDeadline(id string) {
	_ = exec.Command("systemctl", "--user", "stop", deadlineUnit(id)+".timer").Run()
}

// Expire kills run id's agent if it is still running and belongs to this
// user. The run's deadline timer calls it; it reads no config and needs no
// sudo. The firewall rules stay until `omp-sbx clean`.
func Expire(ctx context.Context, id string) error {
	if !layout.ValidRunID(id) {
		return fmt.Errorf("invalid run id %q", id)
	}
	d, err := newDocker()
	if err != nil {
		return err
	}
	defer d.Close()
	name := "omp-sbx-agent-" + id
	res, err := d.c.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if errdefs.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	c := res.Container
	if c.Config == nil || c.Config.Labels[runLabel] != id || c.Config.Labels[uidLabel] != strconv.Itoa(os.Getuid()) {
		return fmt.Errorf("%s is not this user's run %s", name, id)
	}
	if c.State == nil || !c.State.Running {
		return nil
	}
	Logf("run %s is past its deadline; killing its agent (then run: omp-sbx clean)", id)
	return d.kill(ctx, name, "KILL")
}
