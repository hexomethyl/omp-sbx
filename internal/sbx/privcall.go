package sbx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"omp-sbx/internal/layout"
)

// Privileged operations go through the root-owned helper via sudo. sudo is
// the privilege boundary, so this is the one place omp-sbx starts a process.

// helperSHA256 is the SHA-256 of the omp-sbx-priv built with this binary,
// set by `make build` (-ldflags -X). When set, only that exact helper is
// accepted; builds without it rely on the protocol check alone.
var helperSHA256 string

// checkHelper verifies the installed helper is a root-owned file that no
// other user can replace: neither it nor any directory above it is writable
// by group or others. With helperSHA256 set, it must also be the helper
// built alongside this binary.
func checkHelper() error {
	fi, err := os.Lstat(layout.HelperPath)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s not installed; run: omp-sbx setup", layout.HelperPath)
	}
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must be a root-owned file not writable by group/others", layout.HelperPath)
	}
	for dir := filepath.Dir(layout.HelperPath); ; dir = filepath.Dir(dir) {
		fi, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !fi.IsDir() || !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s must be a root-owned directory not writable by group/others: it holds %s", dir, layout.HelperPath)
		}
		if dir == "/" {
			break
		}
	}
	if helperSHA256 == "" {
		return nil
	}
	f, err := os.Open(layout.HelperPath)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != helperSHA256 {
		return fmt.Errorf("%s is not the helper built with this omp-sbx (sha256 %.12s…, want %.12s…); run: omp-sbx setup", layout.HelperPath, got, helperSHA256)
	}
	return nil
}

// checkHelperProtocol fails unless the installed helper speaks this CLI's
// protocol: an outdated helper lacks newer checks.
func checkHelperProtocol(ctx context.Context) error {
	out, err := priv(ctx, "version")
	if got := strings.TrimSpace(out); err != nil || got != layout.HelperProtocol {
		return fmt.Errorf("%s does not match this omp-sbx (reports %q, want %q); run: omp-sbx setup", layout.HelperPath, got, layout.HelperProtocol)
	}
	return nil
}

// checkNoNewPrivs fails when this process has no_new_privs set (e.g. it was
// started from a sandboxed tool or a NoNewPrivileges= unit): setuid sudo
// cannot elevate from there.
func checkNoNewPrivs() error {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "NoNewPrivs:"); ok && strings.TrimSpace(v) == "1" {
			return errors.New("no_new_privs is set on this process, so sudo cannot elevate; run omp-sbx from a normal login shell")
		}
	}
	return nil
}

// priv runs one helper operation and returns its stdout. It never prompts:
// callers authenticate first with ensureSudo.
func priv(ctx context.Context, args ...string) (string, error) {
	c := exec.CommandContext(ctx, "sudo", append([]string{"-n", layout.HelperPath}, args...)...)
	var stdout, stderr bytes.Buffer
	c.Stdout, c.Stderr = &stdout, &stderr
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.String(), fmt.Errorf("%s: %s", args[0], msg)
	}
	return stdout.String(), nil
}

// sudoAuth caches a sudo credential for this terminal, prompting for the
// password unless one is still cached. Helper calls follow immediately with
// sudo -n, so none of them prompts mid-operation.
func sudoAuth(ctx context.Context) error {
	v := exec.CommandContext(ctx, "sudo", "-v")
	v.Stdin, v.Stdout, v.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := v.Run(); err != nil {
		return fmt.Errorf("sudo: %w", err)
	}
	return nil
}

// ensureSudo makes the helper usable: installed safely, reachable through
// sudo, and the firewall prerequisites present.
func ensureSudo(ctx context.Context) error {
	if err := checkHelper(); err != nil {
		return err
	}
	if err := checkNoNewPrivs(); err != nil {
		return err
	}
	if err := sudoAuth(ctx); err != nil {
		return err
	}
	if err := checkHelperProtocol(ctx); err != nil {
		return err
	}
	_, err := priv(ctx, "fw-check")
	return err
}

// fwHold is a run's firewall: a helper that brings the slot's rules up and
// stays alive until told to take them down. Teardown, possibly hours later,
// therefore needs no second sudo authentication. If omp-sbx dies without
// calling down, the helper exits and leaves the rules in place (the agent may
// still be running); `clean` removes them.
type fwHold struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	out    *bufio.Reader
	stderr bytes.Buffer
}

// dropCounts are the packets a run's firewall chains dropped.
type dropCounts struct{ Agent, Proxy, Spoofed uint64 }

// parseDrops parses the helper's "drops A P S" line.
func parseDrops(line string) (*dropCounts, bool) {
	rest, ok := strings.CutPrefix(line, "drops ")
	if !ok || !strings.HasSuffix(rest, "\n") {
		return nil, false
	}
	f := strings.Split(strings.TrimSuffix(rest, "\n"), " ")
	if len(f) != 3 {
		return nil, false
	}
	var v [3]uint64
	for i, s := range f {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return nil, false
		}
		v[i] = n
	}
	return &dropCounts{v[0], v[1], v[2]}, true
}

// startFirewall runs `fw-run args...` and returns once the rules are up and
// verified. Not tied to a context: a signal to omp-sbx must not kill the
// process that will remove the rules.
func startFirewall(args ...string) (*fwHold, error) {
	h := &fwHold{cmd: exec.Command("sudo", append([]string{"-n", layout.HelperPath, "fw-run"}, args...)...)}
	h.cmd.Stderr = &h.stderr
	stdout, err := h.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if h.stdin, err = h.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	if err := h.cmd.Start(); err != nil {
		return nil, fmt.Errorf("fw-run: %w", err)
	}
	h.out = bufio.NewReader(stdout)
	if line, _ := h.out.ReadString('\n'); line != "up\n" {
		_ = h.stdin.Close()
		return nil, h.wait("fw-run")
	}
	return h, nil
}

// down asks the helper to remove the rules and waits for it. It returns the
// run's drop counters when the helper reported them.
func (h *fwHold) down() (*dropCounts, error) {
	if h == nil {
		return nil, nil
	}
	_, werr := io.WriteString(h.stdin, "down\n")
	_ = h.stdin.Close()
	line, _ := h.out.ReadString('\n')
	dc, _ := parseDrops(line)
	if err := h.wait("fw-down"); err != nil {
		return dc, err
	}
	return dc, werr
}

// abandon lets the helper exit without removing the rules, for a run whose
// containers could not be removed; `clean` removes them later.
func (h *fwHold) abandon() {
	if h == nil {
		return
	}
	_ = h.stdin.Close()
	_ = h.wait("fw-run")
}

func (h *fwHold) wait(op string) error {
	if err := h.cmd.Wait(); err != nil {
		msg := strings.TrimSpace(h.stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s: %s", op, msg)
	}
	return nil
}

// stream is a long-running helper monitor writing into w. Closing its stdin
// tells it to exit; it never needs a signal from us.
type stream struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	done   chan struct{} // closed once the helper exited and its output is copied
	stderr helperStderr
}

// helperStderr passes a monitor's stderr through to ours, except the
// "capture-dropped N" line that packet captures end with.
type helperStderr struct {
	pending []byte
	dropped *uint64 // frames the kernel dropped; nil until reported
}

func (h *helperStderr) Write(p []byte) (int, error) {
	h.pending = append(h.pending, p...)
	for {
		i := bytes.IndexByte(h.pending, '\n')
		if i < 0 {
			return len(p), nil
		}
		line := h.pending[:i+1]
		h.pending = h.pending[i+1:]
		if v, ok := strings.CutPrefix(string(line), "capture-dropped "); ok {
			if n, err := strconv.ParseUint(strings.TrimSuffix(v, "\n"), 10, 64); err == nil {
				h.dropped = &n
				continue
			}
		}
		_, _ = os.Stderr.Write(line)
	}
}

func startStream(op string, slot int, w io.Writer) (*stream, error) {
	c := exec.Command("sudo", "-n", layout.HelperPath, op, "--slot", strconv.Itoa(slot))
	stdin, err := c.StdinPipe()
	if err != nil {
		return nil, err
	}
	s := &stream{cmd: c, stdin: stdin, done: make(chan struct{})}
	c.Stdout, c.Stderr = w, &s.stderr
	if err := c.Start(); err != nil {
		return nil, fmt.Errorf("%s monitor: %w", op, err)
	}
	go func() {
		_ = c.Wait()
		close(s.done)
	}()
	return s, nil
}

func (s *stream) stop() {
	if s == nil {
		return
	}
	_ = s.stdin.Close()
	select {
	case <-s.done:
	case <-time.After(10 * time.Second):
		Warnf("%s monitor did not exit after stdin closed", s.cmd.Args[3])
	}
}

// captureDropped returns the frames a stopped capture reported dropping.
func (s *stream) captureDropped() (uint64, bool) {
	if s == nil {
		return 0, false
	}
	select {
	case <-s.done:
	default:
		return 0, false // still running: its stderr may be written concurrently
	}
	if s.stderr.dropped == nil {
		return 0, false
	}
	return *s.stderr.dropped, true
}
