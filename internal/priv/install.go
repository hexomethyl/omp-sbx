package priv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"syscall"

	"github.com/coreos/go-systemd/v22/dbus"

	"omp-sbx/internal/layout"
)

// InstallOptions configure the one-time host install.
type InstallOptions struct {
	Runtime       string // Docker runtime name
	Runsc         string // absolute path of the runsc binary
	RestartDocker bool
}

func validIdent(s string) bool {
	if s == "" || len(s) > 32 || s[0] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// Install removes the NOPASSWD rule older versions wrote, copies this helper
// to its root-owned location, registers the gVisor runtime in daemon.json,
// and optionally restarts Docker. It refuses to run from the installed path,
// so the installed helper can never rewrite daemon.json or itself.
func Install(ctx context.Context, o InstallOptions) error {
	if os.Geteuid() != 0 {
		return errors.New("install must run as root")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if self == layout.HelperPath {
		return errors.New("install cannot run from the installed helper")
	}
	if !validIdent(o.Runtime) {
		return fmt.Errorf("invalid runtime name %q", o.Runtime)
	}
	if err := checkRootOwnedExecutable(o.Runsc); err != nil {
		return err
	}
	switch err := os.Remove(layout.LegacySudoersPath); {
	case err == nil:
		fmt.Fprintf(os.Stderr, "removed %s: the helper now always requires your sudo password\n", layout.LegacySudoersPath)
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	if err := installSelf(self); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "installed %s\n", layout.HelperPath)
	changed, err := registerRuntime(o.Runtime, o.Runsc)
	if err != nil {
		return err
	}
	if changed {
		fmt.Fprintf(os.Stderr, "registered runtime %s in %s\n", o.Runtime, layout.DaemonJSON)
	} else {
		fmt.Fprintf(os.Stderr, "runtime %s already registered\n", o.Runtime)
	}
	if o.RestartDocker && changed {
		if err := restartDocker(ctx); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "restarted docker.service")
	}
	return nil
}

func checkRootOwnedExecutable(p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("runsc path %q must be absolute", p)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 || fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s must be a root-owned executable not writable by group/others", p)
	}
	return nil
}

// writeFileAtomic writes data via a temp file in the same directory.
func writeFileAtomic(path string, data io.Reader, mode fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".omp-sbx-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := io.Copy(f, data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Chown(0, 0); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func installSelf(self string) error {
	dir := filepath.Dir(layout.HelperPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.Chown(dir, 0, 0); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	src, err := os.Open(self)
	if err != nil {
		return err
	}
	defer src.Close()
	return writeFileAtomic(layout.HelperPath, src, 0o755)
}

// registerRuntime adds or replaces runtimes.<name> in daemon.json,
// preserving every other setting. It reports whether the file changed.
func registerRuntime(name, runsc string) (bool, error) {
	cfg := map[string]any{}
	data, err := os.ReadFile(layout.DaemonJSON)
	switch {
	case err == nil && len(bytes.TrimSpace(data)) > 0:
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&cfg); err != nil {
			return false, fmt.Errorf("%s: %w", layout.DaemonJSON, err)
		}
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return false, err
	}
	runtimes, ok := cfg["runtimes"].(map[string]any)
	if cfg["runtimes"] != nil && !ok {
		return false, fmt.Errorf("%s: runtimes is not an object", layout.DaemonJSON)
	}
	if runtimes == nil {
		runtimes = map[string]any{}
	}
	args := make([]any, len(layout.RunscArgs))
	for i, a := range layout.RunscArgs {
		args[i] = a
	}
	want := map[string]any{"path": runsc, "runtimeArgs": args}
	if reflect.DeepEqual(runtimes[name], want) {
		return false, nil
	}
	if len(data) > 0 {
		if _, err := os.Stat(layout.DaemonJSON + ".omp-sbx.bak"); errors.Is(err, fs.ErrNotExist) {
			if err := writeFileAtomic(layout.DaemonJSON+".omp-sbx.bak", bytes.NewReader(data), 0o644); err != nil {
				return false, err
			}
		}
	}
	runtimes[name] = want
	cfg["runtimes"] = runtimes
	out, err := json.MarshalIndent(cfg, "", "    ")
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(layout.DaemonJSON), 0o755); err != nil {
		return false, err
	}
	return true, writeFileAtomic(layout.DaemonJSON, bytes.NewReader(append(out, '\n')), 0o644)
}

func restartDocker(ctx context.Context) error {
	conn, err := dbus.NewSystemConnectionContext(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	done := make(chan string, 1)
	if _, err := conn.RestartUnitContext(ctx, "docker.service", "replace", done); err != nil {
		return err
	}
	select {
	case res := <-done:
		if res != "done" {
			return fmt.Errorf("restart docker.service: %s", res)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
