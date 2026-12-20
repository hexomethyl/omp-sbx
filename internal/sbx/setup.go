package sbx

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/moby/moby/api/types/build"
	"github.com/moby/moby/client"
	"github.com/moby/moby/client/pkg/jsonmessage"
	"golang.org/x/term"

	ompsbx "omp-sbx"
	"omp-sbx/internal/layout"
)

// Setup installs the root helper and registers the gVisor runtime by running
// the freshly built helper (next to this binary) once through sudo.
func Setup(ctx context.Context, cfg *Config, yes bool) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	helper := filepath.Join(filepath.Dir(self), "omp-sbx-priv")
	if _, err := os.Stat(helper); err != nil {
		return fmt.Errorf("%s not found; build both binaries with: make build", helper)
	}
	runsc, err := exec.LookPath("runsc")
	if err != nil {
		return errors.New("runsc not found in PATH; install gVisor first")
	}
	if runsc, err = filepath.EvalSymlinks(runsc); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "This installs the omp-sbx root helper, registers the %s runtime (%s) in /etc/docker/daemon.json,\n", cfg.Runtime, runsc)
	fmt.Fprintf(os.Stderr, "removes the passwordless sudo rule older versions installed (%s),\n", layout.LegacySudoersPath)
	fmt.Fprintln(os.Stderr, "and restarts Docker if the runtime registration changed (running containers stop).")
	if !yes {
		fmt.Fprint(os.Stderr, "Continue? [y/N] ")
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			return errors.New("aborted")
		}
	}
	c := exec.CommandContext(ctx, "sudo", helper, "install", "--runtime", cfg.Runtime, "--runsc", runsc, "--restart-docker")
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	// A stale omp-sbx-priv next to this binary would install cleanly and
	// only be refused at the next run.
	if err := checkHelper(); err != nil {
		return fmt.Errorf("after install: %w", err)
	}
	if err := checkHelperProtocol(ctx); err != nil {
		return fmt.Errorf("after install: %w (rebuild both binaries with: make build)", err)
	}
	d, err := newDocker()
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.checkDaemon(ctx, cfg.Runtime); err != nil {
		return fmt.Errorf("after install: %w", err)
	}
	Logf("runtime %s registered", cfg.Runtime)
	return nil
}

// Build builds both images from the embedded build contexts. It uses the
// Engine's classic builder, which needs no BuildKit session.
func Build(ctx context.Context, cfg *Config, noCache bool) error {
	d, err := newDocker()
	if err != nil {
		return err
	}
	defer d.Close()
	date := time.Now().Format("20060102")
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	builds := []struct {
		dir, ref string
		args     map[string]*string
	}{
		{"images/proxy", cfg.ProxyImage, nil},
		{"images/agent", cfg.AgentImage, map[string]*string{
			"AGENT_UID": &uid, "AGENT_GID": &gid, "EXTRA_PACKAGES": &cfg.ExtraPackages,
		}},
	}
	for _, b := range builds {
		tarball, err := tarContext(b.dir)
		if err != nil {
			return err
		}
		Logf("building %s", b.ref)
		res, err := d.c.ImageBuild(ctx, bytes.NewReader(tarball), client.ImageBuildOptions{
			Tags:        []string{b.ref, repoOf(b.ref) + ":" + date},
			NoCache:     noCache,
			PullParent:  true,
			Remove:      true,
			ForceRemove: true,
			BuildArgs:   b.args,
			Version:     build.BuilderV1,
		})
		if err != nil {
			return fmt.Errorf("build %s: %w", b.ref, err)
		}
		fd := os.Stderr.Fd()
		err = jsonmessage.DisplayJSONMessagesStream(res.Body, os.Stderr, fd, term.IsTerminal(int(fd)), nil)
		res.Body.Close()
		if err != nil {
			return fmt.Errorf("build %s: %w", b.ref, err)
		}
	}
	return nil
}

// repoOf strips the tag from an image reference (registry ports kept).
func repoOf(ref string) string {
	slash := strings.LastIndexByte(ref, '/')
	if i := strings.LastIndexByte(ref, ':'); i > slash {
		return ref[:i]
	}
	return ref
}

// tarContext packs an embedded image directory as a build context.
func tarContext(dir string) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	err := fs.WalkDir(ompsbx.Assets, dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		data, err := fs.ReadFile(ompsbx.Assets, p)
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(p, dir+"/")
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
