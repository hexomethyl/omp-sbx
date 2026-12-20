package sbx

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckLocalDaemon(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "docker.sock") // owned by the test's uid, like a forwarded socket
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// Only the host daemon's socket passes, however it is reached; a link to
	// any other socket does not, whoever owns that socket.
	link := filepath.Join(dir, "docker-link.sock")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"tcp://10.0.0.5:2375", "ssh://user@remote", "npipe:////./pipe/docker_engine",
		"unix://" + filepath.Join(dir, "missing"), "unix://" + file, "unix://" + link} {
		if err := checkLocalDaemon(host); err == nil {
			t.Errorf("accepted %s", host)
		}
	}
	if os.Getuid() != 0 {
		if err := checkLocalDaemon("unix://" + sock); err == nil {
			t.Errorf("accepted a socket owned by uid %d", os.Getuid())
		}
	}
	if _, err := os.Stat(localDockerSocket); err != nil {
		t.Skipf("no local Docker daemon: %v", err)
	}
	// The default DOCKER_HOST goes through the /var/run symlink.
	if err := checkLocalDaemon("unix:///var/run/docker.sock"); err != nil {
		t.Errorf("host daemon socket rejected: %v", err)
	}
}

func TestHealthClientDoesNotFollowRedirects(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect followed to %s (Authorization %q)", r.URL, r.Header.Get("Authorization"))
	}))
	defer elsewhere.Close()
	proxy := httptest.NewServer(http.RedirectHandler(elsewhere.URL+"/v1/models", http.StatusFound))
	defer proxy.Close()
	status, err := httpStatus(t.Context(), healthClient(), proxy.URL+"/v1/models", "Bearer token")
	if err != nil || status != http.StatusFound {
		t.Errorf("status %d, %v; want the 302 itself", status, err)
	}
}
