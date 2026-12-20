package sbx

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	ompsbx "omp-sbx"
	"omp-sbx/internal/layout"
	"omp-sbx/internal/scope"

	"golang.org/x/term"
)

// Route is one allowlisted upstream endpoint.
type Route struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

// Provider is a model provider profile: providers/<name>.json plus the
// agent-side omp models template providers/<name>.models.yml. Profiles in
// $XDG_CONFIG_HOME/omp-sbx/providers/ take precedence over built-in ones.
type Provider struct {
	ID            string  `json:"id"`
	UpstreamHost  string  `json:"upstreamHost"`
	Routes        []Route `json:"routes"`
	HealthPath    string  `json:"healthPath"`
	AuthStyle     string  `json:"authStyle"` // bearer | x-api-key
	AgentBasePath string  `json:"agentBasePath"`
	DefaultModel  string  `json:"defaultModel"`
	KeyPrefix     string  `json:"keyPrefix,omitempty"` // warn (not fail) when a stored key lacks it
	// ForwardHeaders are agent request headers the proxy passes upstream
	// besides Content-Type and Accept (e.g. a required API version header).
	// Every other agent header is dropped.
	ForwardHeaders []string `json:"forwardHeaders,omitempty"`

	modelsTemplate string
}

const baseURLPlaceholder = "{{BASE_URL}}"

// validName accepts provider names that are safe as file names and ids.
func validName(s string) bool {
	if s == "" || len(s) > 32 || s[0] == '-' || s[0] == '_' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// validURLPath accepts absolute paths of unreserved characters with no
// empty, "." or ".." segments, so they embed verbatim in nginx and URLs.
func validURLPath(p string) bool {
	if len(p) < 2 || len(p) > 256 || p[0] != '/' {
		return false
	}
	for i := range len(p) {
		c := p[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._~-/", c) >= 0) {
			return false
		}
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

var httpMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}

// proxyOwnedHeaders are set or managed by the proxy itself; a profile cannot
// forward the agent's values for them.
var proxyOwnedHeaders = []string{
	"accept", "authorization", "connection", "content-length", "content-type", "cookie", "expect",
	"host", "keep-alive", "proxy-authorization", "te", "transfer-encoding", "upgrade", "user-agent", "x-api-key",
}

// validHeaderName accepts header names that embed verbatim in nginx and map
// onto an nginx $http_ variable.
func validHeaderName(h string) bool {
	if h == "" || len(h) > 64 || h[0] == '-' {
		return false
	}
	for i := range len(h) {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func readProviderFile(cfg *Config, name string) ([]byte, string, error) {
	user := filepath.Join(cfg.ConfigDir, "providers", name)
	if b, err := os.ReadFile(user); err == nil {
		return b, user, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, user, err
	}
	b, err := fs.ReadFile(ompsbx.Assets, "providers/"+name)
	return b, "builtin:providers/" + name, err
}

// LoadProvider reads and validates a provider profile.
func LoadProvider(cfg *Config, name string) (*Provider, error) {
	if !validName(name) {
		return nil, fmt.Errorf("invalid provider name %q", name)
	}
	data, src, err := readProviderFile(cfg, name+".json")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("unknown provider %q (no providers/%s.json)", name, name)
		}
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	p := &Provider{}
	if err := dec.Decode(p); err != nil {
		return nil, fmt.Errorf("%s: %w", src, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%s: trailing data", src)
	}
	if err := p.validate(name); err != nil {
		return nil, fmt.Errorf("%s: %w", src, err)
	}
	tmpl, src, err := readProviderFile(cfg, name+".models.yml")
	if err != nil {
		return nil, fmt.Errorf("provider %s: models template: %w", name, err)
	}
	if !bytes.Contains(tmpl, []byte(baseURLPlaceholder)) {
		return nil, fmt.Errorf("%s: missing %s", src, baseURLPlaceholder)
	}
	p.modelsTemplate = string(tmpl)
	return p, nil
}

func (p *Provider) validate(name string) error {
	if p.ID != name {
		return fmt.Errorf("id %q must equal the file name %q", p.ID, name)
	}
	if !scope.ValidHostname(p.UpstreamHost) {
		return fmt.Errorf("invalid upstreamHost %q", p.UpstreamHost)
	}
	if len(p.Routes) == 0 {
		return fmt.Errorf("routes must not be empty")
	}
	for i, r := range p.Routes {
		if !slices.Contains(httpMethods, r.Method) {
			return fmt.Errorf("routes[%d]: method %q not in %v", i, r.Method, httpMethods)
		}
		if !validURLPath(r.Path) {
			return fmt.Errorf("routes[%d]: invalid path %q", i, r.Path)
		}
		if slices.ContainsFunc(p.Routes[:i], func(o Route) bool { return o.Path == r.Path }) {
			return fmt.Errorf("routes[%d]: duplicate path %q (one method per path)", i, r.Path)
		}
	}
	if !slices.Contains(p.Routes, Route{"GET", p.HealthPath}) {
		return fmt.Errorf("healthPath %q must be one of the GET routes", p.HealthPath)
	}
	if p.AuthStyle != "bearer" && p.AuthStyle != "x-api-key" {
		return fmt.Errorf("authStyle must be bearer or x-api-key")
	}
	if !validURLPath(p.AgentBasePath) {
		return fmt.Errorf("invalid agentBasePath %q", p.AgentBasePath)
	}
	if !strings.HasPrefix(p.DefaultModel, p.ID+"/") {
		return fmt.Errorf("defaultModel must start with %q", p.ID+"/")
	}
	for i, h := range p.ForwardHeaders {
		lh := strings.ToLower(h)
		if !validHeaderName(h) || slices.Contains(proxyOwnedHeaders, lh) {
			return fmt.Errorf("forwardHeaders[%d]: %q is not a forwardable header name", i, h)
		}
		if slices.ContainsFunc(p.ForwardHeaders[:i], func(o string) bool { return strings.EqualFold(o, h) }) {
			return fmt.Errorf("forwardHeaders[%d]: duplicate %q", i, h)
		}
	}
	return nil
}

// ModelsYML renders the agent's omp models.yml for the given gateway URL.
func (p *Provider) ModelsYML(baseURL string) string {
	return strings.ReplaceAll(p.modelsTemplate, baseURLPlaceholder, baseURL)
}

// validKey restricts keys to bytes that cannot break out of an nginx
// double-quoted string or introduce a $variable.
func validKey(k string) bool {
	if len(k) < 8 || len(k) > 512 {
		return false
	}
	for i := range len(k) {
		c := k[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._~+/=-", c) >= 0) {
			return false
		}
	}
	return true
}

func validToken(t string) bool {
	b, err := hex.DecodeString(t)
	return err == nil && len(b) == 32
}

// NginxConf renders the proxy's server config. Only the exact allowlisted
// method+path pairs are forwarded; every other request gets 403.
func (p *Provider) NginxConf(token, key string) (string, error) {
	if !validKey(key) {
		return "", errors.New("key contains characters omp-sbx cannot embed safely")
	}
	if !validToken(token) {
		return "", errors.New("internal: malformed capability token")
	}
	h := p.UpstreamHost
	// Agent headers are not passed upstream (proxy_pass_request_headers off):
	// only the content headers, the profile's ForwardHeaders and the key. An
	// agent-chosen header can otherwise switch on provider features such as
	// server-side fetches, or pick another account.
	var hdrs strings.Builder
	hdrs.WriteString("    proxy_pass_request_headers off;\n")
	hdrs.WriteString("    proxy_set_header Content-Type $http_content_type;\n")
	hdrs.WriteString("    proxy_set_header Accept $http_accept;\n")
	hdrs.WriteString("    proxy_set_header User-Agent omp-sbx;\n")
	for _, f := range p.ForwardHeaders {
		fmt.Fprintf(&hdrs, "    proxy_set_header %s $http_%s;\n", f, strings.ReplaceAll(strings.ToLower(f), "-", "_"))
	}
	if p.AuthStyle == "x-api-key" {
		fmt.Fprintf(&hdrs, "    proxy_set_header x-api-key \"%s\";\n", key)
	} else {
		fmt.Fprintf(&hdrs, "    proxy_set_header Authorization \"Bearer %s\";\n", key)
	}
	auth := hdrs.String()
	var b strings.Builder
	fmt.Fprintf(&b, `server_tokens off;
map_hash_bucket_size 128;
log_format sbx '$time_iso8601 $remote_addr "$request_method $uri" $status $body_bytes_sent $request_time up=$upstream_status q="$args" in=$request_length';
map $http_authorization $sbx_bearer { default 0; "Bearer %[1]s" 1; }
map $http_x_api_key $sbx_xkey { default 0; "%[1]s" 1; }
map "$sbx_bearer$sbx_xkey" $sbx_ok { default 0; ~1 1; }
upstream sbx_upstream { server %[2]s:443; keepalive 16; }
server {
  listen %[3]d;
  access_log /dev/stdout sbx;
  client_max_body_size 64m;
  location = /healthz { return 200 "ok\n"; }
`, token, h, layout.ProxyPort)
	for _, r := range p.Routes {
		// Exact comparison: limit_except GET would also admit HEAD.
		fmt.Fprintf(&b, `  location = %[1]s {
    if ($request_method != %[2]s) { return 403; }
    if ($sbx_ok = 0) { return 403; }
    proxy_pass https://sbx_upstream%[1]s$is_args$args;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host %[3]s;
%[4]s    proxy_ssl_server_name on;
    proxy_ssl_name %[3]s;
    proxy_ssl_verify on;
    proxy_ssl_verify_depth 3;
    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
    proxy_ssl_protocols TLSv1.2 TLSv1.3;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 600s;
    proxy_send_timeout 600s;
  }
`, r.Path, r.Method, h, auth)
	}
	b.WriteString("  location / { return 403; }\n}\n")
	return b.String(), nil
}

func keyPath(cfg *Config, provider string) string {
	return filepath.Join(cfg.KeysDir(), provider+".key")
}

// readKey loads and re-validates a stored provider key.
func readKey(cfg *Config, provider string) (string, error) {
	b, err := os.ReadFile(keyPath(cfg, provider))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("no key for %s; run: omp-sbx key set %s", provider, provider)
		}
		return "", err
	}
	k := strings.TrimSpace(string(b))
	if !validKey(k) {
		return "", fmt.Errorf("stored %s key is malformed; run: omp-sbx key set %s", provider, provider)
	}
	return k, nil
}

func storeKey(cfg *Config, p *Provider, key string) error {
	key = strings.TrimSpace(key)
	if !validKey(key) {
		return errors.New("key contains characters omp-sbx cannot embed safely")
	}
	if p.KeyPrefix != "" && !strings.HasPrefix(key, p.KeyPrefix) {
		Warnf("%s keys usually start with %q", p.ID, p.KeyPrefix)
	}
	f, err := os.CreateTemp(cfg.KeysDir(), ".key-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(key + "\n"); err != nil {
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
	if err := os.Rename(f.Name(), keyPath(cfg, p.ID)); err != nil {
		return err
	}
	Logf("stored %s key in %s", p.ID, keyPath(cfg, p.ID))
	return nil
}

// KeySet stores a key read from the terminal (no echo) or from stdin.
func KeySet(ctx context.Context, cfg *Config, provider string) error {
	p, err := LoadProvider(cfg, provider)
	if err != nil {
		return err
	}
	var key string
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		fmt.Fprintf(os.Stderr, "%s API key: ", provider)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		key = string(b)
	} else {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return err
		}
		key = string(b)
	}
	return storeKey(cfg, p, key)
}

// KeyImport copies the host omp's stored credential for the provider, as
// printed by `omp token <provider>` (omp's interface for exporting keys).
func KeyImport(ctx context.Context, cfg *Config, provider string) error {
	p, err := LoadProvider(cfg, provider)
	if err != nil {
		return err
	}
	c := exec.CommandContext(ctx, "omp", "token", provider)
	var stdout, stderr bytes.Buffer
	c.Stdout, c.Stderr = &stdout, &stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("omp token %s: %v: %s (use: omp-sbx key set %s)", provider, err, strings.TrimSpace(stderr.String()), provider)
	}
	return storeKey(cfg, p, stdout.String())
}
