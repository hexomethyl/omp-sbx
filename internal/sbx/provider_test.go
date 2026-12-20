package sbx

import (
	"strings"
	"testing"
)

const testToken = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func builtinCynos(t *testing.T) *Provider {
	t.Helper()
	p, err := LoadProvider(&Config{ConfigDir: t.TempDir()}, "cynos")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNginxConfRejectsInjection(t *testing.T) {
	p := builtinCynos(t)
	for _, key := range []string{
		`sk-cy-abc"; proxy_pass http://evil;`, // quote breakout
		"sk-cy-$http_cookie",                  // nginx variable
		"sk-cy-abc def",                       // whitespace
		"sk-cy-abc\nlocation",                 // newline
		"short",                               // too short
	} {
		if _, err := p.NginxConf(testToken, key); err == nil {
			t.Errorf("accepted key %q", key)
		}
	}
	if _, err := p.NginxConf(`x" 1; }`, "sk-cy-validkey123"); err == nil {
		t.Error("accepted malformed token")
	}
}

func TestNginxConfOnlyAllowlistedRoutes(t *testing.T) {
	conf, err := builtinCynos(t).NginxConf(testToken, "sk-cy-validkey123")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"location = /v1/chat/completions {\n    if ($request_method != POST) { return 403; }",
		"location = /v1/models {\n    if ($request_method != GET) { return 403; }",
		"proxy_pass https://sbx_upstream/v1/chat/completions$is_args$args;",
		`proxy_set_header Authorization "Bearer sk-cy-validkey123";`,
		"location / { return 403; }",
		"proxy_ssl_verify on;",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config lacks %q", want)
		}
	}
	if n := strings.Count(conf, "location = /v1/"); n != 2 {
		t.Errorf("got %d API locations, want 2", n)
	}
}

// locationBlock returns the body of the exact-match location for path.
func locationBlock(t *testing.T, conf, path string) string {
	t.Helper()
	start := strings.Index(conf, "location = "+path+" {")
	if start < 0 {
		t.Fatalf("config has no location for %s", path)
	}
	end := strings.Index(conf[start:], "\n  }\n")
	if end < 0 {
		t.Fatalf("unterminated location for %s", path)
	}
	return conf[start : start+end]
}

// TestNginxConfExactMethod: limit_except GET also admits HEAD, so each route
// must compare the method exactly.
func TestNginxConfExactMethod(t *testing.T) {
	conf, err := builtinCynos(t).NginxConf(testToken, "sk-cy-validkey123")
	if err != nil {
		t.Fatal(err)
	}
	for path, method := range map[string]string{"/v1/models": "GET", "/v1/chat/completions": "POST"} {
		want := "if ($request_method != " + method + ") { return 403; }"
		if !strings.Contains(locationBlock(t, conf, path), want) {
			t.Errorf("location %s lacks %q", path, want)
		}
	}
	if strings.Contains(conf, "limit_except") {
		t.Error("config still uses limit_except, which lets HEAD through on GET routes")
	}
}

// TestNginxConfLogsQueryAndLength: forwarded query strings and request sizes
// must reach proxy.log.
func TestNginxConfLogsQueryAndLength(t *testing.T) {
	conf, err := builtinCynos(t).NginxConf(testToken, "sk-cy-validkey123")
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(conf, "\n") {
		if strings.HasPrefix(l, "log_format sbx ") {
			line = l
		}
	}
	for _, want := range []string{`q="$args"`, "in=$request_length"} {
		if !strings.Contains(line, want) {
			t.Errorf("log_format sbx lacks %q: %s", want, line)
		}
	}
}

// TestNginxConfDropsAgentHeaders: an agent-chosen header must not reach the
// provider, where it could switch on server-side features or another account.
func TestNginxConfDropsAgentHeaders(t *testing.T) {
	p := builtinCynos(t)
	p.ForwardHeaders = []string{"Anthropic-Version"}
	conf, err := p.NginxConf(testToken, "sk-cy-validkey123")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/models", "/v1/chat/completions"} {
		loc := locationBlock(t, conf, path)
		for _, want := range []string{
			"proxy_pass_request_headers off;",
			"proxy_set_header Content-Type $http_content_type;",
			"proxy_set_header Accept $http_accept;",
			"proxy_set_header Anthropic-Version $http_anthropic_version;",
			`proxy_set_header Authorization "Bearer sk-cy-validkey123";`,
		} {
			if !strings.Contains(loc, want) {
				t.Errorf("location %s lacks %q", path, want)
			}
		}
		for _, l := range strings.Split(loc, "\n") {
			if strings.Contains(l, "$http_") && !strings.Contains(l, "$http_content_type") &&
				!strings.Contains(l, "$http_accept") && !strings.Contains(l, "$http_anthropic_version") {
				t.Errorf("location %s forwards an agent header: %s", path, strings.TrimSpace(l))
			}
		}
	}
}

func TestProviderValidation(t *testing.T) {
	base := func() Provider {
		return Provider{
			ID: "x", UpstreamHost: "api.example.com", Routes: []Route{{"GET", "/v1/models"}},
			HealthPath: "/v1/models", AuthStyle: "bearer", AgentBasePath: "/v1", DefaultModel: "x/m",
		}
	}
	bad := map[string]func(*Provider){
		"traversal path":     func(p *Provider) { p.Routes = append(p.Routes, Route{"POST", "/v1/../admin"}) },
		"nginx metachar":     func(p *Provider) { p.Routes = append(p.Routes, Route{"POST", "/v1/x;"}) },
		"unknown method":     func(p *Provider) { p.Routes[0].Method = "TRACE" },
		"health not GET":     func(p *Provider) { p.HealthPath = "/v1/other" },
		"host with port":     func(p *Provider) { p.UpstreamHost = "api.example.com:8443" },
		"model of other":     func(p *Provider) { p.DefaultModel = "y/m" },
		"auth style":         func(p *Provider) { p.AuthStyle = "basic" },
		"duplicate path":     func(p *Provider) { p.Routes = append(p.Routes, Route{"POST", "/v1/models"}) },
		"empty route set":    func(p *Provider) { p.Routes = nil },
		"id/file mismatch":   func(p *Provider) { p.ID = "other" },
		"base path relative": func(p *Provider) { p.AgentBasePath = "v1" },
		"forward auth":       func(p *Provider) { p.ForwardHeaders = []string{"Authorization"} },
		"forward key":        func(p *Provider) { p.ForwardHeaders = []string{"X-Api-Key"} },
		"forward length":     func(p *Provider) { p.ForwardHeaders = []string{"content-length"} },
		"forward metachar":   func(p *Provider) { p.ForwardHeaders = []string{"x-a;b"} },
		"forward duplicate":  func(p *Provider) { p.ForwardHeaders = []string{"x-v", "X-V"} },
	}
	ok := base()
	if err := ok.validate("x"); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	for name, mutate := range bad {
		p := base()
		mutate(&p)
		if err := p.validate("x"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseKV(t *testing.T) {
	got, err := parseKV([]byte("# c\nexport A=1\nB=\"two words\" # note\nC='$(rm -rf /)'\nD=bare # note\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"A": "1", "B": "two words", "C": "$(rm -rf /)", "D": "bare"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s=%q, want %q", k, got[k], v)
		}
	}
	for _, in := range []string{"A=\"open\n", "1A=x\n", "A=\"x\" y\n", "noequals\n"} {
		if _, err := parseKV([]byte(in)); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]int{"4h": 14400, "30m": 1800, "90s": 90, "3600": 3600, "1h30m": 5400} {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("%s: got %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"0", "-5m", "1.5s", "500ms", "4d", "", "h"} {
		if _, err := ParseDuration(in); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}
