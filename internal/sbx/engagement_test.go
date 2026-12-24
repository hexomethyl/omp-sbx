package sbx

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	ompsbx "omp-sbx"
)

func TestROETemplate(t *testing.T) {
	eng := t.TempDir()
	embedded, err := fs.ReadFile(ompsbx.Assets, "templates/ROE.md")
	if err != nil {
		t.Fatal(err)
	}
	tmpl, err := loadROE(eng)
	if err != nil || tmpl != string(embedded) {
		t.Fatalf("loadROE without ROE.md = %q, %v; want the embedded template", tmpl, err)
	}
	if missing := roeMissing(tmpl); len(missing) != 0 {
		t.Errorf("embedded template lacks %v", missing)
	}
	// Every placeholder in the template is one run fills.
	if roe := renderROE(tmpl, roeValues{"x", "x", "x", "x", "x", "x"}); strings.Contains(roe, "{{") {
		t.Errorf("rendered template keeps a placeholder:\n%s", roe)
	}

	path := filepath.Join(eng, "ROE.md")
	if err := os.WriteFile(path, []byte("custom {{SCOPE}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := loadROE(eng)
	if err != nil || got != "custom {{SCOPE}}\n" {
		t.Fatalf("loadROE = %q, %v; want the engagement's ROE.md", got, err)
	}
	want := []string{"{{RUN_ID}}", "{{EGRESS}}", "{{WORK}}", "{{MAX_TIME}}", "{{BRIEF}}"}
	if missing := roeMissing(got); !slices.Equal(missing, want) {
		t.Errorf("roeMissing = %v, want %v", missing, want)
	}

	// omp ignores an empty RULES.md: the agent would run without rules or brief.
	if err := os.WriteFile(path, []byte(" \n\t\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadROE(eng); err == nil {
		t.Error("loadROE accepted a whitespace-only ROE.md")
	}
}

func TestNewKeepsExistingFiles(t *testing.T) {
	eng := filepath.Join(t.TempDir(), "eng")
	if err := New(eng); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"scope.txt", "brief.md", "ROE.md"} {
		if _, err := os.Stat(filepath.Join(eng, name)); err != nil {
			t.Fatal(err)
		}
	}
	brief, roe := filepath.Join(eng, "brief.md"), filepath.Join(eng, "ROE.md")
	if err := os.WriteFile(brief, []byte("mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(roe); err != nil {
		t.Fatal(err)
	}
	if err := New(eng); err != nil {
		t.Fatalf("New on an existing engagement: %v", err)
	}
	if _, err := os.Stat(roe); err != nil {
		t.Errorf("ROE.md not recreated: %v", err)
	}
	if b, err := os.ReadFile(brief); err != nil || string(b) != "mine\n" {
		t.Errorf("brief.md = %q, %v; want it kept", b, err)
	}
}
