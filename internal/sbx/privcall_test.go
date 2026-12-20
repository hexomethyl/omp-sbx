package sbx

import (
	"strings"
	"testing"
)

func TestHelperStderrCaptureDropped(t *testing.T) {
	var h helperStderr
	for _, chunk := range []string{"capture-dr", "opped 42\n"} {
		if n, err := h.Write([]byte(chunk)); err != nil || n != len(chunk) {
			t.Fatalf("Write(%q) = %d, %v", chunk, n, err)
		}
	}
	if h.dropped == nil || *h.dropped != 42 {
		t.Fatalf("dropped = %v, want 42", h.dropped)
	}
	if _, err := h.Write([]byte("capture-dropped x\n")); err != nil || *h.dropped != 42 {
		t.Errorf("a malformed count changed dropped to %d", *h.dropped)
	}
	if len(h.pending) != 0 {
		t.Errorf("pending = %q", strings.TrimSpace(string(h.pending)))
	}
}

func TestParseDrops(t *testing.T) {
	if dc, ok := parseDrops("drops 1 2 18446744073709551615\n"); !ok || *dc != (dropCounts{1, 2, 18446744073709551615}) {
		t.Errorf("parseDrops = %v, %v", dc, ok)
	}
	for _, bad := range []string{"drops 1 2\n", "drops -1 2 3\n", "drops 1 2 3", "drops 1 2 3 4\n", "drops 1  2 3\n", "up\n", ""} {
		if _, ok := parseDrops(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}
