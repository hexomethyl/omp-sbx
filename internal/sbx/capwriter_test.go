package sbx

import (
	"bytes"
	"testing"
)

func TestCapWriter(t *testing.T) {
	var buf bytes.Buffer
	c := newCapWriter(&buf, 10)
	for _, p := range []string{"abcd", "efgh", "ijkl", "mnop"} {
		if n, err := c.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("Write(%q) = %d, %v; want a full write", p, n, err)
		}
	}
	if buf.String() != "abcdefghij" {
		t.Errorf("passed %q, want the first 10 bytes", buf.String())
	}
	if c.dropped != 6 {
		t.Errorf("dropped = %d, want 6", c.dropped)
	}
}
