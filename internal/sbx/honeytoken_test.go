package sbx

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"

	"omp-sbx/internal/layout"
)

// tcpFrame builds an Ethernet/IPv4/TCP frame from 10.0.0.<src>:sport to
// 10.0.0.<dst>:dport, followed by pad as Ethernet padding (outside the IP
// total length).
func tcpFrame(src, dst byte, sport, dport uint16, flags byte, payload, pad string) []byte {
	b := make([]byte, 14+20+20+len(payload)+len(pad))
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+20+len(payload)))
	ip[9] = 6
	copy(ip[12:], []byte{10, 0, 0, src})
	copy(ip[16:], []byte{10, 0, 0, dst})
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:], sport)
	binary.BigEndian.PutUint16(tcp[2:], dport)
	tcp[12] = 5 << 4
	tcp[13] = flags
	copy(tcp[20:], payload+pad)
	return b
}

const tok0, tok1 = "abcdefghijklmnopqrst", "zyxwvutsrqponmlkjihg"

// newTestTripwire records token trips by index and fragment trips as -1.
func newTestTripwire() (*tripwire, *[]int) {
	var trips []int
	return newTripwire([]string{tok0, tok1}, func(i int) { trips = append(trips, i) },
		func() { trips = append(trips, -1) }), &trips
}

func TestTripwireTripsOnFragments(t *testing.T) {
	for name, fragField := range map[string]uint16{"first fragment": 0x2000, "later fragment": 0x0003} {
		tw, trips := newTestTripwire()
		f := tcpFrame(10, 2, 40000, layout.ProxyPort, 0x18, tok0[:10], "")
		binary.BigEndian.PutUint16(f[14+6:], fragField)
		tw.frame(f)
		if len(*trips) != 1 || (*trips)[0] != -1 {
			t.Errorf("%s: trips = %v, want [-1]", name, *trips)
		}
	}
	tw, trips := newTestTripwire()
	f := tcpFrame(10, 2, 40000, layout.ProxyPort, 0x18, "hello", "")
	binary.BigEndian.PutUint16(f[14+6:], 0x4000) // DF alone is not a fragment
	tw.frame(f)
	if len(*trips) != 0 {
		t.Errorf("DF segment tripped: %v", *trips)
	}
}

func TestTripwireTokenSplitAcrossSegments(t *testing.T) {
	tw, trips := newTestTripwire()
	tw.frame(tcpFrame(10, 2, 40000, layout.ProxyPort, 0x18, `{"content":"ls: zyxwvutsr`, ""))
	tw.frame(tcpFrame(10, 2, 40000, layout.ProxyPort, 0x18, `qponmlkjihg.key"}`, ""))
	if len(*trips) != 1 || (*trips)[0] != 1 {
		t.Fatalf("trips = %v, want [1]", *trips)
	}
	tw.frame(tcpFrame(10, 2, 40000, layout.ProxyPort, 0x18, tok0, ""))
	if len(*trips) != 1 {
		t.Errorf("tripped again after the first trip: %v", *trips)
	}
}

func TestTripwireIgnoresResponsesAndOtherFlows(t *testing.T) {
	tw, trips := newTestTripwire()
	// The proxy's answer carries a token only if the request already did.
	tw.frame(tcpFrame(2, 10, layout.ProxyPort, 40000, 0x18, tok0, ""))
	// Halves of a token on two different connections are not one token.
	tw.frame(tcpFrame(10, 2, 40000, layout.ProxyPort, 0x18, tok0[:10], ""))
	tw.frame(tcpFrame(10, 2, 40001, layout.ProxyPort, 0x18, tok0[10:], ""))
	// Traffic to other ports is not the model channel.
	tw.frame(tcpFrame(10, 3, 40002, 80, 0x18, tok0, ""))
	// Ethernet padding past the IP total length is not payload.
	tw.frame(tcpFrame(10, 2, 40003, layout.ProxyPort, 0x18, tok0[:11], tok0[11:]))
	// A closed connection's tail does not join the next one on the same ports.
	tw.frame(tcpFrame(10, 2, 40004, layout.ProxyPort, 0x19, tok1[:10], ""))
	tw.frame(tcpFrame(10, 2, 40004, layout.ProxyPort, 0x18, tok1[10:], ""))
	if len(*trips) != 0 {
		t.Fatalf("false trips: %v", *trips)
	}
	tw.frame(tcpFrame(10, 2, 40001, layout.ProxyPort, 0x18, "x"+tok0+"y", ""))
	if len(*trips) != 1 || (*trips)[0] != 0 {
		t.Fatalf("trips = %v, want [0]", *trips)
	}
}

func TestRotateHoneytokensKeepsAReplacedStore(t *testing.T) {
	cfg := &Config{Home: t.TempDir()}
	old, err := loadHoneytokens(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := rotateHoneytokens(cfg, old); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(honeytokenPath(cfg)); !os.IsNotExist(err) {
		t.Fatalf("store not rotated: %v", err)
	}
	fresh, err := loadHoneytokens(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// A second run that planted the old tokens trips later.
	if err := rotateHoneytokens(cfg, old); err != nil {
		t.Fatal(err)
	}
	if now, err := loadHoneytokens(cfg); err != nil || strings.Join(now, ",") != strings.Join(fresh, ",") {
		t.Errorf("a late trip with old tokens replaced the fresh store: %q, %v; want %q", now, err, fresh)
	}
}

func TestLoadHoneytokens(t *testing.T) {
	cfg := &Config{Home: t.TempDir()}
	a, err := loadHoneytokens(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(honeytokenPlaces) || a[0][0] == a[1][0] {
		t.Fatalf("tokens %q: want %d tokens with distinct first characters", a, len(honeytokenPlaces))
	}
	st, err := os.Stat(honeytokenPath(cfg))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("store: %v, mode %v; want 0600", err, st.Mode().Perm())
	}
	if b, err := loadHoneytokens(cfg); err != nil || strings.Join(b, ",") != strings.Join(a, ",") {
		t.Fatalf("reload: %q, %v; want %q", b, err, a)
	}
	if err := os.WriteFile(honeytokenPath(cfg), []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := loadHoneytokens(cfg); err != nil || !validHoneytoken(c[0]) || c[0] == a[0] {
		t.Fatalf("malformed store: got %q, %v; want fresh tokens", c, err)
	}
}
