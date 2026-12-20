package priv

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"

	"omp-sbx/internal/layout"
)

// frame builds an Ethernet/IPv4 frame with ihlWords 32-bit header words and
// a transport header carrying sport and dport.
func frame(ethertype uint16, proto byte, ihlWords int, fragOff uint16, sport, dport uint16) []byte {
	ihl := ihlWords * 4
	b := make([]byte, 14+ihl+20)
	binary.BigEndian.PutUint16(b[12:], ethertype)
	ip := b[14:]
	ip[0] = 0x40 | byte(ihlWords)
	binary.BigEndian.PutUint16(ip[2:], uint16(ihl+20))
	binary.BigEndian.PutUint16(ip[6:], fragOff)
	ip[9] = proto
	binary.BigEndian.PutUint16(ip[ihl:], sport)
	binary.BigEndian.PutUint16(ip[ihl+2:], dport)
	return b
}

// TestModelFilter runs the filter in the kernel on a datagram socket pair,
// where it sees each datagram as a frame.
func TestModelFilter(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	f := ModelFilter()
	if err := unix.SetsockoptSockFprog(fds[1], unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
		&unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}); err != nil {
		t.Fatal(err)
	}
	const p = layout.ProxyPort
	for _, c := range []struct {
		name string
		b    []byte
		want bool
	}{
		{"agent to proxy", frame(0x0800, 6, 5, 0, 40000, p), true},
		{"proxy to agent", frame(0x0800, 6, 5, 0, p, 40000), true},
		{"IP options", frame(0x0800, 6, 6, 0, 40000, p), true},
		{"first fragment", frame(0x0800, 6, 5, 0x2000, 40000, p), true},
		{"other TCP port", frame(0x0800, 6, 5, 0, 40000, 80), false},
		{"UDP to proxy port", frame(0x0800, 17, 5, 0, 40000, p), false},
		// Fragments carry no reliable ports; the tripwire must see them all.
		{"later fragment", frame(0x0800, 6, 5, 0x0001, 1, 2), true},
		{"first fragment, other port", frame(0x0800, 6, 5, 0x2000, 40000, 80), true},
		{"UDP fragment", frame(0x0800, 17, 5, 0x2000, 40000, p), false},
		{"not IPv4", frame(0x86dd, 6, 5, 0, 40000, p), false},
	} {
		if err := unix.Send(fds[0], c.b, 0); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, _, err := unix.Recvfrom(fds[1], buf, unix.MSG_DONTWAIT)
		if got := err == nil && n == len(c.b); got != c.want {
			t.Errorf("%s: accepted=%v (n=%d, err=%v), want %v", c.name, got, n, err, c.want)
		}
	}
}
