// Package priv implements the root helper's long-running monitors and the
// one-time host install. Monitors stream to stdout and exit when stdin
// reaches EOF, so root never writes to a caller-chosen path and the caller
// can stop them without signalling a root process.
package priv

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"golang.org/x/sys/unix"

	"omp-sbx/internal/layout"
)

// ExitOnStdinEOF exits the process once the caller closes our stdin.
func ExitOnStdinEOF() {
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}()
}

// StdinClosed returns a channel closed once the caller closes our stdin.
func StdinClosed() <-chan struct{} {
	c := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(c)
	}()
	return c
}

// StreamDrops follows the kernel log (/dev/kmsg) from now on and writes the
// OSBX-LOGDROP lines for slot n's bridges, one per line:
// "<RFC3339 receive time> <message>".
func StreamDrops(n int, w io.Writer) error {
	if !layout.ValidSlot(n) {
		return fmt.Errorf("invalid slot %d", n)
	}
	f, err := os.Open("/dev/kmsg")
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("seek /dev/kmsg: %w", err)
	}
	needles := [][]byte{
		[]byte(layout.DropLogPrefix + "IN=" + layout.RunBridge(n) + " "),
		[]byte(layout.DropLogPrefix + "IN=" + layout.EgressBridge(n) + " "),
	}
	out := bufio.NewWriter(w)
	buf := make([]byte, 16384)
	for {
		// Each read returns exactly one record: "pri,seq,ts,flags;message\n[ continuation...]".
		m, err := f.Read(buf)
		if errors.Is(err, syscall.EPIPE) {
			continue // records were overwritten before we read them
		}
		if err != nil {
			return err
		}
		rec := buf[:m]
		_, msg, ok := bytes.Cut(rec, []byte{';'})
		if !ok {
			continue
		}
		msg, _, _ = bytes.Cut(msg, []byte{'\n'})
		for _, nd := range needles {
			if bytes.HasPrefix(msg, nd) {
				fmt.Fprintf(out, "%s %s\n", time.Now().UTC().Format(time.RFC3339), msg)
				if err := out.Flush(); err != nil {
					return err
				}
				break
			}
		}
	}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// snaplen covers a whole GSO frame (up to 64 KiB of IP plus link headers).
const snaplen = 1 << 18

// StreamPcap captures every frame on slot n's agent bridge and writes a
// pcap stream until stop is closed.
func StreamPcap(n int, w io.Writer, stop <-chan struct{}) error {
	if !layout.ValidSlot(n) {
		return fmt.Errorf("invalid slot %d", n)
	}
	ifc, err := net.InterfaceByName(layout.RunBridge(n))
	if err != nil {
		return err
	}
	return capture(ifc, nil, w, stop)
}

// ModelFilter is a classic BPF program over Ethernet frames that accepts
// IPv4 TCP segments to or from the proxy port, and every IPv4 TCP fragment:
// later fragments carry no ports, and the tripwire must see that the model
// channel was fragmented.
func ModelFilter() []unix.SockFilter {
	const (
		ldh  = unix.BPF_LD | unix.BPF_H | unix.BPF_ABS
		ldb  = unix.BPF_LD | unix.BPF_B | unix.BPF_ABS
		ldhx = unix.BPF_LD | unix.BPF_H | unix.BPF_IND
		ldxb = unix.BPF_LDX | unix.BPF_B | unix.BPF_MSH
		jeq  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jset = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret  = unix.BPF_RET | unix.BPF_K
	)
	return []unix.SockFilter{
		{Code: ldh, K: 12},                             // 0: ethertype
		{Code: jeq, Jt: 0, Jf: 9, K: unix.ETH_P_IP},    // 1: IPv4, else drop
		{Code: ldb, K: 23},                             // 2: IP protocol
		{Code: jeq, Jt: 0, Jf: 7, K: unix.IPPROTO_TCP}, // 3: TCP, else drop
		{Code: ldh, K: 20},                             // 4: flags + fragment offset
		{Code: jset, Jt: 6, Jf: 0, K: 0x3fff},          // 5: MF or fragment offset: accept
		{Code: ldxb, K: 14},                            // 6: X = IP header length
		{Code: ldhx, K: 14},                            // 7: TCP source port
		{Code: jeq, Jt: 3, Jf: 0, K: layout.ProxyPort}, // 8: accept
		{Code: ldhx, K: 16},                            // 9: TCP destination port
		{Code: jeq, Jt: 1, Jf: 0, K: layout.ProxyPort}, // 10: accept, else drop
		{Code: ret, K: 0},                              // 11: drop
		{Code: ret, K: snaplen},                        // 12: accept
	}
}

// StreamModel captures the model channel, the agent's HTTP to and from the
// proxy port, and writes a pcap stream. The bridge switches those frames
// between the two containers without passing them to the bridge device, so
// it captures on the proxy's bridge port, which carries both directions.
// It must start while the proxy is the bridge's only port, before the agent
// is attached. It runs until stop is closed.
func StreamModel(n int, w io.Writer, stop <-chan struct{}) error {
	if !layout.ValidSlot(n) {
		return fmt.Errorf("invalid slot %d", n)
	}
	br := layout.RunBridge(n)
	ports, err := os.ReadDir("/sys/class/net/" + br + "/brif")
	if err != nil {
		return err
	}
	if len(ports) != 1 {
		return fmt.Errorf("%s has %d ports; want exactly one (the proxy)", br, len(ports))
	}
	ifc, err := net.InterfaceByName(ports[0].Name())
	if err != nil {
		return err
	}
	return capture(ifc, ModelFilter(), w, stop)
}

// capture writes a pcap stream of the frames on ifc that pass filter (all
// frames when filter is nil) until stop is closed or ifc goes away. It then
// reports on stderr, as "capture-dropped N", the frames the kernel dropped
// because the socket buffer was full.
func capture(ifc *net.Interface, filter []unix.SockFilter, w io.Writer, stop <-chan struct{}) error {
	// Protocol 0 receives nothing until bind, so no frame from another
	// interface or one the filter rejects can slip in before both apply.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("packet socket: %w", err)
	}
	defer unix.Close(fd)
	if filter != nil {
		prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
		if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
			return fmt.Errorf("attach filter: %w", err)
		}
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifc.Index}); err != nil {
		return fmt.Errorf("bind %s: %w", ifc.Name, err)
	}
	// A receive timeout lets the loop notice stop while no frames arrive.
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return fmt.Errorf("receive timeout: %w", err)
	}
	// The kernel's drop counter is 32 bits and resets on each read, so it
	// is read at least once a second and summed.
	var dropped uint64
	lastStats := time.Now()
	readStats := func() {
		if st, err := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS); err == nil {
			dropped += uint64(st.Drops)
		}
		lastStats = time.Now()
	}
	defer func() {
		readStats()
		fmt.Fprintf(os.Stderr, "capture-dropped %d\n", dropped)
	}()
	pw := pcapgo.NewWriter(w)
	if err := pw.WriteFileHeader(snaplen, layers.LinkTypeEthernet); err != nil {
		return err
	}
	buf := make([]byte, snaplen)
	// Once stop is closed, write what is already queued (for at most two
	// seconds), then return.
	draining, drainEnd := false, time.Time{}
	for {
		flags := unix.MSG_TRUNC // full frame length even when truncated
		if !draining {
			select {
			case <-stop:
				draining, drainEnd = true, time.Now().Add(2*time.Second)
			default:
			}
		}
		if draining {
			if time.Now().After(drainEnd) {
				return nil
			}
			flags |= unix.MSG_DONTWAIT
		}
		if time.Since(lastStats) >= time.Second {
			readStats()
		}
		length, _, err := unix.Recvfrom(fd, buf, flags)
		if errors.Is(err, unix.EAGAIN) && draining {
			return nil
		}
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if errors.Is(err, unix.ENETDOWN) {
			// The interface went away (teardown removed the proxy or the
			// bridge): the capture is complete.
			return nil
		}
		if err != nil {
			return err
		}
		caplen := min(length, len(buf))
		if err := pw.WritePacket(gopacket.CaptureInfo{
			Timestamp: time.Now(), CaptureLength: caplen, Length: length, InterfaceIndex: ifc.Index,
		}, buf[:caplen]); err != nil {
			return err
		}
	}
}
