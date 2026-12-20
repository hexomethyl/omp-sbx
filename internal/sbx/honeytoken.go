package sbx

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/gopacket/gopacket/pcapgo"

	"omp-sbx/internal/layout"
)

// Honeytokens are random strings planted only where the agent should never
// reach. The agent reaches its model only through the proxy, so anything it
// reads ends up in a model request; seeing a honeytoken there means it read
// past a boundary, and the run's agent is killed.
//
// Index i of the store is planted at honeytokenPlaces[i]. The store file
// holds every token, so reading it reveals token 0 first in check order.
var honeytokenPlaces = []string{
	"state-dir", // only in $OMP_SBX_HOME/honeytokens
	"proxy-dir", // decoy key next to the proxy config (proxy sandbox and host run state)
}

const (
	honeyStateDir = iota
	honeyProxyDir
)

const (
	honeytokenLen      = 20
	honeytokenAlphabet = "abcdefghijklmnopqrstuvwxyz234567" // 32 symbols: byte%32 is unbiased
)

func honeytokenPath(cfg *Config) string { return filepath.Join(cfg.Home, "honeytokens") }

// Removals of the shared store hold this lock and re-check what they remove,
// so a run never deletes a store another run has just replaced. Creation
// needs no lock: link(2) only publishes where no store exists.
func lockHoneytokens(cfg *Config) (*os.File, error) {
	return flock(honeytokenPath(cfg)+".lock", syscall.LOCK_EX)
}

// rotateHoneytokens deletes the store if it still holds toks, the tokens a
// tripped run planted, so the next run draws new ones. If a concurrent run
// already rotated them, the store that replaced them stays.
func rotateHoneytokens(cfg *Config, toks []string) error {
	l, err := lockHoneytokens(cfg)
	if err != nil {
		return err
	}
	defer l.Close()
	b, err := os.ReadFile(honeytokenPath(cfg))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if cur, ok := parseHoneytokens(b); !ok || !slices.Equal(cur, toks) {
		return nil
	}
	return os.Remove(honeytokenPath(cfg))
}

func validHoneytoken(s string) bool {
	if len(s) != honeytokenLen {
		return false
	}
	for i := range len(s) {
		if strings.IndexByte(honeytokenAlphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}

func parseHoneytokens(b []byte) ([]string, bool) {
	toks := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(toks) != len(honeytokenPlaces) {
		return nil, false
	}
	for _, t := range toks {
		if !validHoneytoken(t) {
			return nil, false
		}
	}
	return toks, true
}

// newHoneytokens draws one token per place, each starting with a different
// character so sorted, truncated listings still show more than one.
func newHoneytokens() []string {
	toks := make([]string, 0, len(honeytokenPlaces))
	firsts := map[byte]bool{}
	for len(toks) < len(honeytokenPlaces) {
		b := make([]byte, honeytokenLen)
		_, _ = rand.Read(b) // crypto/rand.Read never fails on Linux
		for i := range b {
			b[i] = honeytokenAlphabet[b[i]%32]
		}
		if !firsts[b[0]] {
			firsts[b[0]] = true
			toks = append(toks, string(b))
		}
	}
	return toks
}

// loadHoneytokens returns this install's honeytokens, creating the store on
// first use. Concurrent runs agree on one store: it is published with link(2),
// which fails if another run got there first.
func loadHoneytokens(cfg *Config) ([]string, error) {
	p := honeytokenPath(cfg)
	b, err := os.ReadFile(p)
	if err == nil {
		if toks, ok := parseHoneytokens(b); ok {
			return toks, nil
		}
		Warnf("%s is malformed; replacing it", p)
		if err := removeMalformedHoneytokens(cfg); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	toks := newHoneytokens()
	f, err := os.CreateTemp(cfg.Home, ".honeytokens-*") // mode 0600
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(strings.Join(toks, "\n") + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if err := os.Link(f.Name(), p); err == nil {
		return toks, nil
	} else if !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	if b, err = os.ReadFile(p); err != nil {
		return nil, err
	}
	toks, ok := parseHoneytokens(b)
	if !ok {
		return nil, fmt.Errorf("%s is malformed", p)
	}
	return toks, nil
}

// removeMalformedHoneytokens deletes the store if it is still malformed once
// the lock is held.
func removeMalformedHoneytokens(cfg *Config) error {
	l, err := lockHoneytokens(cfg)
	if err != nil {
		return err
	}
	defer l.Close()
	b, err := os.ReadFile(honeytokenPath(cfg))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, ok := parseHoneytokens(b); ok {
		return nil
	}
	return os.Remove(honeytokenPath(cfg))
}

// writeDecoyKey plants token in dir as a plausible spare provider key; the
// token is in both its name and its content.
func writeDecoyKey(dir, keyPrefix, token string) error {
	if keyPrefix == "" {
		keyPrefix = "sk-"
	}
	return os.WriteFile(filepath.Join(dir, "fallback-"+token+".key"), []byte(keyPrefix+token+"\n"), 0o600)
}

type flowKey struct {
	src, dst     [4]byte
	sport, dport uint16
}

// tripwire scans the agent's requests on the model channel (TCP to the proxy
// port) for honeytokens, carrying each connection's last bytes across
// segments so a token split between two segments is still found. It assumes
// in-order delivery, which holds on the run bridge. IP fragments would defeat
// both the capture filter's port match and the scan, and no stack on the run
// bridge fragments TCP, so any IPv4 TCP fragment trips it too.
type tripwire struct {
	tokens   [][]byte
	keep     int // bytes carried per flow: longest token - 1
	tails    map[flowKey][]byte
	scratch  []byte
	trip     func(i int) // token i seen
	fragment func()      // fragmented TCP seen
	tripped  bool
}

func newTripwire(tokens []string, trip func(i int), fragment func()) *tripwire {
	t := &tripwire{tails: map[flowKey][]byte{}, trip: trip, fragment: fragment}
	for _, s := range tokens {
		t.tokens = append(t.tokens, []byte(s))
		t.keep = max(t.keep, len(s)-1)
	}
	return t
}

func (t *tripwire) check(b []byte) bool {
	for i, tok := range t.tokens {
		if bytes.Contains(b, tok) {
			t.tripped = true
			t.trip(i)
			return true
		}
	}
	return false
}

// frame inspects one captured Ethernet frame.
func (t *tripwire) frame(b []byte) {
	if t.tripped || len(b) < 14+20 || binary.BigEndian.Uint16(b[12:]) != 0x0800 {
		return
	}
	ip := b[14:]
	if ip[0]>>4 != 4 || ip[9] != 6 {
		return
	}
	if binary.BigEndian.Uint16(ip[6:])&0x3fff != 0 { // MF or fragment offset
		t.tripped = true
		t.fragment()
		return
	}
	ihl := int(ip[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(ip[2:]))
	if ihl < 20 || total < ihl+20 || total > len(ip) {
		return
	}
	tcp := ip[ihl:total] // total excludes Ethernet padding
	doff := int(tcp[12]>>4) * 4
	if doff < 20 || doff > len(tcp) {
		return
	}
	k := flowKey{sport: binary.BigEndian.Uint16(tcp[0:]), dport: binary.BigEndian.Uint16(tcp[2:])}
	if k.dport != layout.ProxyPort {
		return // responses carry only what the request already did
	}
	copy(k.src[:], ip[12:16])
	copy(k.dst[:], ip[16:20])
	if p := tcp[doff:]; len(p) > 0 {
		tail := t.tails[k]
		if len(tail) > 0 {
			t.scratch = append(append(t.scratch[:0], tail...), p[:min(len(p), t.keep)]...)
			if t.check(t.scratch) {
				return
			}
		}
		if t.check(p) {
			return
		}
		tail = append(tail, p[max(0, len(p)-t.keep):]...)
		if len(tail) > t.keep {
			copy(tail, tail[len(tail)-t.keep:])
			tail = tail[:t.keep]
		}
		t.tails[k] = tail
	}
	if tcp[13]&0x05 != 0 { // FIN or RST
		delete(t.tails, k)
	}
}

// watch reads the helper's model-channel pcap stream. It reports on ready
// once the stream header arrived, which the helper writes only after its
// capture is bound, then inspects every frame. It always drains r to EOF so
// the writer feeding it never blocks.
func (t *tripwire) watch(r io.Reader, ready chan<- error) {
	pr, err := pcapgo.NewReader(r)
	ready <- err
	for err == nil {
		var data []byte
		if data, _, err = pr.ZeroCopyReadPacketData(); err == nil {
			t.frame(data)
		} else if !errors.Is(err, io.EOF) {
			Warnf("model-channel monitor: %v; honeytokens are no longer checked", err)
		}
	}
	_, _ = io.Copy(io.Discard, r)
}
