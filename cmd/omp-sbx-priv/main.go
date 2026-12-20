// Command omp-sbx-priv is the root helper behind omp-sbx. It is installed
// root-owned at /usr/local/libexec/omp-sbx/omp-sbx-priv and invoked through
// sudo. It accepts only a fixed set of operations with validated arguments:
// iptables chain management for a run slot, and per-slot drop-log,
// packet-capture and model-channel streams written to stdout.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"omp-sbx/internal/fw"
	"omp-sbx/internal/layout"
	"omp-sbx/internal/priv"
)

const usage = `usage: omp-sbx-priv <op> [flags]   (root only; normally invoked by omp-sbx)

ops:
  version             print the helper protocol
  install --runtime NAME --runsc PATH [--restart-docker]
  fw-check
  fw-run --slot N --run-id ID --run-net CIDR --egress-net CIDR --upstream IP
         [--allow-internet] [--scope CIDR]... [--max-conns N]
                      bring the slot's rules up for run ID and print "up"; when
                      stdin sends "down", print "drops A P S" (agent, proxy,
                      spoofed packets dropped) then remove them; stdin closing
                      without "down" leaves them in place. Refuses while a
                      container is attached to the slot's bridges
  fw-down --slot N --run-id ID
                      remove the slot's rules if run ID owns them (ID "-" for a
                      slot without owner) and no container is attached
  fw-slots            print "N ID" for each slot with rules (ID "-": no owner)
  fw-base-down        remove the shared rules; refuses while any slot has rules
  drops --slot N      stream this slot's firewall drop log lines until stdin closes
  pcap --slot N       stream a pcap of this slot's agent bridge until stdin closes
  model --slot N      stream a pcap of the TCP traffic to and from the proxy port
                      and of IPv4 TCP fragments, captured on the proxy's bridge
                      port, until stdin closes; fails unless the proxy is the
                      bridge's only port
  pcap and model end with "capture-dropped N" on stderr: frames the kernel
  dropped before the capture read them`

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "omp-sbx-priv:", err)
		os.Exit(1)
	}
}

func run() error {
	if os.Geteuid() != 0 {
		return errors.New("must run as root (via sudo)")
	}
	if len(os.Args) < 2 {
		return errors.New(usage)
	}
	// Fixed PATH: go-iptables resolves the iptables binaries through it.
	os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	// Held operations (fw-run, monitors) end through stdin, never by signal:
	// a terminal's SIGINT or SIGHUP must not kill the process that removes a
	// run's rules.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	op := os.Args[1]
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	slot := fs.Int("slot", 0, "run slot")
	runID := fs.String("run-id", "", "run id")
	parse := func() error {
		if err := fs.Parse(os.Args[2:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("%s: unexpected arguments %q", op, fs.Args())
		}
		return nil
	}

	switch op {
	case "version":
		if err := parse(); err != nil {
			return err
		}
		fmt.Println(layout.HelperProtocol)
		return nil

	case "install":
		var o priv.InstallOptions
		fs.StringVar(&o.Runtime, "runtime", "", "")
		fs.StringVar(&o.Runsc, "runsc", "", "")
		fs.BoolVar(&o.RestartDocker, "restart-docker", false, "")
		if err := parse(); err != nil {
			return err
		}
		return priv.Install(ctx, o)

	case "fw-check", "fw-slots", "fw-base-down":
		if err := parse(); err != nil {
			return err
		}
		f, err := fw.New()
		if err != nil {
			return err
		}
		switch op {
		case "fw-check":
			return f.Check()
		case "fw-base-down":
			return f.BaseDown()
		default:
			slots, err := f.Slots()
			for _, n := range slots {
				owner, oerr := f.SlotOwner(n)
				if owner == "" {
					owner = layout.NoOwner
				}
				fmt.Println(n, owner)
				err = errors.Join(err, oerr)
			}
			return err
		}

	case "fw-run":
		spec := fw.RunSpec{MaxConns: 65536}
		fs.BoolVar(&spec.AllowInternet, "allow-internet", false, "")
		fs.IntVar(&spec.MaxConns, "max-conns", spec.MaxConns, "")
		prefix := func(dst *netip.Prefix) func(string) error {
			return func(s string) (err error) {
				*dst, err = netip.ParsePrefix(s)
				return err
			}
		}
		fs.Func("run-net", "", prefix(&spec.RunNet))
		fs.Func("egress-net", "", prefix(&spec.EgressNet))
		fs.Func("scope", "", func(s string) error {
			p, err := netip.ParsePrefix(s)
			if err == nil {
				err = fw.ValidScope(p)
			}
			spec.Scope = append(spec.Scope, p)
			return err
		})
		fs.Func("upstream", "", func(s string) (err error) {
			spec.Upstream, err = netip.ParseAddr(s)
			return err
		})
		if err := parse(); err != nil {
			return err
		}
		spec.Slot, spec.RunID = *slot, *runID
		f, err := fw.New()
		if err != nil {
			return err
		}
		// RunUp removes its own partial setup on failure, and never touches
		// a slot with containers attached.
		if err := f.RunUp(spec); err != nil {
			return err
		}
		// Hold the firewall lock only while changing rules: other runs must
		// be able to start and stop while this one is up.
		if err := f.Unlock(); err != nil {
			return errors.Join(err, f.RunDown(*slot))
		}
		fmt.Println("up")
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			if in.Text() == "down" {
				if err := f.Lock(); err != nil {
					return err
				}
				if a, p, s, err := f.DropCounts(*slot); err == nil {
					fmt.Printf("drops %d %d %d\n", a, p, s)
				} else {
					fmt.Fprintln(os.Stderr, "omp-sbx-priv: drop counters:", err)
				}
				return f.Down(*slot, spec.RunID)
			}
		}
		return nil // caller gone without "down": its agent may still run, keep the rules

	case "fw-down":
		if err := parse(); err != nil {
			return err
		}
		if *runID != layout.NoOwner && !layout.ValidRunID(*runID) {
			return fmt.Errorf("fw-down: invalid --run-id %q", *runID)
		}
		f, err := fw.New()
		if err != nil {
			return err
		}
		return f.Down(*slot, *runID)

	case "drops":
		if err := parse(); err != nil {
			return err
		}
		priv.ExitOnStdinEOF()
		return priv.StreamDrops(*slot, os.Stdout)

	case "pcap", "model":
		if err := parse(); err != nil {
			return err
		}
		stop := priv.StdinClosed()
		if op == "pcap" {
			return priv.StreamPcap(*slot, os.Stdout, stop)
		}
		return priv.StreamModel(*slot, os.Stdout, stop)

	default:
		return fmt.Errorf("unknown op %q\n%s", op, usage)
	}
}
