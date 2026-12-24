// Command omp-sbx runs omp pentest agents in disposable gVisor sandboxes
// with scope-only egress and a per-run credential-injecting model proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"omp-sbx/internal/sbx"
)

const usage = `usage: omp-sbx <command> [flags]

commands:
  setup [--yes]                  install the root helper and register the gVisor runtime (restarts Docker if that changed)
  build [--no-cache]             build the agent and proxy images
  key set <provider>             store a provider API key (prompted, or read from stdin)
  key import <provider>          copy the key from the host omp (omp token <provider>)
  new <dir>                      scaffold an engagement directory (adds missing files to an existing one)
  run <eng> [flags] [-- CMD...]  run an agent in a fresh sandbox
      --provider P  --model M  --headless  --allow-internet  --raw-net  --pcap  --shared-work  --max-time DUR  --idle-timeout DUR
  doctor                         check host hygiene
  status                         show runtime, images, keys and active runs
  clean                          reap crashed runs; garbage-collect firewall state when no run is active
  expire <run-id>                kill a run's agent if still running (run by the run's deadline timer)
  help                           show this text`

func main() {
	os.Exit(run())
}

func run() int {
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "omp-sbx: run as your normal user; omp-sbx calls sudo itself")
		return 1
	}
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		fmt.Println(usage)
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	if cmd == "expire" { // run by a run's deadline timer, with no config in its environment
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "usage: omp-sbx expire <run-id>")
			return 2
		}
		return fail(sbx.Expire(ctx, args[0]))
	}
	cfg, err := sbx.LoadConfig()
	if err != nil {
		return fail(err)
	}
	switch cmd {
	case "setup":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		yes := fs.Bool("yes", false, "do not prompt before restarting Docker")
		if _, err := parseArgs(fs, args, 0); err != nil {
			return 2
		}
		return fail(sbx.Setup(ctx, cfg, *yes))
	case "build":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		noCache := fs.Bool("no-cache", false, "build without the layer cache")
		if _, err := parseArgs(fs, args, 0); err != nil {
			return 2
		}
		return fail(sbx.Build(ctx, cfg, *noCache))
	case "key":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: omp-sbx key set|import <provider>")
			return 2
		}
		switch args[0] {
		case "set":
			return fail(sbx.KeySet(ctx, cfg, args[1]))
		case "import":
			return fail(sbx.KeyImport(ctx, cfg, args[1]))
		}
		fmt.Fprintln(os.Stderr, "usage: omp-sbx key set|import <provider>")
		return 2
	case "new":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		pos, err := parseArgs(fs, args, 1)
		if err != nil {
			return 2
		}
		return fail(sbx.New(pos[0]))
	case "run":
		return runCmd(ctx, cfg, args)
	case "doctor":
		return fail(sbx.Doctor(ctx, cfg))
	case "status":
		return fail(sbx.Status(ctx, cfg))
	case "clean":
		return fail(sbx.Clean(ctx, cfg))
	}
	fmt.Fprintf(os.Stderr, "omp-sbx: unknown command %q\n%s\n", cmd, usage)
	return 2
}

func runCmd(ctx context.Context, cfg *sbx.Config, args []string) int {
	var o sbx.RunOptions
	if i := slices.Index(args, "--"); i >= 0 {
		o.Cmd = append([]string{}, args[i+1:]...)
		args = args[:i]
		if len(o.Cmd) == 0 {
			fmt.Fprintln(os.Stderr, "omp-sbx: empty command after --")
			return 2
		}
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.StringVar(&o.Provider, "provider", "", "model provider profile")
	fs.StringVar(&o.Model, "model", "", "model selector (<provider>/<id>)")
	fs.BoolVar(&o.Headless, "headless", false, "run omp -p with the brief and exit")
	fs.BoolVar(&o.AllowInternet, "allow-internet", false, "allow public internet (private ranges outside scope stay blocked)")
	fs.BoolVar(&o.RawNet, "raw-net", false, "run the agent as sandbox root with CAP_NET_RAW")
	fs.BoolVar(&o.Pcap, "pcap", false, "capture the agent bridge to audit/traffic.pcap")
	fs.BoolVar(&o.SharedWork, "shared-work", false, "mount the engagement's shared work/ at /work instead of a fresh per-run directory")
	fs.StringVar(&o.MaxTime, "max-time", "", "session time limit (e.g. 4h, 30m)")
	fs.StringVar(&o.IdleTimeout, "idle-timeout", "", "end an interactive session after this long without model traffic (e.g. 30m; 0 = off)")
	pos, err := parseArgs(fs, args, 1)
	if err != nil {
		return 2
	}
	code, err := sbx.Run(ctx, cfg, pos[0], o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "omp-sbx:", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

// parseArgs parses flags interspersed with exactly nPos positional arguments.
func parseArgs(fs *flag.FlagSet, args []string, nPos int) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) != nPos {
		err := fmt.Errorf("expected %d argument(s), got %d", nPos, len(pos))
		fmt.Fprintf(os.Stderr, "omp-sbx %s: %v\n", fs.Name(), err)
		return nil, err
	}
	return pos, nil
}

func fail(err error) int {
	if err == nil {
		return 0
	}
	if !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "omp-sbx:", err)
	}
	return 1
}
