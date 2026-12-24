# omp-sbx

Run [omp](https://omp.sh) penetration-testing agents in disposable, hardened sandboxes.

Each run gets a fresh gVisor sandbox, its own pair of Docker networks, and its own firewall chains. The agent can reach only the targets listed in the engagement scope, plus one model gateway. The provider API key never enters the sandbox: a per-run proxy injects it, and the agent holds only a random token that works nowhere but that run's proxy. When the run ends, everything is torn down. What remains is the agent's work, its session logs, and a host-side audit trail.

The design follows Trail of Bits' [*VMs won't contain cyber-capable agents*](https://blog.trailofbits.com/2026/08/26/vms-wont-contain-cyber-capable-agents) (August 2026) guidance: treat the agent as an advanced persistent threat, minimise the boundary's attack surface, enforce least privilege on network, credentials and features, log and monitor, bound run time, start every run pristine, and keep updates fast. The credential-proxy pattern is borrowed from Trail of Bits' `coop`.

- [ARCHITECTURE.md](ARCHITECTURE.md): components, network topology, firewall layout, lifecycle diagrams
- [SECURITY.md](SECURITY.md): threat model, strengths, weaknesses and residual risks
- [deploy/aws/README.md](deploy/aws/README.md): running omp-sbx on a dedicated AWS EC2 Spot host per engagement

## Requirements

| Requirement | Notes |
|---|---|
| Linux x86_64 | Developed on Ubuntu 25.04, kernel 6.14 |
| Docker Engine 28+ | Must use the **iptables** firewall backend (the `DOCKER-USER` chain must exist); the nftables backend is unsupported |
| gVisor `runsc` | Installed from the gVisor apt repository; `omp-sbx setup` registers it with Docker |
| `sudo` | Used only to run the root helper. Asks for your password whenever sudo has no cached credential; there is no passwordless mode |
| Go 1.27+ | To build; the Makefile also finds `~/.local/go/bin/go` |
| Membership of the `docker` group | Note: this is root-equivalent on the host (see SECURITY.md) |

## Workflows

omp-sbx is a local tool: it runs on, and protects, the Linux host you start it on. You can run that host in two ways:

- **Local:** your own workstation.
- **Cloud:** a dedicated AWS EC2 Spot instance per engagement.

Both run the same binary, with the same isolation boundary.

### Local

```sh
make build                                   # bin/omp-sbx and bin/omp-sbx-priv
bin/omp-sbx setup                            # once; asks for your sudo password
bin/omp-sbx build                            # agent + proxy images (~15 min the first time)
bin/omp-sbx key import cynos                 # or: bin/omp-sbx key set cynos
bin/omp-sbx doctor                           # host hygiene; must have no FAIL lines

bin/omp-sbx new ~/engagements/acme
$EDITOR ~/engagements/acme/scope.txt ~/engagements/acme/brief.md
bin/omp-sbx run ~/engagements/acme
```

Run `omp-sbx` from a normal login shell. A process started with `no_new_privs` set, as some sandboxed tools and hardened systemd units do, cannot elevate through sudo. `omp-sbx` detects this and stops with a clear error.

### Cloud (AWS EC2 Spot)

Terraform in [`deploy/aws/`](deploy/aws/README.md) provisions one Spot host and one persistent data volume per engagement. On that host you follow the local workflow above. The cloud layer only provisions the host; it never configures omp-sbx. gVisor, the per-run firewall, the scope rules and the password-protected root helper behave exactly as they do locally, and `doctor` checks them the same way. You need Terraform ≥ 1.10, AWS CLI v2 and the [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html).

From your machine, in `deploy/aws`:

```sh
cp terraform.tfvars.example terraform.tfvars   # add `acme = {}` under engagements, set budget_email
terraform init && terraform apply              # network, bucket, one host group per engagement at 0 instances: no compute yet
bin/omp-aws push-source                        # upload this repo's HEAD; the host builds from it
bin/omp-aws start acme                         # billable from here; bootstrap takes about 2 minutes
bin/omp-aws admin acme                         # admin shell, once per data volume: run `sudo omp-sbx-passwd`
bin/omp-aws connect acme                       # operator shell as `omp`, inside a persistent tmux session
```

On the host, in the `connect` session:

```sh
omp-sbx-install                                # make build, setup (asks for omp's sudo password), build; rerun after every start
cd ~/omp-sbx
bin/omp-sbx key set cynos                      # key import needs a host omp, so use key set
bin/omp-sbx doctor
bin/omp-sbx new ~/engagements/acme
bin/omp-sbx run ~/engagements/acme             # Ctrl-b d detaches; the run keeps going
```

When you are done, from your machine:

```sh
bin/omp-aws stop acme                          # stops runs gracefully, syncs to S3, terminates the instance
bin/omp-aws pull acme                          # optional: local copy of s3://<bucket>/engagements/acme/
```

| | Local | Cloud |
|---|---|---|
| Host | Your Linux workstation | One EC2 Spot instance per engagement; x86_64 by default, arm64 experimental |
| Access | Login shell | SSM Session Manager only; no SSH listener, no inbound rules |
| sudo | Your password | `omp`'s password, set once per data volume and restored on every relaunch |
| Persistence | Your disk | `/data` (home, keys, `~/engagements`) survives stops; the root volume is fresh each start, so rerun `omp-sbx-install` |
| Data copies | Yours to manage | Synced to S3 every 15 minutes and on stop, idle stop or Spot interruption |
| Stopping | Ctrl-C or signals, as above | `omp-aws stop`; automatic after 60 idle minutes; Spot interruptions drain with a 2-minute notice |
| Cost | None | Spot compute while started, plus about $4.80/month for each 50 GB data volume |

Use one host and data volume per client: `work/` persists across runs by design. See [deploy/aws/README.md](deploy/aws/README.md) for the security boundary details, lifecycle, cost and troubleshooting.

## Commands

```
omp-sbx setup [--yes]                  install the root helper and register the gVisor runtime (restarts Docker if that changed)
omp-sbx build [--no-cache]             build the agent and proxy images
omp-sbx key set <provider>             store a provider API key (prompted, or read from stdin)
omp-sbx key import <provider>          copy the key from the host omp (omp token <provider>)
omp-sbx new <dir>                      scaffold an engagement directory (adds missing files to an existing one)
omp-sbx run <eng> [flags] [-- CMD...]  run an agent in a fresh sandbox
omp-sbx doctor                         check host hygiene
omp-sbx status                         show runtime, images, keys and active runs
omp-sbx clean                          reap crashed runs; garbage-collect firewall state when no run is active
```

### `setup`

Builds nothing. It runs `bin/omp-sbx-priv install` once through sudo, which:

1. deletes `/etc/sudoers.d/omp-sbx`, the passwordless sudo rule that older versions installed with `--sudoers`;
2. copies the helper, root-owned, to `/usr/local/libexec/omp-sbx/omp-sbx-priv`;
3. adds the `runsc-sbx` runtime to `/etc/docker/daemon.json` with `--platform=systrap --directfs=false --oci-seccomp --net-raw`, backing up the original file once to `daemon.json.omp-sbx.bak`;
4. restarts Docker over D-Bus, but only when the runtime registration changed.

Re-run `setup` after rebuilding, to install a new helper version. `make build` embeds the helper's SHA-256 in `omp-sbx`, which refuses any other installed helper. `run`, `clean` and `doctor` refuse a helper whose protocol doesn't match the CLI, and a helper whose path has a group- or world-writable directory.

omp-sbx talks only to the local rootful Docker daemon: it refuses a `DOCKER_HOST` that doesn't resolve to the root-owned `/run/docker.sock` (`/var/run/docker.sock` does), since the helper's firewall protects only this host's containers. `run` also refuses when the runtime's flags differ from the ones above or Docker's firewall backend isn't iptables.

The helper always needs your sudo password. `run` authenticates once, when it starts: one helper process then holds the run's firewall and removes it at teardown, so even a long run never prompts again. `clean` and `doctor` ask too when sudo has no cached credential. `doctor` fails if any sudo rule lets the helper run without a password.

### `run`

```sh
omp-sbx run <eng>                                   # interactive omp TUI, scope-only network
omp-sbx run <eng> --headless                        # omp -p @brief.md; output tee'd to audit/output.txt
omp-sbx run <eng> --allow-internet                  # also allow the public internet
omp-sbx run <eng> --raw-net                         # sandbox root with CAP_NET_RAW (SYN scans etc.)
omp-sbx run <eng> --pcap                            # capture routed agent traffic to audit/traffic.pcap
omp-sbx run <eng> --shared-work                     # mount the engagement's work/ instead of a fresh runs/<id>/work
omp-sbx run <eng> --max-time 30m                    # default 4h (OMP_SBX_MAX_TIME)
omp-sbx run <eng> --idle-timeout 30m                # end an interactive session after 30 min without model traffic
omp-sbx run <eng> --model cynos/z-ai/glm-5.3        # must start with "<provider>/"
omp-sbx run <eng> -- bash                           # any command instead of omp
```

| Flag | Effect |
|---|---|
| `--provider P` | Provider profile (default `OMP_SBX_PROVIDER`, i.e. `cynos`). One provider per run |
| `--model M` | omp model selector; must start with `P/`. Default: the profile's `defaultModel` |
| `--headless` | Runs `omp -p @/engagement/brief.md` with no TTY |
| `--allow-internet` | Allows public internet and DNS through `OMP_SBX_DNS`. Private, CGNAT, link-local, loopback, multicast, reserved and other special-use ranges (documentation, benchmarking, protocol assignments, 6to4 relay) stay blocked unless they are in scope. `run` refuses an `OMP_SBX_DNS` in a blocked range unless it is in scope. omp then runs without `--offline`, so its `web_search` works through public search engines |
| `--raw-net` | Agent runs as sandbox root with `NET_RAW` + `DAC_OVERRIDE` only (still `no-new-privileges`, still gVisor) |
| `--pcap` | Full-packet capture of the agent bridge (traffic leaving the bridge; see ARCHITECTURE.md) |
| `--shared-work` | Mount the engagement's `work/` at `/work`, so files carry over between runs. omp then starts in `/logs`, so it doesn't load extensions, MCP servers, settings or context files from the shared directory. By default each run gets an empty `runs/<id>/work` (SECURITY.md W18) |
| `--max-time D` | omp's own `--max-time`, plus a host-side watchdog that kills the agent 60 s after it expires, and a systemd user timer (`omp-sbx-deadline-<run-id>`) that kills it 90 s after even if `omp-sbx` was killed. Without a user manager, `run` warns and relies on the watchdog |
| `--idle-timeout D` | Ends an interactive omp session (exit 137) after `D` without model-channel traffic; `0` or `off` disables it. A long tool call counts as idle too, so pick `D` above your longest expected command. Default `OMP_SBX_IDLE_TIMEOUT`, off; refused with `--headless` or `-- CMD`. `meta.json` records `idle_timeout` and `idle_expired` |

Signals: Ctrl-C inside the TUI goes to omp. SIGINT, SIGTERM or SIGHUP sent to `omp-sbx` sends SIGTERM to the agent, then SIGKILL after 10 s, and then tears down.

### `clean`

Reaps runs whose `omp-sbx` process died, for example from SIGKILL or a lost terminal. That includes orphaned agents, which would otherwise keep running without a watchdog. This is safe while other runs are active. It also retries the ownership repair of `--raw-net` runs whose teardown couldn't finish it. Global garbage collection (firewall slots without networks, the shared base rules, stray per-run temp directories) runs only when no run is active.

`clean` acts only on runs started by the same account with the same `OMP_SBX_HOME`, and skips the rest. Run it with the `OMP_SBX_HOME` the crashed run used. Unlabelled networks left by an older omp-sbx are reaped only if their `runs/<id>` temp dir is in this home; for the others `clean` prints the `docker` commands that remove them. A run whose agent or proxy can't be removed keeps its firewall rules, networks and temp dir (minus the key) until a later `clean` succeeds.

## Engagements

```
acme/
├── scope.txt          # what the agent may reach
├── brief.md           # objective, authorization, out-of-scope, deliverables
├── ROE.md             # rules of engagement, rendered for each run
├── work/              # mounted rw at /work only with --shared-work
└── runs/<run-id>/
    ├── engagement/    # mounted ro at /engagement: the run's rendered ROE.md, brief.md and scope.txt
    ├── work/          # mounted rw at /work (ledger.md, findings.md, loot); empty at start
    ├── logs/          # mounted rw at /logs; omp sessions in logs/sessions/
    └── audit/         # host-only, never mounted into the sandbox
        ├── meta.json                # run parameters, image IDs, versions, exit code, drop counters, truncation, capture drops, tripwire trips
        ├── proxy.log                # every model-gateway request: method, path, query, status, timing, request size
        ├── model.pcap               # every model-gateway request and response, bodies included, captured host-side
        ├── egress-drops.log         # firewall drops from the agent bridge (rate-limited sample per source)
        ├── proxy-egress-drops.log   # firewall drops from the proxy's egress bridge
        ├── output.txt               # --headless only
        └── traffic.pcap             # --pcap only
```

### `scope.txt`

One entry per line: an IPv4 address, an IPv4 CIDR, or a hostname. `#` starts a comment.

```
10.10.20.0/24
192.168.56.7
target.lab
```

- Hostnames are resolved on the host when the run starts, pinned in the sandbox's `/etc/hosts`, and allowed as `/32`s.
- Host bits are masked (`192.168.1.77/24` → `192.168.1.0/24`).
- Rejected entries:
  - IPv6;
  - prefixes broader than `/8`;
  - anything overlapping the omp-sbx internal networks;
  - `0/8`, `127/8`, `169.254/16`, `224/4` and `240/4`;
  - unresolvable hostnames;
  - the host's own addresses.
- Every problem is reported as `scope.txt:<line>: <reason>`.
- An empty scope is allowed only with `--allow-internet` or `-- CMD`.

### `ROE.md`

`ROE.md` is the template of the rules of engagement the agent receives. Each run fills in `{{RUN_ID}}`, `{{SCOPE}}`, `{{EGRESS}}`, `{{WORK}}`, `{{MAX_TIME}}` and `{{BRIEF}}`, and keeps the result in `runs/<id>/engagement/ROE.md`. That file is mounted at `/engagement/ROE.md` and as omp's user rule `~/.omp/agent/RULES.md`, so the main session and its task subagents carry it, brief included, on every request. It restates the scope, the network policy, where the agent's files are, the time limit and the record-keeping rules, and tells the agent to answer the operator, ask for credentials instead of guessing them, and ask before anything that could take a target down or change its configuration. The brief follows. These are instructions to the model; the firewall is what actually enforces the scope.

- `run` warns about each placeholder `ROE.md` lacks, and refuses an empty `ROE.md`.
- An engagement without `ROE.md` gets the built-in template; `omp-sbx new <dir>` adds the file to an existing engagement.

## Configuration

Settings come from the environment, then `${XDG_CONFIG_HOME:-~/.config}/omp-sbx/config.env` (`KEY=VALUE`, parsed but never executed), then the defaults below.

| Variable | Default | Meaning |
|---|---|---|
| `OMP_SBX_HOME` | `~/.local/share/omp-sbx` | Key store (`keys/`), per-run temp state (`runs/`), pending `--raw-net` ownership repairs (`repair/`) and the `honeytokens` file, mode 0700. Delete `honeytokens` to rotate them |
| `OMP_SBX_PROVIDER` | `cynos` | Default provider profile |
| `OMP_SBX_RUNTIME` | `runsc-sbx` | Docker runtime name |
| `OMP_SBX_RUN_NET` | `10.231` | First two octets of the agent networks (`10.231.N.0/24`) |
| `OMP_SBX_EGRESS_NET` | `10.230` | First two octets of the proxy egress networks |
| `OMP_SBX_DNS` | `9.9.9.9` | Agent resolver with `--allow-internet` |
| `OMP_SBX_MEMORY` | `8g` | Agent memory (swap disabled) |
| `OMP_SBX_CPUS` | `4` | Agent CPUs (0.01–1024) |
| `OMP_SBX_PIDS` | `4096` | Agent PID limit |
| `OMP_SBX_MAX_TIME` | `4h` | Default run time limit (at most 2³¹−1 seconds) |
| `OMP_SBX_IDLE_TIMEOUT` | *(empty: off)* | Default `--idle-timeout` for interactive sessions |
| `OMP_SBX_MAX_CONNS` | `65536` | Per-run cap on the agent's concurrent connections in the host conntrack table (1024–1048576) |
| `OMP_SBX_AUDIT_MAX` | `1g` | Size cap per audit file (`proxy.log`, `model.pcap`, `traffic.pcap`, `output.txt`, both drop logs); at least `1m` |
| `OMP_SBX_AGENT_IMAGE` | `omp-sbx/agent:latest` | Agent image |
| `OMP_SBX_PROXY_IMAGE` | `omp-sbx/proxy:latest` | Proxy image |
| `OMP_SBX_EXTRA_PACKAGES` | *(empty)* | Extra apt packages for the agent image: space-separated Debian package names, each optionally `:arch` and `=version`; anything else is rejected |

Change `OMP_SBX_RUN_NET` / `OMP_SBX_EGRESS_NET` if `doctor` reports address conflicts, or if your targets live in `10.230/16` or `10.231/16`. Both must be private (inside `10/8`, `172.16/12`, `192.168/16` or `100.64/10`). `--allow-internet` relies on that to keep runs from reaching each other.

## Providers

A provider is a pair of files: `providers/<name>.json` and `providers/<name>.models.yml`. Files in `${XDG_CONFIG_HOME:-~/.config}/omp-sbx/providers/` override the built-in ones. Adding a provider needs no code change.

```json
{
  "id": "cynos",
  "upstreamHost": "api.cynos.averlon.ai",
  "routes": [
    { "method": "POST", "path": "/v1/chat/completions" },
    { "method": "GET", "path": "/v1/models" }
  ],
  "healthPath": "/v1/models",
  "authStyle": "bearer",
  "agentBasePath": "/v1",
  "defaultModel": "cynos/vllm/cynos/deepseek-v4.1-flash-1214-abliterated-rl",
  "keyPrefix": "sk-cy-"
}
```

| Field | Rules |
|---|---|
| `id` | Must equal the file name; lowercase letters, digits, `-`, `_` |
| `upstreamHost` | RFC 1123 hostname; the proxy talks to it on 443 with TLS verification |
| `routes` | Exact method + path pairs; the only requests the proxy forwards. Methods: GET, POST, PUT, PATCH, DELETE. Paths: unreserved characters, no `.`/`..`/empty segments, one method per path |
| `healthPath` | Must be one of the GET routes; checked with the real key before the agent starts |
| `authStyle` | `bearer` (`Authorization: Bearer KEY`) or `x-api-key` |
| `agentBasePath` | Prefix of the agent-side `baseUrl` (`http://omp-gateway:4000<agentBasePath>`) |
| `defaultModel` | Must start with `<id>/` |
| `keyPrefix` | Optional; `key set` warns when a key lacks it |
| `forwardHeaders` | Optional; agent request headers passed upstream besides `Content-Type` and `Accept`, for example an API version header the provider requires. The proxy drops every other agent header. Names: letters, digits, `-`; headers the proxy owns (`Authorization`, `x-api-key`, `Host`, `Content-Length`, …) are rejected |

`<name>.models.yml` is the agent's omp `models.yml`. It must contain `{{BASE_URL}}`, and its `apiKey` must name the environment variable `OMP_SBX_PROXY_TOKEN`.

Keys must be 8–512 characters from `A-Z a-z 0-9 . _ ~ + / = -`, so they can't escape the generated nginx configuration.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `no_new_privs is set on this process` | Run from a normal login shell, not from a sandboxed tool or a `NoNewPrivileges=` unit |
| `DOCKER-USER chain missing` | Docker uses the nftables firewall backend; switch it to iptables |
| `doctor`: address conflicts | Set `OMP_SBX_RUN_NET` / `OMP_SBX_EGRESS_NET` to unused `/16`s |
| `provider rejected key or upstream unreachable` | Wrong key (`key set` again) or provider outage; the proxy log tail is printed |
| A target that is a Docker container on the same host is unreachable | Docker 28+ drops traffic to container IPs arriving from other interfaces. Put the target on a network with `com.docker.network.bridge.gateway_mode_ipv4=nat-unprotected`, or reach it through the host's normal network path |
| Model requests start failing mid-run | The provider's IP changed; the upstream IP is pinned for the whole run. Start a new run |
| Leftover `omp-sbx-*` containers, networks or chains | `omp-sbx clean` |

## Development

```sh
make build    # both binaries
make test     # go vet + unit tests (scope parsing, nginx rendering, provider and config validation, firewall rule construction, audit caps)
make e2e      # real Docker/gVisor/firewall tests; needs setup, built images, a stored key and a terminal for sudo prompts
```

The e2e suite (`e2e/`) drives the built binary. It covers:
- isolation in both network modes, using an in-sandbox check script (`e2e/checks.sh`), a host listener that must never receive a connection, and assertions on the drop log, proxy log and pcap;
- a headless model round trip;
- crash recovery through `clean`;
- the watchdog;
- the security hypotheses in [`docs/SECURITY-HYPOTHESES.md`](docs/SECURITY-HYPOTHESES.md): `--raw-net` source spoofing and teardown (`TestRawNetSpoof`, `TestRawNetTeardown`, `TestRawNetCleanAfterCrash`), audit size caps (`TestAuditCaps`), the conntrack budget (`TestConntrackBudget`), per-source drop logging and counters across concurrent runs (`TestDropLogBudget`), per-run `/work` (`TestFreshWork`) and the gVisor bind-mount boundary (`TestGoferBoundary`).

It must run from a process without `no_new_privs`, for example a login shell or `systemd-run --user`.

```
cmd/omp-sbx/          CLI entry point
cmd/omp-sbx-priv/     root helper entry point
internal/sbx/         CLI commands: config, Docker SDK wrapper, run lifecycle, clean/status, doctor, providers
internal/scope/       scope parsing and validation (pure; unit-tested)
internal/fw/          iptables management (go-iptables), used only by the helper
internal/priv/        helper install, kmsg drop-log and pcap streams
internal/layout/      names shared by CLI and helper: slots, bridges, chains, paths
images/               agent (Kali + tools + omp) and proxy (nginx-unprivileged) build contexts, embedded
providers/            built-in provider profiles, embedded
templates/            scope.txt, brief.md, ROE.md, embedded
e2e/                  end-to-end suite
```

## Credits

- **[omp](https://omp.sh)** ([can1357/oh-my-pi](https://github.com/can1357/oh-my-pi)), the agent omp-sbx runs, is by [Can Bölük](https://github.com/can1357) and [Stencil Labs](https://stencil.so). It is a fork of [Mario Zechner](https://github.com/mariozechner)'s [Pi](https://github.com/badlogic/pi-mono).
- **[gVisor](https://gvisor.dev)** ([google/gvisor](https://github.com/google/gvisor)), the user-space kernel by Google and the gVisor authors, is the isolation boundary for every agent and proxy sandbox.

These papers and articles shaped the threat model, the design and the security tests:

| Work | Authors | Used for |
|---|---|---|
| [*VMs won't contain cyber-capable agents*](https://blog.trailofbits.com/2026/08/26/vms-wont-contain-cyber-capable-agents) (2026) | Artem Dinaburg, Trail of Bits | The overall design: the agent as an advanced persistent threat, minimal boundary, least privilege, pristine runs |
| [trailofbits/coop](https://github.com/trailofbits/coop) | Trail of Bits | The credential-proxy pattern |
| [*Containing AI agents with honeytokens*](https://www.anthropic.com/research/honeytokens) (2026) | Anthropic Frontier Red Team | The honeytoken tripwire (SECURITY.md W7; H14 in docs/SECURITY-HYPOTHESES.md) |
| [*Measuring and mitigating agent sandbox escape with Siren*](https://safeguards.anthropic.com/2026/siren) (2026) | Anthropic | The escape-detection evidence behind H14 |
| [*Beyond permission prompts: making Claude Code more secure and autonomous*](https://www.anthropic.com/research/claude-code-sandboxing) (2025), [*How we contain Claude across products*](https://www.anthropic.com/research/how-we-contain-claude) (2026) and [anthropics/sandbox-runtime](https://github.com/anthropics/sandbox-runtime) | Anthropic | Proxy-mediated egress, credentials outside the sandbox, and the failures behind H10–H13 in docs/SECURITY-HYPOTHESES.md |
| [OpenAI Codex Linux sandbox notes](https://github.com/openai/codex/blob/main/codex-rs/linux-sandbox/README.md) | OpenAI | Reference for the containment stack |
| [*Design Patterns for Securing LLM Agents against Prompt Injections*](https://arxiv.org/abs/2506.08837) (2025) | Luca Beurer-Kellner, Beat Buesser, Ana-Maria Creţu, Edoardo Debenedetti, Daniel Dobos, Daniel Fabian, Marc Fischer, David Froelicher, Kathrin Grosse, Daniel Naeff, Ezinwanne Ozoani, Andrew Paverd, Florian Tramèr, Václav Volhejn | Assuming prompt injection succeeds and limiting the blast radius |
| [*Defeating Prompt Injections by Design*](https://arxiv.org/abs/2503.18813) (CaMeL, 2025) | Edoardo Debenedetti, Ilia Shumailov, Tianqi Fan, Jamie Hayes, Nicholas Carlini, Daniel Fabian, Christoph Kern, Chongyang Shi, Andreas Terzis, Florian Tramèr | Capability policies; considered and not adopted (see docs/SECURITY-HYPOTHESES.md) |
| [*Sandlock: Confining AI Agent Code with Unprivileged Linux Primitives*](https://arxiv.org/abs/2605.26298) (2026) | Cong Wang, Yusheng Zheng | Alternative unprivileged boundary; considered and not adopted |

The full source review is in [LLM-SANDBOX-SECURITY-SOURCES.md](LLM-SANDBOX-SECURITY-SOURCES.md).
