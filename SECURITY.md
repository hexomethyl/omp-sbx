# Security

This document describes what omp-sbx defends against, how, and where it falls short. The severities in the weaknesses table are the authors' assessment, not the result of an external audit. Read it together with [ARCHITECTURE.md](ARCHITECTURE.md). The hypotheses, reviews and plans behind it, with their test evidence, are in [`docs/`](docs/).

## Threat model

omp-sbx follows Trail of Bits' guidance in [*VMs won't contain cyber-capable agents*](https://blog.trailofbits.com/2026/08/26/vms-wont-contain-cyber-capable-agents): **treat the agent as an advanced persistent threat.** Assume the model, and anything it runs, has arbitrary code execution inside the sandbox and actively tries to break out. This can be deliberate, or the result of prompt injection from a target it is attacking.

**Adversary goals**, in rough order of harm:

1. Escape to the host, or gain the operator's privileges.
2. Reach networks or hosts outside the engagement scope (lateral movement, the operator's LAN, cloud metadata, other runs).
3. Steal the provider API key.
4. Persist beyond the run, or act after its time limit.
5. Exfiltrate data, or receive command and control.
6. Tamper with or evade the audit trail.
7. Exhaust host resources or model spend.

**Trusted:**
- the operator and their account;
- the host kernel, Docker Engine, containerd and gVisor;
- the model provider;
- the image supply chain: Kali and Debian apt repositories, `nginxinc/nginx-unprivileged`, the omp installer at `omp.sh`, and Astral's `ghcr.io/astral-sh/uv` image (the source of `uv`).

**Out of scope:** physical access, a malicious operator, compromise of the provider, and the legality of the engagement. The brief records authorization, but omp-sbx doesn't verify it.

## Trust boundaries

```mermaid
flowchart LR
  subgraph untrusted["Untrusted: the agent"]
    agent["agent process tree<br/>(omp + tools)"]
  end
  subgraph semi["Contained: per-run sandboxes"]
    sentryA["gVisor Sentry/Gofer (agent)"]
    proxy["proxy: nginx + key<br/>in its own gVisor sandbox"]
  end
  subgraph host["Trusted: host"]
    fw["iptables: OSBX-* chains"]
    docker["dockerd / containerd / runsc"]
    cli["omp-sbx (operator)"]
    helper["omp-sbx-priv (root)"]
    files["/work, /logs bind mounts"]
  end
  provider["provider API"]
  targets["in-scope targets"]
  agent -- "syscalls" --> sentryA
  agent -- "HTTP + run token" --> proxy
  proxy -- "TLS + key" --> provider
  agent -- "packets" --> fw --> targets
  agent -- "writes" --> files --> cli
  cli -- "Engine API" --> docker
  cli -- "sudo" --> helper --> fw
```

The arrows crossing into the trusted zone are what the controls below defend: syscalls into gVisor, packets into the host firewall, HTTP into the proxy, and files the operator later reads.

## Strengths

### Mapped to the Trail of Bits principles

| Principle | Control |
|---|---|
| Minimal-surface boundary | gVisor (`runsc`) instead of a VM or runc: the agent's syscalls are served by a user-space kernel. The `systrap` platform keeps KVM out of reach. `--directfs=false` sends all file access through the gofer, and `--oci-seccomp` applies Docker's seccomp profile inside the Sentry. `/dev/kvm` is absent from the sandbox (tested) |
| Least privilege: network | Per-run bridges and chains. Scope-only by default: the scope CIDRs plus the proxy, with no DNS and no internet. `--allow-internet` still blocks every private, CGNAT, link-local, loopback, multicast, reserved and other IANA special-use range (documentation, benchmarking, protocol assignments, 6to4 relay) outside scope. The host is never reachable on any of its addresses (INPUT drop for `osbx+`). IPv6 is disabled on the networks and dropped by ip6tables. The proxy can reach only the pinned provider IP on tcp/443 |
| Least privilege: credentials | The real key never enters the agent sandbox. The agent gets a 256-bit per-run token that works only at its own run's proxy. The host's `~/.omp` is never mounted |
| Least privilege: features | `--cap-drop ALL` and `no-new-privileges` on both containers. Both run as the operator's uid, not root. The proxy's rootfs is read-only. Raw sockets need an explicit `--raw-net`. The proxy forwards only exact method + path pairs and answers everything else with 403. It drops every agent request header except `Content-Type`, `Accept` and the ones a provider profile lists in `forwardHeaders`, so the agent can't switch on provider features or select another account through headers |
| Logging and monitoring | Host-side audit the agent can't write: `meta.json` with exact per-run drop counters, the proxy access log with query strings and request sizes, a capture of the whole model channel (`model.pcap`, bodies included) taken on the host side of the proxy's bridge port, live firewall-drop logs from `/dev/kmsg`, and an optional full pcap. Separate drop logs for the agent and proxy bridges. Every audit file is size-capped, and truncation is recorded, as are frames a capture lost to a full socket buffer |
| Detection | Honeytokens: random strings planted only past the boundary (a decoy key next to the proxy config, and the token file in `OMP_SBX_HOME`). The CLI scans every agent request on the model channel and SIGKILLs the agent when one appears, records where it was planted in `meta.json`, and rotates the tokens at once. IP-fragmented model traffic, which only a raw socket produces and which would slip past the scan, kills the agent too |
| Limited run time | omp's `--max-time`, plus a host-side watchdog that SIGKILLs the agent 60 s later, plus a transient systemd user timer that kills it 90 s later even if `omp-sbx` itself was killed. `clean` reaps runs whose controlling process died, orphaned agents included |
| Pristine runs | New sandboxes, networks, chains, token and an empty `/work` on every run (unless `--shared-work`). omp's working directory, from which it loads project extensions, hooks, MCP servers, settings, skills and context files at startup, is always empty at start: `/work`, or `/logs` with `--shared-work`. Everything except `/work`, `/logs` and the host-side audit is discarded |
| Fast updates | `build` always pulls fresh bases and applies `full-upgrade`/`upgrade`. `run` warns about images older than 7 days. `doctor` flags runsc releases older than 45 days, pending kernel reboots, `mitigations=off` and vulnerable CPUs |

### Implementation properties

- **Fail closed.**
  - The agent starts only after the firewall jumps are re-verified with `-C`.
  - The proxy must pass three checks first: answer `/healthz`, have its default route on the egress bridge, and get a 200 from the provider with the real key.
  - A firewall repair keeps a temporary DROP on top until the chain is complete.
  - Every observed race or crash ended in an aborted run, never an open one.
  - Teardown and `clean` take a run's firewall rules down only after both of its containers are confirmed removed; the helper also refuses while any container is attached to the slot's bridges.
- **Narrow, password-gated root.** All root work goes through a root-owned helper with a fixed set of operations, and there is no NOPASSWD rule for it: every use needs the operator's sudo password or a credential sudo still has cached. `setup` deletes the rule older versions installed, and `doctor` fails if any sudo rule lets the helper run without a password. The helper re-validates every argument: slot range, run id, masked IPv4 scope of `/8` or narrower outside reserved ranges, a non-reserved upstream IPv4, and the internal networks (private `/16`s that must contain the slot's bridges; scope and upstream may overlap neither them nor any `omp-sbx` bridge on the host).
  - Rules are tied to their run: `fw-run` records the run as the slot's owner, along with its bridges' ifindexes, its internal networks, scope and upstream. `fw-down` removes only the owner's rules. `fw-run` replaces another run's rules only once that run's bridges are gone. Neither replaces nor removes a slot's rules while a container is attached to its bridges, and `fw-base-down` refuses while any slot has rules.
  - `fw-run` refuses a run that could reach an active run's internal networks, or whose internal networks an active run's scope or upstream covers, whatever account or config started either run.
  - The CLI checks that the installed helper and every directory above it are root-owned and not group- or world-writable, and that the helper reports the CLI's protocol version. `make build` also embeds the helper binary's SHA-256 in the CLI, which then accepts only that exact helper. A stale helper from another build is refused even if nobody bumped the protocol.
  - A run authenticates once, at start. One helper process brings the run's firewall up and holds it until teardown tells it to remove the rules, so teardown never needs sudo again. If omp-sbx dies, the helper exits and leaves the rules in place (fail closed) for `clean`.
  - It never writes to a path a caller chose: monitors stream to stdout.
  - It runs with a fixed `PATH`.
  - It refuses `install` when run from its installed location, so the installed helper can't rewrite `daemon.json` or itself.
- **Concurrency safety.**
  - A host-wide `flock` serializes all helper firewall changes. A run's long-lived `fw-run` helper holds it only while it installs its rules and while it removes them, so concurrent runs start and stop independently.
  - Runs hold a shared state lock and `clean` needs it exclusively for global garbage collection, so `clean` can't strip a starting run's rules.
  - A per-run lock distinguishes dead runs from live ones. Run networks are labelled with their owner's uid and `OMP_SBX_HOME`; `clean` skips runs it can't see the lock of.
  - A run claims its id by creating its temp and output directories exclusively, and removes only containers it created, so an id collision can't hit another run.
- **Injection resistance.**
  - Keys are restricted to bytes that can't break out of an nginx quoted string or form a `$variable` (unit-tested), and the token must be exactly 64 hex characters.
  - Provider paths are restricted to unreserved characters with no dot segments.
  - Scope parsing uses `netip`, which is strict about leading zeros, octet range and prefix length, plus an RFC 1123 hostname check. Address-like names such as `1.2.3` never reach the resolver.
  - `config.env` and provider profiles are parsed, never executed. Provider JSON rejects unknown fields. `OMP_SBX_EXTRA_PACKAGES`, which reaches a shell in the image build, accepts only Debian package names.
- **Pinned name resolution.** Scope hostnames (every resolved address) and the provider host are resolved once on the host and pinned in `/etc/hosts`. The proxy has no resolver. The proxy health checks never use an environment proxy and never follow redirects, so the run token goes only to the run's proxy. TLS to the provider is verified, with SNI and the certificate name checked against `upstreamHost`, so a spoofed resolution causes failure, not interception.
- **No credentials on command lines.** The token goes through the Engine API, keys are read from files or a no-echo prompt, and nothing secret appears in process arguments.
- **Internal networks stay private.** `OMP_SBX_RUN_NET` and `OMP_SBX_EGRESS_NET` must be inside RFC 1918 or CGNAT space. Scope entries can't overlap them, so one run can never reach another run in either mode.
- **Hygiene checks.** `doctor` fails on:
  - a sudo rule that runs the helper without a password;
  - a helper whose protocol doesn't match the CLI;
  - a Docker API exposed over TCP;
  - the nftables firewall backend;
  - a missing DOCKER-USER chain;
  - runsc flags differing from the expected set;
  - routes overlapping the internal networks;
  - a non-gVisor kernel in the sandbox.

  `run` itself refuses the invariants a run depends on: the exact runsc flags, the iptables firewall backend, and a Docker endpoint that resolves to the host daemon's root-owned `/run/docker.sock` (a remote `DOCKER_HOST`, a socket forwarded from elsewhere or a rootless daemon would put the sandboxes outside the helper's firewall). Only root could put a forwarding socket at that path.
- **Process hygiene.** The CLI refuses to run as root. It detects `no_new_privs` instead of failing obscurely at sudo.

## Weaknesses and residual risks

| ID | Area | Weakness | Impact | Severity | Mitigation / recommendation |
|---|---|---|---|---|---|
| W1 | Host | The operator must be in the `docker` group, which is root-equivalent. Anything running as the operator can drive dockerd | Compromise of the operator account means host root | High (environmental) | Use a dedicated host or VM and a dedicated account for omp-sbx. Don't browse, build or run unrelated software as that user |
| W2 | Host | sudo caches the operator's credential after `run`, `clean` or `doctor` authenticate (15 min per terminal by default). During that window any process in the same terminal session can run sudo, not just the helper. The helper itself refuses to take down a live run's rules (`fw-down` and `fw-base-down` check owners and attached containers), but sudo also runs anything else as root | Root, and with it the ability to switch off a live run's isolation, for processes in that terminal session within the window. No escalation beyond W1 | Low–Medium | As W1. Shorten the window (`Defaults:<user> timestamp_timeout=1`) or run `sudo -k` once a run has started: omp-sbx needs the credential only during startup |
| W3 | Outputs | `/work` and `/logs` are written by the agent and read by the operator, and the agent's stdout and stderr go straight to the operator's terminal. Possible payloads: malicious documents or binaries, symlinks, git hooks if `/work` is a repository, terminal escape sequences (title, clipboard via OSC 52, hyperlinks) | Code execution or deception on the operator side, which leads to W1 | Medium | Treat all run output as hostile. Don't make `/work` a git repository. Inspect output with tools that don't follow symlinks or interpret escapes. Use a terminal that blocks OSC 52 writes. Don't hand run output to an AI agent on the host, and don't resume `logs/sessions/` transcripts in a host omp: text the sandboxed agent wrote becomes instructions to an agent holding the operator's privileges. Review it inside a sandbox instead |
| W4 | Boundary | gVisor is a user-space kernel, not hardware virtualization. The Sentry and Gofer run on the host kernel behind their own seccomp filters | A Sentry bug chained with a host-kernel bug could escape | Medium (residual) | Keep runsc and the kernel patched (`doctor`). Keep `mitigations` on. Run omp-sbx inside a dedicated VM for defense in depth |
| W5 | Network | Exfiltration channels remain: (a) the model API, since everything the agent sees can be sent to the provider; (b) in-scope targets; (c) with `--allow-internet`, arbitrary hosts, plus DNS through `OMP_SBX_DNS` (tunneling); (d) provider features reachable through request bodies, which the proxy doesn't inspect: any model the key allows, and any server-side tool or URL fetch the provider offers on an allowlisted route. An allowlisted route is a capability grant, not just a destination | Data leaves through allowed paths, including to third parties through the provider in scope-only mode; command and control is possible with `--allow-internet` | Medium (by design) | Prefer scope-only. Choose a provider whose data handling fits the engagement. Restrict the key on the provider side to the models you use, with server-side tools and URL fetching off. `model.pcap` records every request; use `--pcap` for routed traffic |
| W6 | Cost | The proxy limits paths, not volume. Bodies aren't inspected, so any model on the provider can be used, with no rate or spend cap | Unbounded spend within the time limit | Low–Medium | Use a dedicated key with provider-side spend limits. Keep `--max-time` short. omp's `--max-cost` isn't wired in |
| W7 | Proxy | nginx parses agent-controlled HTTP. If the agent gains code execution in the proxy, it can read the key and hand it to the agent over the run network. With `--allow-internet` the key can then leave | Key theft | Low–Medium | The proxy runs in its own gVisor sandbox with no capabilities, a read-only rootfs and egress only to the provider. A decoy key next to the real config carries a honeytoken: once the agent's model sees it, the agent is killed (detection, not prevention). Rebuild the proxy image often. Use scoped, rotatable keys |
| W8 | Credentials | The run token sits in the agent's environment and is visible to `docker inspect` for any docker-group process. The key is stored unencrypted (0600) and copied into the run's nginx config for the run's lifetime | Local key or token disclosure to processes already at W1's privilege | Low | Rotate keys. `clean` after crashes removes stray run directories |
| W9 | Audit | Drop logs are a rate-limited sample: 20/min with a burst of 40 per source address, so one run's flood can't silence another run's log. Exact counts of the packets each run's chains dropped (agent egress, proxy egress, forged sources) are in `meta.json`. Host-bound drops (the shared `OSBX-INPUT` chain) aren't counted per run. Session transcripts are written inside the sandbox and can be tampered with. `proxy.log` is produced by the proxy, so a compromised proxy (W7) can alter it; `model.pcap` is the independent record of the same requests, bodies included, captured by the helper on the host side of the proxy's bridge port. It stops at `OMP_SBX_AUDIT_MAX`, so a long session's last requests can be cut (recorded in `meta.json`). Under heavy load the kernel can drop frames before a capture reads them; `meta.json` `capture_dropped_frames` counts them, and teardown warns when the model channel lost any. `traffic.pcap` doesn't see agent↔proxy frames | Incomplete forensics past the audit cap or for host-bound drops | Low–Medium (for forensics) | Use `--pcap` for complete routed-traffic records. Raise `OMP_SBX_AUDIT_MAX` for long sessions. Copy session logs off-host promptly |
| W10 | Time limit | The watchdog lives in the `omp-sbx` process. Its backstop is a transient systemd user timer (`omp-sbx-deadline-<id>`), started with the run, that kills the agent 90 s after its limit even if `omp-sbx` died. That timer needs a running user manager: without one, `run` warns and only the watchdog remains, and it is gone after logout unless lingering is enabled. A deadline inside the sandbox wouldn't help: under gVisor the agent can SIGSTOP the sandbox's PID 1. A killed agent's rules, networks and temp dir stay until `clean` | An orphaned agent may outlive its limit by up to 90 s, or run unbounded where no user manager is available; it stays contained | Low–Medium | Run `omp-sbx clean` after crashes. On a dedicated account, `loginctl enable-linger` keeps the timers across logouts |
| W11 | Resources | Each audit file is capped at `OMP_SBX_AUDIT_MAX` (default 1g). `meta.json` records what was cut. Docker keeps at most 2 × 16 MiB of each run container's log. A run's agent may hold at most `OMP_SBX_MAX_CONNS` (default 65536) connections in the host conntrack table; dropped flows take no entries. There are no disk quotas on `/work`, `/logs` or the container's writable layer, and no bandwidth or connection-rate limits. Memory, swap, CPU and PIDs are limited | Host disk exhaustion through `/work`, `/logs` or the writable layer; flooding of in-scope targets or, with `--allow-internet`, the internet | Medium | Put the engagement directory and Docker's data root on dedicated filesystems. Watch disk usage. Lower `OMP_SBX_MAX_CONNS` on hosts with a small `nf_conntrack_max` |
| W12 | `--raw-net` | The agent runs as sandbox root with `NET_RAW` and `DAC_OVERRIDE`. Packets with a source other than the agent's own address are dropped in the raw table (`OSBX-SN`) and counted as `dropped_packets_spoofed`; destination filtering still applies. If gVisor implemented packet-socket writes, the agent could also forge L2 frames on the run bridge, for example ARP or MAC spoofing toward the bridge gateway or the proxy. release-20261214.0 doesn't (`EOPNOTSUPP`). Files the root agent leaves in `/work` and `/logs` are handed back to the operator at teardown, or by `clean` after a crash, with setuid and setgid bits cleared. A repair marker in `OMP_SBX_HOME/repair/` stays until the hand-back succeeds, so `clean` retries a failed one | Larger in-sandbox attack surface | Low–Medium | Use it only when raw scans are required. Re-check L2 forging after runsc upgrades (`TestRawNetSpoof`) |
| W13 | Supply chain | Base images are tracked by tag, not digest (`kali-rolling`, `nginx-unprivileged:stable`); `uv` is copied from `ghcr.io/astral-sh/uv` pinned by digest. apt repositories and the omp installer are fetched at build time; the installer's own checksum and signature verification is trusted. Builds use Docker's classic builder | A poisoned base or package lands inside the sandbox, and from there threatens W3 and W4 | Low–Medium | Build on a trusted network. Consider pinning digests and mirroring packages for high-assurance engagements |
| W14 | Policy | The rules of engagement (no destructive actions, don't probe the gateway, stay in scope) are model instructions. Only network reachability is technically enforced | Destructive or noisy actions against in-scope targets aren't prevented | Medium (by design) | Scope narrowly. Use time limits. Review the ledger and findings |
| W15 | Scope | A hostname is pinned to the IPs it resolves to at start. On shared hosting or CDN IPs this puts every co-hosted site in scope at the network level | Out-of-scope tenants become reachable | Low–Medium | Prefer IPs and CIDRs. Check what scope hostnames resolve to |
| W16 | Availability | The upstream IP is pinned for the whole run. If the provider rotates IPs, model calls fail until the next run | Interrupted runs (fails closed) | Low | Start a new run |
| W17 | Host input | `OSBX-INPUT` accepts ESTABLISHED and RELATED traffic from sandbox bridges (needed for host-initiated health checks). RELATED includes ICMP errors for host-initiated flows | Minimal: the agent can't initiate connections to the host | Low | None needed |
| W18 | Persistence | With `--shared-work`, `/work` is the engagement's `work/` and carries files from one run to the next. An earlier, possibly compromised run can plant instructions, poisoned tools or symlinks that a later agent reads or executes. Without the flag, each run gets an empty `runs/<id>/work` | Cross-run influence on later agents | Medium (opt-in) | omp starts in `/logs`, not the shared `/work`, so planted extensions, hooks, MCP servers, settings and context files aren't loaded automatically; the agent can still read and run what it finds there. Use the default per-run `/work`. Copy only reviewed files between runs |
| W19 | Detection | Honeytokens catch an agent that reads past its boundary only if what it read reaches its model. An agent that knows exactly where to look, or encodes what it reads, or acts outside the model loop, isn't caught. Only the model channel is scanned: a token sent straight to an in-scope target or, with `--allow-internet`, to any public host, isn't seen. The scan follows segments in capture order, not TCP sequence order: a `--raw-net` agent that reorders or overlaps segments can split a token past it. That needs a deliberate evader, who could just as easily encode the token, so it is not reassembled. Model-channel frames the kernel drops under load aren't scanned either (counted in `meta.json`). The request carrying the token may still reach the provider before the kill. Tokens are per install; they rotate at a trip or when the `honeytokens` file is deleted | Undetected boundary crossings | Low (detection layer) | Treat a trip as a confirmed escape or proxy compromise: stop runs, preserve `audit/`, update runsc |

## Verification status

**Verified on the development host** (Ubuntu 25.04, kernel 6.14, Docker 29.2.1 with iptables-nft, runsc release-20261214.0):

| Property | How |
|---|---|
| Host unreachable via the run-bridge gateway, `docker0` and the egress-bridge gateway | e2e: `nc` from the sandbox fails, and a host listener on `0.0.0.0` receives **0** connections |
| Scope-only: no internet, no DNS, no Docker embedded DNS, no external resolver | e2e (`e2e/checks.sh`) |
| `--allow-internet`: internet and DNS work; the host is still blocked | e2e |
| In-scope target reachable | e2e (target on a separate `nat-unprotected` bridge) |
| Proxy rejects missing or wrong tokens, unlisted paths and wrong methods; accepts the token | e2e and unit tests |
| Provider key absent from the sandbox environment, `/engagement`, `~/.omp` and `/etc` | e2e |
| gVisor kernel in the sandbox; no `/dev/kvm` | e2e and `doctor` |
| Drop log records blocked egress; proxy log records allowed and denied requests, query strings and request sizes; pcap records routed traffic | e2e |
| Proxy rejects `HEAD` on a GET-only route | e2e (`checks.sh`) and unit tests |
| Audit files stop at `OMP_SBX_AUDIT_MAX` and `meta.json` records the truncation; run containers use bounded Docker logs | e2e (`TestAuditCaps`: 20,000 proxy requests and a 10 MB UDP flood against a 1m cap) |
| Dropped flows take no conntrack entries; allowed flows stop at `OMP_SBX_MAX_CONNS` | e2e (`TestConntrackBudget`) |
| One run's drop flood doesn't silence another run's drop log; `meta.json` has exact drop counters; a second run starts while the first is up | e2e (`TestDropLogBudget`) |
| `--raw-net`: forged sources dropped and counted; no conntrack poisoning toward out-of-scope or host addresses; root-owned, setuid and mode-000 files handed back at teardown and by `clean` after a crash | e2e (`TestRawNetSpoof`, `TestRawNetTeardown`, `TestRawNetCleanAfterCrash`) |
| Each run gets an empty `/work` unless `--shared-work` is set | e2e (`TestFreshWork`) |
| With `--shared-work`, extensions, MCP servers and context files planted in `/work` aren't loaded | e2e (`TestSharedWorkNoDiscovery`) |
| The proxy forwards only allowlisted request headers upstream | Unit tests and a header-echo upstream; e2e model round trip (`TestModelHeadless`) |
| `audit/model.pcap` records the agent's requests to the proxy, headers and bodies included, and stops at `OMP_SBX_AUDIT_MAX` | e2e (`TestModelChannelAudit`, `TestAuditCaps`) |
| A honeytoken in a model request kills the agent (exit 137), records `honeytoken_tripped` and rotates the tokens; ordinary requests don't trip it | e2e (`TestHoneytoken`) and unit tests |
| No host file access outside the bind mounts through symlinks, `..`, proc root links, rename races or `openat2` | e2e (`TestGoferBoundary`) |
| Complete teardown: no containers, networks, firewall slots or key-bearing directories left | e2e after every run |
| Crashed run (SIGKILL) reaped by `clean`, including its running agent | e2e |
| Watchdog kills an agent that ignores its time limit | e2e (exit 137) |
| With `omp-sbx` SIGKILLed and the sandbox's PID 1 stopped by the agent, the run's deadline timer still kills the agent (exit 137) at its limit + 90 s | e2e (`TestDeadlineWithoutCLI`) |
| Headless model round trip through the proxy; interactive TUI with no setup wizard | e2e and a manual PTY session |
| While a run is live, the helper refuses `fw-down` for another owner or with containers attached, `fw-base-down` and a second `fw-run` for its slot; `clean` from another `OMP_SBX_HOME` skips it | e2e (`TestLiveRunProtected`) |
| Concurrent firewall changes: 8 parallel run bring-ups × 20 rounds, all rule invariants intact | Stress test in a scratch network namespace (0/20 failures; 20/20 before the lock was added) |
| With a slot's rules up but no container attached yet, a second `fw-run` for the slot is refused, and so is a run whose internal network an active run's scope covers | e2e (`TestHelperSlotRecords`) |
| Fragmented model traffic trips the tripwire; the capture filter keeps every IPv4 TCP fragment | Unit tests (`TestTripwireTripsOnFragments`, `TestModelFilter`, in-kernel BPF) |
| `clean` while runs are active: live run untouched and still isolated, dead run reaped | Scripted test; 18 runs under a continuous `clean` loop with 0 leaks |
| Firewall repair of a tampered chain and of an ACCEPT inserted above the INPUT jump | Scratch-namespace test |
| Injection-sensitive parsers (scope, nginx config, provider, `config.env`, durations, internal networks) | Unit tests |

**Not verified:**
- L2 frame forging under `--raw-net` on a runsc that implements packet-socket writes;
- the `x-api-key` auth style and any provider other than Cynos;
- runs near the 4 h default limit;
- a Docker restart during a run;
- more than one operator account on the same host.

## Operating safely

1. Run omp-sbx on a dedicated host or VM, under a dedicated account (W1, W2, W4).
2. Keep `doctor` clean. Update runsc, the kernel and Docker promptly. Rebuild images at least weekly.
3. Prefer scope-only. Add `--allow-internet` only for engagements that need it.
4. Use a provider key reserved for omp-sbx, with provider-side spend limits, and rotate it (W6–W8).
5. Treat everything under `work/` and `runs/` as hostile input (W3).
6. Run `omp-sbx clean` after any abnormal exit, or schedule it (W10).
7. Use `--pcap` when the engagement needs a complete network record (W9).

## Reporting

Report vulnerabilities privately to the repository owner. Don't open a public issue for an unfixed vulnerability.
