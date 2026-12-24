# Architecture

omp-sbx is one unprivileged CLI (`omp-sbx`) and one small root helper (`omp-sbx-priv`). Images, provider profiles and templates are embedded in the CLI. Everything else is created per run and removed at the end of it.

## Components and privilege boundaries

```mermaid
flowchart TB
  subgraph user["Operator account (docker group)"]
    direction LR
    keys[("~/.local/share/omp-sbx<br/>keys/ 0600 · runs/id/ 0700")]
    cli["omp-sbx CLI"]
    eng[("engagement dir<br/>scope.txt · brief.md · ROE.md · work/ · runs/")]
    keys --- cli --- eng
  end
  subgraph rootside["root"]
    direction LR
    subgraph dock["Docker"]
      direction TB
      dockerd["dockerd + containerd"]
      runsc["runsc-sbx<br/>systrap · directfs=false<br/>oci-seccomp · net-raw"]
      dockerd --> runsc
    end
    subgraph privd["Privileged helper"]
      direction TB
      sudo["sudo<br/>operator password, no NOPASSWD"]
      helper["omp-sbx-priv<br/>root-owned, fixed operations"]
      kernel["iptables · ip6tables<br/>/dev/kmsg · AF_PACKET"]
      sudo --> helper --> kernel
    end
  end
  subgraph sandboxes["gVisor sandboxes, per run"]
    direction LR
    proxy["proxy: nginx<br/>holds the provider key"]
    agent["agent: Kali + tools + omp<br/>holds only the run token"]
  end
  cli -- "Engine API (moby SDK)" --> dockerd
  cli -- "sudo helper op" --> sudo
  runsc --> proxy
  runsc --> agent
```

| Component | Runs as | Can do | Cannot do |
|---|---|---|---|
| `omp-sbx` | Operator | Docker Engine API of the local rootful daemon (only `/run/docker.sock`, root-owned, however `DOCKER_HOST` reaches it); run the helper through sudo | Refuses to run as root; never runs iptables itself; refuses a helper whose `version` doesn't match its own protocol |
| `omp-sbx-priv` | root, through sudo | Fixed operations only: `version`, `fw-check`, `fw-run`, `fw-down`, `fw-slots`, `fw-base-down`, `drops`, `pcap`, `model`, and `install` (refused from its installed path). `fw-run` holds a run's rules from start to teardown and records the run as the slot's owner in `/run/omp-sbx/slot-N` | Write to caller-chosen paths. Monitors write only to stdout (plus a final `capture-dropped N` on stderr) and exit when stdin closes. Replace or remove a slot's rules while a container is attached to its bridges, or remove another run's rules |
| proxy container | Operator uid:gid in gVisor | Listen on :4000; connect to the pinned upstream IP on 443 | Capabilities (`--cap-drop ALL`), privilege gain (`no-new-privileges`), writes outside `/tmp` (read-only rootfs), DNS |
| agent container | Operator uid:gid in gVisor (sandbox root + `NET_RAW`,`DAC_OVERRIDE` with `--raw-net`) | Reach the proxy and in-scope targets (and public internet with `--allow-internet`); write `/work` and `/logs` | Reach the host, other runs, the proxy's egress side, private ranges outside scope; see the provider key |

## Per-run network topology

`N` is the run's slot (1–254), claimed atomically by creating both Docker networks; network names are unique, so a slot can't be claimed twice. `RUN` and `EGRESS` default to `10.231` and `10.230`.

```mermaid
flowchart LR
  subgraph runNet["omp-sbx-rN · RUN.N.0/24 · bridge osbx-rN"]
    agent["agent · RUN.N.10<br/>default route via RUN.N.1"]
    proxyR["proxy · RUN.N.2:4000<br/>(omp-gateway)"]
  end
  subgraph egNet["omp-sbx-eN · EGRESS.N.0/24 · bridge osbx-eN"]
    proxyE["proxy · default route via EGRESS.N.1"]
  end
  host["host<br/>RUN.N.1, EGRESS.N.1, LAN, docker0, ..."]
  upstream["provider<br/>pinned IP : 443"]
  targets["in-scope targets"]
  internet["public internet<br/>(--allow-internet only)"]
  agent -- "HTTP + run token<br/>(same bridge, L2)" --> proxyR
  proxyR -.- proxyE
  proxyE -- "TLS, verified, key injected" --> upstream
  agent -- "scope CIDRs" --> targets
  agent -. "public only" .-> internet
  agent -. "INPUT drop" .-x host
```

| Address | Role |
|---|---|
| `RUN.N.1` | Bridge gateway on the host; the agent's default route. Traffic *to* it hits INPUT and is dropped |
| `RUN.N.2` | Proxy on the run network (`omp-gateway` in the agent's `/etc/hosts`); connected with `gw-priority -1` so it never becomes the proxy's default route |
| `RUN.N.10` | Agent |
| `EGRESS.N.1` | Proxy's default gateway; verified by `ip -4 route show default` inside the proxy before the agent starts |

gVisor can't hot-plug network interfaces, so the proxy is created on the egress network, connected to the run network, and only then started. Both networks are created with IPv6 disabled.

DNS: the proxy's `/etc/resolv.conf` is empty, and its upstream comes from a pinned `/etc/hosts` entry. The agent gets an empty `resolv.conf` (scope-only) or `nameserver OMP_SBX_DNS` (`--allow-internet`; `run` refuses a resolver in a blocked range unless it is in scope). Scope hostnames are pinned in `/etc/hosts`, one line per resolved address.

## Firewall

The rules live in the filter table, plus one source-validation chain per run in the raw table. The helper manages them through go-iptables. A helper holds `/run/omp-sbx-fw.lock` exclusively while it changes rules, so concurrent runs never interleave their multi-step changes. A run's `fw-run` helper releases the lock once its rules are verified. At teardown it takes the lock again, prints the run's drop counters, and removes the rules.

Slot ownership is host-wide and kernel-checked, independent of which account or `OMP_SBX_HOME` asks:

- `fw-run --run-id ID` writes `/run/omp-sbx/slot-N` (root-owned) before it installs the slot's chains. The record holds the run id, its internal networks, scope and upstream, and the ifindexes of the slot's two bridges. `fw-run` refuses while any port is attached to `osbx-rN` or `osbx-eN`. It replaces another run's rules in the slot only when that run's record names other bridge ifindexes: its networks are gone, since the kernel doesn't reuse an ifindex. While the bridges are the same, the earlier run may still be starting, before its proxy attaches, so it must be taken down with `fw-down` first.
- `fw-run` also refuses when it and any active run (a slot with chains and a record) could reach each other's internal networks: the new scope or upstream overlapping the active run's internal `/16`s, or the new internal `/16`s overlapping the active run's scope or upstream. That holds across accounts and configs.
- `fw-down --slot N --run-id ID` refuses unless ID owns the slot (or it has no owner record; `fw-slots` prints `-` for those) and no port is attached to the slot's bridges, waiting up to 5 s for removed containers' ports to go.
- `fw-base-down` refuses while any slot has chains (their final `-j OSBX-LOGDROP` would fall through once iptables flushes the chain before failing to delete it) or any `osbx-*` bridge has a port attached.

```
raw PREROUTING 1: -i osbx-rN -j OSBX-SN
OSBX-SN         -s <agent .10> RETURN
                -s <proxy .2> -p tcp --sport 4000 RETURN
                src-type LOCAL dst-type MULTICAST RETURN    host's own looped-back multicast (INPUT drops it)
                DROP                                 forged sources: counted, not logged
INPUT        1: -i osbx+ -j OSBX-INPUT
OSBX-INPUT      ESTABLISHED,RELATED ACCEPT           replies to host-initiated health checks
                src-type LOCAL DROP                  host's own looped-back multicast (unlogged)
                -j OSBX-LOGDROP                      sandboxes never reach the host
OSBX-LOGDROP    LOG "osbx-drop: " (hashlimit per source address: 20/min, burst 40)
                DROP
DOCKER-USER  1: -i osbx-eN ! -o osbx-eN -j OSBX-EN
             1: -i osbx-rN ! -o osbx-rN -j OSBX-RN
OSBX-RN         ESTABLISHED,RELATED RETURN
                NEW beyond OMP_SBX_MAX_CONNS (connlimit, per agent address) -j OSBX-LOGDROP
                -d <scope CIDR> ACCEPT               one per scope entry
                [--allow-internet] -d <private/reserved/special-use> -j OSBX-LOGDROP, then ACCEPT
                -j OSBX-LOGDROP
OSBX-EN         ESTABLISHED,RELATED RETURN
                -d <upstream IP>/32 -p tcp --dport 443 ACCEPT
                -j OSBX-LOGDROP
ip6tables    INPUT, FORWARD: -i osbx+ DROP
```

```mermaid
flowchart TD
  pkt["packet from the agent (in: osbx-rN)"]
  pkt --> local{"addressed to the host?"}
  local -- "yes" --> inp["INPUT → OSBX-INPUT"]
  inp --> est1{"ESTABLISHED / RELATED?"}
  est1 -- "yes" --> acc1["ACCEPT"]
  est1 -- "no" --> loc{"source is a host address?"}
  loc -- "yes" --> drop0["DROP (unlogged)"]
  loc -- "no" --> logdrop1["LOG + DROP"]
  local -- "no" --> same{"out: osbx-rN?<br/>(agent ↔ proxy)"}
  same -- "yes" --> l2["bridged at L2, not filtered"]
  same -- "no" --> fwd["FORWARD → DOCKER-USER → OSBX-RN"]
  fwd --> est2{"ESTABLISHED / RELATED?"}
  est2 -- "yes" --> ret["RETURN → Docker's chains"]
  est2 -- "no" --> scope{"destination in scope?"}
  scope -- "yes" --> acc2["ACCEPT"]
  scope -- "no" --> inet{"--allow-internet?"}
  inet -- "no" --> logdrop2["LOG + DROP"]
  inet -- "yes" --> priv{"private / reserved range?"}
  priv -- "yes" --> logdrop3["LOG + DROP"]
  priv -- "no" --> acc3["ACCEPT"]
```

Design points:

- **ACCEPT, not RETURN.** Allowed traffic is accepted in DOCKER-USER, which skips Docker's inter-bridge isolation, so in-scope targets on other local bridges stay reachable. NAT (masquerade) doesn't depend on the filter verdict.
- **Source validation.** The raw chain derives the agent and proxy addresses from the run bridge's gateway address, so `fw-run` needs the bridge to exist (the CLI creates the networks first). Conntrack only confirms an entry once the filter table accepts the packet, so dropped flows never occupy the table. The per-run connlimit bounds the entries that allowed flows can hold.
- **Fail closed.** `fw-run` re-verifies the raw PREROUTING jump and both DOCKER-USER jumps with `-C` before it reports `up`. Nothing starts unless it does. If omp-sbx dies mid-run, `fw-run` sees its stdin close and exits *without* removing the rules; `clean` removes them once the agent is gone. A failed `fw-run` removes only what it installed itself.
- **Self-repairing base.** The shared chains are compared rule by rule, order included, against a scratch chain built from the expected rules (so both listings go through iptables' own normalization). A wrong chain is rebuilt in place with a temporary DROP at the top, so packets never pass through a half-built chain. The INPUT jump is kept at position 1, and it is inserted before any old copy is removed.
- **Scope can't overlap internal networks.** Other runs' subnets are therefore never accepted, in either mode. The helper checks this itself: `fw-run` gets the internal `/16`s, requires both of the slot's bridges to lie inside them, and rejects scope or an upstream that overlaps them or the subnet of any `osbx-*` bridge on the host, including other accounts' runs with other internal networks.

## Credential flow

```mermaid
sequenceDiagram
  participant A as agent (omp)
  participant P as proxy (nginx)
  participant U as provider
  Note over A: env OMP_SBX_PROXY_TOKEN = 64 hex chars, random per run
  A->>P: POST /v1/chat/completions, Authorization: Bearer TOKEN
  P->>P: exact match on token (bearer or x-api-key header)
  P->>P: exact location + exact method (if $request_method != M: 403)
  P->>U: TLS to the pinned IP, SNI and verified cert for upstreamHost
  Note over P,U: agent headers dropped except Content-Type, Accept and forwardHeaders; the real key added
  U-->>P: response (streamed, unbuffered)
  P-->>A: response
  A->>P: anything else (wrong token, path or method)
  P-->>A: 403
```

- The real key exists in three places only: `keys/<provider>.key` (0600), the run's nginx config `runs/<id>/proxy/sbx.conf` (0600, in a 0700 directory, mounted read-only into the proxy), and the proxy's memory. The run directory is deleted at teardown, or by `clean` after a crash.
- The token reaches the container through the Engine API, never through a command line. It is useless outside that run's proxy, and the proxy only reaches the provider.
- `proxy_pass` uses an explicit URI per route, so only the exact allowlisted path is ever sent upstream. Query strings are passed through; request bodies are not inspected.
- `proxy_pass_request_headers off`: upstream sees only `Content-Type`, `Accept`, a fixed `User-Agent`, the profile's `forwardHeaders` and the key header. A route is a capability grant, so agent-chosen headers that could select provider features or another account never leave the proxy.
- A decoy key named and filled with a honeytoken, `runs/<id>/proxy/fallback-<token>.key`, sits next to `sbx.conf` (see [Honeytokens](#honeytokens)).
- The access log records time, client, method, path, query string, status, bytes sent, latency, upstream status and request length. Bodies are not logged. A denied request's body is never read, so its request length covers only the request line and headers.
- When teardown removes the proxy, it deletes `runs/<id>/proxy/` (the config holding the key) at once, without waiting for the rest of teardown.

## Run lifecycle

```mermaid
sequenceDiagram
  participant O as operator
  participant C as omp-sbx
  participant D as dockerd
  participant H as helper (sudo)
  participant P as proxy
  participant A as agent
  O->>C: run eng
  C->>C: preflight: local root-owned Docker socket, runtime args = RunscArgs, iptables backend, provider, model prefix, images + uid label, key, scope, DNS vs scope, sudo -v (password unless cached), helper protocol, resolve upstream
  C->>C: state.lock shared, mkdir runs/id and eng/runs/id exclusively (new id on collision), runs/id/lock exclusive
  C->>D: create omp-sbx-rN + omp-sbx-eN (first free slot), labelled with run id, OMP_SBX_HOME and uid
  C->>H: drops --slot N (stream until stdin closes)
  opt --pcap
    C->>H: pcap --slot N (stream until stdin closes)
  end
  C->>H: fw-run --slot N --run-id ID --run-net R --egress-net E --upstream IP --scope ... --max-conns M (held until teardown)
  H-->>C: "up": owner recorded, chains installed, jumps verified, firewall lock released
  C->>D: create proxy (by image ID) on eN, connect rN at .2, start, follow its log into audit/proxy.log
  C->>P: GET /healthz until 200 (no environment proxy, no redirects; fails fast if the container exits)
  C->>D: exec ip -4 route show default, must be via EGRESS.N.1
  C->>P: GET healthPath with the token, must be 200 from the provider
  C->>H: model --slot N (proxy is rN's only port; stream until stdin closes)
  H-->>C: pcap header once the capture is bound; CLI tees it to audit/model.pcap and the tripwire
  C->>C: write models.yml, resolv.conf, runs/id/engagement/ (rendered ROE.md, brief.md, scope.txt), meta.json, repair/id.json (--raw-net), arm watchdog (max+60s), systemd-run --user deadline timer (max+90s: omp-sbx expire id), idle watch (--idle-timeout, interactive only)
  C->>D: create agent (by image ID) on rN at .10 with /work = runs/id/work (or work/ with --shared-work, cwd /logs), /engagement and ~/.omp/agent/RULES.md (its ROE.md) read-only, attach, start
  A->>P: model traffic
  A-->>C: exits, or omp --max-time, or watchdog SIGKILL at max+60s, or idle-watch SIGKILL after --idle-timeout without model-channel traffic, or signal (the deadline timer kills it at max+90s if omp-sbx is gone)
  C->>D: remove agent, remove proxy
  C->>C: rm -rf runs/id/proxy (key), wait for the proxy log stream to end
  C->>H: "down" on fw-run's stdin (only if both containers are gone)
  H-->>C: "drops A P S", rules removed, helper exits
  C->>H: close monitor stdin; captures drain, report dropped frames, exit
  C->>D: remove both networks
  C->>D: --raw-net: clear setuid/setgid, make dirs traversable, chown -R -h /work and /logs; rm repair/id.json on success
  C->>C: finish meta.json, rm -rf runs/id (kept while a container remains), release locks
```

### Teardown order

```mermaid
flowchart LR
  a["stop watchdog"] --> b["remove agent (if this run created it)"] --> d["remove proxy (if this run created it)"] --> c["rm runs/id/proxy (key); proxy log stream ends"] --> gone{"both removed?"}
  gone -- "yes" --> e0["stop deadline timer"] --> e["fw-run: drop counters, down"] --> f["stop drop/pcap/model monitors"] --> g["remove networks"] --> h["raw-net ownership repair; marker removed on success"] --> i["meta.json: ended_at, exit_code, drop counters, truncation, capture drops"]
  gone -- "no" --> e2["fw-run exits, rules kept; deadline timer kept"] --> f2["stop monitors"] --> i
  i --> j["rm -rf runs/id, only if both removed"] --> k["release run lock, then state lock"]
```

Teardown is idempotent and best-effort. Each step logs failures and continues. It touches only what this process created: the run id is claimed by creating both run directories exclusively, and containers are removed only if this run created them. While a container remains, the firewall rules, networks, ownership repair and the files mounted into the agent stay for `clean`, so a still-running agent never loses its rules or mounts. The proxy's key-bearing config is always removed, and the locks are released last.

## Coordinating runs and `clean`

```mermaid
flowchart TD
  start["omp-sbx clean"] --> list["list networks labelled org.omp-sbx.run"]
  list --> mine{"home and uid labels are ours?"}
  mine -- "no" --> skip0["skip: its lock lives elsewhere"]
  mine -- "yes" --> owned{"runs/id/lock held?"}
  owned -- "yes: run alive" --> skip["leave it alone"]
  owned -- "no: process gone" --> rm["remove agent + proxy"]
  rm -- "failed" --> keep["keep rules + networks; retry next clean"]
  rm -- "both gone" --> reap["fw-down --slot N --run-id id,<br/>remove networks, rm runs/id"]
  reap --> repair
  keep --> repair
  skip --> repair
  skip0 --> repair["retry ownership repair for each repair/id.json<br/>whose lock is free and agent is gone"]
  repair --> idle{"state.lock exclusive (non-blocking)?"}
  idle -- "no: a run is active" --> done1["skip global garbage collection"]
  idle -- "yes: nothing of this home active" --> gc["rm runs/* except runs that still have networks;<br/>fw-slots, then list networks;<br/>fw-down slot+owner without networks;<br/>fw-base-down if no run networks remain"]
```

- Every run holds `state.lock` *shared* from before it creates anything until its teardown finishes. Global garbage collection needs it *exclusively*, so it can never remove the chains or base rules of a run of the same `OMP_SBX_HOME` that is starting or tearing down.
- A run takes `runs/<id>/lock` before creating any network. So a network whose lock is free provably belongs to a dead process. `clean` reaps such runs, including orphaned agents still running without a watchdog, even while other runs are active.
- Locks are per `OMP_SBX_HOME`, Docker objects and rules are host-wide. Runs of other accounts or homes are recognized by their network labels and skipped. Unlabelled networks from older versions count as this home's only if `runs/<id>` exists here; otherwise `clean` prints the commands to remove them by hand.
- When a dead run's container can't be removed, `clean` removes only `runs/<id>/proxy/` (the key) and leaves the rules, networks and the rest of the temp dir for the next `clean`.
- Ownership repair waits until Docker reports the run's agent container as not found. An inspect error counts as "unknown" and defers the repair. Stray `repair/<id>.json.tmp` files from a crash are removed once nothing holds that run's lock. Slot garbage collection passes each slot's recorded owner to `fw-down` and reads the slots before the networks, and the helper refuses anything a live run still needs (see [Firewall](#firewall)), so another home's run is safe even while it is starting.

## Audit and monitoring

| Artifact | Source | Coverage |
|---|---|---|
| `audit/meta.json` | CLI | Run parameters, scope, upstream IP, image IDs (the containers are created from them), runsc and omp versions, start/end, exit code. Also `dropped_packets_agent`, `dropped_packets_proxy` and `dropped_packets_spoofed` (exact counts from the run's chains; host-bound drops in the shared `OSBX-INPUT` aren't counted), `shared_work`, `truncated` (bytes cut per audit file), `capture_dropped_frames` (frames the kernel dropped before `model.pcap` / `traffic.pcap` read them; absent if a capture didn't report), `honeytoken_tripped` (where a honeytoken seen in the agent's requests was planted) and `model_channel_fragmented` (the agent was killed for fragmenting its model traffic) |
| `audit/proxy.log` | nginx inside the proxy, followed live through the Engine API | Every gateway request, with query string and request length |
| `audit/egress-drops.log`, `proxy-egress-drops.log` | `OSBX-LOGDROP` LOG lines streamed live from `/dev/kmsg` by the helper | Rate-limited sample: 20/min, burst 40, per source address |
| `audit/model.pcap` | AF_PACKET capture by the helper on the proxy's port of `osbx-rN`, kernel-filtered to TCP to or from port 4000 plus every IPv4 TCP fragment | The whole model channel in both directions, bodies and headers included. Captured on the host side of the veth, so neither the agent nor a compromised proxy can alter it. Frames the kernel drops under load are counted in `meta.json` |
| `audit/traffic.pcap` | AF_PACKET capture on `osbx-rN` by the helper (`--pcap`) | Frames crossing the host side of the bridge: routed traffic and attempts on the host. Agent↔proxy frames are switched between bridge ports and don't appear here (they are in `model.pcap`) |
| `audit/output.txt` | CLI tee (`--headless`) | omp stdout |
| `runs/<id>/logs/sessions/` | omp inside the sandbox | Full transcripts. Written by the agent's own process, so not tamper-proof |

`proxy.log`, `model.pcap`, `traffic.pcap`, `output.txt` and both drop logs stop at `OMP_SBX_AUDIT_MAX` bytes each (default 1g). The writers keep accepting data, so the proxy and the helpers never stall. Teardown warns about each truncated file and records it in `meta.json`. Docker keeps at most 2 × 16 MiB (`json-file`, `max-size=16m`, `max-file=2`) of the proxy's and agent's own output.

### Honeytokens

Everything the agent reads reaches its model through the proxy, so a string it could only have read past a boundary shows up in a model request. `OMP_SBX_HOME/honeytokens` (0600, created on first run) holds two random 20-character tokens with different first characters:

| Token | Planted | Reaching it means |
|---|---|---|
| `state-dir` | Only in the `honeytokens` file | The agent read the operator's omp-sbx state: a host escape |
| `proxy-dir` | `runs/<id>/proxy/fallback-<token>.key`, named and filled with the token; mounted read-only into the proxy with `sbx.conf` | Code execution in the proxy (W7), or a host escape into run state |

The CLI tees the `model` stream into a tripwire that follows each agent→proxy TCP connection, carrying the last 19 bytes across segments. On a match it SIGKILLs the agent, warns, records the token's place in `meta.json` `honeytoken_tripped`, and deletes the store at once, so the next run draws new tokens even if the CLI dies before teardown. The deletion holds `honeytokens.lock` and happens only if the store still holds the tokens this run planted, so a late trip in a concurrent run can't delete a store that has already been rotated. Responses aren't scanned: they can only echo what a request already carried.

IP fragments would hide a request from both the capture filter's port match and the scan. No network stack on the run bridge fragments TCP (only a `--raw-net` raw socket can), so the capture keeps every IPv4 TCP fragment and the tripwire SIGKILLs the agent on the first one, recording `model_channel_fragmented`.

## Images

| Image | Base | Contents |
|---|---|---|
| `omp-sbx/agent` | `kalilinux/kali-rolling`, `full-upgrade` at build time | Recon and exploitation tools, SecLists, wordlists, exploitdb, chromium, MQTT clients (mosquitto-clients, paho-mqtt), reverse-engineering tools (radare2, rizin with rz-ghidra, capstone, gdb-multiarch, qemu-user), firmware tools (binwalk, unblob, sasquatch, 7z, yara), uv copied from `ghcr.io/astral-sh/uv` by digest, and omp from the official installer. File capabilities are stripped (`setcap -r`), so tools work under `--cap-drop ALL`; Kali's `nmap` wrapper, which forces `--privileged`, is replaced by the real binary, so nmap runs unprivileged for the agent and privileged as root under `--raw-net`. uv uses Kali's Python (`UV_PYTHON_DOWNLOADS=never`). Built with your uid/gid; `config.yml` disables omp's setup wizard and self-update, inlines only a 4 KB head and 8 KB tail of any tool output over 16 KB (the rest goes to `artifact://`), and compacts at 256K tokens |
| `omp-sbx/proxy` | `nginxinc/nginx-unprivileged:stable`, `apt upgrade` | nginx, CA certificates, iproute2 |

Builds use the Engine's classic builder with `PullParent`, so the base image is refreshed on every build. Images are tagged `:latest` and `:YYYYMMDD`. `run` warns, and `doctor` reports, when an image is older than 7 days.

## Code map

| Path | Responsibility |
|---|---|
| `cmd/omp-sbx/main.go` | Command dispatch and flag parsing; refuses root |
| `cmd/omp-sbx-priv/main.go` | Helper operations and argument validation |
| `internal/sbx/run.go` | Run lifecycle, proxy and agent containers, watchdog, teardown |
| `internal/sbx/deadline.go` | The out-of-process deadline: systemd user timer and `omp-sbx expire` |
| `internal/sbx/locks.go` | `state.lock` / per-run lock protocol |
| `internal/sbx/admin.go` | `clean`, `status`, `new` |
| `internal/sbx/provider.go` | Provider profiles, nginx config rendering, key store |
| `internal/sbx/doctor.go` | Host hygiene checks |
| `internal/sbx/dock.go` | Engine API wrapper |
| `internal/sbx/privcall.go` | sudo bridge to the helper, the held run firewall, monitor streams, `no_new_privs` detection |
| `internal/sbx/honeytoken.go` | Honeytoken store, decoy key, model-channel tripwire |
| `internal/scope/` | Scope parsing (`netip`, RFC 1123 hostnames) |
| `internal/fw/` | Firewall chains and the host-wide lock |
| `internal/priv/` | Helper install (daemon.json, legacy sudoers removal, D-Bus restart), kmsg, pcap and model-channel streams (with its BPF filter) |
| `internal/layout/` | Names shared by CLI and helper |
