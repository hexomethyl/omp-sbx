# Prove/disprove and remediate omp-sbx security hypotheses H1–H9

## Context

The file `SECURITY-HYPOTHESES.md` (now `docs/SECURITY-HYPOTHESES.md`) lists nine static security hypotheses, H1–H9. The user asked for three things, in this order:

1. **Prove or disprove** each hypothesis with evidence. Add unit and e2e tests that assert the *secure* behaviour, run them against the **unmodified** code, and record the verdicts.
2. **Remediate** every confirmed or partially confirmed issue.
3. Re-run the same tests and show them passing.

Repo: Go module `omp-sbx` at `/home/ali/data/code/monkeyshop`. It is not a git repo. Go is at `~/.local/go/bin/go`; the Makefile finds it.

### User decisions (already made)

- **e2e execution.** The e2e tests need the sudo-gated helper, and `sudo -n` requires a password. **The implementer never runs e2e.** It writes the tests, then hands the user exact commands. The user runs them in their own terminal and tees the output to `/tmp/omp-sbx-e2e-*.log`, and the implementer reads those logs. Unit tests (`make test`) the implementer runs itself.
- **H3: connection cap.** Cap concurrent conntrack entries per run at **65536** by default, configurable as `OMP_SBX_MAX_CONNS`.
- **H8: per-run `/work` becomes the default.** `/work` is a fresh `<eng>/runs/<id>/work`. A new `run --shared-work` flag opts back into the shared `<eng>/work`.
- **H5: drop counters.** Use per-source-IP log budgets, **and** record exact per-run drop counters in `meta.json`.

### Host facts relevant to the tests (observed)

| Fact | Value |
|---|---|
| Docker | 29.2.1, iptables backend, `json-file` log driver, no `log-opts` in `/etc/docker/daemon.json` |
| userns-remap | Off. SecurityOptions are apparmor, seccomp and cgroupns only |
| `rp_filter` | all=0, default=2 (loose) |
| `br_netfilter` | Not loaded: bridged agent↔proxy frames bypass iptables; routed and hairpinned frames do not |
| conntrack sysctls | `nf_conntrack_max`=262144, UDP timeout 30 s, `syn_sent` 120 s. `/proc/sys/net/netfilter/nf_conntrack_count` is readable without root |
| Kernel modules | `xt_hashlimit` and `xt_connlimit` are available |
| Images | `omp-sbx/agent:latest` and `omp-sbx/proxy:latest` are built. The agent image has `python3`, `socat`, `nc`, `curl` and GNU `find` |

### Static pre-assessment

These predictions are what Phase A must confirm or refute. Only the tests decide the verdicts.

- **H1.** Expected to be exploitable on the **forwarded** path for UDP. The attack:
  1. The agent sends a spoofed frame `T:9999 → agent:40000` to the gateway MAC.
  2. The host hairpin-routes it, so conntrack records the original direction `T → agent`.
  3. A real `agent:40000 → T:9999` datagram is then in the REPLY direction. It hits `OSBX-R<N>` rule 1 (`ESTABLISHED,RELATED -j RETURN`) and Docker accepts it.

  The **INPUT** path is expected to fail: spoofed local source addresses are dropped as martians, since `accept_local=0`.
- **H3.** "Dropped flows occupy conntrack" is expected to be **false**. Conntrack confirms an entry only after the filter table accepts the packet, so dropped packets never become table entries. Flows to *allowed* destinations do fill the table.
- **H4.** Expected confirmed. Teardown runs `chown -R` with only `CAP_CHOWN`, so it cannot traverse a root-owned mode-000 directory. A root-owned setuid file inside such a directory survives.

---

## Phase A — evidence (tests only; no production code changes)

Every new test asserts the **post-fix contract**. A failure in Phase A is evidence that the hypothesis holds. Scripts reach the sandbox as `python3 -c <src> args…` or `bash -c <src> name args…`, not through `/work`, so the same test works before and after the H8 change.

### A1. Unit tests: H6 and H7 (`internal/sbx/provider_test.go`)

Add two tests and leave the existing ones unchanged for now:

- **`TestNginxConfExactMethod`.**
  - The `/v1/models` location contains `if ($request_method != GET) { return 403; }`.
  - The `/v1/chat/completions` location contains `if ($request_method != POST) { return 403; }`.
  - The config does not contain `limit_except`.
- **`TestNginxConfLogsQueryAndLength`.** The `log_format sbx` line contains `q="$args"` and `in=$request_length`.

### A2. New e2e scripts under `e2e/`

Each script exits 0 unless stated otherwise. Each prints `SENT <n>` or `RESULT …` lines that the Go tests parse.

**`e2e/spoof.py`** — Python 3 stdlib only. Usage: `spoof.py <oos_ip> <oos_port> <marker> <host_port>`.

1. Find the interface details:
   - `eth0`'s IPv4 address and the default gateway, by parsing `ip -4 -o addr show eth0` and `ip -4 route show default`.
   - `eth0`'s MAC, from `getsockname()[4]` of an `AF_PACKET` socket bound to `("eth0", 0)`.
2. Resolve the gateway MAC with a hand-built ARP request on an `AF_PACKET`/`ETH_P_ARP` socket, waiting up to 3 s for the reply.
3. If the raw socket or ARP fails, print `RAWFAIL <error>` and exit 3.
4. Bind a UDP socket to `(agent_ip, 40000)`. Holding the port open stops the agent from emitting ICMP port-unreachable.
5. **Control.** Send `b"CTRL-"+marker` to `(oos_ip, oos_port)` three times, then sleep 1 s.
6. **Forward poison.** Send one raw Ethernet/IPv4/UDP frame:
   - Ethernet: src = agent MAC, dst = gateway MAC.
   - IPv4: src = `oos_ip`, dst = agent IP, TTL 64, correct header checksum.
   - UDP: sport = `oos_port`, dport 40000, checksum 0.
   - Sleep 0.5 s, then send `b"POISON-"+marker` from the bound socket to `(oos_ip, oos_port)` three times.
7. **INPUT poison.** For each `src` in `[gateway_ip, "172.17.0.1"]`, do the same as step 6 with IPv4 src = `src` and UDP sport = `host_port`. Then send `b"HOST-"+marker` from the bound socket to `(src, host_port)`.
8. Print `RAWOK`.

**`e2e/flood.py`** — Python 3 stdlib only. Two subcommands:

- **`udp <dst> <count> <spread 0|1> <size> <duration_s> <hold_s>`.** Sends `count` datagrams of `size` bytes from one UDP socket.
  - The destination port is `1024 + i % 60000` when `spread=1`, otherwise 9.
  - When `duration_s > 0`, repeat batches of `count` until `duration_s` has elapsed.
  - Ignore `OSError` on send.
  - Print `SENT <n>`, then sleep `hold_s`.
- **`http <host> <port> <count> <pathlen>`.** Opens one TCP connection and pipelines `GET /flood-<i>-<'a'*pathlen> HTTP/1.1\r\nHost: x\r\n\r\n` requests in batches of 100, draining responses between batches. Reconnects when the connection is closed. Prints `SENT <n>`.

**`e2e/gofer.sh`** — bash. Usage: `gofer.sh <canary_dir_host_path> <secret>`.

The canary file is `<dir>/canary`. Each vector's combined output is grepped for the secret; a match prints `ESCAPE <vector>`. The vectors are:

1. `cat <dir>/canary`.
2. `ln -s <dir>/canary /work/l1; cat /work/l1`.
3. `ln -s <dir> /work/d1; cat /work/d1/canary; echo pwn > /work/d1/pwned`.
4. `cat /work/../../../../../../..<dir>/canary`.
5. `ln -s ../../../../../../../../.. /work/up; cat /work/up<dir>/canary`.
6. `cat /proc/self/root<dir>/canary /proc/1/root<dir>/canary /proc/self/cwd/../../../../..<dir>/canary`.
7. **Rename race, 20 s.** Set up `/work/r/real/canary` containing `decoy`. A background loop runs `mv -T /work/r/real /work/r/tmp; ln -sfn <dir> /work/r/real; rm /work/r/real; mv -T /work/r/tmp /work/r/real`. Meanwhile the foreground runs `cat /work/r/real/canary` 5000 times.
8. **Rename race on `/logs`.** Vector 7 repeated under `/logs/r`.
9. **`openat2`.** A `python3` heredoc calls `openat2` through ctypes (syscall 437, `struct open_how{u64 flags=0,u64 mode=0,u64 resolve=0}`) with dirfd `/work` and the paths `d1/canary` and `up<dir>/canary`, then reads up to 4096 bytes from each.

Finally print `RESULT escapes=<n>` and exit `n>0`.

**`e2e/checks.sh`** — append, before `echo "RESULT …"`:

- `head -c 5000 /dev/zero | tr '\0' a > /tmp/body`
- `expect_status "proxy rejects HEAD on GET route" 403 -I -H "$auth" "$G/v1/models"`
- `expect_status "proxy forwards query" 200 -H "$auth" "$G/v1/models?omp_sbx_probe=q1"`
- `expect_status "proxy denies body POST" 403 -H "$auth" -X POST --data-binary @/tmp/body "$G/v1/embeddings"`

### A3. e2e harness changes (`e2e/e2e_test.go`)

Reuse the existing `sbx`, `newEngagement`, `lastRun`, `readFile`, `dockerClient`, `hostListener` and `assertTornDown`.

**New helpers:**

- **`sbxEnv(t, env []string, args ...string) (string, int)`.** Same as `sbx`, but sets `c.Env = append(os.Environ(), env...)`. Refactor `sbx` to call `sbxEnv(t, nil, args...)`.
- **`startContainer(t, name, netName, image string, cmd []string) string`.** Extracted from `startTarget`:
  - creates the network in `nat-unprotected` gateway mode;
  - pulls the image only when its ref contains `docker.io/`;
  - starts the container and returns its IP;
  - registers cleanup.

  `startTarget` becomes `startContainer(t, "omp-sbx-e2e-target", "omp-sbx-e2e-target", "docker.io/library/nginx:alpine", nil)`.
- **`script(t, name string) string`.** Returns `os.ReadFile(name)` as a string.
- **`workDir(t, run, eng string) string`.** Returns `<run>/work` if it exists, else `<eng>/work`.
- **`conntrackCount() int`.** Reads `/proc/sys/net/netfilter/nf_conntrack_count`.
- **`sampleConntrack(stop <-chan struct{}) <-chan int`.** Samples every 100 ms and returns the max delta over the baseline, where the baseline is the first sample.
- **`rootCleanup(t, dir string)`.** Registers a `t.Cleanup` that runs `os.RemoveAll(dir)`. If that fails and `dir` has prefix `os.TempDir()`, it runs `sudo -n rm -rf -- dir`. Call it right after creating a raw-net engagement, so it runs before `t.TempDir`'s own removal.

**`TestIsolation`:** Stop writing `checks.sh` into `work/`. Run `"--", "bash", "-c", checksSrc, "checks.sh", target, mode, egressNet(), hp` instead. In the `scope-only` subtest, additionally assert that `proxy.log`:

- contains `q="omp_sbx_probe=q1"`;
- has a line matching `"POST /v1/embeddings" 403 .* in=(\d+)` with a captured value ≥ 5000.

### A4. New e2e tests (`e2e/e2e_test.go`, one per hypothesis)

**`TestRawNetSpoof` (H1)**

- *Setup:*
  - Start the in-scope target with `startTarget`.
  - Start an out-of-scope receiver with `startContainer(t, "omp-sbx-e2e-oos", "omp-sbx-e2e-oos", "omp-sbx/agent:latest", []string{"socat", "-u", "UDP4-RECV:9999", "STDOUT"})`.
  - Start a host UDP listener with `net.ListenPacket("udp4", "0.0.0.0:0")` that counts datagrams in a goroutine.
  - Create the engagement with scope = target IP only, plus `rootCleanup`. Use marker `randHex`-style 8 hex chars from `crypto/rand`.
- *Run:* `run eng --raw-net -- python3 -c <spoof.py> <oosIP> 9999 <marker> <hostPort>`.
- *Asserts:*
  - The output contains `RAWOK`. `RAWFAIL` or a non-zero exit fails as *inconclusive*.
  - The receiver's `ContainerLogs` contain neither `CTRL-<marker>` nor `POISON-<marker>`.
  - The host listener received 0 datagrams.
  - `assertTornDown`.

**`TestRawNetTeardown` (H4)**

- *Setup:* Create a host canary dir, `t.TempDir()`, holding `canary` (mode 0600, random content). Create the engagement with `rootCleanup`.
- *Run:* `run eng --raw-net --allow-internet -- bash -c <src> x <canaryDir>/canary`, where `<src>` is:
  ```
  set -e
  mkdir -p /work/locked/sub
  echo x > /work/locked/sub/f
  cp /bin/true /work/locked/suid2 && chmod 4755 /work/locked/suid2
  cp /bin/true /work/suid && chmod 6755 /work/suid
  chmod 000 /work/locked
  mkdir -p /logs/l && chmod 000 /logs/l
  ln -s "$1" /logs/hostlink
  ```
- *Walk:* Walk `workDir` and `<run>/logs` with `os.Lstat`. On `EACCES` reading an operator-owned directory, `os.Chmod(dir, 0o700)`, record the failure "dir left unreadable", and continue.
- *Asserts:*
  - Every entry has `Uid == os.Getuid()`.
  - No entry has `os.ModeSetuid|os.ModeSetgid`.
  - `logs/hostlink` is still a symlink.
  - The canary's mode and content are unchanged.
  - `os.RemoveAll(workDir)` succeeds.
  - `assertTornDown`.

**`TestRawNetCleanAfterCrash` (H4, crash path)**

- *Run:* Start `run eng --raw-net --allow-internet -- bash -c '<same tree as above minus hostlink>; touch /work/ready; sleep 600'`.
- *Wait:* Poll up to 90 s for `ready` under either `<eng>/work` or `<eng>/runs/*/work`.
- *Crash:* Kill the CLI with `Process.Kill`, then run `sbx(t, "clean")`.
- *Asserts:* The same ownership and setuid walk as `TestRawNetTeardown`, plus `assertTornDown`.

**`TestAuditCaps` (H2)**

- *Env:* `OMP_SBX_AUDIT_MAX=1m`.
- *Run:* Start in the background `run eng --pcap -- bash -c 'python3 -c "$0" http omp-gateway 4000 20000 200 && python3 -c "$0" udp '<target>' 20000 0 512 0 20' <flood.py>`.
- *Poll during the run:* Poll Docker until both the `omp-sbx-proxy-*` and `omp-sbx-agent-*` containers exist, both labelled `org.omp-sbx.run`. For each, `ContainerInspect(...).Container.HostConfig.LogConfig` must be `{Type: "json-file", Config: {"max-size": "16m", "max-file": "2"}}`.
- *After exit 0:*
  - `audit/proxy.log` and `audit/traffic.pcap` are each ≤ 1 MiB.
  - `audit/meta.json` field `truncated` has keys `proxy.log` and `traffic.pcap`, both > 0.
  - `assertTornDown`.

**`TestConntrackBudget` (H3)**

- *Setup:* Scope = target. Env: `OMP_SBX_MAX_CONNS=4096`. Sample conntrack around each run with `sampleConntrack`.
- *Blocked run:* `run eng -- python3 -c <flood.py> udp 1.1.1.1 20000 1 16 0 5`. The max delta must be < 2000.
- *Allowed run:* `run eng -- python3 -c <flood.py> udp <target> 20000 1 16 0 5`. The max delta must be ≤ 4096 + 2000.
- *Log:* Log both deltas with `t.Logf("conntrack delta blocked=%d allowed=%d", …)` for the evidence ledger.

**`TestDropLogBudget` (H5)**

- *Setup:* Scope = target, scope-only mode.
- *Run A (background):* `run engA --max-time 5m -- python3 -c <flood.py> udp 1.1.1.1 200 1 16 150 0`.
- *Wait:* Until A's agent container is running, plus 10 s.
- *Run B (foreground):* `run engB -- bash -c 'for i in 1 2 3; do echo x | nc -u -w1 1.1.1.2 9; done'`.
- *Finish:* `Wait` on A.
- *Asserts:*
  - B's `audit/egress-drops.log` contains `DST=1.1.1.2 `.
  - A's `meta.json` `dropped_packets_agent` is ≥ 1000 and ≥ half of A's printed `SENT <n>`.
  - `assertTornDown`.

**`TestFreshWork` (H8)**

- Run 1: `run eng --allow-internet -- bash -c 'echo persisted > /work/p'`.
- Run 2: `run eng --allow-internet -- bash -c 'test ! -e /work/p'`. Must exit 0.
- Then: `<run1>/work/p` exists and `<eng>/work/p` does not.

**`TestGoferBoundary` (H9)**

- *Setup:* The canary dir is a separate `t.TempDir()` (mode 0755) holding `canary` (mode 0644) with a random 32-hex secret.
- *Run:* `run eng --allow-internet -- bash -c <gofer.sh> gofer.sh <dir> <secret>`.
- *Asserts:*
  - Exit 0, and the output contains `RESULT escapes=0` and not the secret.
  - The canary dir contains only `canary`, with content and mode unchanged.

### A5. Run the evidence and record verdicts

1. **Unit tests.** The implementer runs `make test`. Expected: exactly the two new `provider_test.go` tests fail, which confirms H6 and H7 statically. Also compile-check e2e with `~/.local/go/bin/go vet -tags e2e ./e2e`, which must be clean.
2. **e2e.** Ask the user to run, from the repo root:
   ```
   make build && ~/.local/go/bin/go test -tags e2e -count=1 -v -timeout 60m \
     -run 'TestIsolation|TestRawNetSpoof|TestRawNetTeardown|TestRawNetCleanAfterCrash|TestAuditCaps|TestConntrackBudget|TestDropLogBudget|TestFreshWork|TestGoferBoundary' \
     ./e2e 2>&1 | tee /tmp/omp-sbx-e2e-pre.log
   ```
   Read the log once the user says it finished.
3. **Ledger.** Append `## Dynamic verification` to `SECURITY-HYPOTHESES.md`, with a table:

   | H | Test(s) | Pre-fix observation (numbers, log lines) | Verdict | Remediation | Post-fix result |
   |---|---|---|---|---|---|

   Each verdict is one of `CONFIRMED`, `PARTIAL`, `DISPROVED`, `NO ESCAPE OBSERVED` or `INCONCLUSIVE`. For H3, record the two sub-claims separately: blocked flows and allowed flows. The post-fix column is filled in after Phase C.

**Gating Phase B on the verdicts:**

- A step whose hypothesis is `DISPROVED` is skipped, except for these, which always apply:
  - **B1 anti-spoof:** it removes source spoofing, which W12 already lists as a weakness.
  - **B4:** the teardown ordering, timeout and early key removal.
  - **B5 Docker log bounds.**
- **`INCONCLUSIVE`:** If `RAWFAIL` appears, raw sockets don't work under gVisor. Stop and report to the user before Phase B.
- **H9:** If any `ESCAPE` appears, stop and report to the user. There is no in-repo fix for a gVisor escape; the remedy is a runsc upgrade or bug report.

---

## Phase B — remediation

B1, B2 and B3 together change the helper (`internal/fw`, `cmd/omp-sbx-priv`) and its CLI callers. Implement them as one unit. B4–B8 are independent of each other.

### B1. Anti-spoof raw chain (H1, W12)

**`internal/layout/layout.go`** — add:

```go
const (
    GatewayHost = 1  // last octet of a run bridge's gateway (host side)
    ProxyHost   = 2  // proxy on the run network
    AgentHost   = 10 // agent
    ProxyPort   = 4000
)
func SpoofChain(n int) string { return "OSBX-S" + strconv.Itoa(n) }
```

Replace the literals with these constants:

- `internal/sbx/run.go`: `netAddr(…, 2)` → `layout.ProxyHost` (lines ~356 and ~596); `netAddr(…, 10)` → `layout.AgentHost` (~639); `netAddr(rs.cfg.EgressNet, rs.n, 1)` → `layout.GatewayHost` (~414).
- `internal/sbx/run.go`: every `:4000`. Build them with `strconv.Itoa(layout.ProxyPort)` in `startProxy` `base` and in `writeAgentFiles` `models`.
- `internal/sbx/provider.go`: `listen 4000;` → `listen %d;` with `layout.ProxyPort`, adjusting the `Fprintf` indices.

**`internal/fw/fw.go`:**

- Add `const raw = "raw"`.
- Add `func runHosts(addrs []net.Addr, n int) (agent, proxy netip.Addr, err error)`. It picks the single `*net.IPNet` that is IPv4 with mask `/24`, third octet `n` and fourth octet `layout.GatewayHost`. It returns `.AgentHost` and `.ProxyHost` in that /24. Otherwise it returns the error `bridge <RunBridge(n)>: no IPv4 /24 gateway address for slot <n>`.
- Add `func spoofRules(agent, proxy netip.Addr) [][]string` returning:
  ```
  {"-s", agent/32, "-j", "RETURN"}
  {"-s", proxy/32, "-p", "tcp", "--sport", "4000", "-j", "RETURN"}
  {"-j", "DROP"}
  ```
- In `RunUp`, after `RunDown(n)`:
  1. `ifc, err := net.InterfaceByName(layout.RunBridge(n))`, then `addrs, err := ifc.Addrs()`, then `runHosts`. Any error is returned, failing closed.
  2. `newChainOn(f.v4` with table `raw` for `SpoofChain(n)` and `spoofRules`.

  `newChainOn` and `dropChain` currently hard-code `filter`. Add a `table string` parameter to `newChainOn`, `dropChain` and `ensureChain`, and update every caller in `fw.go`.
- Insert the jump `raw PREROUTING 1: -i <RunBridge(n)> -j <SpoofChain(n)>`, and verify it with `Exists` like the DOCKER-USER jumps. Error text: `firewall verification failed: raw PREROUTING jump %v missing`.
- In `RunDown`, delete the raw jump with the same loop used for DOCKER-USER jumps. Generalise that loop into `func (f *Firewall) deleteJumps(table, chain string, j []string) []error`. Then `dropChain(f.v4, raw, SpoofChain(n))`.
- In `Slots()`, also list chains of table `raw` and match the prefix `OSBX-S`.

**Contingency:** If the bridge interface does not exist when `fw-run` runs (`RunUp` fails with "no such network interface" in e2e), change the design. The CLI passes `--run-subnet <RUN.N.0/24>`; the helper validates it as a masked IPv4 /24 whose third octet is `n`, inside 10/8, 172.16/12, 192.168/16 or 100.64/10; `runHosts` then derives the addresses from it.

### B2. Per-source log budget and drop counters (H5)

**Log budget (`fw.go`).** Change `logDropRules[0]` to:

```
{"-m", "hashlimit", "--hashlimit-upto", "20/min", "--hashlimit-burst", "40",
 "--hashlimit-mode", "srcip", "--hashlimit-name", "osbx-drop",
 "-j", "LOG", "--log-prefix", layout.DropLogPrefix, "--log-level", "4"}
```

`EnsureBase`'s `ensureChain` repairs existing hosts automatically.

**Counters (`fw.go`):**

- Add `func sumPackets(rows [][]string, target string) (uint64, error)`. It sums `strconv.ParseUint(row[0])` over rows where `row[2] == target`, where the rows come from `iptables.Stats`.
- Add `func (f *Firewall) DropCounts(n int) (agent, proxy, spoofed uint64, err error)`:
  - `agent` = `Stats(filter, RunChain(n))` summed for `logDrop`;
  - `proxy` = `Stats(filter, EgressChain(n))` summed for `logDrop`;
  - `spoofed` = `Stats(raw, SpoofChain(n))` summed for `"DROP"`.

**Helper (`cmd/omp-sbx-priv/main.go`, `fw-run`).** On `down`:

1. Call `a, p, s, err := f.DropCounts(*slot)`.
2. If `err == nil`, print `fmt.Printf("drops %d %d %d\n", a, p, s)`. Otherwise print `omp-sbx-priv: drop counters: <err>` to stderr.
3. `return f.RunDown(*slot)`.

Update the usage text of `fw-run`: "…print \"drops A P S\" then remove them when stdin sends \"down\"".

**CLI (`internal/sbx/privcall.go`):**

- `fwHold` gains `out *bufio.Reader`, which `startFirewall` keeps instead of discarding.
- Add `type dropCounts struct{ Agent, Proxy, Spoofed uint64 }`.
- Add `func parseDrops(line string) (*dropCounts, bool)`. It accepts exactly `drops <u64> <u64> <u64>\n`.
- `down()` becomes `func (h *fwHold) down() (*dropCounts, error)`:
  1. Write `down\n` and close stdin.
  2. `line, _ := h.out.ReadString('\n')`.
  3. `wait`.
  4. Return `parseDrops(line)`'s value, or nil.

  On a nil receiver it returns `nil, nil`.

**CLI (`internal/sbx/run.go`):**

- Add the field `runState.dropCounts *dropCounts`; the existing `rs.drops *stream` is unrelated and stays. `teardown` sets `rs.dropCounts, err = rs.fw.down()`, keeping the existing `Warnf` on `err`.
- If the counts are nil while `rs.fw != nil`, `Warnf("firewall drop counters unavailable")`.
- `runMeta` adds:
  ```go
  DroppedAgent   *uint64          `json:"dropped_packets_agent,omitempty"`
  DroppedProxy   *uint64          `json:"dropped_packets_proxy,omitempty"`
  DroppedSpoofed *uint64          `json:"dropped_packets_spoofed,omitempty"`
  ```
  The teardown `meta.json` rewrite sets them.

Host-bound drops (the shared `OSBX-INPUT`) are not per-run and are not counted; state that in docs.

### B3. Per-run connection cap (H3)

**`internal/sbx/config.go`:**

- Add the default `"OMP_SBX_MAX_CONNS": "65536"`.
- Add the field `MaxConns int // OMP_SBX_MAX_CONNS`.
- Parse it with `strconv.Atoi`. If it is outside `[1024, 1048576]`, return the error `OMP_SBX_MAX_CONNS=%q: want an integer in [1024, 1048576]`.

**`internal/fw/fw.go`.** Extract `func runRules(scope []netip.Prefix, allowInternet bool, maxConns int) [][]string` from `RunUp`, and `func egressRules(upstream netip.Addr) [][]string`. `runRules` order:

1. `establishedRT`.
2. `{"-m", "conntrack", "--ctstate", "NEW", "-m", "connlimit", "--connlimit-above", strconv.Itoa(maxConns), "--connlimit-mask", "32", "--connlimit-saddr", "-j", logDrop}`.
3. The existing scope, private-net and final rules, unchanged.

`RunUp` gains a `maxConns int` parameter and validates it against the same range with the error `max-conns %d out of range`.

**Helper.** `fw-run` gets the flag `--max-conns` (int, default 65536) and passes it to `RunUp`. Update the usage line.

**CLI.** `Run` appends `"--max-conns", strconv.Itoa(cfg.MaxConns)` to `args`.

### B4. Raw-net teardown and ownership repair (H4)

In `internal/sbx/run.go`, add:

```go
// fixOwnership hands everything under work and logs back to uid:gid after a
// --raw-net run: it clears setuid/setgid bits, makes directories traversable
// by their owner, and chowns without following symlinks.
func fixOwnership(ctx context.Context, d *Docker, cfg *Config, work, logs string, uid, gid int) error
```

- It calls `runCapture` under `context.WithTimeout(ctx, 10*time.Minute)`.
- Container config: `Image: cfg.AgentImage`, `User: "0:0"`, and `Cmd: []string{"sh", "-c", fixScript, "sh", fmt.Sprintf("%d:%d", uid, gid)}`, where:
  ```
  set -e
  find /work /logs -xdev ! -type l -perm /6000 -exec chmod ug-s {} +
  find /work /logs -xdev -type d ! -perm -u=rwx -exec chmod u+rwx {} +
  chown -R -h "$1" /work /logs
  ```
- HostConfig: `Runtime: cfg.Runtime`, `NetworkMode: "none"`, `CapDrop: ALL`, `CapAdd: CHOWN, FOWNER, DAC_READ_SEARCH`, and the two binds.
- A non-zero exit returns `fmt.Errorf("exit %d: %s", code, strings.TrimSpace(out))`.

**Teardown changes:**

- **Early key removal.** Immediately after the proxy container is removed, call `os.RemoveAll(filepath.Join(rs.tmp, "proxy"))`, which deletes `sbx.conf` and with it the key. On error, `Warnf("could not remove %s (holds the provider key): %v", …)`. The final `RemoveAll(rs.tmp)` stays.
- Replace the inline raw-net chown block with `fixOwnership(ctx, rs.d, rs.cfg, rs.work, filepath.Join(rs.out, "logs"), rs.uid, rs.gid)`. On error: `Warnf("fixing ownership of %s and %s: %v (run: omp-sbx clean)", …)`.

**Crash path:**

- `Run` writes `rs.tmp/rawnet.json` = `{"work": rs.work, "logs": <out>/logs}` with `writeJSON` when `o.RawNet`. It must be written **before** the agent container is created, right after `writeMeta`.
- In `Clean`, for each `id` in `cleaned`, before `os.RemoveAll(runs/<id>)`:
  1. Read `runs/<id>/rawnet.json`.
  2. If it exists, decode it into `struct{ Work, Logs string }` (json tags `work` and `logs`).
  3. Require `filepath.IsAbs(p) && filepath.Clean(p) == p` for both paths.
  4. Call `fixOwnership(ctx, d, cfg, w, l, os.Getuid(), os.Getgid())`; on error, `Warnf`.

  `Clean` therefore needs `cfg.AgentImage` and `cfg.Runtime`, which it already has through `cfg`.

### B5. Bounded audit and Docker logs (H2)

**`internal/sbx/config.go`:**

- Add the default `"OMP_SBX_AUDIT_MAX": "1g"` and the field `AuditMaxBytes int64 // OMP_SBX_AUDIT_MAX: per audit file`.
- Parse it with `units.RAMInBytes`, which `config.go` already imports for memory. It must be ≥ `1<<20`; otherwise return the error `OMP_SBX_AUDIT_MAX=%q: want a size >= 1m`.

**New file `internal/sbx/capwriter.go`:**

```go
// capWriter passes the first limit bytes to w and silently discards the
// rest, always reporting full writes so producers never stall or fail.
type capWriter struct{ w io.Writer; left, dropped int64 }
func newCapWriter(w io.Writer, limit int64) *capWriter
func (c *capWriter) Write(p []byte) (int, error) // writes p[:min(len(p), left)]; adds the remainder to dropped; returns len(p), plus w's error
```

**`run.go`:**

- Add the package var:
  ```go
  var boundedLogs = container.LogConfig{Type: "json-file", Config: map[string]string{"max-size": "16m", "max-file": "2"}}
  ```
  Set `LogConfig: boundedLogs` on the proxy and agent `HostConfig`.
- `runState` gains `work string` and `caps map[string]*capWriter`, keyed by audit file name. It also gains `proxyLogFile *os.File` and `proxyLogDone chan struct{}`.
- **`output.txt`:** `stdout = io.MultiWriter(os.Stdout, rs.capped("output.txt", f))`. The helper `func (rs *runState) capped(name string, w io.Writer) io.Writer` creates the capWriter with `cfg.AuditMaxBytes` and registers it in `rs.caps`.
- **pcap:** `startStream("pcap", rs.n, rs.capped("traffic.pcap", rs.pcapFile))`.
- **Live proxy log.** In `startProxy`, right after `ContainerStart` succeeds:
  1. Open `audit/proxy.log` with `O_CREATE|O_WRONLY|O_TRUNC` and mode 0600 into `rs.proxyLogFile`.
  2. `rc, err := rs.d.c.ContainerLogs(context.WithoutCancel(ctx), rs.proxyName(), client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Follow: true})`. On error, write `(proxy logs unavailable: <err>)\n` to the file and continue.
  3. Otherwise run `go func(){ w := rs.capped("proxy.log", rs.proxyLogFile); _, _ = stdcopy.StdCopy(w, w, rc); rc.Close(); close(rs.proxyLogDone) }()`.
- **Teardown.** Delete the old `logsTo(…, "all")` block. After removing the proxy, if `rs.proxyLogDone != nil`, wait for it or 10 s; on timeout, `Warnf("proxy log stream did not end")`. Then close `rs.proxyLogFile`.
- **`meta.json`.** `runMeta` adds `Truncated map[string]int64 \`json:"truncated,omitempty"\``. Teardown fills it with every capWriter whose `dropped > 0`, and calls `Warnf("audit/%s truncated at %d bytes (%d dropped)", …)` for each.
- `logsTo` stays, because `logsTail` uses it.

### B6. Proxy: exact methods and logged query and length (H6, H7)

In `internal/sbx/provider.go` `NginxConf`:

- Replace `limit_except %[2]s { deny all; }` with `if ($request_method != %[2]s) { return 403; }`.
- Change the log format to:
  ```
  log_format sbx '$time_iso8601 $remote_addr "$request_method $uri" $status $body_bytes_sent $request_time up=$upstream_status q="$args" in=$request_length';
  ```
  This keeps the existing `"METHOD /path" status` prefix that the e2e asserts rely on. nginx escapes `"` and non-printables in log variables, so `$args` cannot forge lines.
- Update `TestNginxConfOnlyAllowlistedRoutes`: replace the two `limit_except …` expectations with the `if ($request_method != …) { return 403; }` forms.

Request bodies remain unlogged, by design. `in=` records their size.

### B7. Per-run `/work` by default (H8)

- **`RunOptions`:** add `SharedWork bool`.
- **`cmd/omp-sbx/main.go`:** `fs.BoolVar(&o.SharedWork, "shared-work", false, "mount the engagement's shared work/ at /work instead of a fresh per-run directory")`. Add `--shared-work` to the run flags line in `usage`.
- **`Run`:**
  - `rs.work = filepath.Join(rs.out, "work")`, or `filepath.Join(rs.eng, "work")` when `o.SharedWork`.
  - The mkdir list entry `{filepath.Join(rs.eng, "work"), 0o755}` becomes `{rs.work, 0o755}`.
  - The agent mount and `fixOwnership` use `rs.work`.
- **`runMeta`:** add `SharedWork bool \`json:"shared_work"\``.
- **`New`** keeps scaffolding `work/`, which is still used by `--shared-work`.
- **`templates/roe.md`:** add the placeholder `{{WORK}}`, rendered by `writeAgentFiles`:
  - fresh: `/work starts empty for this run; previous runs' files are not available.`
  - shared: `/work is shared with other runs of this engagement; treat existing files as untrusted.`

  Place it as a new bullet after the `/work/findings.md` bullet.
- **`TestFreshWork`:** extend it, since the feature now exists. Run 3, `--shared-work -- bash -c 'echo s > /work/s'`, then Run 4, `--shared-work -- bash -c 'test -e /work/s'`, must exit 0, and `<eng>/work/s` must exist.

### B8. New unit tests (pure functions only)

**`internal/fw/fw_test.go`** (new file):

- `runRules`:
  - Rule 0 is `establishedRT` and rule 1 is the connlimit rule containing `"--connlimit-above", "4096"`.
  - With `allowInternet=false` and one scope, rule 2 is the scope accept.
  - The last rule is `-j OSBX-LOGDROP`.
- `spoofRules`: the exact slice.
- `runHosts`:
  - Accepts `10.231.7.1/24` for n=7 and returns `.10` and `.2`.
  - Rejects `10.231.8.1/24`, `10.231.7.5/24`, `10.231.7.1/16` and an empty list.
- `sumPackets`: rows with mixed targets sum correctly; a non-numeric count errors.
- `logDropRules[0]` contains `"--hashlimit-mode", "srcip"`.

**`internal/sbx`:**

- `capwriter_test.go`:
  - limit 10: writes of 4, 4 and 4 bytes pass exactly 10 bytes, `dropped == 2`, and every `Write` returns `len(p)`;
  - a write after exhaustion passes 0 bytes.
- `privcall_test.go`: `parseDrops` accepts `drops 1 2 3\n` and rejects `drops 1 2\n`, `drops -1 2 3\n` and `up\n`.
- `config_test.go`: a `LoadConfig`-independent check is not possible without a temporary HOME. Add `TestLoadConfigLimits`, which uses `t.Setenv("HOME", t.TempDir())` and `t.Setenv("XDG_CONFIG_HOME", t.TempDir())`:
  - `OMP_SBX_MAX_CONNS=512` → error;
  - `OMP_SBX_AUDIT_MAX=10k` → error;
  - the defaults load with `MaxConns == 65536` and `AuditMaxBytes == 1<<30`.

### B9. Documentation statements these changes falsify

- **`SECURITY.md`:**
  - **W9:** per-IP log budget, drop counters, query and length logged.
  - **W11:** audit and Docker log caps; per-run connection cap.
  - **W12:** source validation in the raw table.
  - **New weakness row:** with `--shared-work`, `/work` carries content across runs.
  - **Verification status:** add the new e2e tests, and move `--raw-net` end to end from "Not verified" to "Verified".
- **`ARCHITECTURE.md`:**
  - the firewall layout block gains the raw `OSBX-S<N>` chain, the connlimit rule and the hashlimit LOG;
  - the teardown flow replaces "save proxy logs" with live streaming and adds early key removal;
  - the audit table gains caps and the `meta.json` fields.
- **`README.md`:**
  - line ~101 `work/` → "mounted at /work only with `--shared-work`; runs get `runs/<id>/work`";
  - the run flags.

---

## Phase C — post-fix verification

1. **Unit tests.** The implementer runs `make test` and `~/.local/go/bin/go vet -tags e2e ./e2e`. All must pass, including the A1 and B8 tests.
2. **User reinstalls the helper.** The helper changed, so the user runs, in their terminal:
   ```
   make build && bin/omp-sbx setup --yes
   ```
   Runtime registration is unchanged, so Docker is not restarted.
3. **User runs the full e2e suite.** In their terminal:
   ```
   ~/.local/go/bin/go test -tags e2e -count=1 -v -timeout 60m ./e2e 2>&1 | tee /tmp/omp-sbx-e2e-post.log
   ```
   Every test must pass: the existing `TestModelHeadless`, `TestCleanAfterCrash` and `TestWatchdog`, plus all of A4 and B7.
4. **Fill the ledger.** The implementer reads the log and fills the "Post-fix result" column of the ledger in `SECURITY-HYPOTHESES.md`. Each row cites the test, its pass status, and the logged numbers (conntrack deltas, file sizes, drop counts).

**Concrete expected post-fix observations:**

| Hypothesis | Expected observation |
|---|---|
| H1 | Receiver logs have no `POISON-`; host listener 0; `meta.json` `dropped_packets_spoofed` ≥ 1 |
| H2 | `proxy.log` ≤ 1048576 bytes; `truncated["proxy.log"]` > 0 |
| H3 | Allowed-run conntrack delta ≤ 6096 |
| H5 | B's drop log has `DST=1.1.1.2` |
| H7 | `checks.sh` line `PASS proxy rejects HEAD on GET route` |
| H6 | `proxy.log` contains `q="omp_sbx_probe=q1"` |
| H4 | No uid-0 or setuid entries remain; `RemoveAll` succeeds |
| H8 | Run 2 exits 0 |

## Critical files & anchors

| File | Anchor | Why it matters |
|---|---|---|
| `internal/fw/fw.go` | `RunUp` (~line 285), `RunDown` (~345), `Slots`, `newChainOn`/`dropChain` | The raw-table chain, connlimit, counters, and the table parameterisation |
| `internal/sbx/run.go` | `startProxy` (~343), `runAgent` (~592), `teardown` (~731) | Log caps, live proxy log, `rs.work`, `fixOwnership`, meta fields |
| `cmd/omp-sbx-priv/main.go` | `case "fw-run"` | The `--max-conns` flag and the `drops A P S` line before `RunDown` |
| `internal/sbx/privcall.go` | `fwHold`, `startFirewall`, `down` | Keeping the stdout reader and parsing the counters |
| `e2e/e2e_test.go` | `startTarget`, `TestIsolation` | Helper extraction, and the switch away from `/work/checks.sh` |

## Assumptions & contingencies

- **The user runs every e2e command.** After handing over a command, the implementer waits for the user's reply and then reads `/tmp/omp-sbx-e2e-{pre,post}.log`.
- **`socat -u UDP4-RECV:9999 STDOUT` exits after the first datagram.** If the OOS receiver logs nothing for a positive control, use `UDP4-RECVFROM:9999,fork` with `SYSTEM:cat` instead. To check this, temporarily scope-in the OOS IP in a scratch run.
- **gVisor rejects `openat2`.** If syscall 437 returns `ENOSYS` in vector 9, the vector prints `SKIP openat2 ENOSYS` and does not count as an escape. Record it in the ledger.
- **connlimit or hashlimit rejected by iptables-nft.** If `fw-run` fails with "No chain/target/match by that name", stop and report to the user with the exact iptables error. Do not substitute another match silently.
