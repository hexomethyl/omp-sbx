# Monkeyshop security hypotheses from a malicious-agent perspective

Static, read-only review of the listed source files. No dynamic tests were run. The findings below distinguish what is directly confirmed by the current code from what still needs a scratch-network or disposable-Docker test.

**Reviewed:** `SECURITY.md`, `ARCHITECTURE.md`, `internal/fw/fw.go`, `internal/sbx/run.go`, `internal/sbx/admin.go`, `internal/sbx/provider.go`, `internal/sbx/config.go`, `internal/sbx/doctor.go`, `internal/scope/scope.go`, `internal/priv/monitor.go`, `cmd/omp-sbx-priv/main.go`, `internal/sbx/dock.go` (plus `internal/layout/layout.go` for the runsc arguments).

## Ranked hypotheses

| # | Hypothesis | Confidence | Static status | Impact |
|---|---|---|---|---|
| H1 | With `--raw-net`, spoofed L2 frames can poison conntrack and bypass destination filtering, including the host INPUT drop | Medium; rule order confirmed, exploitability unverified | Partial | Scope escape, host-service access, direct exfiltration |
| H2 | Agent-controlled output can fill host-side disks outside container limits (Docker proxy logs, headless `output.txt`, proxy-log copy, optional pcap) | High from code; host impact untested | Confirmed paths | Host/Docker disk exhaustion, loss of audit evidence |
| H3 | Unprivileged UDP/TCP traffic can exhaust the host conntrack table; container cgroup limits do not contain it | Medium-high | Confirmed mechanism; dynamic impact untested | Host and cross-run network denial of service |
| H4 | A `--raw-net` agent can create root-owned host files or mode-000 trees that teardown cannot repair, leaving unremovable or setuid-root files in `/work` or `/logs` | Medium; ownership confirmed in design, chown behavior needs test | Partial | Persistent host litter, cleanup stall, possible root-owned setuid artifact |
| H5 | One agent can consume the shared LOG rate limit and degrade drop-log coverage for itself and other runs | High from configuration | Confirmed | Audit evasion or noise |
| H6 | Query strings and bodies are omitted from `proxy.log`, leaving an unlogged content channel | High from configuration | Confirmed | Audit blind spot |
| H7 | `limit_except GET` also allows `HEAD` on every GET route | High from nginx semantics | Confirmed in config; runtime check pending | Minor deviation from the stated exact-method boundary |
| H8 | Malicious content persists across runs through the shared `/work` directory | High by design | Confirmed | Cross-run influence on later agents or the operator |
| H9 | gVisor gofer path and symlink handling remains a residual escape surface for `/work` and `/logs` | Unknown; W4 residual | No code-level bug found | Host file access if gVisor is buggy |

## H1 — conntrack poisoning under `--raw-net`

**Code evidence**

- `OSBX-INPUT` accepts `ESTABLISHED,RELATED` as its first rule, before the `src-type LOCAL` drop and `OSBX-LOGDROP` (`internal/fw/fw.go:45-52`).
- `OSBX-R<N>` starts with `ESTABLISHED,RELATED -> RETURN`; scope accepts are added only after that. `OSBX-E<N>` has the same first rule (`internal/fw/fw.go:54`, `internal/fw/fw.go:306-324`).
- With `--raw-net`, the agent runs as `0:0` with `NET_RAW` and `DAC_OVERRIDE` (`internal/sbx/run.go:602-606`), and the runsc runtime includes `--net-raw` (`internal/layout/layout.go:30`).

**Assessment**

The rule ordering is a real precondition for a conntrack-state bypass. A packet dropped later in `OSBX-R<N>` or `OSBX-INPUT` has already reached conntrack, so a forged frame may create state that a later packet matches. The unresolved question is whether frames injected on the bridge create a usable entry with the direction and state required to match a later agent-originated host-bound or forwarded packet. UDP should be tested first because conntrack marks a flow established after traffic in both directions; TCP needs handshake and sequence feasibility tests.

**Verification needed:** In a disposable network namespace, send spoofed raw frames with a host bridge MAC, then send packets from the agent address toward the target. Test both a host listener (INPUT path) and an out-of-scope forwarded destination (OSBX-R path). Compare with and without the spoofed frame. Do not treat H1 as a confirmed bypass until the entry creation and matching tuple are observed.

## H2 — host-side disk exhaustion and audit loss

**Code evidence**

- The proxy logs every request to `/dev/stdout` using `access_log /dev/stdout sbx` (`internal/sbx/provider.go:208`, `internal/sbx/provider.go:215`). Requests that fall through to `location /` also return 403 and are logged (`internal/sbx/provider.go:240`). `client_max_body_size 64m` permits large requests (`internal/sbx/provider.go:216`). No request-rate or log-size limit is configured.
- In headless mode, agent stdout is copied through `io.MultiWriter(os.Stdout, f)` into host-side `audit/output.txt` (`internal/sbx/run.go:654-659`). There is no size limit.
- Teardown copies all proxy logs into `audit/proxy.log` with `Tail: "all"` (`internal/sbx/run.go:738-739`), duplicating data already held by Docker; the proxy container is then removed (`internal/sbx/run.go:744`). A copy failure can therefore lose audit evidence.
- With `--pcap`, the helper writes every captured frame to `audit/traffic.pcap` (`internal/sbx/run.go:334-337`; `internal/priv/monitor.go:86-119`) with no size cap. This is an additional unconstrained host-side write beyond the three paths listed in the original hypothesis.

**Assessment**

All listed writes land on host filesystems rather than the container's constrained writable layer. A remote agent can flood valid requests, denied requests, or stdout. A full host filesystem can prevent `proxy.log` and `meta.json` writes and disrupt Docker. `SECURITY.md` W11 covers `/work`, `/logs`, and container writes, but not Docker's proxy log, host-written `output.txt`, `proxy.log`, or optional `traffic.pcap`. Host impact still needs a disposable-Docker measurement.

**Verification needed:** Flood denied proxy requests and stdout in a disposable deployment; monitor the Docker data root, engagement audit directory, and free space. Check the behavior when the proxy-log copy fails and whether the proxy is removed before evidence can be recovered.

## H3 — conntrack table exhaustion without raw sockets

**Code evidence**

- The firewall uses `-m conntrack --ctstate ESTABLISHED,RELATED` in the shared INPUT and per-run chains (`internal/fw/fw.go:45-54`), and it has no `NOTRACK` rule or connection-rate/connlimit limit. The only rate limit is the LOG rule (`internal/fw/fw.go:41-44`).
- The per-run chains log and drop out-of-scope traffic after the conntrack match (`internal/fw/fw.go:306-324`).
- Container limits cover memory, CPU, and PIDs only (`internal/sbx/run.go:613`); the host conntrack table is outside those cgroup limits.

**Assessment**

Netfilter conntrack runs before the filter rules that drop out-of-scope traffic. Dropped new UDP/TCP flows can still occupy host conntrack entries until timeout. The host table is shared by all run bridges and the host itself, so an agent can generate many distinct five-tuples toward blocked destinations or ports and deny new connections to the host or other runs. The exact timeout and table behavior depends on host sysctls not present in this repository, so this is a mechanism-level finding rather than a measured DoS.

**Verification needed:** Against a disposable Docker daemon or network namespace, generate blocked five-tuples until `nf_conntrack_count` rises, then test whether new host connections and another run's connections fail. Record table limits and timeouts at the same time.

## H4 — `--raw-net` ownership and teardown

**Code evidence**

- A `--raw-net` agent runs as container root with `NET_RAW` and `DAC_OVERRIDE` (`internal/sbx/run.go:602-606`). No user-namespace remapping is configured or checked in the reviewed code.
- Teardown runs a one-shot container as `0:0` with `CapDrop: ALL` and `CapAdd: CHOWN`, executing `chown -R operator:group /work /logs` (`internal/sbx/run.go:765-775`). It does not grant `DAC_OVERRIDE` or `DAC_READ_SEARCH`, and it has no timeout.
- `chown -R` runs before `os.RemoveAll(rs.tmp)`, the key-bearing temporary directory (`internal/sbx/run.go:768`, `internal/sbx/run.go:787`). Locks are released only after that (`internal/sbx/run.go:789-795`).
- `Clean` removes containers, networks, firewall state, and `$OMP_SBX_HOME/runs/*`; it does not chown `/work` or `/logs` (`internal/sbx/admin.go:75-160`).

**Assessment**

Unless Docker user-namespace remapping is active, raw-net-created files in `/work` and `/logs` are host root-owned. A malicious agent can create a root-owned directory with mode `000` and contents. The teardown process, as owner without search permission and without `DAC_OVERRIDE`/`DAC_READ_SEARCH`, should be unable to traverse that directory; the likely result is a nonzero `chown` exit and residual root-owned files. That needs a direct test. A huge tree can also make the unbounded `chown -R` slow, holding the run locks and delaying deletion of the key-bearing temporary directory.

If teardown is skipped or fails (for example after the CLI is killed and `omp-sbx clean` reaps the run), root-owned setuid binaries can remain under `/work`; executing them as the operator can yield root, though W1 already notes that docker-group membership is root-equivalent. The exact setuid-bit clearing behavior of the normal teardown `chown` also needs a test. Disposable relative symlinks in `/logs` are not followed by the CLI cleanup, but an operator tool that follows them can read or overwrite host files; this is adjacent to W3.

**Verification needed:** Create a synthetic root-owned mode-000 directory tree with contents under `/work` and a root-owned setuid test file; run teardown and inspect exit status, residual ownership, mode bits, and elapsed time. Repeat after killing the CLI and running `clean`. Also test symlink targets in `/logs`.

## H5–H7 — audit and proxy details

### H5 — shared drop-log budget

- The `OSBX-LOGDROP` chain contains a single `LOG` rule with `20/min`, burst `40` (`internal/fw/fw.go:41-44`).
- The chain is created once in the base rules and jumped to by the shared INPUT chain and every run's `OSBX-R` and `OSBX-E` chains (`internal/fw/fw.go:145-156`, `internal/fw/fw.go:306-324`).
- The helper streams matching kernel-log lines to the caller (`internal/priv/monitor.go:37-76`), but the rate limit itself is shared across all runs and both bridges.

**Assessment:** Confirmed. A single agent can generate blocked traffic continuously to exhaust the shared budget and crowd out its own targeted captures and other runs' records. The result is audit noise or loss of drop-log coverage, subject to the log rate limit.

### H6 — unlogged query strings and bodies

- `log_format` records `"$request_method $uri"` (`internal/sbx/provider.go:208`). Nginx `$uri` is the normalized path and excludes the query string.
- `proxy_pass` forwards the query string with `$is_args$args` (`internal/sbx/provider.go:223`); request bodies are forwarded and are not logged by any configured logger. `client_max_body_size 64m` permits bodies up to 64 MB (`internal/sbx/provider.go:216`).
- The pcap does not see agent-to-proxy frames (`ARCHITECTURE.md` audit table; `SECURITY.md` W9).

**Assessment:** Confirmed. An agent can carry data or commands in query parameters or bodies outside host-side `proxy.log`. W9 mentions bodies but not query strings. The host-side audit blind spot is real even though the provider receives the full request.

### H7 — `HEAD` permitted by `limit_except GET`

- Each allowlisted route uses `limit_except <method> { deny all; }` (`internal/sbx/provider.go:219-224`).
- Nginx's `limit_except` permits `HEAD` whenever `GET` is allowed. Therefore GET routes do not enforce exactly the configured method; non-GET routes are unaffected.
- The unauthenticated `/healthz` location returns 200 for any method (`internal/sbx/provider.go:217`), but that is a separate endpoint.

**Assessment:** Confirmed from nginx configuration semantics; runtime behavior still needs a `HEAD` check. The deviation is minor, but it contradicts the “exact method + path pairs” wording in the security and architecture documents.

## H8–H9 — persistence and residual gVisor surface

### H8 — `/work` persists across runs

- Every agent run bind-mounts the engagement's `work` directory read-write to `/work` (`internal/sbx/run.go:617`). The directory is created if missing (`internal/sbx/run.go:201`) and is not deleted by teardown or `Clean` (`internal/sbx/run.go:731-797`, `internal/sbx/admin.go:75-160`).
- `/logs` is per-run (`rs.out = <engagement>/runs/<run-id>` at `internal/sbx/run.go:181`, mounted at `internal/sbx/run.go:618`), not shared across runs, but it remains as output after the run and is untrusted.

**Assessment:** Confirmed. `/work` is intentionally shared and gives a malicious run a persistence channel affecting later agents or the operator. Treat all `/work` and `/logs` content as hostile input (W3).

### H9 — gVisor gofer path and symlink handling

- The runsc arguments include `--directfs=false` and `--oci-seccomp` (`internal/layout/layout.go:26-30`), so file operations on `/work` and `/logs` go through the gofer.
- No specific gofer path-traversal or symlink bug was found in the reviewed repository code. `SECURITY.md` W4 treats gVisor as a residual boundary.

**Assessment:** Unknown. This remains the highest-value residual boundary after W4. A malicious agent will try symlink targets, `..` traversal, `openat2`, proc magic links, and rename races to make the gofer operate outside the bind mount. This requires an explicit adversarial test suite rather than static inspection.

## Apparent strengths from this pass

- No Docker socket, host `/proc`, host home, or proxy configuration directory is mounted into the agent. The agent gets `/work`, `/logs`, its own read-only config files, and `/engagement` (`internal/sbx/run.go:616-620`); the proxy config directory is mounted only into the proxy (`internal/sbx/run.go:374-375`).
- The provider key is absent from the agent environment and mounts. The agent environment contains only the run token, run ID, and optional `TERM` (`internal/sbx/run.go:606`); the key is validated and rendered into the proxy config (`internal/sbx/provider.go:173-203`).
- The per-run token does not authorize paths outside the proxy route table. The config uses exact locations, a token map, and a default `location /` returning 403 (`internal/sbx/provider.go:205-240`), subject to H7 for `HEAD`.
- Proxy paths, methods, keys, and tokens are validated; TLS uses pinned resolution, SNI, and hostname verification (`internal/sbx/provider.go:64-84`, `internal/sbx/provider.go:130-165`, `internal/sbx/provider.go:173-203`, `internal/sbx/provider.go:227-232`).
- The agent cannot write the host audit directory directly; `meta.json` and drop logs are host-written, and the audit directory is not mounted into the agent.
- Baseline networking blocks host access, DNS, internal run ranges, and private ranges outside scope by policy (`internal/scope/scope.go`, `internal/fw/fw.go`), subject to H1 for `--raw-net` and H3 for conntrack exhaustion.

## Recommended first dynamic checks

1. **H1:** In a disposable network namespace, inject spoofed raw frames and verify whether a blocked destination becomes reachable after conntrack state is created. Test UDP first, then TCP; test both host INPUT and forwarded paths.
2. **H4:** Create a synthetic root-owned mode-000 tree under `/work` and a root-owned setuid test file; inspect teardown exit code, residual ownership, mode bits, and elapsed time. Repeat after a killed CLI plus `clean`; also test relative symlinks under `/logs`.
3. **H2/H3:** Against a disposable Docker daemon, flood denied proxy requests and stdout, observe Docker's data root and audit directory, then fill the conntrack table with blocked five-tuples and measure whether host and cross-run connections fail.
4. **H5–H7:** Have one run consume the shared LOG budget and check another run's drop-log coverage; verify query/body omission from `proxy.log`; send `HEAD` to a GET route and confirm whether nginx forwards it.
5. **H9:** Run adversarial gVisor/gofer tests for symlink swaps, `..` traversal, `openat2`, proc magic links, and rename races on the `/work` and `/logs` bind mounts.

## Bottom line

The strongest code-confirmed findings are H2 (host-side log/output disk exhaustion), H5–H7 (audit and proxy detail gaps), and H8 (`/work` persistence). H1 and H4 have confirmed preconditions in the code but need direct dynamic proof before they should be called exploitable. H3 is a mechanism-level host-wide DoS risk constrained mainly by host conntrack configuration. H9 remains the residual gVisor boundary requiring adversarial testing.

## Dynamic verification

Every e2e test asserts the post-fix contract, so a failure against the unmodified code is evidence for the hypothesis. Pre-fix logs: `/tmp/omp-sbx-e2e-pre.log` (full set), `/tmp/omp-sbx-e2e-pre2.log` and `/tmp/omp-sbx-e2e-pre3.log` (reruns of the corrected H1 and H5 probes). Post-fix log: `/tmp/omp-sbx-e2e-post.log`. All 12 e2e tests passed (`ok omp-sbx/e2e 460.484s`). Host: Docker 29.2.1 (iptables backend), runsc 20261214.0, `br_netfilter` not loaded.

| H | Test(s) | Pre-fix observation | Verdict | Remediation | Post-fix result |
|---|---|---|---|---|---|
| H1 | `TestRawNetSpoof`; direct `runsc-sbx` probes | Packet-socket writes return `EOPNOTSUPP` for RAW and DGRAM, with both `send` and `sendto` (`HAIRPIN unsupported: [Errno 95]`). An `IP_HDRINCL` datagram from a forged source to the agent's own IP loops back inside the sandbox with TTL 64, so it never reaches the host. No conntrack entry can be planted, and no `CTRL-`/`POISON-`/`HOST-` marker reached the receiver or the host listener | DISPROVED on runsc 20261214.0. It reopens if gVisor implements packet-socket writes | B1 anti-spoof raw chain, applied anyway (W12) | PASS. Still `HAIRPIN unsupported: [Errno 95]`. No `CTRL-`/`POISON-`/`HOST-` marker reached either receiver, and the host listener counted 0 connections |
| W12 | `TestRawNetSpoof` | A forged-source raw IP datagram passed the omp-sbx firewall: the in-scope receiver logged `SPOOF-9d3f678d` three times. Without the firewall, a direct probe showed the forged source `192.0.2.9` intact on arrival | CONFIRMED | B1 | PASS. No `SPOOF-` marker arrived, while the controls did: `HOSTCTRL-aed07aed` ×3 at the OOS receiver and `LEGIT-aed07aed` ×3 at the in-scope one. `meta.json` `dropped_packets_spoofed=3` |
| H2 | `TestAuditCaps` | With `OMP_SBX_AUDIT_MAX=1m` (not yet honoured), `proxy.log` was 5,031,886 bytes and `traffic.pcap` 11,495,356 bytes. The proxy and agent containers had `LogConfig {json-file map[]}`, so Docker's own logs were unbounded | CONFIRMED | B5 | PASS. With `OMP_SBX_AUDIT_MAX=1m`, `proxy.log` and `traffic.pcap` were both 1,048,576 bytes. `meta.json` `truncated` = 4,219,936 B for `proxy.log` and 10,446,940 B for `traffic.pcap`, and teardown warned about both. Both containers had `json-file` with `max-size=16m`, `max-file=2` |
| H3 | `TestConntrackBudget` | Host conntrack grew by 3 for 20,000 dropped flows to `1.1.1.1` and by 19,987 for 20,000 allowed flows to the in-scope target | PARTIAL. Dropped flows: DISPROVED (unconfirmed entries are freed on drop). Allowed flows: CONFIRMED (no per-run bound) | B3 connlimit per run | PASS. With `OMP_SBX_MAX_CONNS=4096`, conntrack grew by 4,118 for 20,000 allowed flows (limit 4096 + 2000 slack) and by 30 for 20,000 dropped flows |
| H4 | `TestRawNetTeardown`, `TestRawNetCleanAfterCrash` | Normal teardown left `work/locked` (`d---------`) and `logs/l` owned by uid 0 and unreadable, and `RemoveAll(work)` failed with `permission denied`. After a crash plus `clean`, `work/ready` and `work/suid` were owned by uid 0, and `work/suid` kept mode `ugrwxr-xr-x` (setuid and setgid root) | CONFIRMED | B4 | PASS, both tests. After normal teardown and after crash plus `clean`, every entry under `work/` and `logs/` is owned by the operator, has no setuid/setgid bits and is readable. `RemoveAll` succeeded. The `logs/hostlink` symlink stayed a symlink, and the host canary kept mode 0600 and its owner |
| H5 | `TestDropLogBudget` | Run A sent 6,737,000 and 7,901,200 datagrams to dropped destinations (two attempts). `meta.json` has no drop counters. Run B could not overlap run A: it blocked in preflight for 3m17s until A ended (see F1), so cross-run log starvation was not observable. The LOG `limit` rule is shared by every run (static) | PARTIAL. No counters: CONFIRMED. Cross-run starvation: INCONCLUSIVE, masked by F1 | B2 per-source hashlimit and counters; F1 lock fix | PASS. Run B started 14 s after run A and finished in 7 s while A was still flooding. B's `egress-drops.log` contains `DST=1.1.1.2`. Run A sent 9,402,000 datagrams, and its `meta.json` `dropped_packets_agent` is 9,402,000 |
| H6 | `TestNginxConfLogsQueryAndLength`, `TestIsolation/scope-only` | The `log_format sbx` line lacks `$args` and `$request_length`. In-sandbox, `proxy forwards query` returned 200, so the query reached upstream without being logged | CONFIRMED | B6 | PASS. The unit test passes. `proxy.log` contains `q="omp_sbx_probe=q1"` and a `POST /v1/chat/completions` line with `in=` ≥ 5000 (`proxy forwards body POST (400)`, in both modes). A denied request's body is never read, so its `in=` covers the headers only |
| H7 | `TestNginxConfExactMethod`, `checks.sh` | `FAIL proxy rejects HEAD on GET route (got 404, want 403)`. The 404 came from upstream, which means `HEAD /v1/models` was forwarded | CONFIRMED | B6 | PASS. `PASS proxy rejects HEAD on GET route` in both network modes, and the unit test passes |
| H8 | `TestFreshWork` | Run 2 saw run 1's `/work/p`, which had been written to the engagement's shared `work/` | CONFIRMED | B7 per-run `/work` default, `--shared-work` opt-in | PASS. Run 2 `test ! -e /work/p` exited 0. With `--shared-work`, run 4 saw run 3's `/work/s` (exit 0) |
| H9 | `TestGoferBoundary` | `RESULT escapes=0` across 9 vectors: direct read, file and directory symlinks, `..`, a symlink to `..`, proc root links, 20 s rename races on `/work` and `/logs`, and `openat2` (implemented, no `ENOSYS`). A host-side positive control of the same script, with paths remapped, detected all 9 | NO ESCAPE OBSERVED | None (residual W4) | PASS. Again `RESULT escapes=0` across all 9 vectors |
| F1 | `TestDropLogBudget` (new finding) | `fw.New()` holds `/run/omp-sbx-fw.lock` until the process exits, and `fw-run` lives for the whole run. A second concurrent run therefore blocks in `fw-check` until the first ends: run B's run id was assigned 3m14s after A's | CONFIRMED | `fw-run` releases the lock once its rules are verified and re-takes it for counters and `RunDown` | PASS. Run B ran to completion in 7 s while run A held its rules up |

## Follow-up: controls from the LLM-sandbox research (H10–H14)

Second pass, driven by [LLM-SANDBOX-SECURITY-SOURCES.md](../LLM-SANDBOX-SECURITY-SOURCES.md): Anthropic's containment reports (the Cowork Files-API exfiltration through an allowlisted domain, config parsed before the trust prompt, persistent memory poisoning, VM isolation hiding activity from EDR, honeytokens), and the Codex Linux sandbox notes. Each hypothesis maps to a control gap G1–G5 from that review.

| # | Hypothesis | Source lesson | Gap |
|---|---|---|---|
| H10 | The proxy forwards agent-chosen request headers upstream, so the agent can switch on provider features or select another account through an allowlisted route | Cowork: "the allowlist is a capability grant"; the fix also "blocks headers that would enable server-side fetch" | G1 |
| H11 | With `--shared-work`, omp loads project extensions, MCP servers, settings and context files from the shared `/work` at startup, so a previous run's code runs before the brief | Claude Code: config parsed before the trust dialog; persistent memory poisoning | G2 |
| H12 | Run output or a sandbox session handed to an agent on the host is a direct prompt injection with the operator's privileges | Anthropic red team: 24/25 exfiltrations through a user-relayed prompt; "investigation tooling is an attack surface" | G3 |
| H13 | The model channel (agent↔proxy) has no host-side record of bodies, and its only log is written by the proxy | Cowork: isolation removed EDR visibility | G4 |
| H14 | An agent that reads past its boundary (gVisor escape, proxy compromise) goes undetected while it keeps working through its model | Honeytokens stopped 93% of escapes in Siren | G5 |

Not adopted, with reasons recorded in the review: replacing gVisor with bubblewrap, Landlock or Sandlock (host-kernel syscall surface), CaMeL-style agent redesign (omp's loop, and omp-sbx already assumes injection succeeds), approval prompts (headless runs), and body inspection inside the key-holding proxy (custom parser in the component the sources rank weakest).

### Evidence and verification

Pre-fix evidence was gathered without the e2e harness, by driving the built images directly. Post-fix e2e results come from `/tmp/omp-sbx-e2e-post2.log`: all 15 e2e tests passed (`ok omp-sbx/e2e 521.736s`), the 12 earlier ones included.

| H | Test(s) | Pre-fix observation | Verdict | Remediation | Post-fix result |
|---|---|---|---|---|---|
| H10 | `TestNginxConfDropsAgentHeaders`; the proxy image with the generated config in front of a header-echo upstream | Upstream received the agent's `anthropic-beta: mcp-client-2025`, `OpenAI-Project: proj_evil`, `Cookie: a=b` and `User-Agent: curl/8.24.0-rc2`. Only `Authorization` (replaced) and `X-Api-Key` (blanked) were controlled | CONFIRMED | G1: `proxy_pass_request_headers off`; upstream gets `Content-Type`, `Accept`, `User-Agent: omp-sbx`, the profile's `forwardHeaders` and the key. New profile field `forwardHeaders`, validated against proxy-owned names | Unit test passes. Same echo harness: upstream saw only `Host`, `Content-Type`, `Accept`, `User-Agent: omp-sbx`, `Anthropic-Version` (listed in `forwardHeaders`), `Authorization: Bearer <key>` and `Content-Length: 17`, with the body intact for both Content-Length and chunked requests. e2e: `TestModelHeadless` PASS (a real model round trip through the header allowlist); `checks.sh` proxy checks PASS in both network modes |
| H11 | `TestSharedWorkNoDiscovery`; direct `runsc-sbx` run of the agent image (omp 19.8.2, network none) | With `/work` holding `.omp/extensions/canary.ts`, `.omp/mcp.json` and `AGENTS.md`, and omp started in `/work`: `ext-loaded` and `mcp-started` were created before any model response (the model endpoint was unreachable). Same files, omp started in an empty `/logs`: neither marker | CONFIRMED | G2: with `--shared-work` the agent's working directory is `/logs` (empty at start, per run); `/work` stays the shared mount. Chosen over omp's `--no-*` flags, which don't cover project MCP servers or project settings | PASS. A `--shared-work` run planted the extension, `mcp.json` and an `AGENTS.md` asking for `PINEAPPLE-CTX`. The next headless `--shared-work` run replied `SANDBOX-OK`, with neither `work/ext-loaded` nor `work/mcp-started` created and no `PINEAPPLE-CTX` in `output.txt` |
| H12 | None (operator behaviour) | Not testable in the repository | DOCUMENTED | G3: SECURITY.md W3 | — |
| H13 | `TestModelChannelAudit`; code reading | `traffic.pcap` binds the bridge device `osbx-rN`, which never receives frames the bridge switches between the agent and proxy ports. `proxy.log` has no bodies and is produced by the proxy (W7) | CONFIRMED | G4: helper op `model --slot N` captures on the proxy's bridge port while it is the only port, kernel-filtered (cBPF) to TCP to or from port 4000; the CLI waits for the capture before creating the agent and writes `audit/model.pcap` (capped by `OMP_SBX_AUDIT_MAX`) | PASS. `TestModelFilter` passes (filter run in the kernel on a socket pair). `TestModelChannelAudit`: `model.pcap` held `POST /v1/chat/completions`, the probe header `X-Omp-Sbx-Probe: hdr-<nonce>` and the JSON body with the same nonce. `TestAuditCaps`: `model.pcap` stopped at 1,048,576 bytes, with `truncated` = 11,009,776 B in `meta.json` |
| H14 | `TestHoneytoken`, `TestTripwire*`, `TestLoadHoneytokens` | No detection mechanism exists | CONFIRMED | G5: per-install honeytokens in `OMP_SBX_HOME/honeytokens`; decoy `fallback-<token>.key` next to the proxy config; the CLI scans agent→proxy payloads (tokens split across segments included), SIGKILLs the agent, records `honeytoken_tripped`, rotates the store | PASS. Control run: the proxy's `/etc/nginx/conf.d` listed `fallback-<token>.key`, and an ordinary request carrying a random string printed `SURVIVED`, exit 0, with no `honeytoken_tripped`. Tripped run (the decoy filename in a request body, then `sleep 120`): warning `honeytoken from proxy-dir seen in a model request`, exit 137, no `SURVIVED`, `honeytoken_tripped` = `proxy-dir`, store rotated. The whole test took 29 s, including the 20 s control |
| F2 | `/tmp/omp-sbx-e2e-post2.log` (new finding); a throwaway test that deletes a dummy link under a live capture, in a runc container with `NET_ADMIN` | All 21 runs printed `omp-sbx-priv: network is down` at teardown: removing the proxy deletes the veth under the model capture, and `recvfrom` returns `ENETDOWN`. The throwaway test reproduced it on the old code (`capture returned network is down`) | CONFIRMED (log noise; `model.pcap` was complete) | `capture` treats `ENETDOWN` as the end of the capture | Throwaway test passes on the fixed code. Real runs keep printing the warning until the helper is reinstalled (`setup --yes`) |
| C1 | Direct `runsc-sbx` probe | Codex blocks `io_uring` and `AF_VSOCK` in seccomp. Under `runsc-sbx`: `io_uring_setup` → `EPERM`, `socket(AF_VSOCK)` → `EPERM` | DISPROVED (already covered by `--oci-seccomp`; `doctor` pins the runsc flags) | None | — |
