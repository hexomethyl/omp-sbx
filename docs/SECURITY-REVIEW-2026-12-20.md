# Security Review — 2026-12-20

## Scope and method

Static review of the current tree:

- `cmd/`, `internal/`, `images/`, `providers/`, `templates/`
- `ARCHITECTURE.md`, `SECURITY.md`, `SECURITY-HYPOTHESES.md`

Verification:

- `go vet ./...` — passed
- `go test ./...` — passed

**Bottom line:** no direct agent-to-host escape, credential leak through the proxy configuration, or sandbox-boundary bypass was found in the code. The core controls (token/key separation, exact nginx routes, header stripping, pinned DNS/TLS, raw-net source validation, ownership repair, firewall lock, audit caps) are consistent with the documentation. The remaining issues are mostly **fail-closed/coordination gaps, helper-lifecycle gaps, and detection/audit limitations**. The highest-impact findings are below.

## High / medium findings

### 1. `clean` from one `OMP_SBX_HOME` can kill another live run

**Evidence:** `internal/sbx/locks.go:39`, `internal/sbx/locks.go:81`, `internal/sbx/admin.go:111-119`, `internal/sbx/admin.go:122-141`, `internal/sbx/admin.go:187`

`state.lock` and `runs/<id>/lock` are per-`OMP_SBX_HOME`, but Docker networks, containers, and firewall chains are host-global.

`Clean` lists **all** networks labelled `org.omp-sbx.run` (`internal/sbx/admin.go:111-119`) and checks ownership using `filepath.Join(cfg.RunsDir(), rn.id)` (`internal/sbx/admin.go:118`). For a run owned by another account or another `OMP_SBX_HOME`, that lock path does not exist, so `runOwned` returns `false` and `Clean` treats the live run as an orphan: it removes its containers, calls `fw-down` on its slot, and removes its networks (`internal/sbx/admin.go:122-141`). The per-Home `state.lock` also does not prevent one Home's `clean` from reaching `fw-base-down` while another Home's run is active (`internal/sbx/admin.go:187`).

This is already partly covered by the “dedicated account” recommendation (W1), but it is a real coordination bug: two accounts, or even one account with a differing `OMP_SBX_HOME` between `run` and `clean`, can destroy a running sandbox.

**Fix:** make run ownership host-global and explicit:

- keep coordination locks under a root-owned host path such as `/run/omp-sbx/` (helper-owned), or
- record the owning lock path / owner in Docker labels and have `Clean` verify that exact lock path, skipping foreign runs, and
- make `state.lock` host-global rather than per-Home, or have the helper enforce global GC.

### 2. `fw-base-down` / `fw-run` can fail open for a live run; `BaseDown` flushes referenced chains

**Evidence:** `internal/fw/fw.go:202-209`, `internal/fw/fw.go:575-580`, `internal/fw/fw.go:390-410`

`Firewall.BaseDown` deletes the shared `INPUT` jump and then calls `dropChain` on `OSBX-INPUT` and `OSBX-LOGDROP`. `dropChain` calls `ClearAndDeleteChain`, which in go-iptables runs `-F` first and only then `-X`. If any active run's `OSBX-R<N>`/`OSBX-E<N>` still references `OSBX-LOGDROP`, `-X` fails but **`-F` has already emptied the chain**. The per-run chains' final `-j OSBX-LOGDROP` then falls through to the caller/Docker rules instead of dropping. Likewise, deleting the `INPUT` jump while an agent is active leaves host `INPUT` governed by its policy (typically `ACCEPT`).

The helper never checks whether run chains/networks are active before `BaseDown`, and `RunUp` unconditionally calls `RunDown(n)` for its slot (`internal/fw/fw.go:408`), which can remove a live run's rules if `fw-run` is invoked directly for an occupied slot. With a cached sudo credential (W2) or a cross-Home `clean`, this becomes a fail-open path.

**Fix:**

- `BaseDown` should refuse unless `Slots()` is empty / no `OSBX-R*`/`OSBX-E*`/`OSBX-S*` chains and no run networks exist; report the active slots in the error.
- `RunUp` should refuse if the slot already has chains/networks belonging to a different run ID rather than silently `RunDown(n)`.
- Consider a helper-side active-slot registry or deriving ownership from Docker labels.

### 3. `run` does not re-enforce host invariants that `doctor` checks

**Evidence:** `internal/sbx/run.go:166-170`, `internal/sbx/dock.go:37-44`, `internal/sbx/doctor.go:96-97`, `internal/sbx/doctor.go:148-150`, `internal/sbx/dock.go:23-29`

`Run` only calls `runtimeRegistered`, which checks that the runtime name exists. It does **not** verify:

- that the runtime's `Args` equal `layout.RunscArgs` (`doctor` does this at `internal/sbx/doctor.go:96-97`),
- that Docker's firewall backend is `iptables` (`doctor` checks at `internal/sbx/doctor.go:148-150`),
- that the Docker endpoint is the local daemon.

`newDocker` uses `client.New(client.FromEnv)`, so `DOCKER_HOST=tcp://...` or a Docker context can point the CLI at a remote daemon while `omp-sbx-priv` installs firewall rules on the local host. In that case the firewall is not in front of the containers at all. Similarly, if `daemon.json` loses `--directfs=false`, `--oci-seccomp`, `--platform=systrap` or `--net-raw` after `setup`, `run` proceeds with weaker isolation.

**Fix:** make `run` preflight fail closed on the same invariants `doctor` checks: exact runtime args, firewall backend, and local Unix-socket endpoint (reject remote `DOCKER_HOST` or verify the daemon endpoint).

### 4. Health-check HTTP client honors environment proxies and follows redirects

**Evidence:** `internal/sbx/run.go:496`, `internal/sbx/run.go:519`, `internal/sbx/run.go:567-581`

The proxy health checks use `&http.Client{Timeout: ...}` with a nil `Transport` and default redirect handling:

- Go's default transport uses `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`; requests to `http://10.231.N.2:4000/...` are not loopback and therefore may be sent to an environment proxy instead of the run's proxy.
- The second health check sends `Authorization: Bearer <run token>` (`internal/sbx/run.go:519`). Under `HTTP_PROXY`, that per-run token goes to the configured proxy host, and the check may be satisfied by something other than the sandbox proxy/provider path.
- The client follows redirects by default, so a provider/proxy redirect can be followed from the host rather than through the allowlisted proxy path.

**Fix:** use a dedicated `http.Transport` with `Proxy: nil` and a `CheckRedirect` returning `http.ErrUseLastResponse` (or validate redirects explicitly). This also makes the preflight check deterministic.

### 5. Failed raw-net ownership repair loses the retry state

**Evidence:** `internal/sbx/run.go:973-977`, `internal/sbx/run.go:1003-1006`, `internal/sbx/admin.go:72-94`, `internal/sbx/admin.go:142-147`, `internal/sbx/admin.go:160-163`

When a `--raw-net` run ends, `teardown` calls `fixOwnership` and, on failure, warns `(run: omp-sbx clean)`. But immediately afterward it deletes `rs.tmp`, which contains `rawnet.json` — the only record `Clean` uses to find `work` and `logs`. `Clean` has the same pattern: it calls `repairRawNet` and then unconditionally removes the temp dir.

If `fixOwnership` fails (for example the 10-minute timeout, Docker outage, or a container removal failure), root-owned/unreadable/setuid files remain under `work/` or `logs/`, and no later `clean` can repair them because `rawnet.json` is gone.

**Fix:** keep `rawnet.json` (or a persistent repair marker in the engagement audit directory) until `fixOwnership` succeeds. Only remove the marker/temp dir after success; make `clean` retry failures and report the exact paths still needing repair.

### 6. `Clean` continues teardown after container removal fails

**Evidence:** `internal/sbx/admin.go:129-146`

In `Clean`, removal failures are only warnings; the loop still calls `fw-down`, removes networks, runs `repairRawNet`, and deletes the run's temp dir. If an agent or proxy container removal fails transiently, `Clean` can:

- remove the firewall rules while a container is still running,
- run ownership repair concurrently with a still-running `--raw-net` agent, and
- delete the raw-net repair state even though the agent was not actually removed.

**Fix:** only proceed to `fw-down`, ownership repair, and temp-dir removal after both containers are confirmed gone. Leave the run marked unclean otherwise and retry on the next `clean`.

### 7. Run-ID collision can delete another run's key-bearing temp directory

**Evidence:** `internal/sbx/run.go:215-229`, `internal/sbx/run.go:927`, `internal/sbx/run.go:1003`

`defer rs.teardown()` is registered before `os.Mkdir(rs.tmp, 0o700)`. If `rs.tmp` already exists because of a run-ID collision (timestamp plus 24 random bits), `Mkdir` fails, but the deferred teardown still does `os.RemoveAll(filepath.Join(rs.tmp, "proxy"))` and `os.RemoveAll(rs.tmp)`. That can delete the other run's key-bearing config and lock directory.

**Fix:** flag whether this invocation actually created `rs.tmp` (or use `O_EXCL` creation) and only remove it in teardown if owned. Do the same for `rs.out` if avoiding stale engagement directories.

## Helper and host-hardening gaps

### 8. Helper validation does not enforce internal-network overlap rules

**Evidence:** `internal/fw/fw.go:138-160`, `internal/sbx/run.go:302-315`, `internal/scope/scope.go`

The CLI rejects scope/upstream entries overlapping `RunNet`/`EgressNet`, but the root helper's independent validation only checks masked `/8`-or-narrower and `neverAllowed`. `ValidScope` and `ValidUpstream` have no knowledge of the internal `/16`s, so an operator invocation of `fw-run` (with cached sudo) can install rules that allow one run to reach another run's networks. This contradicts the “helper re-validates every argument” claim.

**Fix:** pass the internal networks to `fw-run` (or derive them from the slot's bridges/networks) and reject overlaps in the helper itself.

### 9. `checkHelper` checks only the final file, not its parent path; stale helpers are not detected

**Evidence:** `internal/sbx/privcall.go:25-37`, `internal/sbx/setup.go:37`, `internal/sbx/doctor.go:182-206`

`checkHelper` validates that `HelperPath` itself is a regular root-owned file not writable by group/others. It does not verify that every ancestor directory is root-owned and not writable by non-root. If `/usr/local/libexec/omp-sbx` or an ancestor is misconfigured writable, the helper can be replaced before sudo executes it.

Also, `setup` copies the helper, but neither `doctor` nor `run` verifies the installed helper matches the current build. After updating `omp-sbx`, an old helper with older validation/fixes continues to pass `doctor` and run.

**Fix:**

- walk `HelperPath` ancestors and require root ownership and no group/other write bits;
- embed a helper protocol/version or hash in the CLI and helper, and have `doctor`/`run` reject a mismatched helper with a `setup` instruction.

### 10. Other helper/GC details

- `Clean` decides `fw-base-down` solely from absence of `omp-sbx-r*` networks (`internal/sbx/admin.go:187`); an egress network left behind can still reference shared chains. Check both `omp-sbx-r*` and `omp-sbx-e*`.
- `chainHasExactly` verifies rule membership but not order (`internal/fw/fw.go:249-259`). Order matters for several chains (`ESTABLISHED` before `DROP`, `LOG` before `DROP`). Compare the ordered list instead.
- `allocate` ignores failure to remove the partially-created run network (`internal/sbx/run.go:324-329`), potentially leaking it and skipping the slot on later runs.
- Containers are created from image **tags** (`internal/sbx/run.go:463`, `internal/sbx/run.go:783`) while `meta.json` records the image IDs inspected earlier (`internal/sbx/run.go:275`). A concurrent rebuild/retag can make the actual container image differ from the audited ID. Create by image ID or record the created container's resolved image ID.

## Detection and audit gaps

### 11. Model-channel capture and honeytoken tripwire are best-effort under fragmentation and load

**Evidence:** `internal/priv/monitor.go:118`, `internal/sbx/honeytoken.go:181-190`, `internal/priv/monitor.go:156`

- `ModelFilter` explicitly drops non-first IP fragments, while `tripwire.frame` parses TCP from the first fragment without checking the IPv4 fragment offset. A `--raw-net` agent can fragment TCP payloads and potentially split a honeytoken across fragments; the non-first fragments never reach the tripwire.
- The AF_PACKET capture has no dropped-frame accounting. Under heavy model traffic, kernel socket-buffer drops can silently omit frames from both `model.pcap` and the tripwire scan. A token that is dropped from the capture but still reaches the proxy/provider is not detected.
- Honeytoken detection only covers the agent→proxy model channel. With `--allow-internet` or in-scope targets, an agent can exfiltrate a token directly without crossing the model channel. This is adjacent to W5/W19 but worth stating explicitly as a detection boundary.

**Fix:**

- have the tripwire reject or reassemble IPv4 fragments (at minimum, ignore TCP payloads from fragmented datagrams rather than treating them as complete);
- capture drops with `PACKET_STATISTICS`/`PACKET_RX_RING` and record them in `meta.json`;
- include direct-egress exfiltration in W19’s documented limitation.

### 12. Honeytoken rotation misses crashes; drop logs are outside the audit cap mechanism

**Evidence:** `internal/sbx/run.go:960-965`, `internal/sbx/run.go:369-374`

- Rotation happens only in `teardown`. If a run trips a token and the CLI then crashes or is killed before teardown, the same tokens remain in `$OMP_SBX_HOME/honeytokens`; `clean` does not rotate them. A later `clean` should detect and rotate after a tripped run if that state is persisted.
- `egress-drops.log` and `proxy-egress-drops.log` are written directly to files, not through `capWriter`, so they are not included in `truncated` accounting. The shared `hashlimit` makes them bounded in practice (per-source 20/min, burst 40), but they are outside the stated per-file cap model; document that explicitly or put them through the same cap/accounting path.

### 13. `--allow-internet` private range list omits several special-use ranges

**Evidence:** `internal/fw/fw.go:76-83`, `internal/scope/scope.go`

`privateNets` covers RFC1918, CGNAT, link-local, loopback, `0/8`, multicast and `240/4`, but not:

- `192.0.0.0/24` (protocol assignments / NAT64),
- `192.0.2.0/24` (TEST-NET-1),
- `198.18.0.0/15` (benchmarking),
- `198.51.100.0/24`, `203.0.113.0/24` (TEST-NET-2/3),
- `192.88.99.0/24` (6to4 relay anycast).

These are allowed under `--allow-internet` unless explicitly in scope; the same omission exists in `scope` `reserved`. Low impact, but worth aligning with a complete special-use list.

## Minor correctness / UX observations

- `OMP_SBX_CPUS` validates with `cpus <= 0 || cpus > 1024` (`internal/sbx/config.go:112-116`), so `NaN` slips through because comparisons with NaN are false. Reject non-finite values.
- `watchdog = time.AfterFunc(time.Duration(maxSecs+60)*time.Second, ...)` (`internal/sbx/run.go:283`) can overflow for durations near `time.Duration`’s maximum; cap `maxSecs` well below that.
- `scope.Result.Hosts()` only returns the first resolved IP per hostname (`internal/scope/scope.go:53-62`), while all resolved `/32`s are allowed in the firewall. The `/etc/hosts` pin therefore exposes only the first address to the agent; that is an availability mismatch, not a scope hole, but the docs imply all resolved addresses are pinned.
- `OMP_SBX_DNS` is only checked to be IPv4 (`internal/sbx/config.go:108-109`). With `--allow-internet`, a private DNS address is blocked by `privateNets` unless it is also in scope; either document that or validate/reject private resolvers.
- In `setup`/`build`, `OMP_SBX_EXTRA_PACKAGES` is interpolated into the agent Dockerfile `RUN` line (`images/agent/Dockerfile`), so a value containing shell metacharacters is interpreted by the build shell inside the build container. `config.env` itself is parsed, not executed, but this value flows into a Docker build script; worth noting if the config file is not fully trusted.

## Verified strengths from this pass

- Key and token handling are sound: the key is validated against nginx-quote/variable injection, the token is 256-bit hex, the key is absent from agent environment/mounts, and the proxy config is mounted read-only with 0600/0700 host permissions.
- The nginx config enforces exact method+path locations, strips all agent headers except the explicit allowlist, pins SNI/TLS verification, and returns 403 for everything else.
- Firewall construction is fail-closed during chain repair (temporary top DROP), verifies jumps after `fw-run`, validates scope prefixes/upstream inside `fw`, and keeps allowed traffic ACCEPT in `DOCKER-USER` without exposing the host (`INPUT` drop).
- Raw-net source validation, raw-net ownership repair, per-run `/work` default, audit size caps, conntrack budget, and the per-source drop-log hashlimit are all present and unit/e2e-tested as described.

## Remediation status

Verified with `make test` (unit tests) and, after reinstalling the helper, the full e2e suite: 16/16 tests pass, including the new `TestLiveRunProtected`. While a run held slot 1, the helper refused:

- `fw-down --run-id -` and a foreign id: `slot 1 belongs to run 20261220-131203-fbbe57`;
- `fw-down` with the owner's own id, and a second `fw-run`: `slot 1 is in use: osbx-r1 has veth7cef686, vethf3eb851 attached`;
- `fw-base-down`: `slots [1] still have rules`.

`clean` from another `OMP_SBX_HOME` skipped the run, and the agent and its rules survived.

| # | Status | Change |
|---|---|---|
| 1 | Fixed | Run networks and containers carry `org.omp-sbx.home` and `org.omp-sbx.uid` labels. `clean` reaps only runs of its own uid and `OMP_SBX_HOME`, and skips the rest with a message. The firewall-side race is closed in the helper (finding 2), which is the authority for every account |
| 2 | Fixed | `fw-run --run-id` records the slot owner in root-owned `/run/omp-sbx/slot-N`. `fw-run` refuses while any port is attached to the slot's bridges, and replaces a crashed run's leftovers only then. On failure it removes only what it installed itself. `fw-down --run-id` refuses for another owner or while ports are attached. `fw-base-down` refuses while any slot has chains or any `osbx-*` bridge has ports. `clean` reads `fw-slots` ("N owner") before it lists networks and passes the owner to `fw-down` |
| 3 | Fixed | `newDocker` accepts only a root-owned unix socket (rejects TCP, SSH, forwarded and rootless sockets). `run`, `setup` and `status` check the exact runtime args and the iptables backend (`checkDaemon`); `doctor` shares those checks |
| 4 | Fixed | `healthClient`: `Transport{Proxy: nil}`, no redirects followed (unit-tested) |
| 5 | Fixed | The `--raw-net` repair record is now `OMP_SBX_HOME/repair/<id>.json`, outside the key-bearing temp dir. It is removed only after `fixOwnership` succeeds; `clean` retries every marker whose run has no lock holder and no agent container, and names the paths on failure |
| 6 | Fixed | `clean` stops at the first container it can't remove: rules, networks and temp dir stay for the next `clean`. Teardown does the same: while a container remains, the held helper exits without `down` and networks and ownership repair are skipped. The helper's attached-port check backs both up |
| 7 | Fixed | `claimID` creates `runs/<id>` under `OMP_SBX_HOME` and `<eng>/runs/<id>` exclusively and draws a new id on collision. Teardown removes only containers this run created (`agentCreated`, `proxyCreated` set after a successful create), and `rs.tmp` is set only once owned |
| 8 | Fixed | `fw-run` takes `--run-net` and `--egress-net`. The helper requires private `/16`s (`fw.ValidInternal`, shared with config parsing) that contain the slot's bridges, and rejects scope or an upstream that overlaps them or the subnet of any `osbx-*` bridge on the host |
| 9 | Fixed | `checkHelper` walks every ancestor directory (root-owned, no group/other write). The helper's new `version` op reports `layout.HelperProtocol`; `run`, `clean` and `doctor` refuse a mismatch with a `setup` instruction |
| 10 | Fixed | `fw-base-down` runs only when no run network of either kind remains (and the helper refuses otherwise). `chainHasExactly` compares order as well, against a scratch chain that iptables normalizes the same way. `allocate` warns about and records a network it couldn't remove, and teardown removes it by ID. Containers are created from the image IDs that `meta.json` records |
| 11 | Fixed / documented | The model-channel BPF filter keeps every IPv4 TCP fragment, and the tripwire kills the agent on the first one (`model_channel_fragmented`): no stack on the run bridge fragments TCP. Captures count kernel drops with `PACKET_STATISTICS`, drain on stop, report `capture-dropped N`, and `meta.json` records `capture_dropped_frames`. Direct-egress exfiltration is now stated in W19 |
| 12 | Fixed | Honeytokens rotate at trip time, not at teardown. Both drop logs go through the audit cap and its truncation accounting |
| 13 | Fixed (firewall) | `privateNets` adds 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 198.18.0.0/15, 198.51.100.0/24 and 203.0.113.0/24. They are blocked under `--allow-internet` unless in scope. Scope `reserved` is unchanged on purpose: these ranges are valid lab scopes, and only scope makes them reachable |
| Minor | Fixed | `OMP_SBX_CPUS` rejects NaN. Durations are capped at 2³¹−1 s, which bounds the watchdog arithmetic. `Hosts()` pins every resolved address. `run --allow-internet` refuses an `OMP_SBX_DNS` in a blocked range unless it is in scope. `OMP_SBX_EXTRA_PACKAGES` accepts only `name[:arch][=version]` Debian package entries |

## Remediation review — residual issues

Independent review of the updated tree identified the following residuals. They were subsequently addressed; the fixes and verification are recorded under **Residual remediation** below.

Independent re-check: all R1–R11 fixes are present in the current source; `go vet ./...`, `go test -count=1 ./...`, and compilation of the e2e tests pass. The built and installed helper binaries match and both report `omp-sbx-priv protocol 3`. Full e2e was not rerun in this re-check because `sudo -n` requires a password; the 17/17 result is as reported in the remediation section below.

| Residual | Original finding | Severity | Status |
|---|---|---|---|
| R1 | 6 | Medium | Fixed |
| R2 | 5 | Medium | Fixed |
| R3 | 8 | Medium | Fixed |
| R4 | 2 | Low–Medium | Fixed |
| R5 | 3 | Low | Fixed |
| R6 | 9 | Low | Fixed |
| R7 | 10 | Low | Fixed |
| R8 | 12 | Low | Fixed |
| R9 | 1 | Low | Fixed |
| R10 | Minor | Low | Fixed |
| R11 | 5 | Info | Fixed |

### R1. `clean` idle GC still deletes temp dirs of runs whose container removal failed

**Original finding:** 6. **Status:** Fixed (see below).

`cleanRun` returns before removing networks and the temp dir when a container removal fails, but `Clean`'s idle branch (when no other run of this home is active) still deletes all directories under `cfg.RunsDir()`. `teardown` also unconditionally removes `rs.tmp` while `gone == false`.

If the agent container is still running, its bind-mounted `/etc/resolv.conf`, `models.yml`, and engagement files are deleted from the host. The key-bearing `proxy/` subdir removal is intentional, but the rest of the temp dir should not be removed while a container remains. This also contradicts the remediation table's “temp dir stay” claim for finding 6.

**Required fix:** record run IDs with failed container removal and skip them in idle temp-dir GC. In `teardown`, retain the agent bind-mount files and lock while `gone == false`; the proxy key directory may still be removed immediately.

### R2. `repairPending` treats any Docker inspect error as agent absent

**Original finding:** 5. **Status:** Fixed (see below).

`containerState` returns `"absent"` on any `ContainerInspect` error, not only not-found. `repairPending` defers ownership repair only while the state is not `"absent"`, so a transient Docker error lets repair run against a marker whose agent container may still be alive.

Impact: an orphaned running root agent can write new root-owned/setuid files after `fixOwnership` completes; the repair marker is then removed on success and no later `clean` retries the new files.

**Required fix:** distinguish `errdefs.IsNotFound` from other inspect errors (return `(state, error)` or an `"unknown"` state) and defer repair unless the container is positively absent.

### R3. Cross-config internal networks vs. already-active scopes remain unchecked

**Original finding:** 8. **Status:** Fixed (see below).

`RunUp` checks the new run's scope and upstream against all live `osbx-*` bridge subnets, and the helper validates its own internal networks. It does not check new internal networks against the scope or upstream rules of already-active runs from another `OMP_SBX_HOME`/config.

Example: run A has internal `10.231`/`10.230` and scope `10.232.0.0/16`; run B later configures internal `10.232`/`10.233`. B's `RunUp` passes because A's bridges do not overlap B's scope, but A's existing `OSBX-R*` chain still accepts `10.232.0.0/16`, giving A's agent access to B's networks.

**Required fix:** record active internal networks and scopes/upstreams host-wide (helper-owned metadata or inspection of active chains) and reject a new internal network overlapping any active run's allowed destinations; alternatively enforce a single host-wide internal-network configuration while other runs are active.

### R4. Direct `fw-run` can replace a live slot in the no-attached-port window

**Original finding:** 2. **Status:** Fixed (see below).

`RunUp` calls `slotIdle` (which checks only attached ports) and then unconditionally `RunDown(n)` to replace stale state. A live run between `fw-run` returning `up` and `startProxy` connecting has networks, rules, and an owner record, but no attached port yet. A second direct `fw-run --slot N` with a different run ID passes `slotIdle` and replaces the live run's rules.

CLI slot allocation normally prevents this through unique network names, so the exposure is mainly direct helper invocation with cached sudo or future alternate call sites. The remediation table's “crashed run's leftovers only then” is stronger than the implementation enforces.

**Required fix:** if `SlotOwner` exists for the slot with a different run ID, refuse replacement unless the previous owner is provably dead; otherwise require an explicit `fw-down` first.

### R5. `checkLocalDaemon` does not actually reject a root-owned forwarded Unix socket

**Original finding:** 3. **Status:** Fixed (see below).

`checkLocalDaemon` accepts any `unix://` endpoint whose socket is owned by root. That rejects TCP/SSH endpoints and rootless user-owned sockets, but a root-created forwarded Unix socket still passes. The remediation table says forwarded sockets are rejected; the unit test only covers a socket owned by the test user.

**Required fix:** either require the canonical `/var/run/docker.sock` (or validate daemon identity/location), or narrow the table's claim to “rejects TCP/SSH and user-owned sockets”.

### R6. `setup` does not verify the helper protocol after installation

**Original finding:** 9. **Status:** Fixed (see below).

`Setup` installs the helper and then checks Docker/daemon invariants, but does not call `checkHelperProtocol`. A stale `bin/omp-sbx-priv` next to the new `omp-sbx` installs successfully; `run`, `clean`, and `doctor` then refuse later with a `setup` instruction.

**Required fix:** run the helper protocol/`version` check as part of `Setup` immediately after installation so setup fails at the correct step.

### R7. `fixOwnership` still uses the image tag, not a recorded image ID

**Original finding:** 10. **Status:** Fixed (see below).

Sandbox and proxy containers are created from inspected image IDs, but `fixOwnership` still uses `cfg.AgentImage`. If the tag is retagged or deleted during a run, raw-net ownership repair can use a different image or fail to start. The marker is retained on failure, so this is fail-safe, but inconsistent with the finding-10 remediation.

**Required fix:** pass the stored agent image ID to `fixOwnership` (or re-inspect and use the resolved ID).

### R8. Honeytoken rotation has a concurrent-run race

**Original finding:** 12. **Status:** Fixed (see below).

Rotation now happens at trip time and deletes/replaces the shared token store. Concurrent runs share that store: run B can still hold the old tokens, trip later, and overwrite or remove a newly rotated store created after run A's rotation. This does not lose detection for the tripping run, but causes avoidable churn and makes rotation ordering nondeterministic.

**Required fix:** serialize rotation with a file lock or compare-and-remove semantics before replacing the store.

### R9. `clean` skips legacy networks without the new labels

**Original finding:** 1 / upgrade compatibility. **Status:** Fixed (see below).

`Clean` now reaps only networks labelled with the current `home`/`uid`. Networks left behind by a pre-remediation version have no labels and are never reaped by the new `clean`.

**Required fix:** treat unlabeled `omp-sbx-r*`/`omp-sbx-e*` networks as legacy and clean them under an explicit path, or document the manual cleanup requirement.

### R10. Tiny `OMP_SBX_CPUS` values can truncate `NanoCPUs` to zero

**Original finding:** Minor. **Status:** Fixed (see below).

`OMP_SBX_CPUS` rejects `<= 0`, `> 1024`, and NaN, but a tiny positive value such as `1e-12` passes and truncates to `NanoCPUs == 0`, which Docker may treat as an unlimited CPU quota.

**Required fix:** enforce a minimum resulting `NanoCPUs` (or round up and reject a zero result).

### R11. Repair marker temp files are ignored

**Original finding:** 5. **Status:** Fixed (see below).

A crash during `writeJSON` can leave `<id>.json.tmp` in `OMP_SBX_HOME/repair/`; `repairPending` only scans `*.json` and does not remove stale temp files. Harmless litter, but not cleaned.

**Required fix:** remove stale `*.json.tmp` files during repair-marker discovery or `Clean`.

## Residual remediation

Verified by unit tests (`make test`) and, after reinstalling the helper (protocol 3), the full e2e suite: 17/17 tests pass in 545 s. The new `TestHelperSlotRecords` held slot 250's rules up with its bridges in place but no container attached. The helper then refused:

- a second `fw-run` for that slot: `slot 250 belongs to run 20261220-120000-0000aa, whose bridges still exist; remove it first (fw-down)` (R4);
- a run on slot 249 with internal network `10.199.0.0/16`: `internal network 10.199.0.0/16 overlaps scope 10.199.0.0/16 of active run 20261220-120000-0000aa` (R3).

| Residual | Change |
|---|---|
| R1 | Teardown removes `runs/<id>` only once both containers are confirmed gone. While one remains, it removes only `proxy/` (the key), so the agent's mounted `resolv.conf`, `models.yml` and `/engagement` stay. `cleanRun` does the same on a failed removal. The idle GC skips the temp dir of any run that still has networks |
| R2 | `containerState` returns `absent` only on `errdefs.IsNotFound`, and `unknown` on other inspect errors. `repairPending` defers unless the agent is positively absent |
| R3 | The owner record now holds the run's internal networks, scope and upstream. `fw-run` refuses when the new run and any active run (a slot with chains and a record) could reach each other's internal networks, in either direction, across accounts and configs (`slotRecord.conflict`, unit-tested). The check against live `osbx-*` bridge subnets stays for rules without a record |
| R4 | The owner record holds the ifindexes of the slot's two bridges. `fw-run` replaces another run's rules only if the current bridges have different ifindexes, which proves that run's networks are gone; the kernel doesn't reuse ifindexes. Otherwise it refuses and asks for `fw-down` first |
| R5 | `checkLocalDaemon` requires the endpoint to resolve to `/run/docker.sock`, root-owned. A forwarded or alternate socket fails even if root owns it; only root could plant one at that path. The unit test now also covers a link to a foreign socket and the default `/var/run/docker.sock` |
| R6 | `Setup` runs `checkHelper` and `checkHelperProtocol` right after `install`, and points at `make build` on a mismatch |
| R7 | The repair marker records the agent image ID, and `fixOwnership` runs in that image. Markers from before the image ID was recorded fall back to the configured tag |
| R8 | `rotateHoneytokens` holds `honeytokens.lock` and deletes the store only if it still holds the tripping run's tokens. The malformed-store replacement re-checks under the same lock (unit-tested) |
| R9 | An unlabelled network is reaped only if this home has its `runs/<id>` temp dir, which proves ownership. Otherwise `clean` prints the exact `docker rm` / `docker network rm` commands |
| R10 | `OMP_SBX_CPUS` must be in 0.01–1024 (Docker's minimum), so `NanoCPUs` can't round to 0 (unit-tested with `1e-12`) |
| R11 | `repairPending` removes `repair/<id>.json.tmp` once nothing holds that run's lock |

The helper protocol is now `omp-sbx-priv protocol 3`. Owner records written by protocol 2 helpers (plain run ids) don't parse; none survive a reboot, and protocol 2 left none on hosts without live runs.

## Overall security and code posture

**Assessment:** For the stated threat model — an untrusted agent inside one run, with the operator, host, Docker, gVisor, provider and image supply chain trusted — the design is coherent and defense-in-depth. The earlier findings and R1–R11 residuals are closed in code, and this pass found no new code-level sandbox-boundary bypass. The dominant remaining risk is the trusted computing base and operational discipline, not a missing control in the run path.

### Strong points

- Separate per-run agent and proxy gVisor sandboxes; no key in the agent; proxy egress pinned to one upstream IP on tcp/443; agent egress default-deny except scope; host input dropped.
- Root access is narrow: a protocol-versioned helper with fixed operations, argument re-validation, host-wide firewall lock, host-global slot ownership records, and fail-closed teardown/cleanup coordination.
- Credential and injection handling is deliberate: key/token validation before nginx rendering, exact method+path routes, header allowlisting, strict scope/hostname parsing, pinned resolution, and no secret on command lines.
- Audit and detection cover independent host-side model-channel capture, exact firewall drop counters, rate-limited drop logs, capped files with truncation accounting, and trip-time honeytoken rotation.
- Docs and tests match the implementation closely. The reported 17-test e2e suite covers the hostile-network and lifecycle cases that matter most; unit tests cover parsers, injection-sensitive inputs, firewall conflicts, honeytokens and CPU bounds.

### Residual risks to keep visible

| Area | Residual risk | Recommendation |
|---|---|---|
| Host/operator (W1, W2) | Operator is in the `docker` group and caches sudo, so operator compromise is host-root and can bypass the helper | Dedicated host/VM and account; shorten sudo timeout or run `sudo -k` after startup |
| gVisor/host kernel (W4) | A Sentry/Gofer bug chained with a host-kernel bug is the residual escape path; gVisor is not hardware isolation | Patch runsc/kernel; use a dedicated VM for high-assurance or hostile engagements |
| Orphan agents (W10) | The watchdog lives in the CLI. **Follow-up:** a transient systemd user timer, started with each run, now kills the agent 90 s after its limit even if the CLI was SIGKILLed. Without a user manager (or after logout without lingering), only the in-process watchdog remains. Containment rules stay until `clean` | `loginctl enable-linger` for the omp-sbx account; run `omp-sbx clean` after abnormal exits |
| Resources/cost (W6, W11) | No disk quota/bandwidth cap on `/work`, `/logs` or the container layer; proxy limits paths, not model spend | Dedicated filesystems, storage monitoring, provider-side key spend limits, short `--max-time` |
| Key/proxy/supply chain (W7, W8, W13) | A compromised proxy can read the real key; keys are plaintext 0600; image bases are tracked by tag and fetched at build time | Scoped, rotatable keys; frequent rebuilds on a trusted network; pin digests where required |
| Detection/audit (W9, W19) | Honeytokens only cover the model channel; direct egress, encoding, dropped frames and truncation limit detection. The tripwire matches in capture order and does not track TCP sequence numbers, so a `--raw-net` agent could reorder TCP segments across the token to evade the substring scan while the proxy reassembles them. **Follow-up:** documented in W19 and not reassembled. An evader that deliberate can encode the token instead, which no reassembly catches, and a reassembler that resists overlap, bogus-SYN and forged-ACK tricks would add far more code than detection | Treat a trip as a confirmed escape; use `--pcap` |
| Opt-in modes (W12, W14, W15, W18) | `--raw-net` gives sandbox root + `NET_RAW`/`DAC_OVERRIDE`; `--shared-work` carries files between runs; hostname scope pins all resolved CDN/shared IPs; RoE is model-level policy | Prefer defaults; use raw-net/shared-work only when needed; prefer IP/CIDR scope; review resolved hostnames |
| Helper protocol upgrade | Protocol 2 owner records are plain run ids and do not parse under protocol 3; a live or stale protocol 2 slot fails closed and must be removed with the old helper or a reboot. **Follow-up:** protocol 4 reads a plain run id as an owner record without bridge identity or reach (as protocol 2 behaved), so `fw-slots`, `fw-down` and `clean` keep working across the upgrade (unit-tested) | Upgrade when no runs are active; verify with `omp-sbx doctor` after `setup` |

### Code and verification posture

The codebase is small enough for this privilege boundary (~8.8k lines of Go plus scripts) and cleanly split between the unprivileged CLI, the root helper, pure parsers, and firewall/monitor packages. The main maintenance risk is concentrated in the firewall/GC/lifecycle state machine and in root+Docker-dependent tests, so the protocol version check and e2e suite should remain mandatory for helper changes. **Follow-up:** `make build` now embeds the helper binary's SHA-256 in the CLI (`-ldflags -X`). `checkHelper`, and so `run`, `clean`, `doctor`, `status` and `setup`, accept only that exact helper, so a stale helper is caught even when nobody bumps the protocol. Builds without the Makefile fall back to the protocol check.

Checks run on the final tree: `go vet ./...`, `go test -count=1 ./...`, and e2e test compilation all pass; the built and installed helper match and report `omp-sbx-priv protocol 3`. Full e2e was not rerun in this pass because `sudo -n` requires a password; the 17/17 result is as recorded above.

Known verification gaps from `SECURITY.md`: L2 frame forging under `--raw-net`, the `x-api-key` auth style and providers other than Cynos, runs near the 4 h limit, a Docker restart during a run, and more than one operator account on the same host.

### Posture follow-up

Changes made after this posture review:

| Item | Change | Verification |
|---|---|---|
| W10 orphan agents | `armDeadline` starts `systemd-run --user` timer `omp-sbx-deadline-<id>` firing at limit + 90 s, which runs `omp-sbx expire <id>`. `expire` reads no config and needs no sudo; it kills the agent only if its labels name this uid and run. Teardown stops the timer only once the agent is confirmed removed; `clean` stops it when it reaps a run | e2e 18/18 pass (644 s). In `TestDeadlineWithoutCLI` the CLI was SIGKILLed and the agent SIGSTOPped PID 1. Run `20261220-165218-7bd36c` started at 16:52:18 with a 10 s limit. At 16:54:01 the user journal shows `omp-sbx expire` logging `run … is past its deadline; killing its agent`. The agent exited 137, and `clean` reaped the run |
| In-sandbox deadline (rejected) | Probed: under runsc `release-20261214.0`, `kill -STOP 1` from the agent stops the sandbox's PID 1 (state `T`). So a `timeout` init would let the agent disable its own deadline. `kill -KILL 1` does end the sandbox | Manual probe on this host |
| Helper staleness | `make build` embeds the helper's SHA-256 in the CLI; `checkHelper` refuses any other installed helper | `bin/omp-sbx status` reports the protocol 3 helper still installed as "not the helper built with this omp-sbx" |
| Protocol upgrade | Protocol 4 reads protocol 2 owner records (plain run id) | `TestParseSlotRecord` |
| TCP reordering (W19) | Documented as a limit instead of reassembled (see the table above) | — |
