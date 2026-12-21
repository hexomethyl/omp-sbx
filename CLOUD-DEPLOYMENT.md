# Cloud deployment: AWS EC2, Spot, and ARM64

Assessment of running `omp-sbx` on a single AWS EC2 instance using Graviton ARM64 and Spot pricing. This is based on repository inspection and public gVisor/Docker/AWS documentation; no AWS or arm64 dynamic tests were run.

## Verdict

EC2 is a good fit for the architecture. A dedicated instance adds a VM/hypervisor layer beneath gVisor, which aligns with the `SECURITY.md` W4 recommendation to run `omp-sbx` inside a dedicated VM. Spot is a natural match for disposable agent runs, and ARM64 is technically viable.

The main work is operational, not architectural:

- validate ARM64 images and tools;
- keep engagement state on persistent storage;
- handle Spot interruption before teardown;
- avoid VPC CIDR conflicts with the sandbox networks;
- account for the password-gated `omp-sbx` startup model.

## ARM64 (Graviton)

- gVisor officially supports x86_64 and ARM64 on Linux 5.9+ ([installation](https://gvisor.dev/docs/user_guide/install/)). The `systrap` platform used by `omp-sbx` is the recommended choice inside a VM ([platform guide](https://gvisor.dev/docs/architecture_guide/platforms/)).
- Both base images currently publish `linux/arm64` manifests (`docker manifest inspect` on `docker.io/kalilinux/kali-rolling` and `docker.io/nginxinc/nginx-unprivileged:stable`; checked 2026-12-19). The `omp` installer has arm64 handling, and the Go code has no architecture-specific paths; `make build` builds the host architecture.
- The repository currently declares and verifies only Linux x86_64 (`README.md:16`). The agent Dockerfile installs a large Kali package list with no architecture condition, and some penetration-testing tools or bundled payloads may be x86-only. Treat ARM64 as an experiment until an arm64 build, `omp-sbx doctor`, and `make e2e` pass.
- Expect to adjust packages or keep x86_64 for binary-exploitation work. Web, network, and model-driven work is a better fit for Graviton.
- `--raw-net` is untested even on x86_64. Test it on ARM64 as well, including the H1 and H4 issues in [`docs/SECURITY-HYPOTHESES.md`](docs/SECURITY-HYPOTHESES.md).

### Suggested sizing

Default agent limits are 4 CPU and 8 GB (`OMP_SBX_CPUS`, `OMP_SBX_MEMORY`), and the host also runs Docker, the proxy, and the kernel. A 4 vCPU / 16 GB Graviton instance such as `m7g.xlarge` or `m8g.xlarge` gives headroom. `c7g.xlarge` has 4 vCPU / 8 GB total and is tight at default limits. `t4g` instances are burstable and better for light work only.

## EC2 Spot

- Treat the instance as disposable compute. Put the engagement directory (`work`, `runs`, `audit`) on a separate EBS volume with `DeleteOnTermination=false`, or continuously sync it to S3. Do not rely on instance-store or a root volume that is deleted with the instance.
- Handle the 2-minute [Spot interruption notice](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/spot-interruptions.html). At minimum, sync `/work` and `audit` immediately. A hard termination skips teardown, so `meta.json` may lack `ended_at`, `proxy.log` may never be copied from Docker, and the raw-net ownership fix never runs.
- `omp-sbx clean` only cleans Docker and firewall state on a live host; it does not repair `/work` or `/logs`. Plan for root-owned files left by an interrupted `--raw-net` run.
- Use one instance per engagement. `/work` is deliberately persistent across runs, so reusing an instance across clients would carry untrusted content and data forward (H8).
- Spot capacity varies by instance type and Availability Zone. Diversify types and AZs using `capacity-optimized` allocation. If you reattach EBS, the replacement instance must be in the same AZ; otherwise use snapshots or S3.

## AWS networking and host configuration

- Check VPC CIDRs against `OMP_SBX_RUN_NET` and `OMP_SBX_EGRESS_NET`. Defaults are `10.231/16` and `10.230/16`; a VPC using `10.0.0.0/16` (a common configuration) overlaps them and `doctor` will fail. Set unused /16s within the allowed private ranges.
- Use Ubuntu 24.04 arm64 or Amazon Linux 2023 with Docker Engine 28+ from Docker's repository and the iptables firewall backend, not the nftables backend. Install gVisor separately from the ARM64 apt repository.
- Enforce IMDSv2 and use a minimal instance role. The sandbox firewall already blocks `169.254.0.0/16`, and the agent has no host network, but metadata credentials should still be constrained.
- `omp-sbx` intentionally requires a sudo password unless sudo is cached, and `doctor` fails if the helper is passwordless. Fully unattended Spot boot-to-run is therefore not supported without changing that policy; use an operator session or an explicit cached-sudo workflow.
- Pre-baking an AMI saves the first-time Kali image build, but the agent image records the operator UID (`org.omp-sbx.agent-uid`). Use the same UID on the image and instance, and rebuild images regularly because `run` warns after 7 days.

## Cost considerations

Graviton Spot can reduce compute cost substantially, but compute may not be the main cost. Model API spend, EBS, public IPv4/NAT Gateway charges, and egress can dominate.

For a single host, compare a public IP/EIP against NAT Gateway rather than assuming NAT is cheaper. Use Spot for disposable scanning workers; keep on-demand x86_64 instances for long, high-value, or binary-tooling-heavy engagements until ARM64 e2e is proven.

## Recommended first deployment

1. Start from an Ubuntu 24.04 arm64 AMI. Install Docker Engine 28+ with the iptables backend, gVisor, and `omp-sbx`.
2. Build the agent and proxy images on the arm64 instance and run `make e2e` after `omp-sbx setup`.
3. Attach a separate EBS volume for engagements; keep `work` and `audit` there and sync to S3 on a timer and on interruption notice.
4. Configure VPC CIDRs that do not overlap `OMP_SBX_RUN_NET` or `OMP_SBX_EGRESS_NET`.
5. Run one engagement per instance with `--raw-net` tested separately; do not reuse `/work` across clients.
6. Use Spot with capacity-optimized allocation across several Graviton instance types; fall back to on-demand for critical long runs.

[`deploy/aws/`](deploy/aws/README.md) implements this as Terraform (x86_64 by default, arm64 per engagement). It provisions only the host and leaves every isolation control to the unmodified local `omp-sbx`.

## Validation checklist

- [ ] `make build` on arm64 produces both binaries.
- [ ] `omp-sbx setup` registers `runsc-sbx` and `omp-sbx doctor` has no FAIL lines.
- [ ] `omp-sbx build` succeeds with all agent packages on arm64.
- [ ] `make e2e` passes on arm64.
- [ ] `--raw-net` e2e and the H1/H4 checks pass on arm64.
- [ ] Spot interruption notice triggers audit/work sync before termination.
- [ ] Stale engagement state on EBS is usable after a hard instance termination.
- [ ] VPC and host routes do not conflict with `OMP_SBX_RUN_NET` or `OMP_SBX_EGRESS_NET`.

## Bottom line

EC2 + Spot + ARM64 is compatible with the architecture and aligns with the W4 dedicated-VM recommendation. The real work is ARM64 image and tool validation, persistent engagement storage, Spot interruption handling, VPC network choices, and the sudo-gated startup model. Do not rely on ARM64 or Spot until the validation checklist passes.
