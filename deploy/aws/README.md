# omp-sbx on AWS EC2 Spot

Terraform for running `omp-sbx` on one dedicated EC2 Spot host per engagement, as described in [CLOUD-DEPLOYMENT.md](../../CLOUD-DEPLOYMENT.md). Access is SSM Session Manager only: the hosts have no SSH listener and no inbound security group rules.

## Security boundary

The cloud layer only provisions a host. The host then runs the same, unmodified local `omp-sbx`, and every isolation control stays the local one: gVisor, the per-run firewall, the scope rules and the password-protected root helper.

- Nothing here changes `omp-sbx` code or configuration. `omp-sbx setup`, run by the operator, owns `daemon.json`, the `runsc-sbx` runtime and the helper, just as on a workstation. Bootstrap installs only the documented prerequisites: Docker CE, gVisor and Go.
- The operator account `omp` uses Ubuntu's stock password-required `sudo` rule. Nothing adds a NOPASSWD rule, so `doctor`'s sudo check means the same as it does locally. The `ssm-user` admin account has AWS's default passwordless sudo, but it is reachable only through an IAM-authenticated `omp-aws admin` session, not from `omp`'s processes.
- Instance metadata requires IMDSv2 with hop limit 1. The sandbox firewall also blocks `169.254.0.0/16`, and scope files reject it. Agents therefore cannot reach the instance role. The role itself is limited to this engagement's S3 prefix (no deletes), its own data volume and its own Auto Scaling group.
- S3 sync runs as `omp` with `--no-follow-symlinks`, so it can upload only what the operator can read. Agent-written symlinks cannot pull host files into the bucket.
- The VPC CIDR (default `10.42.0.0/16`) is validated against `OMP_SBX_RUN_NET` and `OMP_SBX_EGRESS_NET`. Terraform refuses `10.230/16` and `10.231/16`.

## Layout

- `*.tf`: the shared VPC (public subnets with no NAT, plus a free S3 gateway endpoint), a versioned S3 bucket, the `omp-sbx-operator` SSM session document and an optional monthly AWS Budget.
- `modules/engagement/`: one engagement's launch template, Auto Scaling group (0–1 instances, Spot, `price-capacity-optimized`), encrypted gp3 data volume and IAM role.
- `modules/engagement/files/`: bootstrap, drain guard, S3 sync, idle auto-stop and install scripts, delivered as cloud-init user data.
- `bin/omp-aws`: the local operator CLI.

State is local (`terraform.tfstate`, gitignored) and holds no secrets.

## Prerequisites

- Terraform ≥ 1.10 and AWS CLI v2 with credentials for the target account.
- The [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html), needed for `omp-aws connect` and `admin`.

## Operator workflow

Commands run from `deploy/aws`.

1. Configure and create the shared infrastructure. `apply` starts no compute, because every Auto Scaling group is created with desired capacity 0.
   ```sh
   cp terraform.tfvars.example terraform.tfvars   # edit engagements, budget_email
   terraform init
   terraform plan
   terraform apply
   ```
2. Upload the source and start the engagement host:
   ```sh
   bin/omp-aws push-source       # git archive of HEAD → s3://<bucket>/source/
   bin/omp-aws start pilot       # billable from here
   bin/omp-aws status pilot
   ```
3. Wait about 5 minutes for bootstrap. Then set the `omp` password once per data volume. The password is needed for sudo, exactly as on a workstation. Its hash is kept on the data volume and restored on every relaunch.
   ```sh
   bin/omp-aws admin pilot
   sudo grep "omp-sbx bootstrap complete" /var/log/omp-sbx-bootstrap.log
   sudo omp-sbx-passwd
   ```
4. Open an operator session. It runs as `omp` inside a persistent tmux session, so runs survive disconnects.
   ```sh
   bin/omp-aws connect pilot
   omp-sbx-install                      # make build, omp-sbx setup (sudo password), omp-sbx build
   cd ~/omp-sbx
   bin/omp-sbx key set <provider>
   bin/omp-sbx doctor
   bin/omp-sbx new ~/engagements/pilot
   bin/omp-sbx run ...                  # inside tmux
   ```
5. Stop the host when you are done. Runs are stopped gracefully and synced before termination.
   ```sh
   bin/omp-aws stop pilot
   bin/omp-aws pull pilot ./pilot-copy  # optional local copy from S3
   ```

## Lifecycle

- **Persistence.** `/data`, a separate EBS volume, holds `/data/home/omp`, including `~/engagements`. The root volume is recreated on every launch. Every stop and start, Spot relaunch and idle stop gives you a fresh root volume, so run `omp-sbx-install` again afterwards to rebuild the helper, `daemon.json` and images.
- **Draining.** `omp-sbx-guard` polls instance metadata for a Spot interruption notice or an Auto Scaling scale-in. On either, it sends SIGTERM to `omp-sbx`, which runs its normal teardown, and then syncs to S3. A scale-in waits on the `drain` lifecycle hook (up to 300 s). A Spot interruption gives only the 2-minute notice.
- **S3 copies.** Every 15 minutes, and on drain, the host's `~/engagements` syncs to `s3://<bucket>/engagements/<eng>/`. `~/engagements/pilot/runs/...` on host `pilot` lands at `engagements/pilot/pilot/runs/...`. Hosts cannot delete objects, and bucket versioning keeps overwritten versions for 30 days. Files that `omp` cannot read are skipped and logged, for example root-owned output of a `--raw-net` run that was cut off before its ownership repair.
- **Idle auto-stop.** After `idle_stop_minutes` (default 60; 0 disables) with no SSM session, no `omp-sbx` process and no `make`, the host scales its own group to 0.
- **One engagement per host and data volume.** `work` persists across runs by design, so never reuse a host or volume across clients (H8). Add a new key to `engagements` instead.
- **Removing an engagement** from `terraform.tfvars` destroys its group, launch template, role and data volume. A final EBS snapshot is taken (`final_snapshot = true`). S3 copies remain until you delete them.

## Cost

| Driver | Notes |
| --- | --- |
| Spot compute | x86_64 m6a/m6i/m7i/m7a.xlarge ≈ $0.11–0.14/hr in ap-southeast-2; billed only while started |
| Public IPv4 | $0.005/hr while an instance runs (no NAT gateway, no Elastic IP) |
| EBS gp3 | Data volume billed per GB-month even while stopped; root volume only while running |
| Snapshots | Final snapshots of removed engagements, until deleted |
| S3 | Engagement copies, the source tarball and noncurrent versions (expire after 30 days) |

`budget_email` enables an account-wide monthly budget (`budget_usd`, default $50). It alerts at 80 % actual and 100 % forecast spend.

## Architecture

`x86_64` is the default. Set `arch = "arm64"` per engagement to use Graviton (m7g/m6g/m8g/r7g.xlarge). arm64 is experimental until the [validation checklist](../../CLOUD-DEPLOYMENT.md#validation-checklist) passes on it, and in ap-southeast-2 it saves only about 15 %.

## Troubleshooting

- Bootstrap log: `bin/omp-aws admin <eng>`, then `sudo tail -f /var/log/omp-sbx-bootstrap.log`.
- Drain, sync and idle logs: `journalctl -t omp-sbx-guard -t omp-sbx-idle -u omp-sbx-sync`.
- If `connect` lands as `ssm-user`, run `sudo -iu omp bash -lc 'systemctl --user start omp-tmux.service && exec tmux attach -t omp'`.
