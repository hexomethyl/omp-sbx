# omp-sbx on AWS EC2 Spot

Terraform for running `omp-sbx` on one dedicated EC2 Spot host per engagement, as described in [CLOUD-DEPLOYMENT.md](../../CLOUD-DEPLOYMENT.md). Access is SSM Session Manager only: the hosts have no SSH listener and no inbound security group rules.

## Security boundary

The cloud layer only provisions a host. The host then runs the same, unmodified local `omp-sbx`, and every isolation control stays the local one: gVisor, the per-run firewall, the scope rules and the password-protected root helper.

- Nothing here changes `omp-sbx` code or configuration. `omp-sbx setup`, run by the operator, owns `daemon.json`, the `runsc-sbx` runtime and the helper, just as on a workstation. Bootstrap installs only the documented prerequisites: Docker CE, gVisor and Go.
- **Sessions.** `omp-aws connect` lands as `omp`. `omp` is in `docker` and `sudo` (Ubuntu's stock password-required rule; nothing adds NOPASSWD), so it is root-equivalent, exactly as on a workstation. `omp-aws admin` uses the `omp-sbx-admin` document and lands as `ssm-user`, which has passwordless sudo. That makes the IAM operator policy (`operator.tf`) the root boundary of every host. Both session types stream their transcripts to the CloudWatch log group `/omp-sbx/sessions`.
- **Instance role.** Instance metadata requires IMDSv2 with hop limit 1. The sandbox firewall also blocks `169.254.0.0/16`, and scope files reject it, so agents cannot reach the role. The role has no `AmazonSSMManagedInstanceCore` (so no account-wide `ssm:GetParameter`) and no `ec2:DescribeVolumes`. It holds the minimal Session Manager agent permissions, this engagement's S3 prefix (no deletes), its own data volume and Auto Scaling group, and append-only access to the two log groups.
- **Stolen host credentials.** The bucket policy denies every S3 request from host roles (tag `omp-sbx-host`) that does not arrive through the VPC's S3 gateway endpoint. The role's logs and autoscaling permissions still work from elsewhere until the credentials expire.
- **Sync.** `omp-sbx-sync` uploads `/data/engagements/<eng>` as `omp`, through a read-only, `nosymfollow` private bind mount, with instance-role credentials only (no inherited `AWS_*`, no `~/.aws`). The kernel refuses to follow any symlink on that mount, so agent-written symlinks cannot pull host files into the bucket, even ones swapped in mid-upload. `test/sync-symlink.sh` pins this. Never put operator AWS credentials on the host.
- **Network.** Hosts have a public IPv4 address with no ingress rules and SSH off. Pentest egress needs either an internet gateway or a NAT; this stack uses the internet gateway. The VPC CIDR (default `10.42.0.0/16`) is validated against `OMP_SBX_RUN_NET` and `OMP_SBX_EGRESS_NET`. Terraform refuses `10.230/16` and `10.231/16`.
- **Trust anchors.** Canonical's AMI SSM parameter (the resolved AMI ID shows in every `terraform plan`) and the `amazon-ssm-agent` snap that ships in that AMI. Bootstrap installs a pinned AWS CLI v2 bundle and Go toolchain checked against pinned SHA-256 sums, and pinned Docker CE and gVisor (dated release suite) from apt repositories whose signing keys must match pinned fingerprints. The `omp-sbx` source tarball is checked against the checksum `omp-aws push-source` prints.

## Layout

- `*.tf`: the shared VPC (public subnets with no NAT, plus a free S3 gateway endpoint), a versioned S3 bucket, the `omp-sbx-operator` and `omp-sbx-admin` SSM session documents and an optional monthly AWS Budget.
- `logging.tf`: the `/omp-sbx/sessions` and `/omp-sbx/host` CloudWatch log groups (`log_retention_days`, default 365).
- `operator.tf`: the `omp-sbx-operator` IAM policy for operator principals.
- `modules/engagement/`: one engagement's launch template, Auto Scaling group (0–1 instances, Spot, `price-capacity-optimized`), encrypted gp3 data volume and IAM role.
- `modules/engagement/files/`: bootstrap, drain guard, S3 sync, log shipping, idle auto-stop and install scripts, delivered as cloud-init user data.
- `bin/omp-aws`: the local operator CLI.
- `test/sync-symlink.sh`: regression test for the sync's symlink and credential handling (needs Docker).

State is local (`terraform.tfstate`, gitignored). It holds no secrets, but it does hold the account ID, the budget email, the resource topology and the host user data. Keep it private (`chmod 600 terraform.tfstate*`). Use an encrypted remote backend with locking if more than one operator or machine applies.

## Prerequisites

- Terraform ≥ 1.10 and AWS CLI v2. The identity that runs `terraform apply` needs IAM admin rights (it creates roles and policies).
- The [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html), needed for `omp-aws connect` and `admin`.
- After the first apply, attach the policy from `terraform output operator_policy_arn` to every operator principal. It is the whole Session Manager boundary only if those principals have no other `ssm:StartSession` grant, so review the account for broader ones.
- The operator policy requires MFA (`aws:MultiFactorAuthPresent`). IAM Identity Center and other federated sessions do not carry that key: set `operator_require_mfa = false` and enforce MFA at the IdP.

## Operator workflow

Commands run from `deploy/aws`.

1. Configure and create the shared infrastructure. `apply` starts no compute, because every Auto Scaling group is created with desired capacity 0.
   ```sh
   cp terraform.tfvars.example terraform.tfvars   # edit engagements, budget_email
   terraform init
   terraform plan
   terraform apply
   ```
2. Upload the source and start the engagement host. `push-source` prints the exact `omp-sbx-install <sha256>` command to run on the host.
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
4. Open an operator session. It runs as `omp` inside a persistent tmux session, so runs survive disconnects. Create the engagement directory named exactly after the Terraform engagement, or nothing syncs.
   ```sh
   bin/omp-aws connect pilot
   omp-sbx-install <sha256>             # as printed by push-source; make build, omp-sbx setup (sudo password), omp-sbx build
   cd ~/omp-sbx
   bin/omp-sbx key set <provider>
   bin/omp-sbx doctor
   bin/omp-sbx new ~/engagements/pilot
   bin/omp-sbx run ...                  # inside tmux
   ```
   After every relaunch (stop and start, Spot relaunch, idle stop), run `omp-sbx-install <sha256>` and `bin/omp-sbx key set <provider>` again.
5. Stop the host when you are done. Runs are stopped gracefully and synced before termination.
   ```sh
   bin/omp-aws stop pilot
   bin/omp-aws pull pilot ./pilot-copy  # optional local copy from S3
   ```

## Lifecycle

- **Persistence.** `/data`, a separate EBS volume, holds only `/data/engagements` (bind-mounted at `~/engagements`) and `/data/.state/omp.hash`. `omp`'s home, the provider key store and dotfiles are on the root volume, which is recreated on every launch. So after every stop and start, Spot relaunch and idle stop, run `omp-sbx-install` again to rebuild the helper, `daemon.json` and images, and set the provider key again.
- **Migration from the persistent-home layout.** The first boot after this change moves `/data/home/omp/engagements` to `/data/engagements` and the rest of the old home to `/data/.state/legacy-home-<timestamp>` (root only). That directory holds the old provider key: review it, delete it and rotate the key.
- **Draining.** `omp-sbx-guard` polls instance metadata for a Spot interruption notice or an Auto Scaling scale-in. On either, it sends SIGTERM to `omp-sbx`, which runs its normal teardown, then syncs to S3 and flushes host logs to CloudWatch. A failed final sync is retried 3 times and logged to `/omp-sbx/host`; the lifecycle hook still completes, because the data stays on `/data`. A scale-in waits on the `drain` lifecycle hook (up to 300 s). A Spot interruption gives only the 2-minute notice.
- **S3 copies.** Every 15 minutes, and on drain, `/data/engagements/<eng>` syncs to `s3://<bucket>/engagements/<eng>/`, so `~/engagements/pilot/runs/...` lands at `engagements/pilot/runs/...`. Copies made before this change under the old `engagements/<eng>/<eng>/` path remain. Hosts cannot delete objects, and bucket versioning keeps overwritten versions for 30 days. Files that `omp` cannot read are skipped and logged, for example root-owned output of a `--raw-net` run that was cut off before its ownership repair.
- **Host logs.** Bootstrap, guard, idle, sync, log shipping and `sudo` journal entries are shipped every 5 minutes, and on drain, to `/omp-sbx/host`, stream `<eng>/<instance-id>`.
- **Idle auto-stop.** After `idle_stop_minutes` (default 60; 0 disables) with no SSM session, no `omp-sbx` process and no `make`, the host scales its own group to 0.
- **One engagement per host and data volume.** `work` persists across runs by design, so never reuse a host or volume across clients (H8). Add a new key to `engagements` instead.
- **Removing an engagement** from `terraform.tfvars` destroys its group, launch template, role and data volume. A final EBS snapshot is taken only if the engagement sets `final_snapshot = true`. S3 copies remain until you delete them.

## Incident response

A suspected host compromise needs more than a stop or relaunch, because `/data` and the bucket outlive the instance.

1. Stop the engagement: `bin/omp-aws stop <eng>`.
2. Rotate the provider key.
3. Reset the `omp` password with `sudo omp-sbx-passwd` on the next host.
4. Treat `/data/engagements` and `/data/.state` as attacker-writable. Destroy and replace the volume (`terraform apply -replace='module.engagement["<eng>"].aws_ebs_volume.data'`), or inspect it from a clean host before reuse.
5. Review `/omp-sbx/sessions`, `/omp-sbx/host` and the S3 object versions under `engagements/<eng>/`.

## Cost

| Driver | Notes |
| --- | --- |
| Spot compute | x86_64 m6a/m6i/m7i/m7a.xlarge ≈ $0.11–0.14/hr in ap-southeast-2; billed only while started |
| Public IPv4 | $0.005/hr while an instance runs (no NAT gateway, no Elastic IP) |
| EBS gp3 | Data volume billed per GB-month even while stopped; root volume only while running |
| Snapshots | Only for removed engagements with `final_snapshot = true`, until deleted |
| S3 | Engagement copies, the source tarball and noncurrent versions (expire after 30 days) |
| CloudWatch Logs | Ingestion and storage of session transcripts and host logs (`log_retention_days`) |

`budget_email` enables an account-wide monthly budget (`budget_usd`, default $50). It alerts at 80 % actual and 100 % forecast spend. Neither the budget nor the idle timer bounds cost against a host-level attacker, who can keep the instance running (desired capacity, fake idle-blocking processes).

## Audit residuals

- The stack adds no CloudTrail trail, S3 data events, S3 access logs or VPC flow logs. Use the account's CloudTrail.
- A host can overwrite current S3 versions under its own prefix. Noncurrent versions are kept for 30 days.

## Architecture

`x86_64` is the default. Set `arch = "arm64"` per engagement to use Graviton (m7g/m6g/m8g/r7g.xlarge). arm64 is experimental until the [validation checklist](../../CLOUD-DEPLOYMENT.md#validation-checklist) passes on it, and in ap-southeast-2 it saves only about 15 %.

## Troubleshooting

- Bootstrap log: `bin/omp-aws admin <eng>`, then `sudo tail -f /var/log/omp-sbx-bootstrap.log`.
- Host logs from your machine: `aws logs tail /omp-sbx/host --log-stream-name-prefix <eng>/ --follow`. On the host: `journalctl -t omp-sbx-guard -t omp-sbx-idle -t omp-sbx-sync -t omp-sbx-logship`.
