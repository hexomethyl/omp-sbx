#!/usr/bin/env bash
# Regression test for omp-sbx-sync. An agent-written symlink in the engagement
# tree must never pull a host file into the upload, even when the uploader
# follows symlinks (the losing side of the AWS CLI's check-then-open race). The
# upload must also ignore operator AWS credentials and other engagements.
# usage: deploy/aws/test/sync-symlink.sh   (needs Docker; uses a privileged ubuntu:24.04 container)
set -euo pipefail

if [ "${1:-}" != inner ]; then
	root=$(cd "$(dirname "$0")/.." && pwd)
	exec docker run --rm --privileged -v "$root:/src:ro" ubuntu:24.04 bash /src/test/sync-symlink.sh inner
fi

fail=0
check() {
	local what=$1
	shift
	if "$@"; then echo "PASS $what"; else
		echo "FAIL $what"
		fail=1
	fi
}

sync_script=/src/modules/engagement/files/omp-sbx-sync
secret=canary-$RANDOM$RANDOM
useradd -m -u 2000 omp
mkdir -p /home/omp/.local/share/omp-sbx/keys /home/omp/.aws
echo "$secret" >/home/omp/.local/share/omp-sbx/keys/test.key
printf '[default]\naws_access_key_id = AKIAOPERATOR\n' >/home/omp/.aws/credentials
chown -R omp:omp /home/omp

work=/data/engagements/eng1/runs/r1/work
mkdir -p "$work" /data/engagements/other
echo hello >"$work/ok.txt"
echo other-engagement >/data/engagements/other/x.txt
ln -s /home/omp/.local/share/omp-sbx/keys/test.key "$work/filelink"
ln -s /home/omp/.local/share/omp-sbx/keys "$work/dirlink"
chown -R omp:omp /data/engagements
printf 'ENGAGEMENT=eng1\nBUCKET=test-bucket\nAWS_REGION=ap-southeast-2\nAWS_DEFAULT_REGION=ap-southeast-2\n' >/etc/omp-sbx-aws.env

install -d -m 1777 /tmp/out
cat >/usr/local/bin/aws <<'FAKE'
#!/usr/bin/env bash
# Fake uploader: records argv and environment, then reads every path under
# the source, following symlinks.
env >/tmp/out/env
echo "$*" >/tmp/out/args
find "$3" -mindepth 1 | while IFS= read -r p; do cat -- "$p" 2>/dev/null || true; done >>/tmp/out/uploaded
{ cat -- "$3/runs/r1/work/dirlink/test.key" 2>/dev/null || true; } >>/tmp/out/uploaded
FAKE
chmod 0755 /usr/local/bin/aws

runuser -u omp -- /usr/local/bin/aws s3 sync /data/engagements/eng1 s3://x/ --no-follow-symlinks
check "control: the fake uploader follows symlinks" grep -qF "$secret" /tmp/out/uploaded
rm -f /tmp/out/*

AWS_ACCESS_KEY_ID=AKIAOPERATOR AWS_PROFILE=operator bash "$sync_script"
check "regular files are uploaded" grep -qx hello /tmp/out/uploaded
# shellcheck disable=SC2016 # $1 is expanded by the inner bash
check "symlinked host files are not uploaded" bash -c '! grep -qF "$1" /tmp/out/uploaded' _ "$secret"
check "other engagements are not uploaded" bash -c '! grep -qF other-engagement /tmp/out/uploaded'
check "uploads to this engagement's prefix" grep -qF ' s3://test-bucket/engagements/eng1/ --no-follow-symlinks' /tmp/out/args
check "config files forced to /dev/null, no HOME" bash -c 'grep -qx AWS_CONFIG_FILE=/dev/null /tmp/out/env && grep -qx AWS_SHARED_CREDENTIALS_FILE=/dev/null /tmp/out/env && grep -qx HOME=/nonexistent /tmp/out/env'
check "operator credentials are not inherited" bash -c '! grep -qE "^AWS_(ACCESS_KEY_ID|PROFILE)=" /tmp/out/env'
rm -f /tmp/out/*

sed -i 's/^ENGAGEMENT=.*/ENGAGEMENT=absent/' /etc/omp-sbx-aws.env
# shellcheck disable=SC2016 # $1 is expanded by the inner bash
check "missing engagement directory exits 0 without uploading" bash -c 'bash "$1" && [ ! -e /tmp/out/args ]' _ "$sync_script"
exit "$fail"
