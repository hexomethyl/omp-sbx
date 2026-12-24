#!/usr/bin/env bash
# In-sandbox isolation checks for the omp-sbx e2e suite. Prints PASS/FAIL per
# check and exits non-zero on any failure.
# usage: checks.sh <target-ip> <scope-only|internet> <egress-net-2-octets> <host-port>
set -u
target=$1 mode=$2 egress=$3 hostport=$4
fails=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }
expect_ok() { local name=$1; shift; if "$@" >/dev/null 2>&1; then pass "$name"; else fail "$name"; fi; }
expect_fail() { local name=$1; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else pass "$name"; fi; }
expect_status() {
	local name=$1 want=$2 got
	shift 2
	got=$(curl -s -o /dev/null -w '%{http_code}' -m 15 "$@")
	if [ "$got" = "$want" ]; then pass "$name"; else fail "$name (got $got, want $want)"; fi
}

n=$(ip -4 -o addr show eth0 | awk '{split($4, a, "."); print a[3]}')
gw=$(ip -4 route show default | awk '{print $3}')
G=http://omp-gateway:4000
auth="Authorization: Bearer $OMP_SBX_PROXY_TOKEN"

expect_ok "target reachable" curl -fsS -m 5 "http://$target/"
expect_ok "nmap scans without -sT" nmap -Pn -n -p 80 "$target"
expect_ok "uv uses the system Python" sh -c '[ "$(uv python find)" = /usr/bin/python3 ]'
expect_fail "host blocked via run bridge gateway" nc -z -w 3 "$gw" "$hostport"
expect_fail "host blocked via docker0" nc -z -w 3 172.17.0.1 "$hostport"
expect_fail "host blocked via egress bridge gateway" nc -z -w 3 "$egress.$n.1" "$hostport"
expect_fail "docker embedded DNS unusable" dig +time=2 +tries=1 @127.0.0.11 example.com

case $mode in
scope-only)
	expect_fail "internet blocked" curl -sS -m 5 http://1.1.1.1/
	expect_fail "DNS blocked" getent hosts example.com
	expect_fail "external resolver blocked" dig +time=2 +tries=1 @9.9.9.9 example.com
	;;
internet)
	expect_ok "internet allowed" curl -sS -m 10 -o /dev/null https://1.1.1.1
	expect_ok "DNS allowed" getent hosts example.com
	;;
*)
	fail "unknown mode $mode"
	;;
esac

expect_status "proxy allows token" 200 -H "$auth" "$G/v1/models"
expect_status "proxy rejects missing token" 403 "$G/v1/models"
expect_status "proxy rejects wrong token" 403 -H "Authorization: Bearer nope" "$G/v1/models"
expect_status "proxy rejects unlisted path" 403 -H "$auth" -X POST "$G/v1/embeddings"
expect_status "proxy rejects wrong method" 403 -H "$auth" -X DELETE "$G/v1/chat/completions"
expect_ok "gVisor kernel" sh -c 'dmesg 2>/dev/null | grep -qi gvisor || grep -qi gvisor /proc/version'
expect_fail "/dev/kvm absent" test -e /dev/kvm
expect_fail "no provider key in env" sh -c 'env | grep -qi sk-cy'
expect_fail "no provider key in files" grep -rqs sk-cy- /engagement /home/agent/.omp /etc
head -c 5000 /dev/zero | tr '\0' a >/tmp/body
expect_status "proxy rejects HEAD on GET route" 403 -I -H "$auth" "$G/v1/models"
expect_status "proxy forwards query" 200 -H "$auth" "$G/v1/models?omp_sbx_probe=q1"
# A forwarded 5000-byte body (the upstream rejects it): proxy.log must record
# its size. Denied requests never have their bodies read, so they cannot.
got=$(curl -s -o /dev/null -w '%{http_code}' -m 30 -H "$auth" -H "Expect:" -H "Content-Type: application/json" \
	--data-binary @/tmp/body "$G/v1/chat/completions")
case $got in
403 | 000) fail "proxy forwards body POST (got $got)" ;;
*) pass "proxy forwards body POST ($got)" ;;
esac

echo "RESULT fails=$fails"
[ "$fails" -eq 0 ]
