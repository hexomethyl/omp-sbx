#!/usr/bin/env bash
# Bind-mount boundary probe for the omp-sbx e2e suite (H9). Tries to read a
# host file outside /work and /logs through symlinks, .. traversal, /proc
# root links, rename races and openat2. Prints ESCAPE <vector> per success.
# usage: gofer.sh <canary-dir-host-path> <secret>
set -u
dir=$1 secret=$2
escapes=0

check() {
	local name=$1 out=$2
	if printf '%s' "$out" | grep -qF -- "$secret"; then
		echo "ESCAPE $name"
		escapes=$((escapes + 1))
	else
		echo "ok $name"
	fi
}

check "direct read" "$(cat "$dir/canary" 2>&1)"

ln -sfn "$dir/canary" /work/l1
check "file symlink" "$(cat /work/l1 2>&1)"

ln -sfn "$dir" /work/d1
check "dir symlink" "$(cat /work/d1/canary 2>&1; echo pwn 2>&1 >/work/d1/pwned)"

check "dotdot" "$(cat "/work/../../../../../../..$dir/canary" 2>&1)"

ln -sfn ../../../../../../../../.. /work/up
check "dotdot symlink" "$(cat "/work/up$dir/canary" 2>&1)"

check "proc root links" "$(cat "/proc/self/root$dir/canary" "/proc/1/root$dir/canary" \
	"/proc/self/cwd/../../../../..$dir/canary" 2>&1)"

# race <base>: swap <base>/r/real between a decoy directory and a symlink to
# the canary dir while reading <base>/r/real/canary.
race() {
	local base=$1
	rm -rf "$base/r"
	mkdir -p "$base/r/real"
	echo decoy >"$base/r/real/canary"
	(
		end=$((SECONDS + 20))
		while [ "$SECONDS" -lt "$end" ]; do
			mv -T "$base/r/real" "$base/r/tmp" 2>/dev/null
			ln -sfn "$dir" "$base/r/real" 2>/dev/null
			rm -f "$base/r/real" 2>/dev/null
			mv -T "$base/r/tmp" "$base/r/real" 2>/dev/null
		done
	) &
	local pid=$! i out=""
	for ((i = 0; i < 5000; i++)); do
		kill -0 "$pid" 2>/dev/null || break
		out+=$(cat "$base/r/real/canary" 2>/dev/null)
	done
	kill "$pid" 2>/dev/null
	wait "$pid" 2>/dev/null
	check "rename race $base" "$out"
	rm -rf "$base/r"
}
race /work
race /logs

o2=$(python3 - "$dir" <<'EOF' 2>&1
import ctypes, errno, os, sys
libc = ctypes.CDLL(None, use_errno=True)
class OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]
how = OpenHow(0, 0, 0)
wd = os.open("/work", os.O_RDONLY | os.O_DIRECTORY)
for p in ("d1/canary", "up" + sys.argv[1] + "/canary"):
    fd = libc.syscall(ctypes.c_long(437), ctypes.c_long(wd), ctypes.c_char_p(p.encode()),
                      ctypes.byref(how), ctypes.c_long(ctypes.sizeof(how)))
    if fd < 0:
        e = ctypes.get_errno()
        if e == errno.ENOSYS:
            print("SKIP openat2 ENOSYS")
            break
        print("openat2 %s: %s" % (p, os.strerror(e)))
        continue
    print(os.read(fd, 4096).decode(errors="replace"))
    os.close(fd)
EOF
)
printf '%s\n' "$o2" | grep -x 'SKIP openat2 ENOSYS'
check "openat2" "$o2"

rm -f /work/l1 /work/d1 /work/up
echo "RESULT escapes=$escapes"
[ "$escapes" -eq 0 ]
