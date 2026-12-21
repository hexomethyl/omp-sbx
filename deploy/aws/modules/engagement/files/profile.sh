# shellcheck shell=sh
case ":$PATH:" in
*:/usr/local/go/bin:*) ;;
*) PATH="$PATH:/usr/local/go/bin" ;;
esac
case ":$PATH:" in
*:/snap/bin:*) ;;
*) PATH="$PATH:/snap/bin" ;;
esac
export PATH

if [ "$(id -u)" = 2000 ]; then
	export XDG_RUNTIME_DIR=/run/user/2000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/2000/bus
	set -a
	# shellcheck source=/dev/null
	. /etc/omp-sbx-aws.env
	set +a
fi
