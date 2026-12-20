// Package layout names the host objects shared by the omp-sbx CLI and its
// privileged helper: slots, bridges, iptables chains, and install paths.
package layout

import (
	"strconv"
	"strings"
	"time"
)

const (
	// HelperPath is the root-owned privileged helper installed by `omp-sbx setup`.
	HelperPath = "/usr/local/libexec/omp-sbx/omp-sbx-priv"
	// LegacySudoersPath held the NOPASSWD rule for HelperPath that older
	// versions installed. setup deletes it; doctor fails while any rule lets
	// the helper run without a password.
	LegacySudoersPath = "/etc/sudoers.d/omp-sbx"
	// DaemonJSON is Docker's daemon config, where the gVisor runtime is registered.
	DaemonJSON = "/etc/docker/daemon.json"
	// FwLockPath serializes the helper's multi-step firewall changes host-wide.
	FwLockPath = "/run/omp-sbx-fw.lock"
	// SlotOwnerDir holds one root-owned record per slot with rules up: the
	// run that owns them, what they let it reach, and its bridges'
	// ifindexes. Like the rules, the records do not survive a reboot.
	SlotOwnerDir = "/run/omp-sbx"
	// NoOwner is what fw-slots prints for a slot whose rules have no
	// owner record; fw-down accepts it for such slots only.
	NoOwner = "-"

	// HelperProtocol versions the helper's operations, flags and checks. The
	// CLI refuses a helper that reports another value. Bump it whenever the
	// helper changes.
	HelperProtocol = "omp-sbx-priv protocol 4"

	MinSlot = 1
	MaxSlot = 254

	// DropLogPrefix tags kernel log lines from the OSBX-LOGDROP chain.
	DropLogPrefix = "osbx-drop: "

	// Last octets of the fixed addresses on a run's /24 networks.
	GatewayHost = 1  // the bridge (host side)
	ProxyHost   = 2  // the proxy on the run network
	AgentHost   = 10 // the agent
	// ProxyPort is the proxy's listening port on the run network.
	ProxyPort = 4000
)

// RunscArgs are the sandbox flags baked into the gVisor runtime: systrap
// never touches KVM; directfs=false routes file access through the gofer;
// oci-seccomp enforces Docker's seccomp profile inside the sentry; net-raw
// enables raw sockets only for containers that also hold CAP_NET_RAW.
var RunscArgs = []string{"--platform=systrap", "--directfs=false", "--oci-seccomp", "--net-raw"}

// ValidSlot reports whether n is a usable run slot (third octet of the run subnets).
func ValidSlot(n int) bool { return n >= MinSlot && n <= MaxSlot }

func RunBridge(n int) string    { return "osbx-r" + strconv.Itoa(n) }
func EgressBridge(n int) string { return "osbx-e" + strconv.Itoa(n) }
func RunChain(n int) string     { return "OSBX-R" + strconv.Itoa(n) }
func EgressChain(n int) string  { return "OSBX-E" + strconv.Itoa(n) }
func SpoofChain(n int) string   { return "OSBX-S" + strconv.Itoa(n) }
func RunNetwork(n int) string   { return "omp-sbx-r" + strconv.Itoa(n) }
func EgressNetwork(n int) string {
	return "omp-sbx-e" + strconv.Itoa(n)
}

func SlotOwnerPath(n int) string { return SlotOwnerDir + "/slot-" + strconv.Itoa(n) }

// ValidRunID accepts the ids omp-sbx generates: YYYYMMDD-HHMMSS-<6 hex>.
func ValidRunID(id string) bool {
	ts, suffix, ok := strings.Cut(id, "-")
	if !ok {
		return false
	}
	clock, hexpart, ok := strings.Cut(suffix, "-")
	if !ok || len(hexpart) != 6 {
		return false
	}
	if _, err := time.Parse("20060102-150405", ts+"-"+clock); err != nil {
		return false
	}
	for i := range len(hexpart) {
		if c := hexpart[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// SlotSuffix parses the decimal slot after prefix in s (e.g. "OSBX-R12"),
// accepting only canonical numbers in the slot range.
func SlotSuffix(s, prefix string) (int, bool) {
	if len(s) <= len(prefix) || s[:len(prefix)] != prefix {
		return 0, false
	}
	digits := s[len(prefix):]
	n, err := strconv.Atoi(digits)
	if err != nil || !ValidSlot(n) || strconv.Itoa(n) != digits {
		return 0, false
	}
	return n, true
}
