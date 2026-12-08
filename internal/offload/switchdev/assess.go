package switchdev

import (
	"fmt"
	"strings"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// freezeAt is the share of a resource at which installs and sheds freeze. It
// is the issue's figure from the mlxsw selftest guidance; the selftest was
// not opened.
const freezeAt = 0.85

// The first kernel with RTM_F_OFFLOAD_FAILED and fib_notify_on_flag_change
// (absent from v5.11, present in v5.12). Older mlxsw kernels abort
// irreversibly on a full table instead of flagging the route.
const (
	minKernelMajor = 5
	minKernelMinor = 12
)

// NotifyUnread is Snapshot.Notify when the sysctl was not read, because the
// kernel is too old to have it.
const NotifyUnread = -1

// Finding codes. Each has a fixture in the tests that triggers it.
const (
	// CodeResourceFull freezes: a judged resource is at or above 85%.
	CodeResourceFull = "resource_full"
	// CodeOffloadFailed freezes: a route carries rt_offload_failed, so the
	// device could not take it and its forwarding is unverified.
	CodeOffloadFailed = "offload_failed"
	// CodeKernelOld freezes: the kernel cannot flag a failed offload.
	CodeKernelOld = "kernel_too_old"
	// CodeNotifyOff freezes: net.ipv4.fib_notify_on_flag_change is 0.
	CodeNotifyOff = "fib_notify_off"
	// CodeNoCapacity freezes: no resource with a known occupancy was read.
	CodeNoCapacity = "capacity_missing"
	// CodeUnreadable freezes: a judged resource with a zero size.
	CodeUnreadable = "resource_unreadable"
	// CodeUsedAboveMax freezes: a judged resource in use above its size.
	CodeUsedAboveMax = "used_above_max"
	// CheckOccUnread warns: a judged resource reports no occupancy, so it was
	// not judged.
	CheckOccUnread = "occupancy_unread"
	// CheckTrapping warns: routes carry the rt_trap flag and are forwarded by
	// the CPU.
	CheckTrapping = "routes_trapping"
)

// Snapshot is one poll of a router.
type Snapshot struct {
	Resources []Resource
	Routes    Routes
	Kernel    Kernel
	// Notify is net.ipv4.fib_notify_on_flag_change, or NotifyUnread.
	Notify int
}

// Finding is one thing Assess found.
type Finding struct {
	Code string
	// Freeze is true when the finding stops installs and sheds; false is a
	// warning.
	Freeze bool
	Detail string
}

// Assessment is what a snapshot allows. The profile plans nothing yet, so
// Freezes are the reasons that would stop installs and sheds.
type Assessment struct {
	Findings []Finding
	Freezes  []offload.Freeze
}

func (a *Assessment) freeze(code string, reason offload.FreezeReason, format string, args ...any) {
	a.Findings = append(a.Findings, Finding{Code: code, Freeze: true, Detail: fmt.Sprintf(format, args...)})
	f := offload.Freeze{Reason: reason}
	for _, have := range a.Freezes {
		if have == f {
			return
		}
	}
	a.Freezes = append(a.Freezes, f)
}

func (a *Assessment) warn(code, format string, args ...any) {
	a.Findings = append(a.Findings, Finding{Code: code, Detail: fmt.Sprintf(format, args...)})
}

// kvdLeaf reports whether r is a pool under /kvd (linear, hash_single,
// hash_double on mlxsw).
func kvdLeaf(r Resource) bool {
	rest, ok := strings.CutPrefix(r.Path, "/kvd/")
	return ok && !strings.Contains(rest, "/")
}

// judged reports whether Assess and the reader look at r: an mlxsw KVD pool
// or a netdevsim FIB.
func judged(r Resource) bool {
	return kvdLeaf(r) || r.Path == "/IPv4/fib" || r.Path == "/IPv6/fib"
}

// Assess applies the freeze and warning rules to one snapshot.
func Assess(s Snapshot) Assessment {
	var a Assessment
	if s.Kernel.Before(minKernelMajor, minKernelMinor) {
		a.freeze(CodeKernelOld, offload.FreezeKnownBad, "kernel %s is older than %d.%d: it cannot flag a failed route offload, and mlxsw before then aborts irreversibly on a full table (every VRF traps to the CPU, only a reload recovers)",
			s.Kernel, minKernelMajor, minKernelMinor)
	} else if s.Notify == 0 {
		a.freeze(CodeNotifyOff, offload.FreezePreCheck, "net.ipv4.fib_notify_on_flag_change is 0: route flag changes are not announced to user space")
	}
	known := 0
	var unread []string
	for _, r := range s.Resources {
		if !judged(r) {
			continue
		}
		where := r.Device + " " + r.Path
		switch {
		case !r.HasOcc:
			unread = append(unread, where)
			continue
		case r.Size == 0:
			a.freeze(CodeUnreadable, offload.FreezeInsane, "%s: size is 0", where)
			continue
		case r.Occ > r.Size:
			a.freeze(CodeUsedAboveMax, offload.FreezeInsane, "%s: %d in use is above the size %d", where, r.Occ, r.Size)
			continue
		}
		known++
		if frac := float64(r.Occ) / float64(r.Size); frac >= freezeAt {
			a.freeze(CodeResourceFull, offload.FreezePreCheck, "%s: %d of %d entries in use (%.0f%%), at or above %.0f%%",
				where, r.Occ, r.Size, frac*100, freezeAt*100)
		}
	}
	if known == 0 {
		a.freeze(CodeNoCapacity, offload.FreezeMissing, "no KVD pool or IPv4/IPv6 FIB with a known occupancy in the devlink output")
	}
	if len(unread) > 0 {
		a.warn(CheckOccUnread, "no occupancy reported, so not judged: %s", strings.Join(unread, ", "))
	}
	if s.Routes.Failed > 0 {
		a.freeze(CodeOffloadFailed, offload.FreezePreCheck, "%d of %d routes carry rt_offload_failed (first %s) and %d carry rt_offload: the device did not take the failed ones and their forwarding is unverified",
			s.Routes.Failed, s.Routes.Total, s.Routes.FirstFailed, s.Routes.Offload)
	}
	if s.Routes.Trap > 0 {
		a.warn(CheckTrapping, "%d of %d routes carry the rt_trap flag and are forwarded by the CPU (a host route to the router itself traps by design)", s.Routes.Trap, s.Routes.Total)
	}
	return a
}
