package aristaeos

import (
	"fmt"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// Finding codes. Each has a fixture in the tests that triggers it.
const (
	// CodeTableFull freezes: a routing table of a chip is at or above the
	// freeze fraction of its maximum.
	CodeTableFull = "table_full"
	// CodeUsedAboveMax freezes: a routing row reports more entries used than
	// its maximum, so no reading of the output is trusted.
	CodeUsedAboveMax = "used_above_max"
	// CodeUnreadable freezes: a routing row has a zero maximum.
	CodeUnreadable = "routing_unreadable"
	// CodeNoRouting freezes: the output has no IPv4 routing row, so the table
	// that decides whether a route installs was not read.
	CodeNoRouting = "routing_missing"
	// CodeUnprogrammed freezes: a VRF holds routes the router did not program
	// in hardware. Any non-zero count is a freeze, because the miss is a
	// parent-drop (G2).
	CodeUnprogrammed = "routes_unprogrammed"
	// CheckParentDrop warns: the operator has not confirmed what the router
	// does with a route it cannot program.
	CheckParentDrop = "parent_drop"
	// CheckWaitInstall warns: `update wait-install` is not set, so BGP can
	// advertise a route before it is in hardware (G18).
	CheckWaitInstall = "advertise_before_install"
)

// Finding is one thing Assess found.
type Finding struct {
	Code string
	// Freeze is true when the finding stops installs and sheds; false is a
	// warning.
	Freeze bool
	Detail string
}

// Assessment is what a snapshot allows. At Report the profile plans nothing,
// so Freezes are the reasons that would stop installs and sheds.
type Assessment struct {
	Findings []Finding
	Freezes  []offload.Freeze
}

func (a *Assessment) freeze(code string, reason offload.FreezeReason, dim offload.Dimension, format string, args ...any) {
	a.Findings = append(a.Findings, Finding{Code: code, Freeze: true, Detail: fmt.Sprintf(format, args...)})
	f := offload.Freeze{Reason: reason, Dimension: dim}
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

// Assess applies the freeze and warning rules to one snapshot. Every routing
// row of every chip is judged; other tables are not in scope.
func Assess(s Snapshot, opts Options) Assessment {
	var a Assessment
	if _, ok := s.Capacity.worst(4); !ok {
		a.freeze(CodeNoRouting, offload.FreezeMissing, offload.FIBv4, "no IPv4 routing row in the output")
	}
	for _, r := range s.Capacity.Rows {
		if !r.routing() {
			continue
		}
		var dim offload.Dimension
		switch r.family() {
		case 4:
			dim = offload.FIBv4
		case 6:
			dim = offload.FIBv6
		}
		switch {
		case r.Max == 0:
			a.freeze(CodeUnreadable, offload.FreezeInsane, dim, "%s: maximum is 0", r)
		case r.Used > r.Max:
			a.freeze(CodeUsedAboveMax, offload.FreezeInsane, dim, "%s: used is above the maximum", r)
		case float64(r.Used) >= freezeAt*float64(r.Max):
			a.freeze(CodeTableFull, offload.FreezePreCheck, dim, "%s: at or above %.0f%%", r, freezeAt*100)
		}
	}
	for _, v := range s.Unprogrammed {
		if v.Count > 0 {
			a.freeze(CodeUnprogrammed, offload.FreezePreCheck, "",
				"VRF %s: %d routes are not programmed in hardware: the router may drop traffic for them and for their parent route", v.VRF, v.Count)
		}
	}
	if !opts.ParentDropChecked {
		a.warn(CheckParentDrop, "by default a more-specific route that cannot be programmed can make its parent route, or the default, a drop route: confirm the setting before relying on this router")
	}
	if !opts.WaitInstall {
		a.warn(CheckWaitInstall, "`update wait-install` is not set under router bgp, so a route can be advertised to peers before it is in hardware")
	}
	return a
}
