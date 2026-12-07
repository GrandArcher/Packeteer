package junosmx

import (
	"fmt"
	"net/netip"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// Finding codes. Each has a fixture in the tests that triggers it.
const (
	// CodeWatermark freezes (junos-mx): a PFE memory region's free percentage
	// is at or below its configured watermark, or the router marked it as
	// reached. A new install can fail once memory runs out (field reports,
	// unverified), so nothing more is installed.
	CodeWatermark = "memory_watermark"
	// CodeMemoryUnreadable freezes (junos-mx): the heap, next-hop or filter
	// region of a PFE is NA, so its memory was not read.
	CodeMemoryUnreadable = "memory_unreadable"
	// CodeWatermarkMissing freezes (junos-mx): the output has no watermark for
	// the heap, next-hop or filter region, so there is no line to judge it by.
	CodeWatermarkMissing = "watermark_missing"
	// CodePercentAbove100 freezes (junos-mx): a free percentage or watermark is
	// above 100, so no number in the output is trusted.
	CodePercentAbove100 = "percent_above_100"
	// CheckRoutesInstalled freezes (junos-ptx): a Packeteer route is not in the
	// forwarding table. PTX does not install BGP routes in the FIB by default.
	CheckRoutesInstalled = "routes_not_installed"
)

// Finding is one thing an assessment found. Every finding freezes: at Report
// the profile plans nothing, so a finding is the reason installs and sheds
// would stop.
type Finding struct {
	Code   string
	Detail string
}

// Assessment is what a reading allows.
type Assessment struct {
	Findings []Finding
	Freezes  []offload.Freeze
}

func (a *Assessment) freeze(code string, reason offload.FreezeReason, dim offload.Dimension, format string, args ...any) {
	a.Findings = append(a.Findings, Finding{Code: code, Detail: fmt.Sprintf(format, args...)})
	f := offload.Freeze{Reason: reason, Dimension: dim}
	for _, have := range a.Freezes {
		if have == f {
			return
		}
	}
	a.Freezes = append(a.Freezes, f)
}

// watched are the regions with a watermark. Encap memory has none.
var watched = [...]region{regionHeap, regionNH, regionFilter}

// AssessMonitor applies the junos-mx freeze rules to one reading. The router's
// own watermark is the threshold; the freeze point is unverified on hardware.
func AssessMonitor(m Monitor) Assessment {
	var a Assessment
	for _, r := range watched {
		switch mark := m.Marks[r]; {
		case !mark.Set:
			a.freeze(CodeWatermarkMissing, offload.FreezeMissing, "", "no %s memory watermark in the output", r)
		case mark.Pct > 100:
			a.freeze(CodePercentAbove100, offload.FreezeInsane, "", "%s memory watermark is %d%%", r, mark.Pct)
		}
	}
	for _, row := range m.Rows {
		for _, r := range watched {
			free := row.Free[r]
			where := fmt.Sprintf("slot %d PFE %d %s memory", row.Slot, row.PFE, r)
			switch mark := m.Marks[r]; {
			case !free.Known:
				a.freeze(CodeMemoryUnreadable, offload.FreezeMissing, "", "%s is NA", where)
			case free.Pct > 100:
				a.freeze(CodePercentAbove100, offload.FreezeInsane, "", "%s is %d%% free", where, free.Pct)
			case free.Reached || (mark.Set && free.Pct <= mark.Pct):
				a.freeze(CodeWatermark, offload.FreezePreCheck, "", "%s is %d%% free, watermark %d%%", where, free.Pct, mark.Pct)
			}
		}
	}
	return a
}

// RouteCheck is whether one Packeteer route was found in the forwarding table.
type RouteCheck struct {
	Prefix    netip.Prefix
	Installed bool
}

// AssessRoutes applies the junos-ptx pre-check: every route Packeteer
// originated must be in the forwarding table, or its traffic never follows it.
func AssessRoutes(checks []RouteCheck) Assessment {
	var a Assessment
	for _, c := range checks {
		if c.Installed {
			continue
		}
		dim := offload.FIBv4
		if c.Prefix.Addr().Is6() {
			dim = offload.FIBv6
		}
		a.freeze(CheckRoutesInstalled, offload.FreezePreCheck, dim, "%s is not in the forwarding table", c.Prefix)
	}
	return a
}
