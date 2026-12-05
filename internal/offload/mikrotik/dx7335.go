package mikrotik

import (
	"context"
	"slices"

	"github.com/GrandArcher/Packeteer/internal/offload"
	"github.com/GrandArcher/Packeteer/internal/plugins/routercheck/routeros"
)

// DX7335ID is the registry ID of the profile for RouterOS L3HW on the
// Marvell 98DX7335 (CRS812 and CRS804). It ships at Report, the most it may
// do, and no config can run it yet: the profile is registered and validated,
// and AssessDX7335 with Reader.ReadL3HW is the reading a report level will
// use. Raising it needs vendor-doc sources for every behavior below and a lab
// or bench test.
const DX7335ID = "mikrotik-l3hw-dx7335"

// Capacities from the MikroTik manual's L3HW device table for the 98DX7335
// (docs/design/offload-edge-cases.md). Routes are "up to" figures that
// depend on the table's shape (G6), so they are ceilings. The monitor of this
// chip has not been captured; next hops are taken from the router's own cap
// (16K in the manual).
const (
	dx7335IPv4Routes = 240_000
	dx7335IPv6Routes = 40_000
)

// Finding codes of the DX7335 profile beyond the shared ones. Each has a
// fixture in the tests.
const (
	CodeDevSoftware  = "software_in_development"
	CodeFasttrackNAT = "fasttrack_nat_tba"
)

// DX7335Profile returns the profile reading from src, which returns the
// latest snapshot or false when there is none. MaxRun is Report.
func DX7335Profile(src func() (Snapshot, bool)) (offload.Profile, error) {
	p := offload.Profile{
		ID:     DX7335ID,
		Status: offload.Partial,
		MaxRun: offload.Report,
		DefaultPolicy: offload.DefaultPolicy{
			Kind:   offload.OutOfHW,
			Reason: "defaults carry suppress-hw-offload=yes: misses go to the CPU and the full RIB",
		},
		// Assumed from the manual's partial-offload text; unverified on
		// this chip.
		Miss:       offload.CPUPunt,
		Dimensions: []offload.Dimension{offload.FIBv4, offload.FIBv6, offload.NextHops},
		Cost:       offload.Cost{EntriesV4: 1, EntriesV6: ipv6Entries},
		Reader:     dx7335Reader{src: src},
		Selection:  offload.CommunitySnippet,
		Thresholds: lpmThresholds,
		PreChecks:  slices.Clone(preChecks),
		Flow:       offload.Flow{NeedsFlow: true},
		// The LPM profile's timing, assumed: not measured on this chip.
		Timing:   offload.Timing{InstallSeconds: routeIndexSec + queueDrainSec, AgeOutSeconds: routeIndexSec + queueDrainSec},
		KnownBad: knownBad(),
	}
	return p, p.Validate()
}

type dx7335Reader struct {
	src func() (Snapshot, bool)
}

// Read gives the dimensions of the profile. A dimension the snapshot does
// not carry is unknown, never zero.
func (r dx7335Reader) Read(_ context.Context, d offload.Dimension) (offload.Reading, error) {
	if r.src == nil {
		return offload.Reading{}, nil
	}
	s, ok := r.src()
	if !ok {
		return offload.Reading{}, nil
	}
	return dx7335Reading(s.L3HW, d), nil
}

// dx7335Reading is one dimension of a reading. This chip keeps connected
// hosts and /32 and /128 entries in the FDB, not the routing table, so the
// IPv4 dimension counts routes in hardware only.
func dx7335Reading(l routeros.L3HW, d offload.Dimension) offload.Reading {
	if !l.Applicable {
		return offload.Reading{}
	}
	m := l.Monitor
	switch d {
	case offload.FIBv4:
		if m.IPv4RoutesTotal <= 0 && m.IPv4RoutesHW <= 0 || m.IPv4RoutesHW < 0 {
			return offload.Reading{}
		}
		return offload.Reading{Used: uint64(m.IPv4RoutesHW), Total: dx7335IPv4Routes, Known: true}
	case offload.FIBv6:
		// With ipv6-hw off no IPv6 route is in hardware and the monitor has
		// nothing to say about the table.
		if !l.Settings.IPv6HW || m.IPv6RoutesHW < 0 {
			return offload.Reading{}
		}
		return offload.Reading{Used: uint64(m.IPv6RoutesHW), Total: dx7335IPv6Routes, Known: true}
	case offload.NextHops:
		if m.NexthopCap <= 0 || m.NexthopUsage < 0 {
			return offload.Reading{}
		}
		return offload.Reading{Used: uint64(m.NexthopUsage), Total: uint64(m.NexthopCap), Known: true}
	}
	return offload.Reading{}
}

// AssessDX7335 applies what the LPM profile checks (version rules, default
// route policy, pre-checks, shortest hardware prefix, route-index delay and
// next-hop fill), the fill of the route tables, and the manual's warnings
// that FastTrack and NAT connection offloading are "to be announced" and the
// software support is in development. MaxRun is never above Report.
func AssessDX7335(l routeros.L3HW) Assessment {
	a := Assess(l, Options{})
	a.MaxRun = min(a.MaxRun, offload.Report)
	if !l.Applicable {
		return a
	}
	a.add(CodeDevSoftware, Warn, "", "", "the manual lists FastTrack and NAT connection offloading and VXLAN offloading as software support still in development on this chip")
	if l.Settings.FasttrackHW || l.NATRules > 0 {
		a.add(CodeFasttrackNAT, Warn, "", "", "FastTrack and NAT connection offloading is \"to be announced\" for this chip: do not count on it in hardware (fasttrack-hw %t, %d NAT rule(s))",
			l.Settings.FasttrackHW, l.NATRules)
	}
	a.fill(lpmThresholds, offload.FIBv4, "IPv4 routes", dx7335Reading(l, offload.FIBv4))
	a.fill(lpmThresholds, offload.FIBv6, "IPv6 routes", dx7335Reading(l, offload.FIBv6))
	return a
}
