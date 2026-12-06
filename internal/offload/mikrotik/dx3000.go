package mikrotik

import (
	"context"
	"net"
	"slices"

	"github.com/GrandArcher/Packeteer/internal/offload"
	"github.com/GrandArcher/Packeteer/internal/plugins/routercheck/routeros"
)

// DX3000ID is the registry ID of the small-table profile: RouterOS L3HW on
// the Marvell 98DX3236, 98DX226S, 98DX224S and 98DX2528 chips (CRS304, 305,
// 310, 318, 320, 326-24G, 328 and 418). It ships at Report, the most it may
// do, and no config can run it yet: the profile is registered and validated,
// and AssessDX3000 with Reader.ReadL3HWMultipath is the reading a report
// level will use. Raising it needs vendor-doc sources for every behavior
// below and a lab or bench test.
const DX3000ID = "mikrotik-l3hw-dx3000"

// Capacities as the issue states them (#745), from the MikroTik manual's
// L3HW device table for these chips (docs/design/offload-edge-cases.md).
// The monitor of these chips has not been captured, so the caps are the
// profile's, not read from the router.
const (
	dxRoutesAndHosts = 13312 // IPv4 routes plus connected hosts, one entry each
	dxIPv6Routes     = 3328
	dxNextHops       = 4096
	dxECMPPaths      = 8
	// dxReservePct is the 20% reserve the issue proposes: a dimension is
	// filling up once only the reserve is left.
	dxReservePct = 0.20
	dxWarn       = 1 - dxReservePct
)

// dxThresholds is where a dimension is filling up and full.
var dxThresholds = offload.Thresholds{Warn: dxWarn, Full: 1}

// Finding codes of the DX3000 profile. Each has a fixture in the tests.
const (
	CheckMACRange = "mac_last_octet"
	CodeECMPCut   = "ecmp_truncated"
	CodeTableWarn = "table_warn"
	CodeTableFull = "table_full"
)

// DX3000Profile returns the profile reading from src, which returns the
// latest snapshot or false when there is none. MaxRun is Report.
func DX3000Profile(src func() (Snapshot, bool)) (offload.Profile, error) {
	p := offload.Profile{
		ID:     DX3000ID,
		Status: offload.Partial,
		MaxRun: offload.Report,
		DefaultPolicy: offload.DefaultPolicy{
			Kind:   offload.OutOfHW,
			Reason: "defaults carry suppress-hw-offload=yes: misses go to the CPU and the full RIB",
		},
		// Assumed from the manual's partial-offload text; unverified on
		// these chips.
		Miss:       offload.CPUPunt,
		Dimensions: []offload.Dimension{offload.FIBv4, offload.FIBv6, offload.NextHops},
		Cost:       offload.Cost{EntriesV4: 1, EntriesV6: 1},
		Reader:     dxReader{src: src, reading: dxReading},
		Selection:  offload.CommunitySnippet,
		Thresholds: dxThresholds,
		PreChecks:  append(slices.Clone(preChecks), CheckMACRange),
		Flow:       offload.Flow{NeedsFlow: true},
		// The LPM profile's timing, assumed: not measured on these chips.
		Timing:   offload.Timing{InstallSeconds: routeIndexSec + queueDrainSec, AgeOutSeconds: routeIndexSec + queueDrainSec},
		KnownBad: knownBad(),
	}
	return p, p.Validate()
}

// dxReader reads the dimensions of a report-level profile from the latest
// snapshot with that profile's reading function.
type dxReader struct {
	src     func() (Snapshot, bool)
	reading func(routeros.L3HW, offload.Dimension) offload.Reading
}

// Read gives the dimensions of the profile. A dimension the snapshot does
// not carry is unknown, never zero.
func (r dxReader) Read(_ context.Context, d offload.Dimension) (offload.Reading, error) {
	if r.src == nil {
		return offload.Reading{}, nil
	}
	s, ok := r.src()
	if !ok {
		return offload.Reading{}, nil
	}
	return r.reading(s.L3HW, d), nil
}

// dxReading is one dimension of a reading. Hosts share the IPv4 table with
// routes (G11), so they count against it.
func dxReading(l routeros.L3HW, d offload.Dimension) offload.Reading {
	if !l.Applicable {
		return offload.Reading{}
	}
	m := l.Monitor
	switch d {
	case offload.FIBv4:
		if m.IPv4RoutesTotal <= 0 && m.IPv4Hosts <= 0 || m.IPv4RoutesHW < 0 || m.IPv4Hosts < 0 {
			return offload.Reading{}
		}
		return offload.Reading{Used: uint64(m.IPv4RoutesHW + m.IPv4Hosts), Total: dxRoutesAndHosts, Known: true}
	case offload.FIBv6:
		// With ipv6-hw off no IPv6 route is in hardware and the monitor has
		// nothing to say about the table.
		if !l.Settings.IPv6HW || m.IPv6RoutesHW < 0 {
			return offload.Reading{}
		}
		return offload.Reading{Used: uint64(m.IPv6RoutesHW), Total: dxIPv6Routes, Known: true}
	case offload.NextHops:
		// A nexthop-cap field marks a monitor that reports next hops at all.
		if m.NexthopCap <= 0 || m.NexthopUsage < 0 {
			return offload.Reading{}
		}
		return offload.Reading{Used: uint64(m.NexthopUsage), Total: dxNextHops, Known: true}
	}
	return offload.Reading{}
}

// AssessDX3000 applies the version rules, the default-route policy, the L2
// and feature pre-checks of the LPM profile, the MAC range limitation, the
// ECMP limit and the table fill to one reading. MaxRun is never above
// Report.
func AssessDX3000(l routeros.L3HW) Assessment {
	a := Assessment{MaxRun: offload.Report, IPv4Hosts: l.Monitor.IPv4Hosts}
	if a.notApplicable(l) {
		return a
	}
	a.version(l.Version)
	a.defaults(l)
	a.preChecks(l)
	a.macRange(l)
	a.ecmp(l.ECMP)
	for _, d := range []struct {
		dim  offload.Dimension
		name string
	}{{offload.FIBv4, "IPv4 routes and hosts"}, {offload.FIBv6, "IPv6 routes"}, {offload.NextHops, "next hops"}} {
		a.fill(dxThresholds, d.dim, d.name, dxReading(l, d.dim))
	}
	return a
}

// macRange enforces the DX2000/DX3000 limit that only the last octet of an
// interface MAC is configurable per interface: the other five are global, so
// the bridge and the VLAN interfaces must share them for L3 (MT-L3HW,
// "L3HW MAC Address Range Limitation"). Standalone routed ports are not read.
func (a *Assessment) macRange(l routeros.L3HW) {
	type owned struct {
		name string
		mac  net.HardwareAddr
	}
	var macs []owned
	for _, set := range [][]routeros.Iface{l.Bridges, l.VLANs} {
		for _, i := range set {
			if mac, err := net.ParseMAC(i.MAC); err == nil && !i.Disabled && len(mac) == 6 {
				macs = append(macs, owned{i.Name, mac})
			}
		}
	}
	for _, o := range macs[min(1, len(macs)):] {
		if !slices.Equal(o.mac[:5], macs[0].mac[:5]) {
			a.add(CheckMACRange, Freeze, offload.FreezePreCheck, "",
				"%s MAC %s and %s MAC %s differ in more than the last octet: the chip has one common prefix for all routed interfaces",
				macs[0].name, macs[0].mac, o.name, o.mac)
			return
		}
	}
}

// ecmp warns when a multipath route lists more paths than the chip holds:
// only the first paths are offloaded and the rest go through the CPU (G9).
func (a *Assessment) ecmp(e *routeros.ECMP) {
	if e != nil && e.MaxPaths > dxECMPPaths {
		a.add(CodeECMPCut, Warn, "", "", "%s lists %d paths: only the first %d are offloaded (%d multipath routes)",
			e.WidestDst, e.MaxPaths, dxECMPPaths, e.Routes)
	}
}

// fill warns when a dimension reaches th.Warn of its total and freezes when
// it is full: a full table keeps only the longer prefixes in hardware.
func (a *Assessment) fill(th offload.Thresholds, dim offload.Dimension, name string, r offload.Reading) {
	switch {
	case !r.Known:
	case float64(r.Used) >= th.Full*float64(r.Total):
		a.add(CodeTableFull, Freeze, offload.FreezePreCheck, dim, "%s: %d of %d", name, r.Used, r.Total)
	case float64(r.Used) >= th.Warn*float64(r.Total):
		a.add(CodeTableWarn, Warn, "", "", "%s: %d of %d", name, r.Used, r.Total)
	}
}
