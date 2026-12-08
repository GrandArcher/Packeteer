// Package cat9k is the cisco-cat9k offload profile: Cisco Catalyst 9300, 9400
// and 9500 running IOS XE, whose forwarding ASIC holds routes in an
// exact-match (EM) table that overflows into TCAM, sized by the SDM template.
// It reads `show platform hardware fed switch active fwd-asic resource tcam
// utilization` and `show sdm prefer` and assesses them. It ships at Report: it
// measures and warns, and never suggests, selects or writes. Only those two
// read-only `show` commands ever reach the router, over a CLI session the
// caller supplies, and nothing here edits a default route. The output layouts
// are reconstructed and unverified: cisco.com could not be opened to copy a
// sample. The 80% freeze is the issue's proposal, not a Cisco figure.
package cat9k

import (
	"context"
	"fmt"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// ID is the profile's registry ID.
const ID = "cisco-cat9k"

// The only commands the profile ever sends to a router.
const (
	cmdTCAM = "show platform hardware fed switch active fwd-asic resource tcam utilization"
	cmdSDM  = "show sdm prefer"
)

// Runner runs one CLI command on the router and returns its text.
type Runner func(ctx context.Context, command string) (string, error)

// readOnly refuses everything but the two read commands, so a defect in this
// package can never send configuration to a router.
func readOnly(run Runner) Runner {
	return func(ctx context.Context, command string) (string, error) {
		if command != cmdTCAM && command != cmdSDM {
			return "", fmt.Errorf("cat9k: refusing command %q", command)
		}
		return run(ctx, command)
	}
}

func readTCAM(ctx context.Context, run Runner) ([]Row, error) {
	text, err := run(ctx, cmdTCAM)
	if err != nil {
		return nil, fmt.Errorf("cat9k: %s: %w", cmdTCAM, err)
	}
	return ParseTCAM(text)
}

// Poll reads the TCAM utilization and the SDM template. A failed command, or
// text that is not the expected output, is an error: there is no partial
// reading.
func Poll(ctx context.Context, run Runner) ([]Row, SDM, error) {
	run = readOnly(run)
	rows, err := readTCAM(ctx, run)
	if err != nil {
		return nil, SDM{}, err
	}
	text, err := run(ctx, cmdSDM)
	if err != nil {
		return nil, SDM{}, fmt.Errorf("cat9k: %s: %w", cmdSDM, err)
	}
	sdm, err := ParseSDM(text)
	if err != nil {
		return nil, SDM{}, err
	}
	return rows, sdm, nil
}

type reader struct{ run Runner }

// Read gives the route usage of the busiest ASIC, exact match and TCAM
// together, for both address families: one pool holds IPv4 and IPv6. A router
// with no route table row, a read error or a zero maximum is unknown, never
// zero. Only the TCAM command is sent.
func (r reader) Read(ctx context.Context, d offload.Dimension) (offload.Reading, error) {
	if d != offload.FIBv4 && d != offload.FIBv6 {
		return offload.Reading{}, nil
	}
	if r.run == nil {
		return offload.Reading{}, nil
	}
	rows, err := readTCAM(ctx, readOnly(r.run))
	if err != nil {
		return offload.Reading{}, err
	}
	type pool struct{ used, max uint64 }
	pools := map[int]pool{}
	for _, row := range rows {
		if isRouteTable(row) {
			if row.Max == 0 {
				return offload.Reading{}, nil
			}
			p := pools[row.ASIC]
			pools[row.ASIC] = pool{p.used + row.Used, p.max + row.Max}
		}
	}
	var best pool
	for _, p := range pools {
		if best.max == 0 || float64(p.used)/float64(p.max) > float64(best.used)/float64(best.max) {
			best = p
		}
	}
	if best.max == 0 {
		return offload.Reading{}, nil
	}
	return offload.Reading{Used: best.used, Total: best.max, Known: true}, nil
}

// Profile returns the profile reading through run. MaxRun is Report: raising
// it needs vendor-documented behavior for every case and a lab or bench test.
func Profile(run Runner) (offload.Profile, error) {
	p := offload.Profile{
		ID:     ID,
		Status: offload.Partial,
		MaxRun: offload.Report,
		DefaultPolicy: offload.DefaultPolicy{
			Kind:   offload.InHW,
			Reason: "the default is programmed in hardware: a prefix the ASIC did not program follows it; a Cisco TAC document says such a prefix is not reachable, a Cisco Live slide says software fallback or drop",
		},
		Miss:       offload.Drop,
		Dimensions: []offload.Dimension{offload.FIBv4, offload.FIBv6},
		Cost:       offload.Cost{EntriesV4: 1, EntriesV6: 2},
		Reader:     reader{run: run},
		Selection:  offload.WithholdOnly,
		Thresholds: offload.Thresholds{Warn: freezeAt, Full: freezeAt},
		PreChecks:  []string{CheckEMOverflow, CheckIPv6Double, CheckAdjacencyUnread, CheckSDMReload},
	}
	return p, p.Validate()
}
