// Package aristaeos holds the offload profiles for Arista EOS: arista-eos
// (7280R and R3, 7500R, 7800R3: Jericho-class chips with a route table in
// LEM and LPM, extended by FlexRoute) and arista-eos-7050x (7050X and X3). It
// reads two eAPI results, `show hardware capacity` and `show ip route
// summary`, and assesses them. Both ship at Report: they measure and warn,
// and never suggest, select or write. Only those two read-only `show`
// commands ever reach the router, over an eAPI session the caller supplies,
// and nothing here edits a default route. The JSON layouts (the tables array
// of the capacity result, and the unprogrammedRoutes count per VRF of the
// route summary) are reconstructed and unverified: arista.com could not be
// opened to copy a sample, and the parent-drop behavior is from third-party
// sources only. The 80% freeze is the owner's proposal in #752.
package aristaeos

import (
	"context"
	"fmt"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// Model is the Arista platform family a profile is built for.
type Model string

const (
	// Model7280R is the 7280R/R3, 7500R and 7800R3 family.
	Model7280R Model = "arista-eos"
	// Model7050X is the 7050X/X3 family. Its numbers are unverified.
	Model7050X Model = "arista-eos-7050x"
)

// The only commands the profile ever sends to a router. The caller's
// transport asks eAPI for JSON and returns the result object of each.
const (
	cmdCapacity = "show hardware capacity"
	cmdSummary  = "show ip route summary"
)

// freezeAt is the fraction of a table's maximum at which the profile freezes.
// The owner proposed 80% in #752; no bench has measured it.
const freezeAt = 0.8

// Runner runs one eAPI show command on the router and returns its JSON result.
type Runner func(ctx context.Context, command string) (string, error)

// Options is what the operator supplies per router.
type Options struct {
	// WaitInstall is set when the operator has `update wait-install` under
	// router bgp, so BGP does not advertise a route before it is in hardware.
	// Packeteer cannot see it and never sets it.
	WaitInstall bool
	// ParentDropChecked is set when the operator has read what this router
	// does with a route it cannot program, and accepts it.
	ParentDropChecked bool
}

// readOnly refuses everything but the two show commands, so a defect in this
// package can never send configuration to a router.
func readOnly(run Runner) Runner {
	return func(ctx context.Context, command string) (string, error) {
		if command != cmdCapacity && command != cmdSummary {
			return "", fmt.Errorf("aristaeos: refusing command %q", command)
		}
		return run(ctx, command)
	}
}

// Snapshot is one poll: the capacity rows and the unprogrammed route counts.
type Snapshot struct {
	Capacity     Capacity
	Unprogrammed []VRFCount
}

// Poll reads both results. A failed command, or JSON that is not the expected
// result, is an error: there is no partial reading.
func Poll(ctx context.Context, run Runner) (Snapshot, error) {
	run = readOnly(run)
	text, err := run(ctx, cmdCapacity)
	if err != nil {
		return Snapshot{}, fmt.Errorf("aristaeos: %s: %w", cmdCapacity, err)
	}
	c, err := ParseCapacity(text)
	if err != nil {
		return Snapshot{}, err
	}
	text, err = run(ctx, cmdSummary)
	if err != nil {
		return Snapshot{}, fmt.Errorf("aristaeos: %s: %w", cmdSummary, err)
	}
	u, err := ParseUnprogrammed(text)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Capacity: c, Unprogrammed: u}, nil
}

type reader struct{ run Runner }

// Read gives the routing-table usage of the busiest chip for the address
// family. A family the router does not report, a read error or a zero maximum
// is unknown, never zero. Only the capacity command is sent.
func (r reader) Read(ctx context.Context, d offload.Dimension) (offload.Reading, error) {
	var family int
	switch d {
	case offload.FIBv4:
		family = 4
	case offload.FIBv6:
		family = 6
	default:
		return offload.Reading{}, nil
	}
	if r.run == nil {
		return offload.Reading{}, nil
	}
	text, err := readOnly(r.run)(ctx, cmdCapacity)
	if err != nil {
		return offload.Reading{}, fmt.Errorf("aristaeos: %s: %w", cmdCapacity, err)
	}
	c, err := ParseCapacity(text)
	if err != nil {
		return offload.Reading{}, err
	}
	row, ok := c.worst(family)
	if !ok || row.Max == 0 {
		return offload.Reading{}, nil
	}
	return offload.Reading{Used: row.Used, Total: row.Max, Known: true}, nil
}

// Profile returns the profile for model reading through run. MaxRun is
// Report: raising it needs an Arista document for every behavior and a lab or
// bench test.
func Profile(model Model, run Runner) (offload.Profile, error) {
	p := offload.Profile{
		ID:     string(model),
		Status: offload.Partial,
		MaxRun: offload.Report,
		DefaultPolicy: offload.DefaultPolicy{
			Kind:   offload.InHW,
			Reason: "the default is programmed in hardware: a prefix the chip did not program follows its parent route or the default",
		},
		Dimensions: []offload.Dimension{offload.FIBv4, offload.FIBv6},
		Reader:     reader{run: run},
		Selection:  offload.WithholdOnly,
		Thresholds: offload.Thresholds{Warn: freezeAt, Full: freezeAt},
		PreChecks:  []string{CheckParentDrop, CheckWaitInstall},
	}
	switch model {
	case Model7280R:
		// Third-party sources only: by default a more-specific route that is
		// not programmed makes its parent, or the default, a drop route.
		p.Miss = offload.ParentDrop
	case Model7050X:
		// No source says what a 7050X does with a route it cannot program,
		// so it is not guessed.
		p.Miss = offload.Unknown
	default:
		return offload.Profile{}, fmt.Errorf("aristaeos: unknown model %q", model)
	}
	return p, p.Validate()
}
