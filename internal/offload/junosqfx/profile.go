// Package junosqfx is the junos-qfx offload profile: Juniper QFX5100, QFX5200
// and QFX5120 and EX4600, whose unified forwarding table (UFT) is split by a
// profile into MAC, host and LPM space. It reads `show pfe route summary hw`
// and assesses it. It ships at Report: it measures and warns, and never
// suggests, selects or writes. Only that one read-only command ever reaches
// the router, over a CLI or read-only NETCONF session the caller supplies, and
// nothing here edits a default route.
// Sources: Juniper "show pfe route" command reference (QFX Series, EX4600
// output fields Max, Used, Free) and the Juniper UFT page for QFX Series.
package junosqfx

import (
	"context"
	"fmt"
	"regexp"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// ID is the profile's registry ID.
const ID = "junos-qfx"

// cmdSummary is the only command the profile ever sends to a router.
const cmdSummary = "show pfe route summary hw"

// freezeAt is the fraction of a table's maximum at which the profile freezes.
// The owner proposed 80% in #747; no bench has measured it.
const freezeAt = 0.8

// MaxSwapsPerMinute is the cap on swaps a later run level must keep under:
// an FPC crashed on large-scale next-hop changes (PR 1854995, KB94708). The
// number is a proposal, not a vendor figure.
const MaxSwapsPerMinute = 6

// Runner runs one CLI command on the router and returns its text.
type Runner func(ctx context.Context, command string) (string, error)

// Options is what the operator supplies per router.
type Options struct {
	// UFTProfile is the forwarding-options profile the operator plans to
	// commit, for example l3-profile. Empty skips the profile-change warning.
	UFTProfile string
}

var uftProfileRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func (o Options) validate() error {
	if o.UFTProfile != "" && !uftProfileRe.MatchString(o.UFTProfile) {
		return fmt.Errorf("junosqfx: UFT profile %q is not a profile name such as l3-profile", o.UFTProfile)
	}
	return nil
}

// readOnly refuses everything but the one summary command, so a defect in
// this package can never send configuration to a router.
func readOnly(run Runner) Runner {
	return func(ctx context.Context, command string) (string, error) {
		if command != cmdSummary {
			return "", fmt.Errorf("junosqfx: refusing command %q", command)
		}
		return run(ctx, command)
	}
}

// Poll reads the summary. A failed command, or text that is not the expected
// table, is an error: there is no partial reading.
func Poll(ctx context.Context, run Runner, opts Options) (Table, error) {
	if err := opts.validate(); err != nil {
		return Table{}, err
	}
	return read(ctx, readOnly(run))
}

func read(ctx context.Context, run Runner) (Table, error) {
	text, err := run(ctx, cmdSummary)
	if err != nil {
		return Table{}, fmt.Errorf("junosqfx: %s: %w", cmdSummary, err)
	}
	return ParseTable(text)
}

type reader struct{ run Runner }

// Read gives the IPv4 LPM and IPv6 LPM usage. The IPv6 rows (up to /64 and
// above /64) are one dimension. A dimension the router does not report, a read
// error or a zero maximum is unknown, never zero.
func (r reader) Read(ctx context.Context, d offload.Dimension) (offload.Reading, error) {
	var k kind
	switch d {
	case offload.FIBv4:
		k = kindIPv4LPM
	case offload.FIBv6:
		k = kindIPv6LPM
	default:
		return offload.Reading{}, nil
	}
	if r.run == nil {
		return offload.Reading{}, nil
	}
	t, err := read(ctx, readOnly(r.run))
	if err != nil {
		return offload.Reading{}, err
	}
	used, max, ok := t.sum(k)
	if !ok || max == 0 {
		return offload.Reading{}, nil
	}
	return offload.Reading{Used: used, Total: max, Known: true}, nil
}

// Profile returns the profile reading through run. MaxRun is Report: raising
// it needs vendor-documented behavior for every case and a lab or bench test.
func Profile(opts Options, run Runner) (offload.Profile, error) {
	if err := opts.validate(); err != nil {
		return offload.Profile{}, err
	}
	p := offload.Profile{
		ID:     ID,
		Status: offload.Partial,
		MaxRun: offload.Report,
		DefaultPolicy: offload.DefaultPolicy{
			Kind:   offload.InHW,
			Reason: "inferred: LPM follows the covering route, so a prefix left out of the table follows it",
		},
		// Inferred and unverified: Juniper documents that a route is not
		// installed when LPM is full, not what the traffic does then.
		Miss:       offload.Drop,
		Dimensions: []offload.Dimension{offload.FIBv4, offload.FIBv6},
		Reader:     reader{run: run},
		Selection:  offload.WithholdOnly,
		Thresholds: offload.Thresholds{Warn: freezeAt, Full: freezeAt},
		PreChecks:  []string{CheckUFTProfile},
		KnownBad: []offload.KnownBad{{
			Version: "unknown: no fixed release checked",
			Reason: fmt.Sprintf("FPC crash on large-scale next-hop changes (PR 1854995, KB94708): keep swaps at or under %d per minute",
				MaxSwapsPerMinute),
		}},
	}
	return p, p.Validate()
}
