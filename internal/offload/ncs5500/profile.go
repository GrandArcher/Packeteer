// Package ncs5500 is the cisco-ncs5500 offload profile: Cisco NCS 5500 and
// NCS 540 running IOS XR, whose NPUs hold routes in LEM, LPM and eTCAM tables
// with their own FEC, ECMP FEC and EEDB tables. It reads
// `show controllers npu resources all` and assesses the OOR state of every
// resource. It ships at Report: it measures and warns, and never suggests,
// selects or writes. Only that one read-only `show` command ever reaches the
// router, over a CLI session the caller supplies, and nothing here edits a
// default route. The output layout (resource Name, then per NPU an OOR
// Summary with Estimated Max Entries and OOR State and a Current Usage block
// with Total In-Use) is reconstructed and unverified: no Cisco page could be
// opened to copy a sample. The 80% and 95% levels are the owner's reading of
// Cisco's Yellow and Red.
package ncs5500

import (
	"context"
	"fmt"
	"regexp"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// ID is the profile's registry ID.
const ID = "cisco-ncs5500"

// cmdResources is the only command the profile ever sends to a router, with
// an optional ` location NODE` suffix.
const cmdResources = "show controllers npu resources all"

// lpm is the resource the FIB dimensions read.
const lpm = "lpm"

// Runner runs one CLI command on the router and returns its text.
type Runner func(ctx context.Context, command string) (string, error)

// Options is what the operator supplies per router.
type Options struct {
	// Location is the node to read, for example 0/RP0/CPU0 on a fixed
	// platform or 0/0/CPU0 for a line card. Empty reads without a location.
	Location string
	// InternetOptimized is set when the operator plans the internet-optimized
	// route scale profile, which needs a reload.
	InternetOptimized bool
	// NetFlowVolume is set when the volume source is NetFlow from this router.
	NetFlowVolume bool
}

var (
	locationRe = regexp.MustCompile(`^[0-9]+/[0-9A-Za-z]+/[Cc][Pp][Uu][0-9]+$`)
	commandRe  = regexp.MustCompile(`^show controllers npu resources all( location [0-9]+/[0-9A-Za-z]+/[Cc][Pp][Uu][0-9]+)?$`)
)

func (o Options) validate() error {
	if o.Location != "" && !locationRe.MatchString(o.Location) {
		return fmt.Errorf("ncs5500: location %q is not a node id such as 0/RP0/CPU0", o.Location)
	}
	return nil
}

func (o Options) command() string {
	if o.Location == "" {
		return cmdResources
	}
	return cmdResources + " location " + o.Location
}

// readOnly refuses everything but the one resources command, so a defect in
// this package can never send configuration to a router.
func readOnly(run Runner) Runner {
	return func(ctx context.Context, command string) (string, error) {
		if !commandRe.MatchString(command) {
			return "", fmt.Errorf("ncs5500: refusing command %q", command)
		}
		return run(ctx, command)
	}
}

// Poll reads the resources. A failed command, or text that is not the
// expected output, is an error: there is no partial reading.
func Poll(ctx context.Context, run Runner, opts Options) (Resources, error) {
	if err := opts.validate(); err != nil {
		return Resources{}, err
	}
	return read(ctx, readOnly(run), opts)
}

func read(ctx context.Context, run Runner, opts Options) (Resources, error) {
	cmd := opts.command()
	text, err := run(ctx, cmd)
	if err != nil {
		return Resources{}, fmt.Errorf("ncs5500: %s: %w", cmd, err)
	}
	return ParseResources(text)
}

type reader struct {
	run  Runner
	opts Options
}

// Read gives the LPM usage of the busiest NPU for both address families: LPM
// is one pool shared by IPv4 and IPv6. A resource the router does not report,
// a read error or a zero maximum is unknown, never zero.
func (r reader) Read(ctx context.Context, d offload.Dimension) (offload.Reading, error) {
	if d != offload.FIBv4 && d != offload.FIBv6 {
		return offload.Reading{}, nil
	}
	if r.run == nil {
		return offload.Reading{}, nil
	}
	res, err := read(ctx, readOnly(r.run), r.opts)
	if err != nil {
		return offload.Reading{}, err
	}
	b, ok := res.worst(lpm)
	if !ok || b.Max == 0 {
		return offload.Reading{}, nil
	}
	return offload.Reading{Used: b.Used, Total: b.Max, Known: true}, nil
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
			Reason: "the default is programmed in hardware: a prefix the NPU did not program follows it",
		},
		Miss:       offload.Drop,
		Dimensions: []offload.Dimension{offload.FIBv4, offload.FIBv6},
		Reader:     reader{run: run, opts: opts},
		Selection:  offload.WithholdOnly,
		Thresholds: offload.Thresholds{Warn: yellowAt, Full: redAt},
		PreChecks:  []string{CheckECMPFirstPath, CheckInternetOptimized, CheckNetFlowLossy},
	}
	return p, p.Validate()
}
