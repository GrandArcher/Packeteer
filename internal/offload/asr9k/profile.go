// Package asr9k is the cisco-asr9k offload profile: a Cisco ASR 9000 running
// IOS XR, where CEF programs the line cards. It reads `show cef resource` and
// `show cef platform resource summary` and assesses them. It ships at Report:
// it measures and warns, and never suggests, selects or writes. Only a
// read-only `show` command ever reaches the router, and nothing here edits a
// default route.
// Sources: Cisco IOS XR CEF command reference for the ASR 9000 (show cef ipv4
// resource) and Cisco TechNote 116999 (RSRC_LOW on Trident line cards).
package asr9k

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// ID is the profile's registry ID.
const ID = "cisco-asr9k"

// Scale profiles of a Trident line card (`hw-module profile scale`, TechNote
// 116999). Typhoon cards have no such setting.
const (
	ScaleL3   = "l3"
	ScaleL3XL = "l3xl"
)

// tridentDefaultLeafMax is the IPv4 leaf maximum a Trident line card reports
// under the default scale profile (TechNote 116999: Max Entries 524288). A
// card whose maximum is still this has not activated an l3 or l3xl profile.
const tridentDefaultLeafMax = 524288

// Rows of `show cef platform resource summary` that the budget dimensions use.
const (
	rowIPv4Leaf = "IPV4_LEAF_P"
	rowIPv6Leaf = "IPV6_LEAF_P"
)

// Commands is everything the profile ever sends to a router.
const (
	cmdResource = "show cef resource"
	cmdTable    = "show cef platform resource summary"
)

// Runner runs one CLI command on the router and returns its text.
type Runner func(ctx context.Context, command string) (string, error)

// Options is what the operator supplies per router.
type Options struct {
	// Location is the line card to read, for example 0/1/CPU0. CEF resources
	// are per line card. Empty reads without a location.
	Location string
	// ScaleProfile is the Trident `hw-module profile scale` the operator
	// configured: "l3" or "l3xl". Empty skips the mismatch check.
	ScaleProfile string
}

var locationRe = regexp.MustCompile(`^[0-9]+/[0-9A-Za-z]+/[Cc][Pp][Uu][0-9]+$`)

func (o Options) validate() error {
	if o.Location != "" && !locationRe.MatchString(o.Location) {
		return fmt.Errorf("asr9k: location %q is not a node id such as 0/1/CPU0", o.Location)
	}
	if o.ScaleProfile != "" && o.ScaleProfile != ScaleL3 && o.ScaleProfile != ScaleL3XL {
		return fmt.Errorf("asr9k: scale profile %q must be %s or %s", o.ScaleProfile, ScaleL3, ScaleL3XL)
	}
	return nil
}

func (o Options) command(base string) string {
	if o.Location == "" {
		return base
	}
	return base + " location " + o.Location
}

// readOnly refuses any command that is not a `show` command, so a defect in
// this package can never send configuration to a router.
func readOnly(run Runner) Runner {
	return func(ctx context.Context, command string) (string, error) {
		if !strings.HasPrefix(command, "show ") {
			return "", fmt.Errorf("asr9k: refusing non-show command %q", command)
		}
		return run(ctx, command)
	}
}

// Snapshot is one poll of a line card.
type Snapshot struct {
	Resource Resource
	Table    Table
}

// Poll reads both commands. Either failing, or text that is not the expected
// output, is an error: there is no partial reading.
func Poll(ctx context.Context, run Runner, opts Options) (Snapshot, error) {
	if err := opts.validate(); err != nil {
		return Snapshot{}, err
	}
	run = readOnly(run)
	text, err := run(ctx, opts.command(cmdResource))
	if err != nil {
		return Snapshot{}, fmt.Errorf("asr9k: %s: %w", cmdResource, err)
	}
	res, err := ParseResource(text)
	if err != nil {
		return Snapshot{}, err
	}
	table, err := readTable(ctx, run, opts)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Resource: res, Table: table}, nil
}

func readTable(ctx context.Context, run Runner, opts Options) (Table, error) {
	text, err := run(ctx, opts.command(cmdTable))
	if err != nil {
		return nil, fmt.Errorf("asr9k: %s: %w", cmdTable, err)
	}
	return ParseTable(text)
}

type reader struct {
	run  Runner
	opts Options
}

// Read gives the IPv4 and IPv6 leaf usage of the line card. A dimension the
// router does not report, a read error or a zero maximum is unknown, never
// zero.
func (r reader) Read(ctx context.Context, d offload.Dimension) (offload.Reading, error) {
	var row string
	switch d {
	case offload.FIBv4:
		row = rowIPv4Leaf
	case offload.FIBv6:
		row = rowIPv6Leaf
	default:
		return offload.Reading{}, nil
	}
	if r.run == nil {
		return offload.Reading{}, nil
	}
	t, err := readTable(ctx, readOnly(r.run), r.opts)
	if err != nil {
		return offload.Reading{}, err
	}
	v, ok := t[row]
	if !ok || v.Max == 0 {
		return offload.Reading{}, nil
	}
	return offload.Reading{Used: v.Used, Total: v.Max, Known: true}, nil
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
			Reason: "the default is programmed in hardware: a prefix CEF did not program follows it",
		},
		Miss:       offload.Drop,
		Dimensions: []offload.Dimension{offload.FIBv4, offload.FIBv6},
		Reader:     reader{run: run, opts: opts},
		Selection:  offload.WithholdOnly,
		PreChecks:  []string{CheckScaleProfile},
	}
	return p, p.Validate()
}
