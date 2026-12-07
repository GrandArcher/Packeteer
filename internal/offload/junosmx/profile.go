// Package junosmx holds the junos-mx and junos-ptx offload profiles: Juniper
// MX (Trio) and PTX. Both ship at Report: they measure and warn, and never
// suggest, select or write. junos-mx reads `show system resource-monitor fpc`
// and freezes at the router's own memory watermark. junos-ptx has no verified
// capacity reader; its one pre-check asks `show route forwarding-table
// destination PREFIX` whether each Packeteer route is installed at all. Only
// those two read-only commands ever reach the router, over a CLI or read-only
// NETCONF session the caller supplies, and nothing here edits a default route.
// Sources: Juniper "show system resource-monitor" command reference (field
// list); the PTX no-install-to-fib default is the project's note, unverified.
package junosmx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// IDs of the two profiles.
const (
	MXID  = "junos-mx"
	PTXID = "junos-ptx"
)

const (
	cmdMonitor    = "show system resource-monitor fpc"
	cmdForwarding = "show route forwarding-table destination "
)

// Runner runs one CLI command on the router and returns its text.
type Runner func(ctx context.Context, command string) (string, error)

func forwardingCommand(p netip.Prefix) (string, error) {
	if !p.IsValid() || p.Bits() == 0 || p != p.Masked() {
		return "", fmt.Errorf("junosmx: %v is not a routable prefix to check", p)
	}
	return cmdForwarding + p.String(), nil
}

// readOnly refuses everything but the two read commands, so a defect in this
// package can never send configuration to a router. A forwarding-table command
// must carry exactly one canonical, non-default prefix.
func readOnly(run Runner) Runner {
	return func(ctx context.Context, command string) (string, error) {
		if command != cmdMonitor {
			rest, ok := strings.CutPrefix(command, cmdForwarding)
			if !ok {
				return "", fmt.Errorf("junosmx: refusing command %q", command)
			}
			p, err := netip.ParsePrefix(rest)
			if err != nil {
				return "", fmt.Errorf("junosmx: refusing command %q", command)
			}
			if want, err := forwardingCommand(p); err != nil || want != command {
				return "", fmt.Errorf("junosmx: refusing command %q", command)
			}
		}
		return run(ctx, command)
	}
}

// PollMonitor reads the junos-mx watermark table. A failed command, or text
// that is not the expected table, is an error: there is no partial reading.
func PollMonitor(ctx context.Context, run Runner) (Monitor, error) {
	text, err := readOnly(run)(ctx, cmdMonitor)
	if err != nil {
		return Monitor{}, fmt.Errorf("junosmx: %s: %w", cmdMonitor, err)
	}
	return ParseMonitor(text)
}

// PollRoutes asks the forwarding table of a junos-ptx router about each
// prefix. A route counts as installed only when the table has a row for
// exactly that prefix, never for a covering one. No prefix, a failed command
// or text that is not a forwarding table is an error, never "installed".
func PollRoutes(ctx context.Context, run Runner, prefixes []netip.Prefix) ([]RouteCheck, error) {
	if len(prefixes) == 0 {
		return nil, errors.New("junosmx: no Packeteer route to check")
	}
	safe := readOnly(run)
	checks := make([]RouteCheck, 0, len(prefixes))
	for _, p := range prefixes {
		cmd, err := forwardingCommand(p)
		if err != nil {
			return nil, err
		}
		text, err := safe(ctx, cmd)
		if err != nil {
			return nil, fmt.Errorf("junosmx: %s: %w", cmd, err)
		}
		rows, err := ParseForwarding(text)
		if err != nil {
			return nil, fmt.Errorf("junosmx: %s: %w", cmd, err)
		}
		checks = append(checks, RouteCheck{Prefix: p, Installed: contains(rows, p)})
	}
	return checks, nil
}

func contains(rows []netip.Prefix, p netip.Prefix) bool {
	for _, r := range rows {
		if r == p {
			return true
		}
	}
	return false
}

// MXProfile is junos-mx. MaxRun is Report: raising it needs vendor-documented
// behavior for every case and a lab or bench test. There is no fixed maximum
// to read (memory watermarks only), so it has no dimension and no Reader; the
// miss behavior is unknown because the field reports say only that new
// installs fail.
func MXProfile() (offload.Profile, error) {
	p := offload.Profile{
		ID:     MXID,
		Status: offload.Partial,
		MaxRun: offload.Report,
		DefaultPolicy: offload.DefaultPolicy{
			Kind:   offload.InHW,
			Reason: "inferred: the default route is forwarded in hardware, so a prefix left out follows it",
		},
		Miss:      offload.Unknown,
		Selection: offload.WithholdOnly,
	}
	return p, p.Validate()
}

// PTXProfile is junos-ptx. MaxRun is Report. Capacity dimensions and a reader
// are unverified, so it has neither; its one pre-check is whether Packeteer's
// routes are installed at all.
func PTXProfile() (offload.Profile, error) {
	p := offload.Profile{
		ID:     PTXID,
		Status: offload.Partial,
		MaxRun: offload.Report,
		DefaultPolicy: offload.DefaultPolicy{
			Kind:   offload.InHW,
			Reason: "inferred: the default route is forwarded in hardware, so a prefix left out follows it",
		},
		Miss:      offload.Unknown,
		Selection: offload.WithholdOnly,
		PreChecks: []string{CheckRoutesInstalled},
	}
	return p, p.Validate()
}
