// Package switchdev is the linux-switchdev offload profile: a Linux router
// whose switch ASIC is programmed by a switchdev driver, NVIDIA Spectrum
// through mlxsw in production and netdevsim in the lab. It reads `devlink dev
// show`, then `devlink resource show` of each device (the KVD pools of mlxsw,
// the FIB of netdevsim), the rt_offload,
// rt_trap and rt_offload_failed flags of `ip route show`, the kernel release and
// net.ipv4.fib_notify_on_flag_change, and assesses them. It ships at DryRun:
// it measures and warns, and never writes. Only those read-only commands ever
// reach the host, through a Runner the caller supplies, and nothing here edits
// a default route or any setting, sysctl, route or device. The devlink layout
// is the one in the kernel's devlink-resource page; the 85% freeze is the
// issue's figure, not one the kernel documents.
package switchdev

import (
	"context"
	"fmt"
	"strings"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// ID is the profile's registry ID.
const ID = "linux-switchdev"

// The only commands the profile ever sends to the host.
const (
	cmdDevices = "devlink dev show"
	// cmdResources is followed by one device handle: iproute2 refuses
	// `devlink resource show` without one.
	cmdResources = "devlink resource show "
	cmdRoute4    = "ip route show"
	cmdRoute6    = "ip -6 route show"
	cmdKernel    = "uname -r"
	cmdNotify    = "sysctl -n net.ipv4.fib_notify_on_flag_change"
)

// Runner runs one command on the router host and returns its text.
type Runner func(ctx context.Context, command string) (string, error)

// readOnly refuses everything but the read commands, and the resource read
// only with a single well-formed device handle, so a defect in this package
// can never change a route, a sysctl or a device.
func readOnly(run Runner) Runner {
	return func(ctx context.Context, command string) (string, error) {
		switch command {
		case cmdDevices, cmdRoute4, cmdRoute6, cmdKernel, cmdNotify:
			return run(ctx, command)
		}
		if h, ok := strings.CutPrefix(command, cmdResources); ok && handleRe.MatchString(h) {
			return run(ctx, command)
		}
		return "", fmt.Errorf("switchdev: refusing command %q", command)
	}
}

// notSupported is how devlink reports the kernel's EOPNOTSUPP, its answer for
// a device that registers no resources, such as a NIC beside the switch.
const notSupported = "Operation not supported"

// readResources reads the resources of every devlink device. Only a device
// whose read is answered with notSupported is skipped; any other failure is an
// error, so a second switch that cannot be read never leaves a partial
// reading. When no device has resources the read is an error, never an empty
// reading.
func readResources(ctx context.Context, run Runner) ([]Resource, error) {
	text, err := run(ctx, cmdDevices)
	if err != nil {
		return nil, fmt.Errorf("switchdev: %s: %w", cmdDevices, err)
	}
	devices, err := ParseDevices(text)
	if err != nil {
		return nil, err
	}
	var out []Resource
	for _, d := range devices {
		cmd := cmdResources + d
		text, err := run(ctx, cmd)
		if err != nil {
			if ctx.Err() != nil || !strings.Contains(err.Error(), notSupported) {
				return nil, fmt.Errorf("switchdev: %s: %w", cmd, err)
			}
			continue
		}
		// The device line is prepended so the resources are attributed to
		// the handle asked for even if devlink leaves the line out.
		res, err := ParseResources(d + ":\n" + text)
		if err != nil {
			return nil, err
		}
		out = append(out, res...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("switchdev: no devlink device with resources among %q", devices)
	}
	return out, nil
}

// Poll reads everything Assess needs. A failed command, or text that is not
// the expected output, is an error: there is no partial reading. Only a device
// that has no resources is skipped (readResources). The sysctl is not read on
// a kernel too old to have it.
func Poll(ctx context.Context, run Runner) (Snapshot, error) {
	run = readOnly(run)
	s := Snapshot{Notify: NotifyUnread}
	text, err := run(ctx, cmdKernel)
	if err != nil {
		return Snapshot{}, fmt.Errorf("switchdev: %s: %w", cmdKernel, err)
	}
	if s.Kernel, err = ParseKernel(text); err != nil {
		return Snapshot{}, err
	}
	if s.Resources, err = readResources(ctx, run); err != nil {
		return Snapshot{}, err
	}
	for _, cmd := range []string{cmdRoute4, cmdRoute6} {
		text, err := run(ctx, cmd)
		if err != nil {
			return Snapshot{}, fmt.Errorf("switchdev: %s: %w", cmd, err)
		}
		r := ParseRoutes(text)
		s.Routes.Total += r.Total
		s.Routes.Offload += r.Offload
		s.Routes.Trap += r.Trap
		s.Routes.Failed += r.Failed
		if s.Routes.FirstFailed == "" {
			s.Routes.FirstFailed = r.FirstFailed
		}
	}
	if !s.Kernel.Before(minKernelMajor, minKernelMinor) {
		text, err := run(ctx, cmdNotify)
		if err != nil {
			return Snapshot{}, fmt.Errorf("switchdev: %s: %w", cmdNotify, err)
		}
		if s.Notify, err = ParseNotify(text); err != nil {
			return Snapshot{}, err
		}
	}
	return s, nil
}

type reader struct{ run Runner }

// Read gives the busiest pool for the family: the netdevsim FIB of that
// family, or an mlxsw KVD pool (shared by both families). Pools that report
// no occupancy are skipped. With no such pool, a zero size, a read error or no
// runner the reading is unknown, never zero. Only the devlink commands are sent.
func (r reader) Read(ctx context.Context, d offload.Dimension) (offload.Reading, error) {
	fib := map[offload.Dimension]string{offload.FIBv4: "/IPv4/fib", offload.FIBv6: "/IPv6/fib"}[d]
	if fib == "" || r.run == nil {
		return offload.Reading{}, nil
	}
	res, err := readResources(ctx, readOnly(r.run))
	if err != nil {
		return offload.Reading{}, err
	}
	var best offload.Reading
	for _, x := range res {
		if !x.HasOcc || x.Size == 0 || !kvdLeaf(x) && x.Path != fib {
			continue
		}
		if !best.Known || float64(x.Occ)/float64(x.Size) > float64(best.Used)/float64(best.Total) {
			best = offload.Reading{Used: x.Occ, Total: x.Size, Known: true}
		}
	}
	return best, nil
}

// Profile returns the profile reading through run. MaxRun is DryRun: raising
// it needs vendor-documented behavior for every case and a lab or bench test.
func Profile(run Runner) (offload.Profile, error) {
	p := offload.Profile{
		ID:     ID,
		Status: offload.Partial,
		MaxRun: offload.DryRun,
		DefaultPolicy: offload.DefaultPolicy{
			Kind:   offload.InHW,
			Reason: "undecided until the lab test: treated as in hardware, so a prefix the device did not take may follow the default",
		},
		Miss:       offload.Unknown,
		Dimensions: []offload.Dimension{offload.FIBv4, offload.FIBv6},
		Cost:       offload.Cost{EntriesV4: 1, EntriesV6: 1},
		Reader:     reader{run: run},
		Selection:  offload.WithholdOnly,
		Thresholds: offload.Thresholds{Warn: freezeAt, Full: freezeAt},
		PreChecks:  []string{CodeKernelOld, CodeNotifyOff},
	}
	return p, p.Validate()
}
