package ncs5500

import (
	"fmt"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// Cisco's OOR levels as fractions of a resource's estimated maximum.
const (
	yellowAt = 0.80
	redAt    = 0.95
)

// Finding codes. Each has a fixture in the tests that triggers it.
const (
	// CodeYellow freezes: a resource is Yellow, or at or above 80% of its
	// maximum while the router still says Green.
	CodeYellow = "oor_yellow"
	// CodeRed freezes: a resource is Red, or at or above 95%. The router
	// itself refuses new prefixes there, so nothing is installed or shed.
	CodeRed = "oor_red"
	// CodeUnreadable freezes: an OOR state that is not Green, Yellow or Red,
	// or a resource with a zero maximum. An unknown state is never healthy.
	CodeUnreadable = "oor_unreadable"
	// CodeNoLPM freezes: the output has no lpm resource, so the table that
	// decides whether a route installs was not read.
	CodeNoLPM = "lpm_missing"
	// CodeUsedAboveMax freezes: a resource reports more in use than its
	// maximum, so no reading of the output is trusted.
	CodeUsedAboveMax = "used_above_max"
	// CheckECMPFirstPath warns: the ECMP FEC table is Yellow or Red, and an
	// ECMP route that runs out uses only its first path.
	CheckECMPFirstPath = "ecmp_first_path_only"
	// CheckInternetOptimized warns: the internet-optimized profile is planned.
	CheckInternetOptimized = "internet_optimized_reload"
	// CheckNetFlowLossy warns: NetFlow is the volume source.
	CheckNetFlowLossy = "netflow_lossy"
)

// Finding is one thing Assess found.
type Finding struct {
	Code string
	// Freeze is true when the finding stops installs and sheds; false is a
	// warning.
	Freeze bool
	Detail string
}

// Assessment is what a reading allows. At Report the profile plans nothing,
// so Freezes are the reasons that would stop installs and sheds.
type Assessment struct {
	Findings []Finding
	Freezes  []offload.Freeze
}

func (a *Assessment) freeze(code string, reason offload.FreezeReason, format string, args ...any) {
	a.Findings = append(a.Findings, Finding{Code: code, Freeze: true, Detail: fmt.Sprintf(format, args...)})
	f := offload.Freeze{Reason: reason}
	for _, have := range a.Freezes {
		if have == f {
			return
		}
	}
	a.Freezes = append(a.Freezes, f)
}

func (a *Assessment) warn(code, format string, args ...any) {
	a.Findings = append(a.Findings, Finding{Code: code, Detail: fmt.Sprintf(format, args...)})
}

// Assess applies the freeze and warning rules to one reading. Every resource
// of every NPU is judged, by the router's OOR state and by its own count,
// whichever is worse.
func Assess(r Resources, opts Options) Assessment {
	var a Assessment
	if _, ok := r.worst(lpm); !ok {
		a.freeze(CodeNoLPM, offload.FreezeMissing, "no %s resource in the output", lpm)
	}
	for _, b := range r.Blocks {
		where := fmt.Sprintf("%s NPU-%d", b.Name, b.NPU)
		level := 0
		switch b.State {
		case "GREEN":
		case "YELLOW":
			level = 1
		case "RED":
			level = 2
		default:
			a.freeze(CodeUnreadable, offload.FreezeMissing, "%s: OOR state %q is not Green, Yellow or Red", where, b.State)
			continue
		}
		switch {
		case b.Max == 0:
			a.freeze(CodeUnreadable, offload.FreezeInsane, "%s: estimated maximum is 0", where)
			continue
		case b.Used > b.Max:
			a.freeze(CodeUsedAboveMax, offload.FreezeInsane, "%s: %d in use is above the maximum %d", where, b.Used, b.Max)
			continue
		}
		frac := float64(b.Used) / float64(b.Max)
		switch {
		case frac >= redAt:
			level = 2
		case frac >= yellowAt && level < 1:
			level = 1
		}
		switch level {
		case 1:
			a.freeze(CodeYellow, offload.FreezePreCheck, "%s: state %s, %d of %d in use (%.0f%%), at or above Yellow (%.0f%%)",
				where, b.State, b.Used, b.Max, frac*100, yellowAt*100)
		case 2:
			a.freeze(CodeRed, offload.FreezePreCheck, "%s: state %s, %d of %d in use (%.0f%%), at or above Red (%.0f%%): the router refuses new prefixes and drops them to a pre-created drop FEC",
				where, b.State, b.Used, b.Max, frac*100, redAt*100)
		}
		if level > 0 && b.Name == "ecmp_fec" {
			a.warn(CheckECMPFirstPath, "%s is out of resource: an ECMP route that cannot get a group uses only its first path", where)
		}
	}
	if opts.InternetOptimized {
		a.warn(CheckInternetOptimized, "the internet-optimized profile needs a reload to take effect and splits a /23 into two /24 entries, so the table holds more entries than routes")
	}
	if opts.NetFlowVolume {
		a.warn(CheckNetFlowLossy, "NetFlow sampling is punted through a policer (133 Mbit/s per NPU, 200 Mbit/s on fixed platforms), so volume from it is lossy")
	}
	return a
}
