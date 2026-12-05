package asr9k

import (
	"fmt"
	"strings"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// Finding codes. Each has a fixture in the tests that triggers it.
const (
	// CheckScaleProfile warns: an l3 or l3xl scale profile is configured but
	// the line card still reports the default maximum. The profile needs a
	// line card reload to activate (TechNote 116999).
	CheckScaleProfile = "scale_profile_mismatch"
	// CodeCEFOOR freezes: the CEF resource availability summary state is not
	// GREEN, so CEF is out of resources and stops programming new routes.
	CodeCEFOOR = "cef_out_of_resource"
	// CodeMemory freezes: a shared memory pool is not GREEN.
	CodeMemory = "cef_memory_low"
	// CodeHardware freezes: a hardware table is not GREEN.
	CodeHardware = "cef_hardware_low"
)

// oorNote is what the vendor says an out-of-resource CEF does (TechNote
// 116999): only deletes are handled, RIB and CEF may
// differ, and traffic to a prefix that was not programmed can be lost.
const oorNote = "CEF stops programming new routes, RIB and CEF may differ, and traffic to unprogrammed prefixes may drop"

// Finding is one thing Assess found.
type Finding struct {
	Code string
	// Freeze is true when the finding stops installs and sheds; false is a
	// warning.
	Freeze bool
	Detail string
}

// Assessment is what a snapshot allows. Freezes are the reasons to stop
// installing and shedding. Nothing merges them into a budget result yet: at
// Report the profile plans nothing.
type Assessment struct {
	Findings []Finding
	Freezes  []offload.Freeze
}

func (a *Assessment) freeze(code string, dim offload.Dimension, format string, args ...any) {
	a.Findings = append(a.Findings, Finding{Code: code, Freeze: true, Detail: fmt.Sprintf(format, args...)})
	f := offload.Freeze{Reason: offload.FreezePreCheck, Dimension: dim}
	for _, have := range a.Freezes {
		if have == f {
			return
		}
	}
	a.Freezes = append(a.Freezes, f)
}

// Assess applies the freeze and warning rules to one snapshot. Any state
// other than GREEN freezes: the output documents only GREEN, so a RED,
// RSRC_LOW or OOR state, or one nobody has seen, is a shortage.
func Assess(s Snapshot, opts Options) Assessment {
	var a Assessment
	if r := s.Resource; !green(r.Summary) {
		a.freeze(CodeCEFOOR, "", "CEF resource availability summary state %s: %s", r.Summary, oorNote)
	}
	for _, m := range s.Resource.Memory {
		if !green(m.Mode) {
			a.freeze(CodeMemory, memoryDimension(m.Name), "%s shared memory resource is %s at %d%%: %s", m.Name, m.Mode, m.UtilPct, oorNote)
		}
	}
	for _, h := range s.Resource.Hardware {
		if !green(h.State) {
			a.freeze(CodeHardware, "", "%s hardware resource is %s: %s", h.Name, h.State, oorNote)
		}
	}
	if opts.ScaleProfile != "" {
		if row, ok := s.Table[rowIPv4Leaf]; ok && row.Max <= tridentDefaultLeafMax {
			a.Findings = append(a.Findings, Finding{Code: CheckScaleProfile, Detail: fmt.Sprintf(
				"scale profile %s is configured but %s still has a maximum of %d, the default: the line card needs a reload to activate it",
				opts.ScaleProfile, rowIPv4Leaf, row.Max)})
		}
	}
	return a
}

func green(state string) bool { return strings.EqualFold(state, Green) }

func memoryDimension(pool string) offload.Dimension {
	switch pool {
	case "ipv4":
		return offload.FIBv4
	case "ipv6":
		return offload.FIBv6
	}
	return ""
}
