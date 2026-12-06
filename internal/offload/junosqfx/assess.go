package junosqfx

import (
	"fmt"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// Finding codes. Each has a fixture in the tests that triggers it.
const (
	// CheckUFTProfile warns: the profile the operator configured is not the
	// one the router reports active. Committing a UFT profile change restarts
	// the PFE and every data interface goes down and back up.
	CheckUFTProfile = "uft_profile_change"
	// CodeUsedAboveMax freezes: a table reports more entries used than its
	// maximum. A display bug of this kind was reported on the QFX5200
	// (KB94266, cited and unverified), so no reading of the output is trusted.
	CodeUsedAboveMax = "used_above_max"
	// CodeTableFull freezes: an LPM or host table is at or above the freeze
	// fraction of its maximum.
	CodeTableFull = "table_full"
	// CodeNoLPM freezes: the output has no IPv4 LPM row, so the table that
	// decides whether a route installs was not read.
	CodeNoLPM = "lpm_missing"
)

// Finding is one thing Assess found.
type Finding struct {
	Code string
	// Freeze is true when the finding stops installs and sheds; false is a
	// warning.
	Freeze bool
	Detail string
}

// Assessment is what a table allows. At Report the profile plans nothing, so
// Freezes are the reasons that would stop installs and sheds.
type Assessment struct {
	Findings []Finding
	Freezes  []offload.Freeze
}

func (a *Assessment) freeze(code string, reason offload.FreezeReason, dim offload.Dimension, format string, args ...any) {
	a.Findings = append(a.Findings, Finding{Code: code, Freeze: true, Detail: fmt.Sprintf(format, args...)})
	f := offload.Freeze{Reason: reason, Dimension: dim}
	for _, have := range a.Freezes {
		if have == f {
			return
		}
	}
	a.Freezes = append(a.Freezes, f)
}

// Assess applies the freeze and warning rules to one table. Only the LPM and
// host rows are judged; multicast rows are not in scope.
func Assess(t Table, opts Options) Assessment {
	var a Assessment
	if _, _, ok := t.sum(kindIPv4LPM); !ok {
		a.freeze(CodeNoLPM, offload.FreezeMissing, offload.FIBv4, "no IPv4 LPM row in the output")
	}
	for _, r := range t.Rows {
		k := r.kind()
		if k == kindOther {
			continue
		}
		dim := dimension(k)
		switch {
		case r.Used > r.Max:
			a.freeze(CodeUsedAboveMax, offload.FreezeInsane, dim, "%s: used is above the maximum", r)
		case r.Max > 0 && float64(r.Used) >= freezeAt*float64(r.Max):
			a.freeze(CodeTableFull, offload.FreezePreCheck, dim, "%s: at or above %.0f%%", r, freezeAt*100)
		}
	}
	if opts.UFTProfile != "" && t.Profile != "" && t.Profile != opts.UFTProfile {
		a.Findings = append(a.Findings, Finding{Code: CheckUFTProfile, Detail: fmt.Sprintf(
			"UFT profile %s is configured but the router reports %s active: committing it restarts the PFE and all data interfaces go down and come back up",
			opts.UFTProfile, t.Profile)})
	}
	return a
}

func dimension(k kind) offload.Dimension {
	switch k {
	case kindIPv4LPM:
		return offload.FIBv4
	case kindIPv6LPM:
		return offload.FIBv6
	}
	return ""
}
