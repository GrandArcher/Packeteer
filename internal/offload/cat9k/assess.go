package cat9k

import (
	"fmt"
	"strings"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// freezeAt is the share of a table at which installs and sheds freeze. It is
// the issue's proposal, not a Cisco figure.
const freezeAt = 0.80

// Finding codes. Each has a fixture in the tests that triggers it.
const (
	// CodeTableFull freezes: the TCAM route table, or the exact-match and TCAM
	// route tables together, are at or above 80%.
	CodeTableFull = "route_table_full"
	// CodeAdjacencyFull freezes: the adjacency table is at or above 80%.
	// Adjacency exhaustion blocks forwarding even with route space left.
	CodeAdjacencyFull = "adjacency_full"
	// CodeNoRouteTable freezes: the output has no IP Route Table row, so the
	// table that decides whether a route installs was not read.
	CodeNoRouteTable = "route_table_missing"
	// CodeUnreadable freezes: a table with a zero maximum.
	CodeUnreadable = "table_unreadable"
	// CodeUsedAboveMax freezes: a table reports more in use than its maximum,
	// so no reading of the output is trusted.
	CodeUsedAboveMax = "used_above_max"
	// CheckEMOverflow warns: the exact-match route table is at or above 80%.
	// New routes overflow into the TCAM, and the TCAM never overflows back.
	CheckEMOverflow = "em_overflowing"
	// CheckIPv6Double warns: the router holds IPv6 routes, and an IPv6 entry
	// takes twice the space of an IPv4 entry.
	CheckIPv6Double = "ipv6_double_size"
	// CheckAdjacencyUnread warns: the output has no adjacency row, so
	// adjacency use was not read.
	CheckAdjacencyUnread = "adjacency_unread"
	// CheckSDMReload warns: an SDM template change is planned and needs a
	// reload.
	CheckSDMReload = "sdm_change_reload"
)

// Options is what the operator supplies per router.
type Options struct {
	// SDMChange is set when the operator plans to change the SDM template.
	SDMChange bool
}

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

func isRouteTable(r Row) bool { return strings.EqualFold(r.Table, "IP Route Table") }

func isAdjacency(r Row) bool { return strings.Contains(strings.ToLower(r.Table), "adjacency") }

// sane reports whether a row can be judged, and freezes when it cannot.
func (a *Assessment) sane(r Row) bool {
	where := fmt.Sprintf("ASIC %d %s %s", r.ASIC, r.Table, r.Subtype)
	switch {
	case r.Max == 0:
		a.freeze(CodeUnreadable, offload.FreezeInsane, "%s: maximum is 0", where)
		return false
	case r.Used > r.Max:
		a.freeze(CodeUsedAboveMax, offload.FreezeInsane, "%s: %d in use is above the maximum %d", where, r.Used, r.Max)
		return false
	}
	return true
}

// Assess applies the freeze and warning rules to one reading. The routing
// table is judged per ASIC: its TCAM alone (exact match overflows into TCAM,
// never the reverse, so a full TCAM stays full whatever the exact-match
// table holds) and both together.
func Assess(rows []Row, sdm SDM, opts Options) Assessment {
	var a Assessment
	asics := map[int][]Row{}
	var order []int
	adjacency := false
	ipv6 := false
	for _, r := range rows {
		switch {
		case isRouteTable(r):
			if _, seen := asics[r.ASIC]; !seen {
				order = append(order, r.ASIC)
			}
			asics[r.ASIC] = append(asics[r.ASIC], r)
			ipv6 = ipv6 || r.V6 > 0
		case isAdjacency(r):
			adjacency = true
			if a.sane(r) {
				if frac := float64(r.Used) / float64(r.Max); frac >= freezeAt {
					a.freeze(CodeAdjacencyFull, offload.FreezePreCheck, "ASIC %d %s: %d of %d adjacency entries in use (%.0f%%), at or above %.0f%%: a full adjacency table blocks forwarding even with route space left",
						r.ASIC, r.Subtype, r.Used, r.Max, frac*100, freezeAt*100)
				}
			}
		}
	}
	if len(order) == 0 {
		a.freeze(CodeNoRouteTable, offload.FreezeMissing, "no IP Route Table row in the output")
	}
	for _, id := range order {
		a.routes(id, asics[id], sdm)
	}
	if ipv6 {
		a.warn(CheckIPv6Double, "IPv6 routes are present: an IPv6 entry takes twice the space of an IPv4 entry, so the used count is not a count of routes")
	}
	if !adjacency {
		a.warn(CheckAdjacencyUnread, "no adjacency row in the output: adjacency use was not read, and a full adjacency table blocks forwarding even with route space left")
	}
	if opts.SDMChange {
		a.warn(CheckSDMReload, "changing the SDM template (now %s) needs a reload to take effect", sdm.Template)
	}
	return a
}

// routes judges the IP Route Table rows of one ASIC.
func (a *Assessment) routes(asic int, rows []Row, sdm SDM) {
	var em, tcam Row
	var hasEM, hasTCAM bool
	for _, r := range rows {
		if !a.sane(r) {
			return
		}
		switch r.Subtype {
		case "EM":
			em, hasEM = r, true
		case "TCAM":
			tcam, hasTCAM = r, true
		}
	}
	var used, max uint64
	for _, r := range []Row{em, tcam} {
		used, max = used+r.Used, max+r.Max
	}
	if max == 0 {
		a.freeze(CodeUnreadable, offload.FreezeInsane, "ASIC %d: IP Route Table has no EM or TCAM row", asic)
		return
	}
	pooled := float64(used) / float64(max)
	switch {
	case hasTCAM && float64(tcam.Used)/float64(tcam.Max) >= freezeAt:
		a.freeze(CodeTableFull, offload.FreezePreCheck, "ASIC %d: TCAM routes %d of %d in use (%.0f%%), at or above %.0f%% (SDM template %s): the TCAM does not overflow into exact match",
			asic, tcam.Used, tcam.Max, float64(tcam.Used)/float64(tcam.Max)*100, freezeAt*100, sdm.Template)
	case pooled >= freezeAt:
		a.freeze(CodeTableFull, offload.FreezePreCheck, "ASIC %d: exact-match and TCAM routes %d of %d in use (%.0f%%), at or above %.0f%% (SDM template %s)",
			asic, used, max, pooled*100, freezeAt*100, sdm.Template)
	case hasEM && float64(em.Used)/float64(em.Max) >= freezeAt:
		a.warn(CheckEMOverflow, "ASIC %d: exact-match routes %d of %d in use (%.0f%%): new routes overflow into the TCAM, which does not overflow back",
			asic, em.Used, em.Max, float64(em.Used)/float64(em.Max)*100)
	}
}
