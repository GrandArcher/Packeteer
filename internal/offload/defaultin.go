package offload

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/GrandArcher/Packeteer/internal/netpfx"
)

// Default-in core (#744): the shared logic for a profile whose default route
// stays in hardware (DefaultPolicy.Kind InHW), so a prefix with no entry
// follows the default. Such a platform forwards correctly only if every route
// the router must hold fits the table, so the check is one of fit, not of
// headroom. It is pure and plans nothing on the router: it names the fixes
// that need a slot, the ones the covering route already serves, and the ones
// with no room, and it refuses the router when the table cannot be held.
// Packeteer never supplies a default, an aggregate or a filler route: a
// prefix is only ever named from the learned RIB view and a wanted fix.

// RefuseMessage is what a dry run says of a router that cannot hold the
// table. Every refusal starts with it; the detail follows.
const RefuseMessage = "router cannot forward this table correctly; Packeteer will not add routes"

// DefaultInState is what the default-in check says of one wanted fix.
type DefaultInState string

const (
	// StateCovered: the nearest covering route already has the fix's next-hop
	// set, so the fix is not announced.
	StateCovered DefaultInState = "covered"
	// StateNeedsSlot: the fix differs from its covering route and fits.
	StateNeedsSlot DefaultInState = "needs_slot"
	// StateWithheld: the fix gets no slot: no room, or it cannot be planned.
	StateWithheld DefaultInState = "withheld"
)

// RIBRoute is one route of the learned RIB view and its best next-hop set
// (several addresses for ECMP). The default route is the route with a zero
// prefix length.
type RIBRoute struct {
	Prefix   netip.Prefix
	NextHops []netip.Addr
}

// DefaultInFix is a wanted fix: the prefix and the next-hop set its provider
// gives. Installed is true when the fix is already announced.
type DefaultInFix struct {
	Prefix    netip.Prefix
	NextHops  []netip.Addr
	Installed bool
}

// DefaultInInput is one default-in evaluation.
type DefaultInInput struct {
	// RIB is the learned RIB view of the router, defaults included, and
	// Complete says it is whole: its initial dump has ended and no session
	// feeding it is down. IncompleteWhy names what is missing when it is not.
	RIB           []RIBRoute
	Complete      bool
	IncompleteWhy string
	// Fixes are the wanted fixes, most wanted first: a fix that does not fit is
	// withheld in favor of the ones before it. Installed fixes are placed
	// first whatever their position, because they already hold their slot.
	Fixes []DefaultInFix
	// Dimensions are the profile's dimensions. Only the ones a route count
	// decides are tested: the FIB ones, NextHops and ECMPGroups.
	Dimensions []Dimension
	// Caps are the dimensions' totals as read; Reserve is the budget's
	// reserve rule for each, applied to the cap.
	Caps    map[Dimension]uint64
	Reserve map[Dimension]Reserve
	// Freezes are the budget's freezes. A frozen budget has no trusted cap,
	// so fit cannot be shown.
	Freezes []Freeze
	// Cost and IPv6 give the FIB entries of a route, as in the profile and
	// the budget. A shared IPv6 pool costs its Weight per IPv6 route; a
	// separate FIBv6 dimension costs Cost.EntriesV6. Both must be at least 1
	// where used: a zero cost would make every table fit.
	Cost Cost
	IPv6 IPv6Pool
}

// DimensionCost is cost(R) on one dimension against its cap.
type DimensionCost struct {
	Dimension Dimension
	Cost      uint64
	Reserve   uint64
	Cap       uint64
}

// Fits reports cost + reserve <= cap.
func (c DimensionCost) Fits() bool { return c.Cost+c.Reserve <= c.Cap }

// DefaultInFixState is the state of one wanted fix.
type DefaultInFixState struct {
	Prefix netip.Prefix
	State  DefaultInState
	Reason string
}

// DefaultInResult is the verdict on one router. When Refused every fix is
// withheld and Shed lists every installed fix: shedding only lowers R, so it
// stays allowed.
type DefaultInResult struct {
	Refused bool
	// Reason is empty unless Refused; it starts with RefuseMessage.
	Reason string
	// Costs is cost(R) per tested dimension: the RIB, the defaults, and the
	// next hops of the fixes that hold a slot. A fix is a RIB prefix, so it
	// adds no FIB entry of its own, only its next hops. Empty when the refusal came before the count.
	Costs []DimensionCost
	// Fixes is ordered by prefix.
	Fixes []DefaultInFixState
	// Shed are the installed fixes that should come out: all of them under a
	// refusal, otherwise the ones no longer needing a slot.
	Shed []netip.Prefix
}

// hopSet is a next-hop set in canonical form: sorted, without duplicates.
type hopSet struct {
	addrs []netip.Addr
	key   string
}

func newHopSet(addrs []netip.Addr) hopSet {
	s := slices.Clone(addrs)
	slices.SortFunc(s, netip.Addr.Compare)
	s = slices.Compact(s)
	parts := make([]string, len(s))
	for i, a := range s {
		parts[i] = a.String()
	}
	return hopSet{addrs: s, key: strings.Join(parts, ",")}
}

// tally counts what the routes held in the table use. Next hops and groups
// are counted per route using them, so a fix can take over a route's set.
type tally struct {
	v4, v6 uint64
	hops   map[netip.Addr]int
	groups map[string]int
	in     DefaultInInput
}

func (t *tally) cost(d Dimension) uint64 {
	switch d {
	case FIBv4:
		n := t.v4 * uint64(t.in.Cost.EntriesV4)
		if t.in.IPv6.Shared {
			n += t.v6 * t.in.IPv6.Weight
		}
		return n
	case FIBv6:
		return t.v6 * uint64(t.in.Cost.EntriesV6)
	case NextHops:
		return uint64(len(t.hops))
	case ECMPGroups:
		return uint64(len(t.groups))
	}
	return 0
}

// use adds delta (1 or -1) route using the set s.
func (t *tally) use(s hopSet, delta int) {
	for _, a := range s.addrs {
		if t.hops[a] += delta; t.hops[a] == 0 {
			delete(t.hops, a)
		}
	}
	if len(s.addrs) > 1 {
		if t.groups[s.key] += delta; t.groups[s.key] == 0 {
			delete(t.groups, s.key)
		}
	}
}

// add counts one route.
func (t *tally) add(p netip.Prefix, s hopSet) {
	if p.Addr().Is6() {
		t.v6++
	} else {
		t.v4++
	}
	t.use(s, 1)
}

// swap moves a route from the set old to the set s.
func (t *tally) swap(old, s hopSet) {
	t.use(old, -1)
	t.use(s, 1)
}

func tableDimension(d Dimension) bool {
	switch d {
	case FIBv4, FIBv6, NextHops, ECMPGroups:
		return true
	}
	return false
}

// evaluator holds one evaluation's table: the route each prefix holds, with
// a fix replacing the learned route of its prefix.
type evaluator struct {
	in     DefaultInInput
	dims   []Dimension
	routes map[netip.Prefix]hopSet
	rib    map[netip.Prefix]bool
	t      tally
}

// nearest is the longest route strictly shorter than p that holds a slot.
func (e *evaluator) nearest(p netip.Prefix) (netip.Prefix, hopSet, bool) {
	for b := p.Bits() - 1; b >= 0; b-- {
		q, err := p.Addr().Prefix(b)
		if err != nil {
			return netip.Prefix{}, hopSet{}, false
		}
		if s, ok := e.routes[q]; ok {
			return q, s, true
		}
	}
	return netip.Prefix{}, hopSet{}, false
}

func (e *evaluator) dimCost(d Dimension) DimensionCost {
	c := e.in.Caps[d]
	return DimensionCost{Dimension: d, Cost: e.t.cost(d), Reserve: reserveOf(e.in.Reserve[d], c), Cap: c}
}

// shortfall is the first tested dimension on which the table no longer fits.
func (e *evaluator) shortfall() (DimensionCost, bool) {
	for _, d := range e.dims {
		if dc := e.dimCost(d); !dc.Fits() {
			return dc, true
		}
	}
	return DimensionCost{}, false
}

func (e *evaluator) costs() []DimensionCost {
	out := make([]DimensionCost, 0, len(e.dims))
	for _, d := range e.dims {
		out = append(out, e.dimCost(d))
	}
	return out
}

func refuse(in DefaultInInput, detail string) DefaultInResult {
	res := DefaultInResult{Refused: true, Reason: RefuseMessage + ": " + detail}
	for _, f := range in.Fixes {
		res.Fixes = append(res.Fixes, DefaultInFixState{f.Prefix, StateWithheld, res.Reason})
		if f.Installed {
			res.Shed = append(res.Shed, f.Prefix)
		}
	}
	sortStates(res.Fixes)
	netpfx.Sort(res.Shed)
	return res
}

func sortStates(s []DefaultInFixState) {
	sort.Slice(s, func(i, j int) bool { return netpfx.Less(s[i].Prefix, s[j].Prefix) })
}

// EvaluateDefaultIn computes the required set R of a default-in router: every
// route of the learned RIB, the defaults among them, plus every wanted fix
// whose next-hop set differs from the nearest covering route's. It refuses
// the router when the RIB is incomplete, a family has no default, a cap is
// unknown or frozen, or cost(R) + reserve is over the cap on a dimension.
// An error is a malformed input, such as a prefix listed twice.
func EvaluateDefaultIn(in DefaultInInput) (DefaultInResult, error) {
	if err := validateDefaultIn(in); err != nil {
		return DefaultInResult{}, err
	}
	e := &evaluator{
		in:     in,
		routes: map[netip.Prefix]hopSet{},
		rib:    map[netip.Prefix]bool{},
		t:      tally{hops: map[netip.Addr]int{}, groups: map[string]int{}, in: in},
	}
	for _, r := range in.RIB {
		if !r.Prefix.IsValid() || len(r.NextHops) == 0 {
			return DefaultInResult{}, fmt.Errorf("offload: RIB route %s needs a valid prefix and a next hop", r.Prefix)
		}
		p := r.Prefix.Masked()
		if e.rib[p] {
			return DefaultInResult{}, fmt.Errorf("offload: RIB prefix %s listed twice", p)
		}
		e.rib[p] = true
		e.routes[p] = newHopSet(r.NextHops)
	}
	fixes, err := e.checkFixes()
	if err != nil {
		return DefaultInResult{}, err
	}
	if detail := e.cannotJudge(); detail != "" {
		return refuse(e.in, detail), nil
	}

	for _, r := range in.RIB {
		e.t.add(r.Prefix, e.routes[r.Prefix.Masked()])
	}
	var res DefaultInResult
	states := map[netip.Prefix]DefaultInFixState{}
	place := func(f DefaultInFix) bool {
		p := f.Prefix
		s := newHopSet(f.NextHops)
		switch {
		case !p.IsValid() || p.Bits() == 0:
			states[p] = DefaultInFixState{p, StateWithheld, invalidReason}
			return false
		case !e.rib[p]:
			states[p] = DefaultInFixState{p, StateWithheld, "not in the learned RIB view: a prefix outside it is never planned"}
			return false
		}
		cp, cs, ok := e.nearest(p)
		if !ok {
			states[p] = DefaultInFixState{p, StateWithheld, "no covering route in the learned RIB view"}
			return false
		}
		if cs.key == s.key {
			states[p] = DefaultInFixState{p, StateCovered, "same next hop as the covering route " + cp.String() + ": not announced"}
			return false
		}
		old := e.routes[p]
		e.t.swap(old, s)
		if !f.Installed {
			if dc, over := e.shortfall(); over {
				e.t.swap(s, old)
				states[p] = DefaultInFixState{p, StateWithheld, fmt.Sprintf("no slot: %s would need %d + reserve %d of cap %d", dc.Dimension, dc.Cost, dc.Reserve, dc.Cap)}
				return false
			}
		}
		e.routes[p] = s
		states[p] = DefaultInFixState{p, StateNeedsSlot, "next hop differs from the covering route " + cp.String()}
		return true
	}

	// Installed fixes first, shortest prefix first so a fix covers the ones
	// inside it; they hold their slot already, so only the total is tested.
	var installed, wanted []DefaultInFix
	for _, f := range fixes {
		if f.Installed {
			installed = append(installed, f)
		} else {
			wanted = append(wanted, f)
		}
	}
	sort.SliceStable(installed, func(i, j int) bool {
		if a, b := installed[i].Prefix.Bits(), installed[j].Prefix.Bits(); a != b {
			return a < b
		}
		return netpfx.Less(installed[i].Prefix, installed[j].Prefix)
	})
	for _, f := range installed {
		place(f)
	}
	if dc, over := e.shortfall(); over {
		return refuse(e.in, fmt.Sprintf("%s needs %d + reserve %d, over the cap of %d", dc.Dimension, dc.Cost, dc.Reserve, dc.Cap)), nil
	}
	for _, f := range wanted {
		place(f)
	}

	res.Costs = e.costs()
	for _, f := range fixes {
		st := states[f.Prefix]
		res.Fixes = append(res.Fixes, st)
		if f.Installed && st.State != StateNeedsSlot {
			res.Shed = append(res.Shed, f.Prefix)
		}
	}
	sortStates(res.Fixes)
	netpfx.Sort(res.Shed)
	return res, nil
}

// checkFixes rejects a malformed fix list and returns the fixes with their
// prefixes masked.
func (e *evaluator) checkFixes() ([]DefaultInFix, error) {
	seen := map[netip.Prefix]bool{}
	out := make([]DefaultInFix, 0, len(e.in.Fixes))
	for _, f := range e.in.Fixes {
		if f.Prefix.IsValid() {
			f.Prefix = f.Prefix.Masked()
		}
		if seen[f.Prefix] {
			return nil, fmt.Errorf("offload: fix %s listed twice", f.Prefix)
		}
		seen[f.Prefix] = true
		if len(f.NextHops) == 0 {
			return nil, fmt.Errorf("offload: fix %s has no next hop", f.Prefix)
		}
		out = append(out, f)
	}
	e.in.Fixes = out
	return out, nil
}

// cannotJudge is why fit cannot be shown, or empty when it can.
func (e *evaluator) cannotJudge() string {
	in := e.in
	if !in.Complete {
		why := in.IncompleteWhy
		if why == "" {
			why = "no reason given"
		}
		return "the learned RIB is incomplete (" + why + ")"
	}
	if len(e.rib) == 0 {
		return "the learned RIB view has no routes, so no default route"
	}
	var v4, v6, v4Routes, v6Routes bool
	for p := range e.rib {
		if p.Addr().Is6() {
			v6 = true
			v6Routes = v6Routes || p.Bits() > 0
		} else {
			v4 = true
			v4Routes = v4Routes || p.Bits() > 0
		}
	}
	// A default is never supplied: a family with routes and no default of
	// its own refuses.
	if v4Routes && !e.rib[netip.PrefixFrom(netip.IPv4Unspecified(), 0)] {
		return "no IPv4 default route in the learned RIB"
	}
	if v6Routes && !e.rib[netip.PrefixFrom(netip.IPv6Unspecified(), 0)] {
		return "no IPv6 default route in the learned RIB"
	}
	if len(in.Freezes) > 0 {
		fs := make([]string, len(in.Freezes))
		for i, f := range in.Freezes {
			fs[i] = string(f.Reason)
			if f.Dimension != "" {
				fs[i] += " " + string(f.Dimension)
			}
		}
		return "the budget is frozen (" + strings.Join(fs, ", ") + "), so no cap is trusted"
	}
	e.dims = e.dims[:0]
	for _, d := range in.Dimensions {
		if !tableDimension(d) {
			continue
		}
		if _, ok := in.Caps[d]; !ok {
			return "no cap for " + string(d)
		}
		e.dims = append(e.dims, d)
	}
	if len(e.dims) == 0 {
		return "the profile has no dimension that counts routes"
	}
	if v4 && !slices.Contains(e.dims, FIBv4) {
		return "IPv4 routes are present and no dimension counts them"
	}
	if v6 && !slices.Contains(e.dims, FIBv6) && !(in.IPv6.Shared && slices.Contains(e.dims, FIBv4)) {
		return "IPv6 routes are present and no dimension counts them"
	}
	return ""
}

// validateDefaultIn rejects an input whose cost or reserve rule would let a
// table fit by accident.
func validateDefaultIn(in DefaultInInput) error {
	for _, d := range in.Dimensions {
		switch {
		case d == FIBv4 && in.Cost.EntriesV4 < 1:
			return fmt.Errorf("offload: fib_v4 needs at least 1 entry per IPv4 route")
		case d == FIBv6 && in.Cost.EntriesV6 < 1:
			return fmt.Errorf("offload: fib_v6 needs at least 1 entry per IPv6 route")
		}
	}
	if in.IPv6.Shared && in.IPv6.Weight < 1 {
		return fmt.Errorf("offload: shared IPv6 weight must be at least 1")
	}
	for d, r := range in.Reserve {
		if !(r.Pct >= 0 && r.Pct <= 1) {
			return fmt.Errorf("offload: reserve pct for %q must be in [0, 1]", d)
		}
	}
	return nil
}
