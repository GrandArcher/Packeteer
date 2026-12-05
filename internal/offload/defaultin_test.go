package offload

import (
	"math/rand"
	"net/netip"
	"strings"
	"testing"
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func route(p string, hops ...string) RIBRoute { return RIBRoute{pfx(p), addrs(hops...)} }

func fix(p string, installed bool, hops ...string) DefaultInFix {
	return DefaultInFix{pfx(p), addrs(hops...), installed}
}

// Documentation next hops: transit A and B, and an IX peer.
const (
	hopA  = "192.0.2.1"
	hopB  = "192.0.2.2"
	hopIX = "192.0.2.3"
)

func v4RIB() []RIBRoute {
	return []RIBRoute{
		route("0.0.0.0/0", hopA),
		route("198.51.100.0/24", hopA),
		route("203.0.113.0/24", hopB),
		route("203.0.113.128/25", hopIX),
	}
}

// base is a default-in router with room for the RIB above: 4 entries, 3
// next hops.
func base(fixes ...DefaultInFix) DefaultInInput {
	return DefaultInInput{
		RIB:        v4RIB(),
		Complete:   true,
		Fixes:      fixes,
		Dimensions: []Dimension{FIBv4, NextHops},
		Limits: map[Dimension]Limit{
			FIBv4:    {Cap: 100, Reserve: 10},
			NextHops: {Cap: 8, Reserve: 1},
		},
		Cost: Cost{EntriesV4: 1, EntriesV6: 2},
	}
}

func eval(t *testing.T, in DefaultInInput) DefaultInResult {
	t.Helper()
	res, err := EvaluateDefaultIn(in)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func stateOf(t *testing.T, res DefaultInResult, p string) DefaultInFixState {
	t.Helper()
	for _, f := range res.Fixes {
		if f.Prefix == pfx(p) {
			return f
		}
	}
	t.Fatalf("no state for %s in %+v", p, res.Fixes)
	return DefaultInFixState{}
}

func costOf(t *testing.T, res DefaultInResult, d Dimension) DimensionCost {
	t.Helper()
	for _, c := range res.Costs {
		if c.Dimension == d {
			return c
		}
	}
	t.Fatalf("no cost for %s in %+v", d, res.Costs)
	return DimensionCost{}
}

func TestDefaultInFixStates(t *testing.T) {
	res := eval(t, base(
		fix("198.51.100.0/24", false, hopA),   // same as the default
		fix("203.0.113.0/24", false, hopB),    // differs from the default
		fix("203.0.113.128/25", false, hopIX), // differs from the /24 fix before it
	))
	if res.Refused {
		t.Fatalf("refused: %s", res.Reason)
	}
	if s := stateOf(t, res, "198.51.100.0/24"); s.State != StateCovered || !strings.Contains(s.Reason, "0.0.0.0/0") {
		t.Errorf("198.51.100.0/24 = %+v, want covered by the default", s)
	}
	if s := stateOf(t, res, "203.0.113.0/24"); s.State != StateNeedsSlot {
		t.Errorf("203.0.113.0/24 = %+v, want needs_slot", s)
	}
	if s := stateOf(t, res, "203.0.113.128/25"); s.State != StateNeedsSlot {
		t.Errorf("203.0.113.128/25 = %+v, want needs_slot", s)
	}
	// 4 RIB routes and the 2 fixes that need a slot.
	if c := costOf(t, res, FIBv4); c.Cost != 6 || c.Reserve != 10 || c.Cap != 100 {
		t.Errorf("fib_v4 = %+v, want cost 6 reserve 10 cap 100", c)
	}
	if len(res.Shed) != 0 {
		t.Errorf("shed = %v, want none", res.Shed)
	}
}

func TestDefaultInCoveredByAdmittedFix(t *testing.T) {
	// The /24 fix is placed first (installed fixes lead), so the /25 fix
	// that wants the same set as the /24 fix is covered by it, not by the RIB.
	in := base(
		fix("203.0.113.0/24", true, hopB),
		fix("203.0.113.128/25", false, hopB),
	)
	res := eval(t, in)
	if s := stateOf(t, res, "203.0.113.128/25"); s.State != StateCovered || !strings.Contains(s.Reason, "203.0.113.0/24") {
		t.Errorf("/25 = %+v, want covered by the /24 fix", s)
	}
}

func TestDefaultInCoveredFixIsNotNeedsSlot(t *testing.T) {
	res := eval(t, base(fix("198.51.100.0/24", false, hopA)))
	for _, f := range res.Fixes {
		if f.State == StateNeedsSlot {
			t.Fatalf("covered fix reported as needing a slot: %+v", f)
		}
	}
	if c := costOf(t, res, FIBv4); c.Cost != 4 {
		t.Errorf("a covered fix must not cost an entry: fib_v4 cost = %d, want 4", c.Cost)
	}
}

func TestDefaultInWithheldWhenNoSlot(t *testing.T) {
	in := base(
		fix("198.51.100.0/24", false, hopB),
		fix("203.0.113.0/24", false, hopIX),
	)
	// 4 RIB entries + 1 fix = 5; reserve 10 -> cap 15 leaves room for one.
	in.Limits[FIBv4] = Limit{Cap: 15, Reserve: 10}
	res := eval(t, in)
	if res.Refused {
		t.Fatalf("refused: %s", res.Reason)
	}
	if s := stateOf(t, res, "198.51.100.0/24"); s.State != StateNeedsSlot {
		t.Errorf("first fix = %+v, want needs_slot", s)
	}
	s := stateOf(t, res, "203.0.113.0/24")
	if s.State != StateWithheld || !strings.Contains(s.Reason, "fib_v4 would need 6 + reserve 10 of cap 15") {
		t.Errorf("second fix = %+v, want withheld with the numbers", s)
	}
}

func TestDefaultInFitBoundary(t *testing.T) {
	in := base()
	in.Limits[FIBv4] = Limit{Cap: 14, Reserve: 10} // 4 + 10 == 14 fits
	if res := eval(t, in); res.Refused {
		t.Fatalf("cost + reserve == cap refused: %s", res.Reason)
	}
	in.Limits[FIBv4] = Limit{Cap: 13, Reserve: 10}
	res := eval(t, in)
	if !res.Refused {
		t.Fatal("cost + reserve one over cap did not refuse")
	}
	for _, want := range []string{RefuseMessage, "fib_v4", "needs 4", "reserve 10", "cap of 13"} {
		if !strings.Contains(res.Reason, want) {
			t.Errorf("reason %q lacks %q", res.Reason, want)
		}
	}
}

func TestDefaultInRefusesOnAnyDimension(t *testing.T) {
	in := base()
	// FIB has room; the 3 next hops exceed 2 + reserve 1.
	in.Limits[NextHops] = Limit{Cap: 3, Reserve: 1}
	res := eval(t, in)
	if !res.Refused || !strings.Contains(res.Reason, "next_hops needs 3 + reserve 1, over the cap of 3") {
		t.Fatalf("got %+v, want a next_hops refusal with numbers", res)
	}
}

func TestDefaultInECMPGroups(t *testing.T) {
	in := base()
	in.RIB = append(in.RIB, route("192.0.2.0/24", hopA, hopB), route("192.0.2.128/25", hopB, hopA))
	in.Dimensions = []Dimension{FIBv4, ECMPGroups}
	in.Limits[ECMPGroups] = Limit{Cap: 1, Reserve: 0}
	res := eval(t, in)
	if res.Refused {
		t.Fatalf("one group used twice (order-insensitive) refused: %s", res.Reason)
	}
	if c := costOf(t, res, ECMPGroups); c.Cost != 1 {
		t.Errorf("ecmp groups = %d, want 1", c.Cost)
	}
	in.RIB = append(in.RIB, route("192.0.2.64/26", hopA, hopIX))
	if res := eval(t, in); !res.Refused {
		t.Error("a second group over a cap of 1 did not refuse")
	}
}

func TestDefaultInRefusesIncompleteRIB(t *testing.T) {
	in := base(fix("203.0.113.0/24", true, hopB), fix("198.51.100.0/24", false, hopIX))
	in.Complete = false
	in.IncompleteWhy = "BMP initial dump not finished"
	res := eval(t, in)
	if !res.Refused || !strings.HasPrefix(res.Reason, RefuseMessage) || !strings.Contains(res.Reason, "BMP initial dump not finished") {
		t.Fatalf("incomplete RIB: %+v", res)
	}
	for _, f := range res.Fixes {
		if f.State != StateWithheld {
			t.Errorf("%s = %s under refuse, want withheld", f.Prefix, f.State)
		}
	}
	if len(res.Shed) != 1 || res.Shed[0] != pfx("203.0.113.0/24") {
		t.Errorf("shed = %v, want only the installed fix", res.Shed)
	}
}

func TestDefaultInRefusesWithoutDefault(t *testing.T) {
	in := base(fix("203.0.113.0/24", false, hopA))
	in.RIB = in.RIB[1:]
	res := eval(t, in)
	if !res.Refused || !strings.Contains(res.Reason, "no IPv4 default route") {
		t.Fatalf("no default: %+v", res)
	}
	if s := stateOf(t, res, "203.0.113.0/24"); s.State != StateWithheld {
		t.Errorf("fix = %+v, want withheld", s)
	}
	for _, r := range res.Fixes {
		if r.Prefix.Bits() == 0 {
			t.Errorf("a default was named: %+v", r)
		}
	}
}

func TestDefaultInIPv6NeedsItsOwnDefault(t *testing.T) {
	in := base()
	in.RIB = append(in.RIB, route("2001:db8::/32", "2001:db8::1"))
	in.Dimensions = []Dimension{FIBv4, FIBv6, NextHops}
	in.Limits[FIBv6] = Limit{Cap: 10, Reserve: 1}
	if res := eval(t, in); !res.Refused || !strings.Contains(res.Reason, "no IPv6 default route") {
		t.Fatalf("v6 route with only a v4 default: %+v", res)
	}
	in.RIB = append(in.RIB, route("::/0", "2001:db8::1"))
	res := eval(t, in)
	if res.Refused {
		t.Fatalf("refused: %s", res.Reason)
	}
	if c := costOf(t, res, FIBv6); c.Cost != 4 { // default and /32, 2 entries each
		t.Errorf("fib_v6 = %d, want 4", c.Cost)
	}
}

func TestDefaultInSharedIPv6Pool(t *testing.T) {
	in := base()
	in.RIB = append(in.RIB, route("::/0", "2001:db8::1"), route("2001:db8::/32", "2001:db8::2"))
	in.IPv6 = IPv6Pool{Shared: true, Weight: 2}
	res := eval(t, in)
	if c := costOf(t, res, FIBv4); c.Cost != 4+2*2 {
		t.Errorf("shared pool cost = %d, want 8", c.Cost)
	}
	// A v6 route with neither a FIBv6 dimension nor a shared pool is not
	// counted anywhere, so the router is refused rather than judged fit.
	in.IPv6 = IPv6Pool{}
	if res := eval(t, in); !res.Refused || !strings.Contains(res.Reason, "IPv6 routes are present") {
		t.Errorf("uncounted IPv6: %+v", res)
	}
}

func TestDefaultInRefusesWhenCapUnknown(t *testing.T) {
	in := base()
	delete(in.Limits, NextHops)
	if res := eval(t, in); !res.Refused || !strings.Contains(res.Reason, "no cap for next_hops") {
		t.Errorf("missing cap: %+v", res)
	}
	in = base()
	in.Freezes = []Freeze{{Reason: FreezeStale, Dimension: FIBv4}}
	if res := eval(t, in); !res.Refused || !strings.Contains(res.Reason, "stale fib_v4") {
		t.Errorf("frozen budget: %+v", res)
	}
	in = base()
	in.Dimensions = []Dimension{CPU, FlowTable}
	if res := eval(t, in); !res.Refused {
		t.Errorf("no counting dimension: %+v", res)
	}
	in = base()
	in.Dimensions = []Dimension{NextHops}
	if res := eval(t, in); !res.Refused || !strings.Contains(res.Reason, "IPv4 routes are present") {
		t.Errorf("IPv4 uncounted: %+v", res)
	}
}

// Shedding only lowers R: under a refusal every installed fix is listed to
// come out, and with them gone the router is no longer refused.
func TestDefaultInSheddingLowersRAndLiftsRefuse(t *testing.T) {
	installed := []DefaultInFix{
		fix("198.51.100.0/24", true, hopB),
		fix("203.0.113.0/24", true, hopIX),
	}
	in := base(installed...)
	in.Limits[FIBv4] = Limit{Cap: 14, Reserve: 10} // RIB alone is 4: the 2 fixes make 6
	res := eval(t, in)
	if !res.Refused {
		t.Fatal("RIB plus installed fixes over the cap did not refuse")
	}
	if !strings.Contains(res.Reason, "needs 6 + reserve 10, over the cap of 14") {
		t.Errorf("reason lacks the numbers: %s", res.Reason)
	}
	if len(res.Shed) != 2 || res.Shed[0] != pfx("198.51.100.0/24") || res.Shed[1] != pfx("203.0.113.0/24") {
		t.Fatalf("shed = %v, want both installed fixes in prefix order", res.Shed)
	}

	in.Fixes = nil // the fixes were shed
	after := eval(t, in)
	if after.Refused {
		t.Fatalf("still refused after shedding: %s", after.Reason)
	}
	if c := costOf(t, after, FIBv4); c.Cost != 4 {
		t.Errorf("R after shedding = %d, want 4", c.Cost)
	}
}

func TestDefaultInShedsInstalledFixThatBecameCovered(t *testing.T) {
	in := base(fix("198.51.100.0/24", true, hopA), fix("203.0.113.0/24", true, hopIX))
	res := eval(t, in)
	if res.Refused {
		t.Fatalf("refused: %s", res.Reason)
	}
	if len(res.Shed) != 1 || res.Shed[0] != pfx("198.51.100.0/24") {
		t.Errorf("shed = %v, want the covered installed fix only", res.Shed)
	}
}

// Installed fixes hold their slot first, so a new fix never pushes one out of
// the count.
func TestDefaultInInstalledFixesLeadTheOrder(t *testing.T) {
	in := base(
		fix("198.51.100.0/24", false, hopB),
		fix("203.0.113.0/24", true, hopIX),
	)
	in.Limits[FIBv4] = Limit{Cap: 15, Reserve: 10} // room for one fix
	res := eval(t, in)
	if s := stateOf(t, res, "203.0.113.0/24"); s.State != StateNeedsSlot {
		t.Errorf("installed fix = %+v, want needs_slot", s)
	}
	if s := stateOf(t, res, "198.51.100.0/24"); s.State != StateWithheld {
		t.Errorf("new fix = %+v, want withheld", s)
	}
}

// The planner never proposes a default, an aggregate or a filler route: a
// fix that is not exactly a prefix of the learned RIB view is withheld.
func TestDefaultInNeverProposesDefaultAggregateOrFiller(t *testing.T) {
	in := base(
		fix("0.0.0.0/0", false, hopB),
		fix("::/0", false, hopB),
		fix("203.0.113.0/23", false, hopB),   // aggregate of two RIB prefixes
		fix("198.51.100.64/26", false, hopB), // filler inside a RIB prefix
		fix("192.0.2.0/24", false, hopB),     // not in the RIB at all
		fix("203.0.113.0/24", false, hopIX),  // the one legitimate fix
		fix("2001:db8::/32", true, "2001:db8::1"),
	)
	res := eval(t, in)
	if res.Refused {
		t.Fatalf("refused: %s", res.Reason)
	}
	for _, f := range res.Fixes {
		switch f.Prefix.String() {
		case "203.0.113.0/24":
			if f.State != StateNeedsSlot {
				t.Errorf("legitimate fix = %+v", f)
			}
		default:
			if f.State != StateWithheld {
				t.Errorf("%s = %s, want withheld", f.Prefix, f.State)
			}
		}
	}
}

func TestDefaultInNeverProposesOutsideTheRIBRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(744))
	rib := v4RIB()
	inRIB := map[netip.Prefix]bool{}
	for _, r := range rib {
		inRIB[r.Prefix] = true
	}
	hops := []string{hopA, hopB, hopIX}
	for i := 0; i < 300; i++ {
		var fixes []DefaultInFix
		seen := map[netip.Prefix]bool{}
		for j := rng.Intn(8); j >= 0; j-- {
			a := netip.AddrFrom4([4]byte{[]byte{192, 198, 203}[rng.Intn(3)], []byte{0, 51, 0}[rng.Intn(3)], []byte{2, 100, 113}[rng.Intn(3)], byte(rng.Intn(256))})
			p := netip.PrefixFrom(a, rng.Intn(33)).Masked()
			if rng.Intn(4) == 0 {
				p = rib[rng.Intn(len(rib))].Prefix
			}
			if seen[p] {
				continue
			}
			seen[p] = true
			fixes = append(fixes, fix(p.String(), rng.Intn(2) == 0, hops[rng.Intn(len(hops))]))
		}
		in := base(fixes...)
		in.Limits[FIBv4] = Limit{Cap: uint64(14 + rng.Intn(4)), Reserve: 10}
		res := eval(t, in)
		for _, f := range res.Fixes {
			if f.State == StateNeedsSlot && (f.Prefix.Bits() == 0 || !inRIB[f.Prefix]) {
				t.Fatalf("round %d: %s proposed but is a default or not in the RIB", i, f.Prefix)
			}
		}
	}
}

func TestDefaultInOrderOfFixesDoesNotChangeInstalledResult(t *testing.T) {
	a := eval(t, base(fix("203.0.113.0/24", true, hopB), fix("203.0.113.128/25", true, hopB)))
	b := eval(t, base(fix("203.0.113.128/25", true, hopB), fix("203.0.113.0/24", true, hopB)))
	if len(a.Fixes) != len(b.Fixes) {
		t.Fatalf("%v vs %v", a.Fixes, b.Fixes)
	}
	for i := range a.Fixes {
		if a.Fixes[i] != b.Fixes[i] {
			t.Errorf("%+v vs %+v", a.Fixes[i], b.Fixes[i])
		}
	}
}

func TestDefaultInRejectsMalformedInput(t *testing.T) {
	cases := map[string]func(*DefaultInInput){
		"RIB prefix twice": func(in *DefaultInInput) { in.RIB = append(in.RIB, route("198.51.100.0/24", hopA)) },
		"RIB without hop":  func(in *DefaultInInput) { in.RIB = append(in.RIB, RIBRoute{Prefix: pfx("192.0.2.0/24")}) },
		"fix twice": func(in *DefaultInInput) {
			in.Fixes = []DefaultInFix{fix("203.0.113.0/24", false, hopA), fix("203.0.113.0/24", true, hopB)}
		},
		"fix without hop": func(in *DefaultInInput) { in.Fixes = []DefaultInFix{{Prefix: pfx("203.0.113.0/24")}} },
	}
	for name, mutate := range cases {
		in := base()
		mutate(&in)
		if _, err := EvaluateDefaultIn(in); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
