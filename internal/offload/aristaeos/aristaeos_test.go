package aristaeos

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/GrandArcher/Packeteer/internal/config"
	"github.com/GrandArcher/Packeteer/internal/offload"
)

// The fixtures are fake eAPI results in the layout this package reconstructs:
// a tables array for `show hardware capacity` and an unprogrammedRoutes count
// per VRF for `show ip route summary`. No Arista page could be opened to copy
// a sample, so the layout is unverified and the sizes are lab values.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fakeRouter answers each command with its text and records what was sent.
type fakeRouter struct {
	capacity, summary string
	err               error
	sent              []string
}

func (f *fakeRouter) run(_ context.Context, command string) (string, error) {
	f.sent = append(f.sent, command)
	if f.err != nil {
		return "", f.err
	}
	if command == cmdCapacity {
		return f.capacity, nil
	}
	return f.summary, nil
}

func snapshot(t *testing.T, capacity, summary string) Snapshot {
	t.Helper()
	s, err := Poll(context.Background(), (&fakeRouter{capacity: fixture(t, capacity), summary: fixture(t, summary)}).run)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func codes(a Assessment) []string {
	var out []string
	for _, f := range a.Findings {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

var calm = Options{WaitInstall: true, ParentDropChecked: true}

func TestParseCapacity(t *testing.T) {
	c, err := ParseCapacity(fixture(t, "capacity-ok.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Row{
		{Table: "Routing", Feature: "IPv4 Routes", Chip: "Jericho0", Used: 41000, Max: 200000},
		{Table: "Routing", Feature: "IPv6 Routes", Chip: "Jericho0", Used: 12000, Max: 200000},
		{Table: "ACL", Feature: "Ingress ACL", Chip: "Jericho0", Used: 100, Max: 10000},
	}
	if !slices.Equal(c.Rows, want) {
		t.Errorf("rows = %+v", c.Rows)
	}
	if r, ok := c.worst(4); !ok || r.Used != 41000 {
		t.Errorf("worst v4 = %+v, %v", r, ok)
	}
	if r, ok := c.worst(6); !ok || r.Used != 12000 {
		t.Errorf("worst v6 = %+v, %v", r, ok)
	}
}

func TestParseCapacityRejectsBadOutput(t *testing.T) {
	row := `{"table": "Routing", "feature": "IPv4 Routes", "chip": "Jericho0", "used": 1, "maxLimit": 2}`
	for name, text := range map[string]string{
		"empty":         "",
		"not json":      "% Invalid input",
		"cut off":       `{"tables": [` + row,
		"no tables":     `{}`,
		"no rows":       `{"tables": []}`,
		"no used":       `{"tables": [{"table": "Routing", "feature": "IPv4 Routes", "chip": "J0", "maxLimit": 2}]}`,
		"no maxLimit":   `{"tables": [{"table": "Routing", "feature": "IPv4 Routes", "chip": "J0", "used": 1}]}`,
		"no chip":       `{"tables": [{"table": "Routing", "feature": "IPv4 Routes", "used": 1, "maxLimit": 2}]}`,
		"used text":     `{"tables": [{"table": "Routing", "feature": "IPv4 Routes", "chip": "J0", "used": "many", "maxLimit": 2}]}`,
		"negative used": `{"tables": [{"table": "Routing", "feature": "IPv4 Routes", "chip": "J0", "used": -1, "maxLimit": 2}]}`,
		"good then bad": `{"tables": [` + row + `, {"table": "Routing", "feature": "IPv6 Routes", "chip": "J0", "used": 1}]}`,
	} {
		if c, err := ParseCapacity(text); err == nil {
			t.Errorf("%s: accepted %+v", name, c)
		}
	}
}

func TestParseUnprogrammed(t *testing.T) {
	got, err := ParseUnprogrammed(fixture(t, "summary-unprogrammed.json"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []VRFCount{{"default", 3}, {"mgmt", 0}}; !slices.Equal(got, want) {
		t.Errorf("counts = %+v, want %+v", got, want)
	}
	for name, text := range map[string]string{
		"empty":    "",
		"no vrfs":  `{"vrfs": {}}`,
		"no count": fixture(t, "summary-no-count.json"),
		"negative": `{"vrfs": {"default": {"unprogrammedRoutes": -1}}}`,
		"cut off":  `{"vrfs": {"default": {"unprogrammedRoutes": 0}`,
	} {
		if c, err := ParseUnprogrammed(text); err == nil {
			t.Errorf("%s: accepted %+v", name, c)
		}
	}
}

// Every freeze and warning has a fixture that triggers it, and a calm fixture
// triggers none.
func TestAssess(t *testing.T) {
	for _, tc := range []struct {
		name, capacity, summary string
		opts                    Options
		want                    []string
		freezes                 []offload.Freeze
	}{
		{"ok", "capacity-ok.json", "summary-ok.json", calm, nil, nil},
		{"ok without the confirmations", "capacity-ok.json", "summary-ok.json", Options{},
			[]string{CheckWaitInstall, CheckParentDrop}, nil},
		{"79 percent", "capacity-v4-79.json", "summary-ok.json", calm, nil, nil},
		{"80 percent", "capacity-v4-80.json", "summary-ok.json", calm,
			[]string{CodeTableFull}, []offload.Freeze{{Reason: offload.FreezePreCheck, Dimension: offload.FIBv4}}},
		{"ipv6 full", "capacity-v6-full.json", "summary-ok.json", calm,
			[]string{CodeTableFull}, []offload.Freeze{{Reason: offload.FreezePreCheck, Dimension: offload.FIBv6}}},
		{"busiest chip below 80 percent", "capacity-two-chips.json", "summary-ok.json", calm, nil, nil},
		{"used above max", "capacity-used-above-max.json", "summary-ok.json", calm,
			[]string{CodeUsedAboveMax}, []offload.Freeze{{Reason: offload.FreezeInsane, Dimension: offload.FIBv4}}},
		{"zero max", "capacity-zero-max.json", "summary-ok.json", calm,
			[]string{CodeUnreadable}, []offload.Freeze{{Reason: offload.FreezeInsane, Dimension: offload.FIBv4}}},
		{"no ipv4 row", "capacity-no-ipv4.json", "summary-ok.json", calm,
			[]string{CodeNoRouting}, []offload.Freeze{{Reason: offload.FreezeMissing, Dimension: offload.FIBv4}}},
		{"unprogrammed routes", "capacity-ok.json", "summary-unprogrammed.json", calm,
			[]string{CodeUnprogrammed}, []offload.Freeze{{Reason: offload.FreezePreCheck}}},
	} {
		a := Assess(snapshot(t, tc.capacity, tc.summary), tc.opts)
		if got := codes(a); !slices.Equal(got, tc.want) {
			t.Errorf("%s: codes %v, want %v", tc.name, got, tc.want)
		}
		if !slices.Equal(a.Freezes, tc.freezes) {
			t.Errorf("%s: freezes %+v, want %+v", tc.name, a.Freezes, tc.freezes)
		}
	}
}

// The freeze line is 80%: 159999 of 200000 does not freeze, 160000 does, and
// one entry is enough to freeze the unprogrammed check.
func TestFreezeLines(t *testing.T) {
	at := func(used uint64) Assessment {
		return Assess(Snapshot{
			Capacity:     Capacity{Rows: []Row{{Table: "Routing", Feature: "IPv4 Routes", Chip: "J0", Used: used, Max: 200000}}},
			Unprogrammed: []VRFCount{{"default", 0}},
		}, calm)
	}
	if a := at(159999); len(a.Findings) != 0 {
		t.Errorf("159999: %+v", a.Findings)
	}
	if got := codes(at(160000)); !slices.Equal(got, []string{CodeTableFull}) {
		t.Errorf("160000: %v", got)
	}
	one := Assess(Snapshot{
		Capacity:     Capacity{Rows: []Row{{Table: "Routing", Feature: "IPv4 Routes", Chip: "J0", Used: 1, Max: 200000}}},
		Unprogrammed: []VRFCount{{"default", 0}, {"red", 1}},
	}, calm)
	if got := codes(one); !slices.Equal(got, []string{CodeUnprogrammed}) || !strings.Contains(one.Findings[0].Detail, "VRF red: 1 routes") {
		t.Errorf("one unprogrammed route: %+v", one.Findings)
	}
}

func TestReaderGivesTheBusiestChip(t *testing.T) {
	ctx := context.Background()
	read := func(name string, d offload.Dimension) offload.Reading {
		f := &fakeRouter{capacity: fixture(t, name)}
		p, err := Profile(Model7280R, f.run)
		if err != nil {
			t.Fatal(err)
		}
		r, err := p.Reader.Read(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{cmdCapacity}; !slices.Equal(f.sent, want) && d != offload.CPU {
			t.Errorf("sent %q, want %q", f.sent, want)
		}
		return r
	}
	if got := read("capacity-ok.json", offload.FIBv4); got != (offload.Reading{Used: 41000, Total: 200000, Known: true}) {
		t.Errorf("v4 = %+v", got)
	}
	if got := read("capacity-ok.json", offload.FIBv6); got != (offload.Reading{Used: 12000, Total: 200000, Known: true}) {
		t.Errorf("v6 = %+v", got)
	}
	if got := read("capacity-two-chips.json", offload.FIBv4); got != (offload.Reading{Used: 150000, Total: 200000, Known: true}) {
		t.Errorf("v4 on two chips = %+v", got)
	}
	if got := read("capacity-ok.json", offload.CPU); got.Known {
		t.Errorf("cpu = %+v", got)
	}
}

func TestReaderIsUnknownNotZero(t *testing.T) {
	ctx := context.Background()
	read := func(f *fakeRouter) (offload.Reading, error) {
		p, err := Profile(Model7280R, f.run)
		if err != nil {
			t.Fatal(err)
		}
		return p.Reader.Read(ctx, offload.FIBv4)
	}
	if r, err := read(&fakeRouter{err: errors.New("session lost")}); err == nil || r.Known {
		t.Errorf("failed run: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{capacity: "% Invalid input\n"}); err == nil || r.Known {
		t.Errorf("not a reading: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{capacity: fixture(t, "capacity-zero-max.json")}); err != nil || r.Known {
		t.Errorf("zero maximum: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{capacity: fixture(t, "capacity-no-ipv4.json")}); err != nil || r.Known {
		t.Errorf("no ipv4 row: %+v, %v", r, err)
	}
	p, err := Profile(Model7280R, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := p.Reader.Read(ctx, offload.FIBv4); err != nil || r.Known {
		t.Errorf("no runner: %+v, %v", r, err)
	}
}

func TestPollFailsOnBadResult(t *testing.T) {
	ctx := context.Background()
	ok := fixture(t, "capacity-ok.json")
	sum := fixture(t, "summary-ok.json")
	if _, err := Poll(ctx, (&fakeRouter{err: errors.New("down")}).run); err == nil || !strings.Contains(err.Error(), cmdCapacity) {
		t.Errorf("run failure: %v", err)
	}
	if _, err := Poll(ctx, (&fakeRouter{capacity: "% Invalid input", summary: sum}).run); err == nil {
		t.Error("bad capacity accepted")
	}
	if _, err := Poll(ctx, (&fakeRouter{capacity: ok, summary: "{}"}).run); err == nil {
		t.Error("summary with no VRF accepted")
	}
	if _, err := Poll(ctx, (&fakeRouter{capacity: ok, summary: fixture(t, "summary-no-count.json")}).run); err == nil {
		t.Error("summary with no count accepted")
	}
}

// The profiles never write router config: a poll and every read send only the
// two show commands, and any other command is refused before the runner.
func TestNeverWritesRouterConfig(t *testing.T) {
	ctx := context.Background()
	f := &fakeRouter{capacity: fixture(t, "capacity-ok.json"), summary: fixture(t, "summary-ok.json")}
	if _, err := Poll(ctx, f.run); err != nil {
		t.Fatal(err)
	}
	p, err := Profile(Model7280R, f.run)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []offload.Dimension{offload.FIBv4, offload.FIBv6, offload.CPU} {
		if _, err := p.Reader.Read(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{cmdCapacity, cmdSummary, cmdCapacity, cmdCapacity}; !slices.Equal(f.sent, want) {
		t.Errorf("sent %q, want %q", f.sent, want)
	}
	for _, c := range []string{
		"configure", "configure terminal", "router bgp 64496", "update wait-install", "write memory", "copy running-config startup-config",
		"reload", "clear ip route", "show running-config", "show hardware capacity | json",
		"show hardware capacity\nconfigure", " show hardware capacity", "show hardware capacity; reload", "enable",
	} {
		called := false
		_, err := readOnly(func(context.Context, string) (string, error) { called = true; return "", nil })(ctx, c)
		if err == nil || called {
			t.Errorf("%q reached the router (err %v)", c, err)
		}
	}
}

// MaxRun is Report for both profiles: they allow reading and reporting, and
// refuse every higher level.
func TestProfileShape(t *testing.T) {
	for _, tc := range []struct {
		model Model
		miss  offload.Miss
	}{
		{Model7280R, offload.ParentDrop},
		{Model7050X, offload.Unknown},
	} {
		p, err := Profile(tc.model, nil)
		if err != nil {
			t.Fatal(err)
		}
		if p.ID != string(tc.model) || p.MaxRun != offload.Report || p.Status != offload.Partial {
			t.Fatalf("%s: profile = %s %s %s", tc.model, p.ID, p.MaxRun, p.Status)
		}
		if p.DefaultPolicy.Kind != offload.InHW || p.Miss != tc.miss || p.Selection != offload.WithholdOnly {
			t.Errorf("%s: default %s, miss %s, selection %s", tc.model, p.DefaultPolicy.Kind, p.Miss, p.Selection)
		}
		if p.Thresholds != (offload.Thresholds{Warn: 0.8, Full: 0.8}) {
			t.Errorf("%s: thresholds = %+v", tc.model, p.Thresholds)
		}
		if !slices.Equal(p.Dimensions, []offload.Dimension{offload.FIBv4, offload.FIBv6}) ||
			!slices.Equal(p.PreChecks, []string{CheckParentDrop, CheckWaitInstall}) {
			t.Errorf("%s: dimensions %v, pre-checks %v", tc.model, p.Dimensions, p.PreChecks)
		}
		for _, level := range []offload.RunLevel{offload.Refuse, offload.Report} {
			if got, err := offload.CheckRun(p, level); err != nil || got != level {
				t.Errorf("%s: CheckRun(%s) = %s, %v", tc.model, level, got, err)
			}
		}
		for _, level := range []offload.RunLevel{offload.DryRun, offload.Enforce} {
			if _, err := offload.CheckRun(p, level); !errors.Is(err, offload.ErrRefused) {
				t.Errorf("%s: CheckRun(%s) = %v, want a refusal", tc.model, level, err)
			}
		}
	}
	if _, err := Profile("arista-eos-unknown", nil); err == nil {
		t.Error("unknown model accepted")
	}
}

// A 7050X with a table past the freeze line is judged like any other.
func TestProfile7050XReadsAndFreezes(t *testing.T) {
	f := &fakeRouter{capacity: fixture(t, "capacity-7050x-full.json"), summary: fixture(t, "summary-ok.json")}
	p, err := Profile(Model7050X, f.run)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Reader.Read(context.Background(), offload.FIBv4)
	if err != nil || r != (offload.Reading{Used: 110000, Total: 130000, Known: true}) {
		t.Errorf("reading = %+v, %v", r, err)
	}
	s, err := Poll(context.Background(), f.run)
	if err != nil {
		t.Fatal(err)
	}
	if got := codes(Assess(s, calm)); !slices.Equal(got, []string{CodeTableFull}) {
		t.Errorf("codes = %v", got)
	}
}

const labConfig = `mode: observe
asn: 64500
router_id: 192.0.2.10
providers:
  - {name: transit-a, source_ip: 192.0.2.11, next_hop: 192.0.2.1}
bgp:
  neighbors:
    - {address: 192.0.2.1}
offload_aware:
  enabled: true
  routers:
    - neighbor: 192.0.2.1
      profile: PROFILE
      capacity: 1000
`

// Both profiles are selectable by ID, and `-check` (config.Parse) refuses
// every run level above Report: dry_run, the default, and enforce.
func TestConfigRefusesHigherRunLevels(t *testing.T) {
	for _, id := range []string{"arista-eos", "arista-eos-7050x"} {
		base := strings.Replace(labConfig, "PROFILE", id, 1)
		for _, tc := range []struct{ name, extra, want string }{
			{"default run", "", `profile "` + id + `" allows at most report, requested dry_run`},
			{"dry_run", "  run: dry_run\n", `allows at most report, requested dry_run`},
			{"enforce", "  run: enforce\n", `allows at most report, requested enforce`},
		} {
			text := strings.Replace(base, "  enabled: true\n", "  enabled: true\n"+tc.extra, 1)
			if tc.name == "enforce" {
				text = strings.Replace(text, "mode: observe", "mode: inject", 1)
			}
			_, err := config.Parse([]byte(text))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s %s: %v, want %q", id, tc.name, err, tc.want)
			}
		}
		cfg, err := config.Parse([]byte(strings.Replace(base, "enabled: true", "enabled: false", 1)))
		if err != nil || cfg.Mode != config.ModeObserve {
			t.Errorf("%s: disabled block: %v", id, err)
		}
	}
}
