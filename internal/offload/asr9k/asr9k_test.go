package asr9k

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

// The fixtures follow the layout of the IOS XR CEF command reference
// (`show cef ipv4 resource detail`) and of TechNote 116999
// (`show cef platform resource summary`). The sizes and the non-GREEN state
// words (RED, RSRC_LOW, OOR) are lab values: the vendor documents only GREEN
// and the RSRC_LOW log message, not the other states of this output.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fakeRouter answers from fixtures and records every command it is sent.
type fakeRouter struct {
	resource, table string
	err             error
	sent            []string
}

func (f *fakeRouter) run(_ context.Context, command string) (string, error) {
	f.sent = append(f.sent, command)
	if f.err != nil {
		return "", f.err
	}
	switch {
	case strings.HasPrefix(command, cmdTable):
		return f.table, nil
	case strings.HasPrefix(command, cmdResource):
		return f.resource, nil
	}
	return "", errors.New("unexpected command " + command)
}

func codes(a Assessment) []string {
	var out []string
	for _, f := range a.Findings {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

func TestParseResource(t *testing.T) {
	r, err := ParseResource(fixture(t, "resource-green.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Summary != Green || len(r.Memory) != 4 || len(r.Hardware) != 9 {
		t.Fatalf("summary %q, %d pools, %d tables", r.Summary, len(r.Memory), len(r.Hardware))
	}
	if r.Memory[0] != (Memory{Name: "ipv4", Mode: Green, UtilPct: 0}) || r.Memory[3].Name != "common" {
		t.Errorf("pools = %+v", r.Memory)
	}
	if r.Hardware[0] != (Hardware{Name: "TABLE", State: Green}) || r.Hardware[8].Name != "RSRC_MON" {
		t.Errorf("tables = %+v", r.Hardware)
	}

	m, err := ParseResource(fixture(t, "resource-memory-low.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Memory[0] != (Memory{Name: "ipv4", Mode: "RED", UtilPct: 97}) {
		t.Errorf("ipv4 pool = %+v", m.Memory[0])
	}

	// The state on the same line as its pool header parses the same.
	one, err := ParseResource("CEF resource availability summary state: GREEN\nipv6 shared memory resource: CurrMode YELLOW, CurrUtil 71%\n")
	if err != nil || one.Memory[0] != (Memory{Name: "ipv6", Mode: "YELLOW", UtilPct: 71}) {
		t.Errorf("one-line pool = %+v, %v", one.Memory, err)
	}
}

func TestParseRejectsOutputThatIsNotAReading(t *testing.T) {
	for _, text := range []string{"", "% Invalid input detected at '^' marker.\n", "ipv4 shared memory resource:\n CurrMode GREEN, CurrUtil 0%\n"} {
		if r, err := ParseResource(text); err == nil {
			t.Errorf("ParseResource(%q) = %+v, want an error", text, r)
		}
	}
	if _, err := ParseResource("CEF resource availability summary state: GREEN\nipv4 shared memory resource:\n"); err == nil {
		t.Error("a pool with no CurrMode parsed")
	}
	for _, text := range []string{"", "no table here\n", "OBJECT USED MAX AVAILABLE\nIPv4_LEAF_P abc def 1\n"} {
		if tb, err := ParseTable(text); err == nil {
			t.Errorf("ParseTable(%q) = %v, want an error", text, tb)
		}
	}
}

func TestParseTable(t *testing.T) {
	tb, err := ParseTable(fixture(t, "table-typhoon.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if tb["IPV4_LEAF_P"] != (Row{Used: 114, Max: 4194304}) || tb["IPV6_LEAF_P"] != (Row{Used: 57, Max: 2097152}) {
		t.Errorf("table = %+v", tb)
	}
	// A line before the header, such as "Node: 0/2/CPU0", is not a row.
	if _, ok := tb["NODE:"]; ok || len(tb) != 5 {
		t.Errorf("table has %d rows: %+v", len(tb), tb)
	}
}

func snapshot(t *testing.T, resource, table string) Snapshot {
	t.Helper()
	r, err := ParseResource(fixture(t, resource))
	if err != nil {
		t.Fatal(err)
	}
	tb, err := ParseTable(fixture(t, table))
	if err != nil {
		t.Fatal(err)
	}
	return Snapshot{Resource: r, Table: tb}
}

// Each warning and each freeze has a fixture that triggers it, and a healthy
// line card triggers none.
func TestAssess(t *testing.T) {
	for _, tc := range []struct {
		name, resource, table string
		opts                  Options
		want                  []string
		freezes               []offload.Freeze
		detail                string
	}{
		{name: "healthy trident", resource: "resource-green.txt", table: "table-trident-default.txt"},
		{name: "healthy typhoon with a scale profile set", resource: "resource-green.txt", table: "table-typhoon.txt", opts: Options{ScaleProfile: ScaleL3}},
		{name: "summary RED", resource: "resource-oor.txt", table: "table-typhoon.txt",
			want: []string{CodeCEFOOR}, freezes: []offload.Freeze{{Reason: offload.FreezePreCheck}}, detail: "traffic to unprogrammed prefixes may drop"},
		{name: "summary RSRC_LOW", resource: "resource-rsrc-low.txt", table: "table-typhoon.txt",
			want: []string{CodeCEFOOR}, freezes: []offload.Freeze{{Reason: offload.FreezePreCheck}}, detail: "RSRC_LOW"},
		{name: "ipv4 pool RED", resource: "resource-memory-low.txt", table: "table-typhoon.txt",
			want: []string{CodeMemory}, freezes: []offload.Freeze{{Reason: offload.FreezePreCheck, Dimension: offload.FIBv4}}, detail: "ipv4 shared memory resource is RED at 97%"},
		{name: "hardware table OOR", resource: "resource-hardware-oor.txt", table: "table-typhoon.txt",
			want: []string{CodeHardware}, freezes: []offload.Freeze{{Reason: offload.FreezePreCheck}}, detail: "TABLE hardware resource is OOR"},
		{name: "scale profile not active", resource: "resource-green.txt", table: "table-trident-default.txt", opts: Options{ScaleProfile: ScaleL3XL},
			want: []string{CheckScaleProfile}, detail: "needs a reload"},
		{name: "scale profile active", resource: "resource-green.txt", table: "table-trident-l3.txt", opts: Options{ScaleProfile: ScaleL3}},
		{name: "scale profile not checked when unset", resource: "resource-green.txt", table: "table-trident-default.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := Assess(snapshot(t, tc.resource, tc.table), tc.opts)
			if got := codes(a); !slices.Equal(got, tc.want) {
				t.Fatalf("findings = %v (%+v), want %v", got, a.Findings, tc.want)
			}
			if !slices.Equal(a.Freezes, tc.freezes) {
				t.Errorf("freezes = %+v, want %+v", a.Freezes, tc.freezes)
			}
			for _, f := range a.Findings {
				if f.Freeze != (f.Code != CheckScaleProfile) {
					t.Errorf("%s: Freeze = %v", f.Code, f.Freeze)
				}
				if !strings.Contains(f.Detail, tc.detail) {
					t.Errorf("%s detail %q lacks %q", f.Code, f.Detail, tc.detail)
				}
			}
		})
	}
}

// Two bad pools freeze one dimension once, and an unseen state word freezes.
func TestAssessFreezesOnceAndOnAnyUnknownState(t *testing.T) {
	s := Snapshot{Resource: Resource{Summary: Green, Memory: []Memory{
		{Name: "ipv4", Mode: "RED"}, {Name: "ipv4", Mode: "YELLOW"}, {Name: "mpls", Mode: "PURPLE"}}}}
	a := Assess(s, Options{})
	want := []offload.Freeze{{Reason: offload.FreezePreCheck, Dimension: offload.FIBv4}, {Reason: offload.FreezePreCheck}}
	if len(a.Findings) != 3 || !slices.Equal(a.Freezes, want) {
		t.Errorf("findings %d, freezes %+v", len(a.Findings), a.Freezes)
	}
}

func TestReaderGivesLeafDimensions(t *testing.T) {
	f := &fakeRouter{table: fixture(t, "table-trident-default.txt")}
	p, err := Profile(Options{Location: "0/1/CPU0"}, f.run)
	if err != nil {
		t.Fatal(err)
	}
	v4, err := p.Reader.Read(context.Background(), offload.FIBv4)
	if err != nil || v4 != (offload.Reading{Used: 471589, Total: 524288, Known: true}) {
		t.Errorf("fib_v4 = %+v, %v", v4, err)
	}
	v6, err := p.Reader.Read(context.Background(), offload.FIBv6)
	if err != nil || v6 != (offload.Reading{Used: 1120, Total: 131072, Known: true}) {
		t.Errorf("fib_v6 = %+v, %v", v6, err)
	}
	// A dimension the profile does not read is unknown and sends nothing.
	n := len(f.sent)
	if r, err := p.Reader.Read(context.Background(), offload.CPU); err != nil || r.Known || len(f.sent) != n {
		t.Errorf("cpu = %+v, %v, sent %v", r, err, f.sent)
	}
	want := "show cef platform resource summary location 0/1/CPU0"
	if f.sent[0] != want {
		t.Errorf("command = %q, want %q", f.sent[0], want)
	}
}

func TestReaderIsUnknownNotZero(t *testing.T) {
	ctx := context.Background()
	read := func(f *fakeRouter, d offload.Dimension) (offload.Reading, error) {
		p, err := Profile(Options{}, f.run)
		if err != nil {
			t.Fatal(err)
		}
		return p.Reader.Read(ctx, d)
	}
	if r, err := read(&fakeRouter{err: errors.New("session lost")}, offload.FIBv4); err == nil || r.Known {
		t.Errorf("failed run: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{table: "% Invalid input\n"}, offload.FIBv4); err == nil || r.Known {
		t.Errorf("not a table: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{table: "OBJECT USED MAX AVAILABLE\nIPv4_LEAF_P 0 0 0\n"}, offload.FIBv4); err != nil || r.Known {
		t.Errorf("zero maximum: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{table: "OBJECT USED MAX AVAILABLE\nIPv4_LEAF_P 5 10 5\n"}, offload.FIBv6); err != nil || r.Known {
		t.Errorf("absent row: %+v, %v", r, err)
	}
	p, err := Profile(Options{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := p.Reader.Read(ctx, offload.FIBv4); err != nil || r.Known {
		t.Errorf("no runner: %+v, %v", r, err)
	}
}

// The profile never writes router config: a poll and every read send only
// the two show commands, and a non-show command is refused before the runner.
func TestNeverWritesRouterConfig(t *testing.T) {
	ctx := context.Background()
	f := &fakeRouter{resource: fixture(t, "resource-green.txt"), table: fixture(t, "table-trident-default.txt")}
	opts := Options{Location: "0/RSP0/CPU0", ScaleProfile: ScaleL3}
	snap, err := Poll(ctx, f.run, opts)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Resource.Summary != Green || snap.Table["IPV4_LEAF_P"].Max != 524288 {
		t.Errorf("snapshot = %+v", snap)
	}
	p, err := Profile(opts, f.run)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []offload.Dimension{offload.FIBv4, offload.FIBv6, offload.CPU} {
		if _, err := p.Reader.Read(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"show cef resource location 0/RSP0/CPU0",
		"show cef platform resource summary location 0/RSP0/CPU0",
		"show cef platform resource summary location 0/RSP0/CPU0",
		"show cef platform resource summary location 0/RSP0/CPU0",
	}
	if !slices.Equal(f.sent, want) {
		t.Errorf("sent %q, want %q", f.sent, want)
	}

	for _, cmd := range []string{"configure terminal", "commit", "hw-module profile scale l3", "clear cef", "no shutdown", " show cef resource"} {
		called := false
		_, err := readOnly(func(context.Context, string) (string, error) { called = true; return "", nil })(ctx, cmd)
		if err == nil || called {
			t.Errorf("%q reached the router (err %v)", cmd, err)
		}
	}
}

func TestOptionsAreChecked(t *testing.T) {
	for _, o := range []Options{
		{Location: "0/1/CPU0; configure terminal"},
		{Location: "0/1/CPU0\ncommit"},
		{Location: "0/1"},
		{ScaleProfile: "default"},
		{ScaleProfile: "L4"},
	} {
		if _, err := Profile(o, nil); err == nil {
			t.Errorf("Profile(%+v) accepted", o)
		}
		if _, err := Poll(context.Background(), (&fakeRouter{}).run, o); err == nil {
			t.Errorf("Poll(%+v) accepted", o)
		}
	}
	for _, o := range []Options{{}, {Location: "0/1/CPU0"}, {Location: "0/RSP0/cpu0", ScaleProfile: ScaleL3XL}} {
		if _, err := Profile(o, nil); err != nil {
			t.Errorf("Profile(%+v): %v", o, err)
		}
	}
}

func TestPollFailsWholeOnEitherCommand(t *testing.T) {
	ctx := context.Background()
	if _, err := Poll(ctx, (&fakeRouter{err: errors.New("down")}).run, Options{}); err == nil || !strings.Contains(err.Error(), cmdResource) {
		t.Errorf("resource failure: %v", err)
	}
	f := &fakeRouter{resource: fixture(t, "resource-green.txt"), table: "% Invalid input\n"}
	if s, err := Poll(ctx, f.run, Options{}); err == nil {
		t.Errorf("bad table accepted: %+v", s)
	}
}

// MaxRun is Report: the profile allows reading and reports, and refuses every
// higher level, so a config that asks for dry_run or enforce is refused.
func TestMaxRunIsReport(t *testing.T) {
	p, err := Profile(Options{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "cisco-asr9k" || p.MaxRun != offload.Report || p.Status != offload.Partial {
		t.Fatalf("profile = %s %s %s", p.ID, p.MaxRun, p.Status)
	}
	if p.DefaultPolicy.Kind != offload.InHW || p.Miss != offload.Drop || p.Selection != offload.WithholdOnly {
		t.Errorf("default %s, miss %s, selection %s", p.DefaultPolicy.Kind, p.Miss, p.Selection)
	}
	if !slices.Equal(p.Dimensions, []offload.Dimension{offload.FIBv4, offload.FIBv6}) || !slices.Equal(p.PreChecks, []string{CheckScaleProfile}) {
		t.Errorf("dimensions %v, pre-checks %v", p.Dimensions, p.PreChecks)
	}
	for _, level := range []offload.RunLevel{offload.Refuse, offload.Report} {
		if got, err := offload.CheckRun(p, level); err != nil || got != level {
			t.Errorf("CheckRun(%s) = %s, %v", level, got, err)
		}
	}
	for _, level := range []offload.RunLevel{offload.DryRun, offload.Enforce} {
		if _, err := offload.CheckRun(p, level); !errors.Is(err, offload.ErrRefused) {
			t.Errorf("CheckRun(%s) = %v, want a refusal", level, err)
		}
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
      profile: cisco-asr9k
      capacity: 1000
`

// The profile is selectable by its ID, and `-check` (config.Parse) refuses
// every run level above Report: dry_run, the default, and enforce.
func TestConfigRefusesHigherRunLevels(t *testing.T) {
	for _, tc := range []struct{ name, extra, want string }{
		{"default run", "", `profile "cisco-asr9k" allows at most report, requested dry_run`},
		{"dry_run", "  run: dry_run\n", `allows at most report, requested dry_run`},
		{"enforce", "  run: enforce\n", `allows at most report, requested enforce`},
	} {
		text := strings.Replace(labConfig, "  enabled: true\n", "  enabled: true\n"+tc.extra, 1)
		if tc.name == "enforce" {
			text = strings.Replace(text, "mode: observe", "mode: inject", 1)
		}
		_, err := config.Parse([]byte(text))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	// The profile ID is known: a disabled block that names it parses, and
	// the default mode stays observe.
	cfg, err := config.Parse([]byte(strings.Replace(labConfig, "enabled: true", "enabled: false", 1)))
	if err != nil || cfg.Mode != config.ModeObserve {
		t.Errorf("disabled block: %v", err)
	}
}
