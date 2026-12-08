package cat9k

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

// The fixtures follow the layout of `show platform hardware fed switch active
// fwd-asic resource tcam utilization` and `show sdm prefer`. cisco.com could
// not be opened to copy a sample, so the layouts are reconstructed and
// unverified (so are the Adjacency row and its subtype), and the sizes and
// counts are lab values.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type fakeRouter struct {
	tcam string
	sdm  string
	err  error
	sent []string
}

func (f *fakeRouter) run(_ context.Context, command string) (string, error) {
	f.sent = append(f.sent, command)
	if command == cmdSDM {
		return f.sdm, f.err
	}
	return f.tcam, f.err
}

func rows(t *testing.T, name string) []Row {
	t.Helper()
	r, err := ParseTCAM(fixture(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func sdmOf(t *testing.T) SDM {
	t.Helper()
	s, err := ParseSDM(fixture(t, "sdm-access.txt"))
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

func TestParseTCAMGivesEveryRow(t *testing.T) {
	got := rows(t, "ipv6.txt")
	if len(got) != 8 {
		t.Fatalf("%d rows, want 8: %+v", len(got), got)
	}
	want := map[string]Row{
		"Mac Address Table/TCAM": {Table: "Mac Address Table", Subtype: "TCAM", Max: 1024, Used: 21},
		"IP Route Table/EM":      {Table: "IP Route Table", Subtype: "EM", Max: 32768, Used: 5000, V4: 5000},
		"IP Route Table/TCAM":    {Table: "IP Route Table", Subtype: "TCAM", Max: 8192, Used: 1000, V4: 800, V6: 200},
		"Adjacency/EM":           {Table: "Adjacency", Subtype: "EM", Max: 16384, Used: 120, V4: 120},
		"QOS ACL/TCAM":           {Table: "QOS ACL", Subtype: "TCAM", Max: 2816, Used: 40, V4: 40},
	}
	for _, r := range got {
		if w, ok := want[r.Table+"/"+r.Subtype]; ok {
			w.ASIC = 0
			if r != w {
				t.Errorf("%s/%s = %+v, want %+v", r.Table, r.Subtype, r, w)
			}
			delete(want, r.Table+"/"+r.Subtype)
		}
	}
	if len(want) != 0 {
		t.Errorf("rows not found: %v", want)
	}
	two := rows(t, "two-asics.txt")
	if len(two) != 16 || two[8].ASIC != 1 || two[15].ASIC != 1 {
		t.Errorf("two ASICs: %d rows, %+v", len(two), two[8])
	}
}

func TestParseSDM(t *testing.T) {
	if got := sdmOf(t); got != (SDM{Template: "access", DirectRoutes: 32768, IndirectRoutes: 8192}) {
		t.Errorf("access = %+v", got)
	}
	core, err := ParseSDM(fixture(t, "sdm-core.txt"))
	if err != nil || core != (SDM{Template: "core", DirectRoutes: 32768, IndirectRoutes: 16384}) {
		t.Errorf("core = %+v, %v", core, err)
	}
}

func TestParseRejectsOutputThatIsNotAReading(t *testing.T) {
	const asic = "CAM Utilization for ASIC  [0]\n"
	row := func(table, max, used string) string {
		return table + "  EM  I  " + max + "  " + used + "  1.00%  1  0  0  0\n"
	}
	for _, text := range []string{
		"",
		"% Invalid input detected at '^' marker.\n",
		asic,
		asic + " Table Subtype Dir Max Used %Used V4 V6 MPLS Other\n",
		// A row before any ASIC header has no ASIC to judge.
		row("IP Route Table", "100", "1"),
		asic + row("IP Route Table", "many", "1"),
		asic + row("IP Route Table", "100", "-1"),
		fixture(t, "bad-count.txt"),
	} {
		if r, err := ParseTCAM(text); err == nil {
			t.Errorf("ParseTCAM(%q) = %+v", text, r)
		}
	}
	for _, text := range []string{
		"",
		"% Invalid input detected at '^' marker.\n",
		"Directly connected routes: 1\nIndirect routes: 2\n",
		"This is the Access template.\nIndirect routes: 2\n",
		"This is the Access template.\nDirectly connected routes: 1\n",
		"This is the Access template.\nDirectly connected routes: many\nIndirect routes: 2\n",
	} {
		if s, err := ParseSDM(text); err == nil {
			t.Errorf("ParseSDM(%q) = %+v", text, s)
		}
	}
}

// Each warning and freeze has a fixture that triggers it, and the healthy
// output triggers none.
func TestAssess(t *testing.T) {
	preCheck := []offload.Freeze{{Reason: offload.FreezePreCheck}}
	missing := []offload.Freeze{{Reason: offload.FreezeMissing}}
	insane := []offload.Freeze{{Reason: offload.FreezeInsane}}
	for _, tc := range []struct {
		name    string
		fixture string
		opts    Options
		codes   []string
		freezes []offload.Freeze
	}{
		{"green", "green.txt", Options{}, nil, nil},
		{"exact match at 91 percent overflows into TCAM", "em-overflowing.txt", Options{}, []string{CheckEMOverflow}, nil},
		{"both tables together at 80 percent", "pooled-80.txt", Options{}, []string{CodeTableFull}, preCheck},
		{"TCAM at 79 percent", "tcam-79.txt", Options{}, nil, nil},
		{"TCAM at 80 percent", "tcam-80.txt", Options{}, []string{CodeTableFull}, preCheck},
		{"IPv6 routes", "ipv6.txt", Options{}, []string{CheckIPv6Double}, nil},
		{"adjacency at 79 percent", "adjacency-79.txt", Options{}, nil, nil},
		{"adjacency at 80 percent", "adjacency-full.txt", Options{}, []string{CodeAdjacencyFull}, preCheck},
		{"no adjacency row", "no-adjacency.txt", Options{}, []string{CheckAdjacencyUnread}, nil},
		{"used above max", "used-above-max.txt", Options{}, []string{CodeUsedAboveMax}, insane},
		{"zero maximum", "zero-max.txt", Options{}, []string{CodeUnreadable}, insane},
		{"no route table", "no-route-table.txt", Options{}, []string{CodeNoRouteTable}, missing},
		{"SDM change planned", "green.txt", Options{SDMChange: true}, []string{CheckSDMReload}, nil},
		{"the second ASIC is the full one", "two-asics.txt", Options{}, []string{CodeTableFull}, preCheck},
	} {
		a := Assess(rows(t, tc.fixture), sdmOf(t), tc.opts)
		if got := codes(a); !slices.Equal(got, tc.codes) {
			t.Errorf("%s: findings %v, want %v", tc.name, got, tc.codes)
		}
		if !slices.Equal(a.Freezes, tc.freezes) {
			t.Errorf("%s: freezes %+v, want %+v", tc.name, a.Freezes, tc.freezes)
		}
		for _, f := range a.Findings {
			wantFreeze := slices.Contains([]string{CodeTableFull, CodeAdjacencyFull, CodeNoRouteTable, CodeUnreadable, CodeUsedAboveMax}, f.Code)
			if f.Freeze != wantFreeze {
				t.Errorf("%s: %s freeze = %v", tc.name, f.Code, f.Freeze)
			}
		}
	}
}

// The findings say what the vendor behavior is, and where it was found.
func TestFindingDetails(t *testing.T) {
	detail := func(fixture string, opts Options, code string) string {
		t.Helper()
		for _, f := range Assess(rows(t, fixture), sdmOf(t), opts).Findings {
			if f.Code == code {
				return f.Detail
			}
		}
		t.Fatalf("%s: no %s finding", fixture, code)
		return ""
	}
	if d := detail("tcam-80.txt", Options{}, CodeTableFull); !strings.Contains(d, "ASIC 0") ||
		!strings.Contains(d, "TCAM") || !strings.Contains(d, "does not overflow into exact match") || !strings.Contains(d, "access") {
		t.Errorf("tcam detail = %q", d)
	}
	if d := detail("two-asics.txt", Options{}, CodeTableFull); !strings.Contains(d, "ASIC 1") {
		t.Errorf("second ASIC detail = %q", d)
	}
	if d := detail("em-overflowing.txt", Options{}, CheckEMOverflow); !strings.Contains(d, "overflow into the TCAM") {
		t.Errorf("em detail = %q", d)
	}
	if d := detail("ipv6.txt", Options{}, CheckIPv6Double); !strings.Contains(d, "twice") {
		t.Errorf("ipv6 detail = %q", d)
	}
	if d := detail("adjacency-full.txt", Options{}, CodeAdjacencyFull); !strings.Contains(d, "blocks forwarding even with route space left") {
		t.Errorf("adjacency detail = %q", d)
	}
	if d := detail("green.txt", Options{SDMChange: true}, CheckSDMReload); !strings.Contains(d, "reload") || !strings.Contains(d, "access") {
		t.Errorf("sdm detail = %q", d)
	}
}

// EM overflows into TCAM, never the reverse: a full exact-match table beside
// an empty TCAM does not freeze by itself, and a full TCAM beside an empty
// exact-match table does.
func TestExactMatchOverflowsButTCAMDoesNot(t *testing.T) {
	at := func(emUsed, tcamUsed uint64) Assessment {
		return Assess([]Row{
			{Table: "IP Route Table", Subtype: "EM", Max: 1000, Used: emUsed},
			{Table: "IP Route Table", Subtype: "TCAM", Max: 1000, Used: tcamUsed},
		}, SDM{Template: "access"}, Options{})
	}
	if got := codes(at(1000, 0)); !slices.Equal(got, []string{CheckEMOverflow, CheckAdjacencyUnread}) && !slices.Equal(got, []string{CheckAdjacencyUnread, CheckEMOverflow}) {
		t.Errorf("full EM, empty TCAM: %v", got)
	}
	if a := at(1000, 0); len(a.Freezes) != 0 {
		t.Errorf("full EM alone froze: %+v", a.Freezes)
	}
	if a := at(0, 800); !slices.Equal(a.Freezes, []offload.Freeze{{Reason: offload.FreezePreCheck}}) {
		t.Errorf("full TCAM, empty EM: %+v", a)
	}
	if a := at(0, 799); len(a.Freezes) != 0 {
		t.Errorf("TCAM at 79.9 percent froze: %+v", a.Freezes)
	}
}

func TestReaderGivesRoutesOfTheBusiestASIC(t *testing.T) {
	ctx := context.Background()
	read := func(name string, d offload.Dimension) offload.Reading {
		f := &fakeRouter{tcam: fixture(t, name)}
		p, err := Profile(f.run)
		if err != nil {
			t.Fatal(err)
		}
		r, err := p.Reader.Read(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		if len(f.sent) != 1 || f.sent[0] != cmdTCAM {
			t.Errorf("sent %q", f.sent)
		}
		return r
	}
	for _, d := range []offload.Dimension{offload.FIBv4, offload.FIBv6} {
		if got := read("green.txt", d); got != (offload.Reading{Used: 6000, Total: 40960, Known: true}) {
			t.Errorf("%s = %+v", d, got)
		}
		if got := read("two-asics.txt", d); got != (offload.Reading{Used: 12000, Total: 40960, Known: true}) {
			t.Errorf("%s on two ASICs = %+v", d, got)
		}
	}
	f := &fakeRouter{tcam: fixture(t, "green.txt")}
	p, err := Profile(f.run)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := p.Reader.Read(ctx, offload.CPU); err != nil || r.Known || len(f.sent) != 0 {
		t.Errorf("cpu = %+v, %v, sent %v", r, err, f.sent)
	}
}

func TestReaderIsUnknownNotZero(t *testing.T) {
	ctx := context.Background()
	read := func(f *fakeRouter) (offload.Reading, error) {
		p, err := Profile(f.run)
		if err != nil {
			t.Fatal(err)
		}
		return p.Reader.Read(ctx, offload.FIBv4)
	}
	if r, err := read(&fakeRouter{err: errors.New("session lost")}); err == nil || r.Known {
		t.Errorf("failed run: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{tcam: "% Invalid input\n"}); err == nil || r.Known {
		t.Errorf("not a reading: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{tcam: fixture(t, "no-route-table.txt")}); err != nil || r.Known {
		t.Errorf("no route table: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{tcam: fixture(t, "zero-max.txt")}); err != nil || r.Known {
		t.Errorf("zero maximum: %+v, %v", r, err)
	}
	p, err := Profile(nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := p.Reader.Read(ctx, offload.FIBv4); err != nil || r.Known {
		t.Errorf("no runner: %+v, %v", r, err)
	}
}

// The profile never writes router config: a poll and every read send only the
// two show commands, and any other command is refused before the runner.
func TestNeverWritesRouterConfig(t *testing.T) {
	ctx := context.Background()
	f := &fakeRouter{tcam: fixture(t, "green.txt"), sdm: fixture(t, "sdm-access.txt")}
	if _, _, err := Poll(ctx, f.run); err != nil {
		t.Fatal(err)
	}
	p, err := Profile(f.run)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []offload.Dimension{offload.FIBv4, offload.FIBv6, offload.CPU} {
		if _, err := p.Reader.Read(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{cmdTCAM, cmdSDM, cmdTCAM, cmdTCAM}; !slices.Equal(f.sent, want) {
		t.Errorf("sent %q, want %q", f.sent, want)
	}
	for _, c := range []string{
		"configure terminal", "sdm prefer core", "write memory", "reload", "show running-config",
		"clear platform hardware fed switch active fwd-asic resource tcam utilization",
		cmdTCAM + " | include IP", cmdTCAM + "\nreload", " " + cmdSDM, cmdSDM + "; reload", "",
	} {
		called := false
		_, err := readOnly(func(context.Context, string) (string, error) { called = true; return "", nil })(ctx, c)
		if err == nil || called {
			t.Errorf("%q reached the router (err %v)", c, err)
		}
	}
}

func TestPollFailures(t *testing.T) {
	ctx := context.Background()
	good := func() *fakeRouter {
		return &fakeRouter{tcam: fixture(t, "green.txt"), sdm: fixture(t, "sdm-access.txt")}
	}
	rows, sdm, err := Poll(ctx, good().run)
	if err != nil || len(rows) != 8 || sdm.Template != "access" {
		t.Fatalf("Poll = %d rows, %+v, %v", len(rows), sdm, err)
	}
	if _, _, err := Poll(ctx, (&fakeRouter{err: errors.New("down")}).run); err == nil || !strings.Contains(err.Error(), cmdTCAM) {
		t.Errorf("tcam failure: %v", err)
	}
	bad := good()
	bad.sdm = "% Invalid input\n"
	if _, _, err := Poll(ctx, bad.run); err == nil {
		t.Error("bad SDM output accepted")
	}
	failSDM := func(_ context.Context, c string) (string, error) {
		if c == cmdSDM {
			return "", errors.New("down")
		}
		return fixture(t, "green.txt"), nil
	}
	if _, _, err := Poll(ctx, failSDM); err == nil || !strings.Contains(err.Error(), cmdSDM) {
		t.Errorf("sdm failure: %v", err)
	}
}

// MaxRun is Report: the profile allows reading and reports, and refuses every
// higher level, so a config that asks for dry_run or enforce is refused.
func TestProfileShape(t *testing.T) {
	p, err := Profile(nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "cisco-cat9k" || p.MaxRun != offload.Report || p.Status != offload.Partial {
		t.Fatalf("profile = %s %s %s", p.ID, p.MaxRun, p.Status)
	}
	if p.DefaultPolicy.Kind != offload.InHW || p.Miss != offload.Drop || p.Selection != offload.WithholdOnly {
		t.Errorf("default %s, miss %s, selection %s", p.DefaultPolicy.Kind, p.Miss, p.Selection)
	}
	// The sources disagree on a miss; the profile says so.
	if r := p.DefaultPolicy.Reason; !strings.Contains(r, "TAC") || !strings.Contains(r, "software fallback or drop") {
		t.Errorf("reason does not show the conflict: %q", r)
	}
	if p.Thresholds != (offload.Thresholds{Warn: 0.8, Full: 0.8}) || p.Cost != (offload.Cost{EntriesV4: 1, EntriesV6: 2}) {
		t.Errorf("thresholds %+v, cost %+v", p.Thresholds, p.Cost)
	}
	if !slices.Equal(p.Dimensions, []offload.Dimension{offload.FIBv4, offload.FIBv6}) ||
		!slices.Equal(p.PreChecks, []string{CheckEMOverflow, CheckIPv6Double, CheckAdjacencyUnread, CheckSDMReload}) {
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
      profile: cisco-cat9k
      capacity: 1000
`

// The profile is selectable by its ID, and `-check` (config.Parse) refuses
// every run level above Report: dry_run, the default, and enforce.
func TestConfigRefusesHigherRunLevels(t *testing.T) {
	for _, tc := range []struct{ name, extra, want string }{
		{"default run", "", `profile "cisco-cat9k" allows at most report, requested dry_run`},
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
	cfg, err := config.Parse([]byte(strings.Replace(labConfig, "enabled: true", "enabled: false", 1)))
	if err != nil || cfg.Mode != config.ModeObserve {
		t.Errorf("disabled block: %v", err)
	}
}
