package ncs5500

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

// The fixtures follow the layout of `show controllers npu resources all`
// (resource Name, then per NPU an OOR Summary and a Current Usage block). No
// Cisco page could be opened to copy a sample, so the layout is reconstructed
// and unverified (so are the resource names etcam and eedb), and the sizes and counts are lab values.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type fakeRouter struct {
	text string
	err  error
	sent []string
}

func (f *fakeRouter) run(_ context.Context, command string) (string, error) {
	f.sent = append(f.sent, command)
	return f.text, f.err
}

func resources(t *testing.T, name string) Resources {
	t.Helper()
	r, err := ParseResources(fixture(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func codes(a Assessment) []string {
	var out []string
	for _, f := range a.Findings {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

func TestParseResourcesGivesEveryDimension(t *testing.T) {
	r := resources(t, "green.txt")
	want := []Block{
		{Name: "lem", NPU: 0, Max: 786432, Used: 120, State: "GREEN"},
		{Name: "lpm", NPU: 0, Max: 200000, Used: 41000, State: "GREEN"},
		{Name: "etcam", NPU: 0, Max: 2097152, Used: 0, State: "GREEN"},
		{Name: "fec", NPU: 0, Max: 126976, Used: 900, State: "GREEN"},
		{Name: "ecmp_fec", NPU: 0, Max: 4096, Used: 10, State: "GREEN"},
		{Name: "eedb", NPU: 0, Max: 200000, Used: 3000, State: "GREEN"},
	}
	if !slices.Equal(r.Blocks, want) {
		t.Errorf("blocks = %+v, want %+v", r.Blocks, want)
	}
	two := resources(t, "two-npus.txt")
	if len(two.Blocks) != 2 || two.Blocks[1] != (Block{Name: "lpm", NPU: 1, Max: 200000, Used: 150000, State: "GREEN"}) {
		t.Errorf("two NPUs = %+v", two.Blocks)
	}
}

func TestParseRejectsOutputThatIsNotAReading(t *testing.T) {
	const head = "Name : lpm\nNPU-0\n"
	for _, text := range []string{
		"",
		"% Invalid input detected at '^' marker.\n",
		"NPU-0\nOOR State : GREEN\n",
		head + "Estimated Max Entries : 200000\nTotal In-Use : 5 (0 %)\n",
		head + "OOR State : GREEN\nTotal In-Use : 5 (0 %)\n",
		head + "Estimated Max Entries : 200000\nOOR State : GREEN\n",
		head + "Estimated Max Entries : many\nOOR State : GREEN\nTotal In-Use : 5 (0 %)\n",
		head + "Estimated Max Entries : 200000\nOOR State : GREEN\nTotal In-Use : -5 (0 %)\n",
		// Output cut off after a resource name has no block to judge.
		"Name : lem\nNPU-0\nEstimated Max Entries : 5\nOOR State : GREEN\nTotal In-Use : 1 (0 %)\nName : lpm\n",
		"Name : lpm\n",
		"Name : lpm\nName : lem\nNPU-0\nEstimated Max Entries : 5\nOOR State : GREEN\nTotal In-Use : 1 (0 %)\n",
		// One good block does not excuse a truncated one after it.
		head + "Estimated Max Entries : 200000\nOOR State : GREEN\nTotal In-Use : 5 (0 %)\nNPU-1\nOOR State : RED\n",
	} {
		if r, err := ParseResources(text); err == nil {
			t.Errorf("ParseResources(%q) = %+v", text, r)
		}
	}
}

// Each warning and freeze has a fixture that triggers it, and the healthy
// output triggers none.
func TestAssess(t *testing.T) {
	preCheck := []offload.Freeze{{Reason: offload.FreezePreCheck}}
	for _, tc := range []struct {
		name    string
		fixture string
		opts    Options
		codes   []string
		freezes []offload.Freeze
	}{
		{"green", "green.txt", Options{}, nil, nil},
		{"yellow state", "yellow.txt", Options{}, []string{CodeYellow}, preCheck},
		{"red state", "red.txt", Options{}, []string{CodeRed}, preCheck},
		{"green state but 85 percent in use", "yellow-by-count.txt", Options{}, []string{CodeYellow}, preCheck},
		{"green state but 96 percent in use", "red-by-count.txt", Options{}, []string{CodeRed}, preCheck},
		{"unknown state word", "unknown-state.txt", Options{}, []string{CodeUnreadable}, []offload.Freeze{{Reason: offload.FreezeMissing}}},
		{"zero maximum", "zero-max.txt", Options{}, []string{CodeUnreadable}, []offload.Freeze{{Reason: offload.FreezeInsane}}},
		{"used above max", "used-above-max.txt", Options{}, []string{CodeUsedAboveMax}, []offload.Freeze{{Reason: offload.FreezeInsane}}},
		{"ecmp fec yellow", "ecmp-yellow.txt", Options{}, []string{CheckECMPFirstPath, CodeYellow}, preCheck},
		{"ecmp fec red", "ecmp-red.txt", Options{}, []string{CheckECMPFirstPath, CodeRed}, preCheck},
		{"internet-optimized planned", "green.txt", Options{InternetOptimized: true}, []string{CheckInternetOptimized}, nil},
		{"netflow is the volume source", "green.txt", Options{NetFlowVolume: true}, []string{CheckNetFlowLossy}, nil},
		{"no lpm resource", "no-lpm.txt", Options{}, []string{CodeNoLPM}, []offload.Freeze{{Reason: offload.FreezeMissing}}},
		{"the busier NPU is below Yellow", "two-npus.txt", Options{}, nil, nil},
	} {
		a := Assess(resources(t, tc.fixture), tc.opts)
		if got := codes(a); !slices.Equal(got, tc.codes) {
			t.Errorf("%s: findings %v, want %v", tc.name, got, tc.codes)
		}
		if !slices.Equal(a.Freezes, tc.freezes) {
			t.Errorf("%s: freezes %+v, want %+v", tc.name, a.Freezes, tc.freezes)
		}
	}
	// Warnings are not freezes, and say what the vendor limit is.
	a := Assess(resources(t, "green.txt"), Options{InternetOptimized: true, NetFlowVolume: true})
	if len(a.Findings) != 2 || a.Freezes != nil {
		t.Fatalf("warnings = %+v", a)
	}
	for _, f := range a.Findings {
		if f.Freeze {
			t.Errorf("%s is a freeze", f.Code)
		}
	}
	if d := a.Findings[0].Detail; !strings.Contains(d, "reload") || !strings.Contains(d, "/23") || !strings.Contains(d, "/24") {
		t.Errorf("internet-optimized detail = %q", d)
	}
	if d := a.Findings[1].Detail; !strings.Contains(d, "133") || !strings.Contains(d, "200") {
		t.Errorf("netflow detail = %q", d)
	}
}

// The freeze line is Cisco's Yellow: 799 of 1000 does not freeze, 800 does,
// and 950 is Red.
func TestFreezeLines(t *testing.T) {
	at := func(used uint64) Assessment {
		return Assess(Resources{Blocks: []Block{{Name: "lpm", Max: 1000, Used: used, State: "GREEN"}}}, Options{})
	}
	if a := at(799); len(a.Findings) != 0 {
		t.Errorf("799 of 1000: %+v", a.Findings)
	}
	if got := codes(at(800)); !slices.Equal(got, []string{CodeYellow}) {
		t.Errorf("800 of 1000: %v", got)
	}
	if got := codes(at(949)); !slices.Equal(got, []string{CodeYellow}) {
		t.Errorf("949 of 1000: %v", got)
	}
	if got := codes(at(950)); !slices.Equal(got, []string{CodeRed}) {
		t.Errorf("950 of 1000: %v", got)
	}
}

func TestReaderGivesLPMOfTheBusiestNPU(t *testing.T) {
	ctx := context.Background()
	read := func(name string, d offload.Dimension) offload.Reading {
		f := &fakeRouter{text: fixture(t, name)}
		p, err := Profile(Options{}, f.run)
		if err != nil {
			t.Fatal(err)
		}
		r, err := p.Reader.Read(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, d := range []offload.Dimension{offload.FIBv4, offload.FIBv6} {
		if got := read("green.txt", d); got != (offload.Reading{Used: 41000, Total: 200000, Known: true}) {
			t.Errorf("%s = %+v", d, got)
		}
		if got := read("two-npus.txt", d); got != (offload.Reading{Used: 150000, Total: 200000, Known: true}) {
			t.Errorf("%s on two NPUs = %+v", d, got)
		}
	}
	f := &fakeRouter{text: fixture(t, "green.txt")}
	p, err := Profile(Options{}, f.run)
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
		p, err := Profile(Options{}, f.run)
		if err != nil {
			t.Fatal(err)
		}
		return p.Reader.Read(ctx, offload.FIBv4)
	}
	if r, err := read(&fakeRouter{err: errors.New("session lost")}); err == nil || r.Known {
		t.Errorf("failed run: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{text: "% Invalid input\n"}); err == nil || r.Known {
		t.Errorf("not a reading: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{text: fixture(t, "zero-max.txt")}); err != nil || r.Known {
		t.Errorf("zero maximum: %+v, %v", r, err)
	}
	// A router with no lpm resource in the output gives no reading.
	noLPM := strings.Replace(fixture(t, "green.txt"), "Name                            : lpm", "Name                            : other", 1)
	if r, err := read(&fakeRouter{text: noLPM}); err != nil || r.Known {
		t.Errorf("no lpm: %+v, %v", r, err)
	}
	p, err := Profile(Options{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := p.Reader.Read(ctx, offload.FIBv4); err != nil || r.Known {
		t.Errorf("no runner: %+v, %v", r, err)
	}
}

// The profile never writes router config: a poll and every read send only the
// one show command, and any other command is refused before the runner.
func TestNeverWritesRouterConfig(t *testing.T) {
	ctx := context.Background()
	f := &fakeRouter{text: fixture(t, "green.txt")}
	opts := Options{Location: "0/RP0/CPU0"}
	if _, err := Poll(ctx, f.run, opts); err != nil {
		t.Fatal(err)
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
	const cmd = "show controllers npu resources all location 0/RP0/CPU0"
	if want := []string{cmd, cmd, cmd}; !slices.Equal(f.sent, want) {
		t.Errorf("sent %q, want %q", f.sent, want)
	}
	for _, c := range []string{
		"configure", "hw-module profile route scale internet-optimized", "commit", "reload location all",
		"clear controllers npu resources", "show controllers npu resources all | reload",
		"show controllers npu resources all\ncommit", " show controllers npu resources all",
		"show controllers npu resources all location 0/RP0/CPU0; reload", "show running-config",
	} {
		called := false
		_, err := readOnly(func(context.Context, string) (string, error) { called = true; return "", nil })(ctx, c)
		if err == nil || called {
			t.Errorf("%q reached the router (err %v)", c, err)
		}
	}
	if _, err := readOnly((&fakeRouter{}).run)(ctx, "show controllers npu resources all"); err != nil {
		t.Errorf("the command without a location: %v", err)
	}
}

func TestOptionsAreChecked(t *testing.T) {
	for _, o := range []Options{
		{Location: "0/RP0/CPU0; reload"},
		{Location: "0/RP0/CPU0\ncommit"},
		{Location: "all"},
		{Location: "RP0"},
	} {
		if _, err := Profile(o, nil); err == nil {
			t.Errorf("Profile(%+v) accepted", o)
		}
		if _, err := Poll(context.Background(), (&fakeRouter{}).run, o); err == nil {
			t.Errorf("Poll(%+v) accepted", o)
		}
	}
	for _, o := range []Options{{}, {Location: "0/RP0/CPU0"}, {Location: "0/12/CPU0"}} {
		if _, err := Profile(o, nil); err != nil {
			t.Errorf("Profile(%+v): %v", o, err)
		}
	}
}

func TestPollFailsOnBadCommand(t *testing.T) {
	ctx := context.Background()
	if _, err := Poll(ctx, (&fakeRouter{err: errors.New("down")}).run, Options{}); err == nil || !strings.Contains(err.Error(), cmdResources) {
		t.Errorf("run failure: %v", err)
	}
	if r, err := Poll(ctx, (&fakeRouter{text: "% Invalid input\n"}).run, Options{}); err == nil {
		t.Errorf("bad output accepted: %+v", r)
	}
}

// MaxRun is Report: the profile allows reading and reports, and refuses every
// higher level, so a config that asks for dry_run or enforce is refused.
func TestProfileShape(t *testing.T) {
	p, err := Profile(Options{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "cisco-ncs5500" || p.MaxRun != offload.Report || p.Status != offload.Partial {
		t.Fatalf("profile = %s %s %s", p.ID, p.MaxRun, p.Status)
	}
	if p.DefaultPolicy.Kind != offload.InHW || p.Miss != offload.Drop || p.Selection != offload.WithholdOnly {
		t.Errorf("default %s, miss %s, selection %s", p.DefaultPolicy.Kind, p.Miss, p.Selection)
	}
	if p.Thresholds != (offload.Thresholds{Warn: 0.8, Full: 0.95}) {
		t.Errorf("thresholds = %+v", p.Thresholds)
	}
	if !slices.Equal(p.Dimensions, []offload.Dimension{offload.FIBv4, offload.FIBv6}) ||
		!slices.Equal(p.PreChecks, []string{CheckECMPFirstPath, CheckInternetOptimized, CheckNetFlowLossy}) {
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
      profile: cisco-ncs5500
      capacity: 1000
`

// The profile is selectable by its ID, and `-check` (config.Parse) refuses
// every run level above Report: dry_run, the default, and enforce.
func TestConfigRefusesHigherRunLevels(t *testing.T) {
	for _, tc := range []struct{ name, extra, want string }{
		{"default run", "", `profile "cisco-ncs5500" allows at most report, requested dry_run`},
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
