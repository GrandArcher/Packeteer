package junosqfx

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

// The fixtures follow the Type, Max, Used, Free, % free layout of the
// Juniper `show pfe route summary hw` reference. The sample block of that
// page could not be copied, so the header lines (Slot, Unit, Profile active)
// and the row spellings are reconstructed and unverified, and the sizes are
// lab values.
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

func table(t *testing.T, name string) Table {
	t.Helper()
	tb, err := ParseTable(fixture(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func codes(a Assessment) []string {
	var out []string
	for _, f := range a.Findings {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

func TestParseTable(t *testing.T) {
	tb := table(t, "summary-ok.txt")
	if tb.Profile != "l3-profile" || len(tb.Rows) != 6 {
		t.Fatalf("profile %q, %d rows", tb.Profile, len(tb.Rows))
	}
	want := map[int]Row{
		0: {Type: "ipv4 host", Max: 212992, Used: 1204},
		1: {Type: "ipv4 lpm", Max: 16384, Used: 9123},
		3: {Type: "ipv6 lpm(< 64)", Max: 8192, Used: 1520},
		4: {Type: "ipv6 lpm(> 64)", Max: 1024, Used: 12},
	}
	for i, r := range want {
		if tb.Rows[i] != r {
			t.Errorf("row %d = %+v, want %+v", i, tb.Rows[i], r)
		}
	}
	// A display bug can print a negative Free and % free beside Used above
	// Max; the row must still reach Assess and freeze.
	neg, err := ParseTable("IPv4 LPM 16384 16890 -506 -3.09\n")
	if err != nil || len(neg.Rows) != 1 || neg.Rows[0].Used != 16890 {
		t.Fatalf("negative free = %+v, %v", neg, err)
	}
	if a := Assess(neg, Options{}); !slices.Equal(codes(a), []string{CodeUsedAboveMax}) {
		t.Errorf("negative free findings = %v", codes(a))
	}
	lp := table(t, "summary-lpm-profile.txt")
	if lp.Profile != "lpm-profile" || len(lp.Rows) != 3 {
		t.Errorf("lpm-profile table = %+v", lp)
	}
	// Output with no profile line still parses; the profile is just unknown.
	bare, err := ParseTable("IPv4 LPM 16384 10 16374 99.94\n")
	if err != nil || bare.Profile != "" || len(bare.Rows) != 1 {
		t.Errorf("bare = %+v, %v", bare, err)
	}
}

func TestParseRejectsOutputThatIsNotAReading(t *testing.T) {
	for _, text := range []string{
		"",
		"error: syntax error, expecting <command>\n",
		"Type Max Used Free % free\n------\n",
		"IPv4 LPM sixteen 10 16374 99.94\n",
		// One good row does not excuse an LPM or host row that cannot be read.
		"IPv4 Host 147456 10 147446 99.99\nIPv4 LPM 16384 abc 16374 99.94\n",
		"IPv4 LPM 16384 -5 16389 100.03\n",
		// A truncated LPM or host row is an error, not a skipped row.
		"IPv4 Host 147456 10 147446 99.99\nIPv4 LPM 16384 9123 7261\n",
		"IPv4 LPM 16384 15000\n",
		"IPv6 Host 106496 310\nIPv4 LPM 16384 5 16379 99.97\n",
	} {
		if tb, err := ParseTable(text); err == nil {
			t.Errorf("ParseTable(%q) = %+v", text, tb)
		}
	}
}

// Each warning and freeze has a fixture that triggers it, and the healthy
// table triggers none.
func TestAssess(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fixture string
		opts    Options
		codes   []string
		freezes []offload.Freeze
	}{
		{"healthy", "summary-ok.txt", Options{UFTProfile: "l3-profile"}, nil, nil},
		{"configured differs from the active lpm-profile", "summary-lpm-profile.txt", Options{UFTProfile: "l3-profile"}, []string{CheckUFTProfile}, nil},
		{"profile change warns", "summary-ok.txt", Options{UFTProfile: "lpm-profile"}, []string{CheckUFTProfile}, nil},
		{"lpm at 80 percent", "summary-lpm-80.txt", Options{}, []string{CodeTableFull},
			[]offload.Freeze{{Reason: offload.FreezePreCheck, Dimension: offload.FIBv4}}},
		{"host table full", "summary-host-full.txt", Options{}, []string{CodeTableFull},
			[]offload.Freeze{{Reason: offload.FreezePreCheck}}},
		{"ipv6 lpm full", "summary-v6-full.txt", Options{}, []string{CodeTableFull},
			[]offload.Freeze{{Reason: offload.FreezePreCheck, Dimension: offload.FIBv6}}},
		{"no ipv4 lpm row", "summary-no-lpm.txt", Options{}, []string{CodeNoLPM},
			[]offload.Freeze{{Reason: offload.FreezeMissing, Dimension: offload.FIBv4}}},
		{"used above max", "summary-used-above-max.txt", Options{}, []string{CodeUsedAboveMax},
			[]offload.Freeze{{Reason: offload.FreezeInsane, Dimension: offload.FIBv4}}},
	} {
		a := Assess(table(t, tc.fixture), tc.opts)
		if got := codes(a); !slices.Equal(got, tc.codes) {
			t.Errorf("%s: findings %v, want %v", tc.name, got, tc.codes)
		}
		if !slices.Equal(a.Freezes, tc.freezes) {
			t.Errorf("%s: freezes %+v, want %+v", tc.name, a.Freezes, tc.freezes)
		}
	}
	// A warning is not a freeze.
	a := Assess(table(t, "summary-ok.txt"), Options{UFTProfile: "lpm-profile"})
	if len(a.Findings) != 1 || a.Findings[0].Freeze || !strings.Contains(a.Findings[0].Detail, "restarts the PFE") {
		t.Errorf("profile warning = %+v", a.Findings)
	}
}

// 79.9% does not freeze; the line is at 80%.
func TestFreezeLine(t *testing.T) {
	below := Table{Rows: []Row{{Type: "ipv4 lpm", Max: 1000, Used: 799}}}
	at := Table{Rows: []Row{{Type: "ipv4 lpm", Max: 1000, Used: 800}}}
	if a := Assess(below, Options{}); len(a.Findings) != 0 {
		t.Errorf("799 of 1000: %+v", a.Findings)
	}
	if a := Assess(at, Options{}); len(a.Freezes) != 1 {
		t.Errorf("800 of 1000: %+v", a.Findings)
	}
}

func TestReaderGivesLPMDimensions(t *testing.T) {
	f := &fakeRouter{text: fixture(t, "summary-ok.txt")}
	p, err := Profile(Options{}, f.run)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	v4, err := p.Reader.Read(ctx, offload.FIBv4)
	if err != nil || v4 != (offload.Reading{Used: 9123, Total: 16384, Known: true}) {
		t.Errorf("fib_v4 = %+v, %v", v4, err)
	}
	// Both IPv6 LPM rows (up to /64 and above) are one dimension.
	v6, err := p.Reader.Read(ctx, offload.FIBv6)
	if err != nil || v6 != (offload.Reading{Used: 1532, Total: 9216, Known: true}) {
		t.Errorf("fib_v6 = %+v, %v", v6, err)
	}
	n := len(f.sent)
	if r, err := p.Reader.Read(ctx, offload.CPU); err != nil || r.Known || len(f.sent) != n {
		t.Errorf("cpu = %+v, %v, sent %v", r, err, f.sent)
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
	if r, err := read(&fakeRouter{text: "error: invalid command\n"}, offload.FIBv4); err == nil || r.Known {
		t.Errorf("not a table: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{text: "IPv4 LPM 0 0 0 0.00\n"}, offload.FIBv4); err != nil || r.Known {
		t.Errorf("zero maximum: %+v, %v", r, err)
	}
	if r, err := read(&fakeRouter{text: "IPv4 LPM 16384 5 16379 99.97\n"}, offload.FIBv6); err != nil || r.Known {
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

// The profile never writes router config: a poll and every read send only the
// one show command, and any other command is refused before the runner.
func TestNeverWritesRouterConfig(t *testing.T) {
	ctx := context.Background()
	f := &fakeRouter{text: fixture(t, "summary-ok.txt")}
	if _, err := Poll(ctx, f.run, Options{UFTProfile: "l3-profile"}); err != nil {
		t.Fatal(err)
	}
	p, err := Profile(Options{}, f.run)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []offload.Dimension{offload.FIBv4, offload.FIBv6, offload.CPU} {
		if _, err := p.Reader.Read(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{cmdSummary, cmdSummary, cmdSummary}
	if cmdSummary != "show pfe route summary hw" || !slices.Equal(f.sent, want) {
		t.Errorf("sent %q, want %q", f.sent, want)
	}
	for _, cmd := range []string{
		"configure", "set forwarding-options chassis profile-name lpm-profile", "commit",
		"request system reboot", "clear pfe statistics", "show pfe route summary hw | request system reboot",
		"show pfe route summary hw\ncommit", " show pfe route summary hw", "show chassis forwarding-options",
	} {
		called := false
		_, err := readOnly(func(context.Context, string) (string, error) { called = true; return "", nil })(ctx, cmd)
		if err == nil || called {
			t.Errorf("%q reached the router (err %v)", cmd, err)
		}
	}
}

func TestOptionsAreChecked(t *testing.T) {
	for _, o := range []Options{
		{UFTProfile: "l3-profile; commit"},
		{UFTProfile: "l3-profile\ncommit"},
		{UFTProfile: "L3"},
		{UFTProfile: "-x"},
	} {
		if _, err := Profile(o, nil); err == nil {
			t.Errorf("Profile(%+v) accepted", o)
		}
		if _, err := Poll(context.Background(), (&fakeRouter{}).run, o); err == nil {
			t.Errorf("Poll(%+v) accepted", o)
		}
	}
	for _, o := range []Options{{}, {UFTProfile: "l2-profile-three"}, {UFTProfile: "lpm-profile"}} {
		if _, err := Profile(o, nil); err != nil {
			t.Errorf("Profile(%+v): %v", o, err)
		}
	}
}

func TestPollFailsOnBadCommand(t *testing.T) {
	ctx := context.Background()
	if _, err := Poll(ctx, (&fakeRouter{err: errors.New("down")}).run, Options{}); err == nil || !strings.Contains(err.Error(), cmdSummary) {
		t.Errorf("run failure: %v", err)
	}
	if tb, err := Poll(ctx, (&fakeRouter{text: "error: syntax\n"}).run, Options{}); err == nil {
		t.Errorf("bad table accepted: %+v", tb)
	}
}

// MaxRun is Report: the profile allows reading and reports, and refuses every
// higher level, so a config that asks for dry_run or enforce is refused.
func TestProfileShape(t *testing.T) {
	p, err := Profile(Options{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "junos-qfx" || p.MaxRun != offload.Report || p.Status != offload.Partial {
		t.Fatalf("profile = %s %s %s", p.ID, p.MaxRun, p.Status)
	}
	if p.DefaultPolicy.Kind != offload.InHW || p.Miss != offload.Drop || p.Selection != offload.WithholdOnly {
		t.Errorf("default %s, miss %s, selection %s", p.DefaultPolicy.Kind, p.Miss, p.Selection)
	}
	if p.Thresholds != (offload.Thresholds{Warn: 0.8, Full: 0.8}) {
		t.Errorf("thresholds = %+v", p.Thresholds)
	}
	if !slices.Equal(p.Dimensions, []offload.Dimension{offload.FIBv4, offload.FIBv6}) || !slices.Equal(p.PreChecks, []string{CheckUFTProfile}) {
		t.Errorf("dimensions %v, pre-checks %v", p.Dimensions, p.PreChecks)
	}
	// The FPC crash is on the profile with its swap-rate cap.
	if len(p.KnownBad) != 1 || !strings.Contains(p.KnownBad[0].Reason, "KB94708") || !strings.Contains(p.KnownBad[0].Reason, "6 per minute") {
		t.Errorf("known bad = %+v", p.KnownBad)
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
      profile: junos-qfx
      capacity: 1000
`

// The profile is selectable by its ID, and `-check` (config.Parse) refuses
// every run level above Report: dry_run, the default, and enforce.
func TestConfigRefusesHigherRunLevels(t *testing.T) {
	for _, tc := range []struct{ name, extra, want string }{
		{"default run", "", `profile "junos-qfx" allows at most report, requested dry_run`},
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
