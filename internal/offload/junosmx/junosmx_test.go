package junosmx

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/GrandArcher/Packeteer/internal/config"
	"github.com/GrandArcher/Packeteer/internal/offload"
)

// The fixtures follow the field list of the Juniper `show system
// resource-monitor fpc` reference (Slot #, PFE #, Heap, Encap, NH and Filter /
// FW % free, the three Free ... Memory Watermark lines and the asterisk), and
// the Destination column of `show route forwarding-table`. The vendor pages'
// sample blocks could not be copied, so the spacing, the NA spelling and the
// header lines are reconstructed and unverified, and every number is a lab
// value.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type fakeRouter struct {
	text map[string]string
	err  error
	sent []string
}

func (f *fakeRouter) run(_ context.Context, command string) (string, error) {
	f.sent = append(f.sent, command)
	return f.text[command], f.err
}

func monitor(t *testing.T, name string) Monitor {
	t.Helper()
	m, err := ParseMonitor(fixture(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func codes(a Assessment) []string {
	var out []string
	for _, f := range a.Findings {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

func TestParseMonitor(t *testing.T) {
	m := monitor(t, "monitor-heap-low.txt")
	for r, want := range map[region]int{regionHeap: 20, regionNH: 20, regionFilter: 20} {
		if m.Marks[r] != (Mark{Pct: want, Set: true}) {
			t.Errorf("%s watermark = %+v", r, m.Marks[r])
		}
	}
	if len(m.Rows) != 2 {
		t.Fatalf("%d rows", len(m.Rows))
	}
	r := m.Rows[1]
	if r.Slot != 1 || r.PFE != 1 ||
		r.Free[regionHeap] != (Free{Pct: 18, Known: true, Reached: true}) ||
		r.Free[regionEncap] != (Free{}) ||
		r.Free[regionNH] != (Free{Pct: 70, Known: true}) ||
		r.Free[regionFilter] != (Free{Pct: 81, Known: true}) {
		t.Errorf("row = %+v", r)
	}
}

func TestParseMonitorRejectsOutputThatIsNotAReading(t *testing.T) {
	for _, text := range []string{
		"",
		"error: invalid command\n",
		"                Free Heap Memory Watermark : 20\n",
		"1        0        65            NA                 72\n",
		"1        0        65            NA                 72              80    9\n",
		"1        0        65            NA                 xx              80\n",
		"1        x        65            NA                 72              80\n",
		"1        0        6.5           NA                 72              80\n",
	} {
		if m, err := ParseMonitor(text); err == nil {
			t.Errorf("accepted %q: %+v", text, m)
		}
	}
}

func TestAssessMonitor(t *testing.T) {
	for _, tc := range []struct {
		file   string
		codes  []string
		freeze []offload.Freeze
	}{
		{"monitor-ok.txt", nil, nil},
		{"monitor-heap-low.txt", []string{CodeWatermark}, []offload.Freeze{{Reason: offload.FreezePreCheck}}},
		{"monitor-nh-at-watermark.txt", []string{CodeWatermark}, []offload.Freeze{{Reason: offload.FreezePreCheck}}},
		{"monitor-filter-low.txt", []string{CodeWatermark}, []offload.Freeze{{Reason: offload.FreezePreCheck}}},
		{"monitor-nh-na.txt", []string{CodeMemoryUnreadable}, []offload.Freeze{{Reason: offload.FreezeMissing}}},
		{"monitor-above-100.txt", []string{CodePercentAbove100}, []offload.Freeze{{Reason: offload.FreezeInsane}}},
		{"monitor-no-filter-watermark.txt", []string{CodeWatermarkMissing}, []offload.Freeze{{Reason: offload.FreezeMissing}}},
	} {
		a := AssessMonitor(monitor(t, tc.file))
		if got := codes(a); !slices.Equal(got, tc.codes) {
			t.Errorf("%s: codes %v, want %v (%+v)", tc.file, got, tc.codes, a.Findings)
		}
		if !slices.Equal(a.Freezes, tc.freeze) {
			t.Errorf("%s: freezes %+v, want %+v", tc.file, a.Freezes, tc.freeze)
		}
	}
}

// The freeze line is the router's watermark: one point above it passes, the
// watermark itself freezes, and an asterisk freezes whatever the number says.
func TestWatermarkLine(t *testing.T) {
	mk := func(free Free) Monitor {
		row := Row{Free: [numRegions]Free{{Pct: 90, Known: true}, {}, {Pct: 90, Known: true}, {Pct: 90, Known: true}}}
		row.Free[regionNH] = free
		return Monitor{
			Marks: [numRegions]Mark{regionHeap: {20, true}, regionNH: {20, true}, regionFilter: {20, true}},
			Rows:  []Row{row},
		}
	}
	if a := AssessMonitor(mk(Free{Pct: 21, Known: true})); len(a.Findings) != 0 {
		t.Errorf("21 free over 20: %+v", a.Findings)
	}
	if a := AssessMonitor(mk(Free{Pct: 20, Known: true})); len(a.Freezes) != 1 {
		t.Errorf("20 free at 20: %+v", a.Findings)
	}
	if a := AssessMonitor(mk(Free{Pct: 90, Known: true, Reached: true})); len(a.Freezes) != 1 {
		t.Errorf("asterisk: %+v", a.Findings)
	}
	m := mk(Free{Pct: 90, Known: true})
	m.Marks[regionNH].Pct = 101
	if got := codes(AssessMonitor(m)); !slices.Contains(got, CodePercentAbove100) {
		t.Errorf("watermark 101: %v", got)
	}
}

func TestPollMonitor(t *testing.T) {
	ctx := context.Background()
	f := &fakeRouter{text: map[string]string{cmdMonitor: fixture(t, "monitor-ok.txt")}}
	m, err := PollMonitor(ctx, f.run)
	if err != nil || len(m.Rows) != 2 || !slices.Equal(f.sent, []string{cmdMonitor}) {
		t.Fatalf("%+v, %v, sent %q", m, err, f.sent)
	}
	if _, err := PollMonitor(ctx, (&fakeRouter{err: errors.New("down")}).run); err == nil || !strings.Contains(err.Error(), cmdMonitor) {
		t.Errorf("run failure: %v", err)
	}
	if m, err := PollMonitor(ctx, (&fakeRouter{}).run); err == nil {
		t.Errorf("empty output accepted: %+v", m)
	}
}

func TestParseForwarding(t *testing.T) {
	for file, want := range map[string][]string{
		"fwd-installed.txt":     {"192.0.2.0/24"},
		"fwd-installed-v6.txt":  {"2001:db8::/32"},
		"fwd-host.txt":          {"203.0.113.7/32"},
		"fwd-absent.txt":        nil,
		"fwd-covering-only.txt": {"192.0.2.0/24"},
	} {
		got, err := ParseForwarding(fixture(t, file))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		var gs []string
		for _, p := range got {
			gs = append(gs, p.String())
		}
		if !slices.Equal(gs, want) {
			t.Errorf("%s: %v, want %v", file, gs, want)
		}
	}
	bare, err := ParseForwarding("Destination Type RtRef Next hop Type Index NhRef Netif\n203.0.113.7  user 0 x ucst 1 1 et-0/0/1.0\ndefault perm 0 rjct 36 1\n")
	if err != nil || len(bare) != 1 || bare[0] != netip.MustParsePrefix("203.0.113.7/32") {
		t.Errorf("bare host address = %v, %v", bare, err)
	}
	for _, text := range []string{"", "error: syntax error\n", "192.0.2.0/24 user 0\n"} {
		if _, err := ParseForwarding(text); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestPollRoutes(t *testing.T) {
	ctx := context.Background()
	v4 := netip.MustParsePrefix("192.0.2.0/24")
	v6 := netip.MustParsePrefix("2001:db8::/32")
	f := &fakeRouter{text: map[string]string{
		cmdForwarding + "192.0.2.0/24":  fixture(t, "fwd-installed.txt"),
		cmdForwarding + "2001:db8::/32": fixture(t, "fwd-installed-v6.txt"),
	}}
	checks, err := PollRoutes(ctx, f.run, []netip.Prefix{v4, v6})
	if err != nil || len(checks) != 2 || !checks[0].Installed || !checks[1].Installed {
		t.Fatalf("%+v, %v", checks, err)
	}
	if a := AssessRoutes(checks); len(a.Findings) != 0 || len(a.Freezes) != 0 {
		t.Errorf("installed routes: %+v", a)
	}

	// An absent prefix freezes, and a covering route does not stand in for it.
	for file, p := range map[string]netip.Prefix{
		"fwd-absent.txt":        v4,
		"fwd-covering-only.txt": netip.MustParsePrefix("192.0.2.0/25"),
	} {
		f := &fakeRouter{text: map[string]string{cmdForwarding + p.String(): fixture(t, file)}}
		checks, err := PollRoutes(ctx, f.run, []netip.Prefix{p})
		if err != nil || checks[0].Installed {
			t.Fatalf("%s: %+v, %v", file, checks, err)
		}
		a := AssessRoutes(checks)
		if got := codes(a); !slices.Equal(got, []string{CheckRoutesInstalled}) ||
			!slices.Equal(a.Freezes, []offload.Freeze{{Reason: offload.FreezePreCheck, Dimension: offload.FIBv4}}) {
			t.Errorf("%s: %+v", file, a)
		}
	}
	// A missing IPv6 route freezes the IPv6 dimension.
	f6 := &fakeRouter{text: map[string]string{cmdForwarding + "2001:db8::/32": fixture(t, "fwd-absent.txt")}}
	c6, err := PollRoutes(ctx, f6.run, []netip.Prefix{v6})
	if err != nil || !slices.Equal(AssessRoutes(c6).Freezes, []offload.Freeze{{Reason: offload.FreezePreCheck, Dimension: offload.FIBv6}}) {
		t.Errorf("v6: %+v, %v", c6, err)
	}
}

func TestPollRoutesIsAnErrorNotInstalled(t *testing.T) {
	ctx := context.Background()
	v4 := netip.MustParsePrefix("192.0.2.0/24")
	if _, err := PollRoutes(ctx, (&fakeRouter{}).run, nil); err == nil {
		t.Error("no prefix accepted")
	}
	if _, err := PollRoutes(ctx, (&fakeRouter{err: errors.New("down")}).run, []netip.Prefix{v4}); err == nil {
		t.Error("run failure accepted")
	}
	if c, err := PollRoutes(ctx, (&fakeRouter{text: map[string]string{cmdForwarding + "192.0.2.0/24": "error: syntax\n"}}).run, []netip.Prefix{v4}); err == nil {
		t.Errorf("not a table accepted: %+v", c)
	}
	for _, p := range []netip.Prefix{{}, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"), netip.MustParsePrefix("192.0.2.5/24")} {
		f := &fakeRouter{}
		if _, err := PollRoutes(ctx, f.run, []netip.Prefix{p}); err == nil || len(f.sent) != 0 {
			t.Errorf("%v: err %v, sent %q", p, err, f.sent)
		}
	}
}

// The profiles never write router config: polls send only the two show
// commands, and any other command is refused before the runner.
func TestNeverWritesRouterConfig(t *testing.T) {
	ctx := context.Background()
	f := &fakeRouter{text: map[string]string{
		cmdMonitor:                     fixture(t, "monitor-ok.txt"),
		cmdForwarding + "192.0.2.0/24": fixture(t, "fwd-installed.txt"),
	}}
	if _, err := PollMonitor(ctx, f.run); err != nil {
		t.Fatal(err)
	}
	if _, err := PollRoutes(ctx, f.run, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}); err != nil {
		t.Fatal(err)
	}
	want := []string{"show system resource-monitor fpc", "show route forwarding-table destination 192.0.2.0/24"}
	if !slices.Equal(f.sent, want) {
		t.Errorf("sent %q, want %q", f.sent, want)
	}
	for _, cmd := range []string{
		"configure", "set system resource-monitor free-heap-memory-watermark 10", "commit",
		"request system reboot", "clear pfe statistics",
		"show system resource-monitor fpc | request system reboot",
		"show system resource-monitor fpc\ncommit", " show system resource-monitor fpc",
		"show system resource-monitor summary",
		"show route forwarding-table", "show route forwarding-table destination 0.0.0.0/0",
		"show route forwarding-table destination 192.0.2.0/24; commit",
		"show route forwarding-table destination 192.0.2.0/24\ncommit",
		"show route forwarding-table destination 192.0.2.7/24",
		"show route forwarding-table destination default",
		"set routing-options forwarding-table destination 192.0.2.0/24",
	} {
		called := false
		_, err := readOnly(func(context.Context, string) (string, error) { called = true; return "", nil })(ctx, cmd)
		if err == nil || called {
			t.Errorf("%q reached the router (err %v)", cmd, err)
		}
	}
}

func TestProfileShape(t *testing.T) {
	mx, err := MXProfile()
	if err != nil {
		t.Fatal(err)
	}
	ptx, err := PTXProfile()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []offload.Profile{mx, ptx} {
		if p.MaxRun != offload.Report || p.Status != offload.Partial || p.Reader != nil || len(p.Dimensions) != 0 {
			t.Errorf("%s: max %s, status %s, reader %v, dimensions %v", p.ID, p.MaxRun, p.Status, p.Reader, p.Dimensions)
		}
		if p.DefaultPolicy.Kind != offload.InHW || p.Miss != offload.Unknown || p.Selection != offload.WithholdOnly {
			t.Errorf("%s: default %s, miss %s, selection %s", p.ID, p.DefaultPolicy.Kind, p.Miss, p.Selection)
		}
		for _, level := range []offload.RunLevel{offload.Refuse, offload.Report} {
			if got, err := offload.CheckRun(p, level); err != nil || got != level {
				t.Errorf("%s CheckRun(%s) = %s, %v", p.ID, level, got, err)
			}
		}
		for _, level := range []offload.RunLevel{offload.DryRun, offload.Enforce} {
			if _, err := offload.CheckRun(p, level); !errors.Is(err, offload.ErrRefused) {
				t.Errorf("%s CheckRun(%s) = %v, want a refusal", p.ID, level, err)
			}
		}
	}
	if mx.ID != "junos-mx" || ptx.ID != "junos-ptx" {
		t.Errorf("ids %s, %s", mx.ID, ptx.ID)
	}
	if len(mx.PreChecks) != 0 || !slices.Equal(ptx.PreChecks, []string{CheckRoutesInstalled}) {
		t.Errorf("pre-checks mx %v, ptx %v", mx.PreChecks, ptx.PreChecks)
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
	for _, id := range []string{MXID, PTXID} {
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
			t.Errorf("%s disabled block: %v", id, err)
		}
	}
}
