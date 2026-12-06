package mikrotik

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/GrandArcher/Packeteer/internal/config"
	"github.com/GrandArcher/Packeteer/internal/offload"
	"github.com/GrandArcher/Packeteer/internal/plugins/routercheck/routeros"
)

// dx7335Healthy is a CRS812-like router on RouterOS 7.20.1 with a mid-size
// table. It raises only the standing findings: the software-support notice
// and the missing volume source.
func dx7335Healthy() routeros.L3HW {
	l := healthy()
	l.Version = "7.20.1"
	l.Advanced = nil
	l.Monitor = routeros.Monitor{
		State: "ok", IPv4RoutesTotal: 120500, IPv4RoutesHW: 120000, IPv4RoutesCPU: 500, IPv4Hosts: 800,
		IPv6RoutesTotal: 9000, IPv6RoutesHW: 9000, NexthopCap: 16384, NexthopUsage: 210,
	}
	return l
}

var dx7335Standing = []string{CodeNoVolumeSource, CodeDevSoftware}

func TestDX7335ProfileShipsAtReport(t *testing.T) {
	p, err := DX7335Profile(nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "mikrotik-l3hw-dx7335" || p.Status != offload.Partial || p.MaxRun != offload.Report ||
		p.DefaultPolicy.Kind != offload.OutOfHW || p.Miss != offload.CPUPunt || p.Selection != offload.CommunitySnippet {
		t.Errorf("profile = %+v", p)
	}
	if want := []offload.Dimension{offload.FIBv4, offload.FIBv6, offload.NextHops}; !slices.Equal(p.Dimensions, want) {
		t.Errorf("dimensions = %v", p.Dimensions)
	}
	lpm, _ := Profile(Options{}, nil)
	if p.Thresholds != lpm.Thresholds || p.Timing != lpm.Timing || !slices.Equal(p.PreChecks, lpm.PreChecks) {
		t.Errorf("thresholds %+v timing %+v pre-checks %v differ from the LPM profile", p.Thresholds, p.Timing, p.PreChecks)
	}
	if got, err := offload.CheckRun(p, offload.Report); err != nil || got != offload.Report {
		t.Errorf("report: %v %v", got, err)
	}
	for _, lvl := range []offload.RunLevel{offload.DryRun, offload.Enforce} {
		if _, err := offload.CheckRun(p, lvl); !errors.Is(err, offload.ErrRefused) {
			t.Errorf("%s: err = %v, want refused", lvl, err)
		}
	}
}

// The documented dimensions of the chip: up to 240K IPv4 and 40K IPv6 routes
// and 16K next hops. Hosts are in the FDB, so they do not count as routes.
func TestDX7335ReaderDimensions(t *testing.T) {
	l := dx7335Healthy()
	p, err := DX7335Profile(func() (Snapshot, bool) { return Snapshot{L3HW: l}, true })
	if err != nil {
		t.Fatal(err)
	}
	want := map[offload.Dimension]offload.Reading{
		offload.FIBv4:    {Used: 120000, Total: 240000, Known: true},
		offload.FIBv6:    {Used: 9000, Total: 40000, Known: true},
		offload.NextHops: {Used: 210, Total: 16384, Known: true},
	}
	for d, w := range want {
		got, err := p.Reader.Read(context.Background(), d)
		if err != nil || got != w {
			t.Errorf("%s = %+v, %v, want %+v", d, got, err, w)
		}
	}
	if got, _ := p.Reader.Read(context.Background(), offload.CPU); got.Known {
		t.Errorf("a dimension the profile does not list is known: %+v", got)
	}
}

func TestDX7335ReaderUnknownIsNeverZero(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*routeros.L3HW)
		dim    offload.Dimension
	}{
		{"not applicable", func(l *routeros.L3HW) { l.Applicable = false }, offload.FIBv4},
		{"empty monitor", func(l *routeros.L3HW) { l.Monitor = routeros.Monitor{State: "ok"} }, offload.FIBv4},
		{"negative routes", func(l *routeros.L3HW) { l.Monitor.IPv4RoutesHW = -1 }, offload.FIBv4},
		{"ipv6-hw off", func(l *routeros.L3HW) { l.Settings.IPv6HW = false }, offload.FIBv6},
		{"no next-hop fields", func(l *routeros.L3HW) { l.Monitor.NexthopCap, l.Monitor.NexthopUsage = 0, 0 }, offload.NextHops},
	}
	for _, c := range cases {
		l := dx7335Healthy()
		c.mutate(&l)
		if got := dx7335Reading(l, c.dim); got.Known {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	for name, src := range map[string]func() (Snapshot, bool){
		"no source":   nil,
		"no snapshot": func() (Snapshot, bool) { return Snapshot{}, false },
	} {
		p, _ := DX7335Profile(src)
		if got, err := p.Reader.Read(context.Background(), offload.FIBv4); err != nil || got.Known {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func TestDX7335HealthyRouterHasOnlyTheStandingNotices(t *testing.T) {
	a := AssessDX7335(dx7335Healthy())
	if !slices.Equal(codes(a), dx7335Standing) || len(a.Freezes) != 0 || a.MaxRun != offload.Report || a.IPv4Hosts != 800 {
		t.Fatalf("assessment = %+v", a)
	}
	for _, f := range a.Findings {
		if f.Severity != Warn || f.Detail == "" {
			t.Errorf("finding = %+v", f)
		}
	}
}

// Every pre-check the profile lists has a fixture that raises it alone, on
// top of the standing notices.
func TestDX7335EachPreCheckHasAFixture(t *testing.T) {
	fixtures := map[string]func(*routeros.L3HW){
		CheckVRF:           func(l *routeros.L3HW) { l.VRFs = 1 },
		CheckRoutingRules:  func(l *routeros.L3HW) { l.RoutingRules = 1 },
		CheckMangleMarks:   func(l *routeros.L3HW) { l.MarkRoutingRules = 1; l.MangleRules = 1 },
		CheckForwardBypass: func(l *routeros.L3HW) { l.ForwardFilterRules = 1 },
		CheckMultiBridge: func(l *routeros.L3HW) {
			l.Bridges = append(l.Bridges, routeros.Iface{Name: "bridge2", L3HW: true})
		},
		CheckVLANOnPort: func(l *routeros.L3HW) {
			l.VLANs = append(l.VLANs, routeros.Iface{Name: "vlan200", Parent: "bond1"})
		},
		CheckAsymmetric:   func(l *routeros.L3HW) { l.Ports[2].L3HW = false },
		CheckBondMode:     func(l *routeros.L3HW) { l.Bonds[0].Mode = "active-backup" },
		CheckVRRP:         func(l *routeros.L3HW) { l.VRRPInterfaces = 1 },
		CheckL3HWDisabled: func(l *routeros.L3HW) { l.Monitor.State = "disabled" },
	}
	p, _ := DX7335Profile(nil)
	for _, id := range p.PreChecks {
		mutate, ok := fixtures[id]
		if !ok {
			t.Errorf("pre-check %q has no fixture", id)
			continue
		}
		t.Run(id, func(t *testing.T) {
			l := dx7335Healthy()
			mutate(&l)
			a := AssessDX7335(l)
			want := append([]string{id}, dx7335Standing...)
			slices.Sort(want)
			if got := codes(a); !reflect.DeepEqual(got, want) {
				t.Fatalf("findings = %v, want %v", got, want)
			}
			if !hasFreeze(a, offload.FreezePreCheck) || a.MaxRun != offload.Report {
				t.Fatalf("assessment = %+v", a)
			}
		})
	}
	if len(fixtures) != len(p.PreChecks) {
		t.Errorf("%d fixtures for %d pre-checks", len(fixtures), len(p.PreChecks))
	}
}

func TestDX7335FasttrackAndNATWarning(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*routeros.L3HW)
		want   bool
	}{
		{"fasttrack-hw on", func(l *routeros.L3HW) { l.Settings.FasttrackHW = true }, true},
		{"nat rule", func(l *routeros.L3HW) { l.NATRules = 2 }, true},
		{"neither", func(l *routeros.L3HW) {}, false},
	}
	for _, c := range cases {
		l := dx7335Healthy()
		c.mutate(&l)
		a := AssessDX7335(l)
		var f *Finding
		for i := range a.Findings {
			if a.Findings[i].Code == CodeFasttrackNAT {
				f = &a.Findings[i]
			}
		}
		if (f != nil) != c.want {
			t.Errorf("%s: finding = %+v, want present %t", c.name, f, c.want)
			continue
		}
		if f != nil && (f.Severity != Warn || !strings.Contains(f.Detail, "to be announced")) {
			t.Errorf("%s: finding = %+v", c.name, f)
		}
		if a.MaxRun != offload.Report {
			t.Errorf("%s: MaxRun = %s", c.name, a.MaxRun)
		}
	}
	// The warning limits nothing by itself; NAT rules also freeze installs
	// through the forward-bypass pre-check of the LPM profile.
	l := dx7335Healthy()
	l.Settings.FasttrackHW = true
	if a := AssessDX7335(l); len(a.Freezes) != 0 {
		t.Errorf("fasttrack-hw alone froze: %+v", a.Freezes)
	}
}

func TestDX7335TableFillWarnsThenFreezes(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*routeros.L3HW, int64)
		total  int64
		dim    offload.Dimension
		warn   string
		full   string
	}{
		{"ipv4", func(l *routeros.L3HW, n int64) { l.Monitor.IPv4RoutesHW = n }, 240000, offload.FIBv4, CodeTableWarn, CodeTableFull},
		{"ipv6", func(l *routeros.L3HW, n int64) { l.Monitor.IPv6RoutesHW = n }, 40000, offload.FIBv6, CodeTableWarn, CodeTableFull},
		// The LPM profile's own next-hop rules, at the 16K cap.
		{"next hops", func(l *routeros.L3HW, n int64) { l.Monitor.NexthopUsage = n }, 16384, offload.NextHops, CodeNexthopWarn, CodeNexthopFull},
	}
	for _, c := range cases {
		l := dx7335Healthy()
		c.mutate(&l, c.total*89/100)
		if a := AssessDX7335(l); slices.Contains(codes(a), c.warn) || len(a.Freezes) != 0 {
			t.Errorf("%s at 89%%: %+v", c.name, a)
		}
		c.mutate(&l, c.total*9/10+1)
		a := AssessDX7335(l)
		if !slices.Contains(codes(a), c.warn) || len(a.Freezes) != 0 {
			t.Errorf("%s just past 90%%: %+v", c.name, a)
		}
		c.mutate(&l, c.total)
		a = AssessDX7335(l)
		if !slices.Contains(codes(a), c.full) || !slices.Equal(a.Freezes, []offload.Freeze{{Reason: offload.FreezePreCheck, Dimension: c.dim}}) {
			t.Errorf("%s full: %+v", c.name, a)
		}
	}
}

// A shortest hardware prefix above 0 means the chip dropped the short
// prefixes to the CPU: capacity depends on the table's shape (G6).
func TestDX7335ShortestHardwarePrefixFreezes(t *testing.T) {
	l := dx7335Healthy()
	l.Monitor.IPv4ShortestHWPrefix = 24
	a := AssessDX7335(l)
	if !slices.Contains(codes(a), CodeSHWP) || !hasFreeze(a, offload.FreezePreCheck) || a.MaxRun != offload.Report {
		t.Errorf("assessment = %+v", a)
	}
}

func TestDX7335VersionAndApplicability(t *testing.T) {
	cases := []struct {
		version    string
		applicable bool
		maxRun     offload.RunLevel
		want       []string
	}{
		{"7.20.1", true, offload.Report, dx7335Standing},
		{"7.2", true, offload.Refuse, append([]string{CodeVersionRefused}, dx7335Standing...)},
		{"7.8", true, offload.Report, append([]string{CodeVersionReportOnly}, dx7335Standing...)},
		{"7.17", true, offload.Report, append([]string{CodeVersionWarn}, dx7335Standing...)},
		{"7.20.1", false, offload.Refuse, []string{CodeNotApplicable}},
		{"7.5", false, offload.Report, []string{CodeNotApplicable, CodeVersionReportOnly}},
	}
	for _, c := range cases {
		l := dx7335Healthy()
		l.Version = c.version
		if !c.applicable {
			l = routeros.L3HW{Version: c.version}
		}
		a := AssessDX7335(l)
		want := slices.Clone(c.want)
		slices.Sort(want)
		if a.MaxRun != c.maxRun || !slices.Equal(codes(a), want) {
			t.Errorf("%q applicable=%v: maxRun %s findings %v, want %s %v", c.version, c.applicable, a.MaxRun, codes(a), c.maxRun, want)
		}
	}
}

func TestDX7335DefaultPolicy(t *testing.T) {
	l := dx7335Healthy()
	l.DefaultRoutes[0].HFlag = true
	if a := AssessDX7335(l); !slices.Contains(codes(a), CodeDefaultInHW) || !hasFreeze(a, offload.FreezeDefaultPolicy) {
		t.Errorf("default in hardware: %+v", a)
	}
	l = dx7335Healthy()
	l.DefaultRoutes[1].SuppressHWOffload = false
	if a := AssessDX7335(l); !slices.Contains(codes(a), CodeDefaultEligible) {
		t.Errorf("default not suppressed: %+v", a)
	}
}

const dx7335Lab = labBase + `offload_aware:
  enabled: true
  run: %s
  routers:
    - neighbor: 192.0.2.1
      profile: mikrotik-l3hw-dx7335
      reader: routeros
      url: https://192.0.2.254
      username_env: PK_L3HW_USER
      password_env: PK_L3HW_PASSWORD
`

// -check parses the config with the same validation: a profile at report
// refuses dry_run and enforce.
func TestDX7335ConfigRefusesHigherRunLevels(t *testing.T) {
	for _, run := range []string{"dry_run", "enforce"} {
		doc := strings.Replace(dx7335Lab, "%s", run, 1)
		if run == "enforce" {
			doc = strings.Replace(doc, "mode: observe", "mode: inject", 1)
		}
		_, err := config.Parse([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), `profile "mikrotik-l3hw-dx7335" allows at most report, requested `+run) {
			t.Errorf("run %s: err = %v", run, err)
		}
	}
	off := strings.Replace(strings.Replace(dx7335Lab, "%s", "dry_run", 1), "enabled: true", "enabled: false", 1)
	if _, err := config.Parse([]byte(off)); err != nil {
		t.Errorf("disabled block: %v", err)
	}
}
