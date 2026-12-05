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

// dxHealthy is a CRS326-like router on RouterOS 7.20.1 that passes every
// check: one bridge and one VLAN sharing the MAC prefix, a small table and
// no multipath route above 8 paths.
func dxHealthy() routeros.L3HW {
	l := healthy()
	l.Version = "7.20.1"
	l.Advanced = nil
	l.Monitor = routeros.Monitor{
		State: "ok", IPv4RoutesTotal: 9100, IPv4RoutesHW: 9000, IPv4RoutesCPU: 100, IPv4Hosts: 212,
		IPv6RoutesTotal: 40, IPv6RoutesHW: 40, NexthopCap: 4096, NexthopUsage: 37,
	}
	l.Bridges = []routeros.Iface{{Name: "bridge1", L3HW: true, MAC: "02:00:5E:00:53:01"}}
	l.VLANs = []routeros.Iface{{Name: "vlan100", L3HW: true, Parent: "bridge1", MAC: "02:00:5E:00:53:02"}}
	l.ECMP = &routeros.ECMP{Routes: 3, MaxPaths: 8, WidestDst: "203.0.113.0/24"}
	return l
}

func TestDX3000ProfileShipsAtReport(t *testing.T) {
	p, err := DX3000Profile(nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "mikrotik-l3hw-dx3000" || p.Status != offload.Partial || p.MaxRun != offload.Report ||
		p.DefaultPolicy.Kind != offload.OutOfHW || p.Miss != offload.CPUPunt || p.Selection != offload.CommunitySnippet {
		t.Errorf("profile = %+v", p)
	}
	if want := []offload.Dimension{offload.FIBv4, offload.FIBv6, offload.NextHops}; !slices.Equal(p.Dimensions, want) {
		t.Errorf("dimensions = %v", p.Dimensions)
	}
	if p.Thresholds.Warn != 0.8 || p.Thresholds.Full != 1 {
		t.Errorf("thresholds = %+v", p.Thresholds)
	}
	if !slices.Contains(p.PreChecks, CheckMACRange) || !slices.Contains(p.PreChecks, CheckVRF) {
		t.Errorf("pre-checks = %v", p.PreChecks)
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

func TestDX3000ReaderDimensions(t *testing.T) {
	l := dxHealthy()
	p, err := DX3000Profile(func() (Snapshot, bool) { return Snapshot{L3HW: l}, true })
	if err != nil {
		t.Fatal(err)
	}
	// Hosts share the IPv4 table with routes: 9000 in hardware plus 212 hosts.
	want := map[offload.Dimension]offload.Reading{
		offload.FIBv4:    {Used: 9212, Total: 13312, Known: true},
		offload.FIBv6:    {Used: 40, Total: 3328, Known: true},
		offload.NextHops: {Used: 37, Total: 4096, Known: true},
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

func TestDX3000ReaderUnknownIsNeverZero(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*routeros.L3HW)
		dim    offload.Dimension
	}{
		{"not applicable", func(l *routeros.L3HW) { l.Applicable = false }, offload.FIBv4},
		{"empty monitor", func(l *routeros.L3HW) { l.Monitor = routeros.Monitor{State: "ok"} }, offload.FIBv4},
		{"ipv6-hw off", func(l *routeros.L3HW) { l.Settings.IPv6HW = false }, offload.FIBv6},
		{"no next-hop fields", func(l *routeros.L3HW) { l.Monitor.NexthopCap, l.Monitor.NexthopUsage = 0, 0 }, offload.NextHops},
		{"negative hosts", func(l *routeros.L3HW) { l.Monitor.IPv4Hosts = -1 }, offload.FIBv4},
	}
	for _, c := range cases {
		l := dxHealthy()
		c.mutate(&l)
		if got := dxReading(l, c.dim); got.Known {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	for name, src := range map[string]func() (Snapshot, bool){
		"no source":   nil,
		"no snapshot": func() (Snapshot, bool) { return Snapshot{}, false },
	} {
		p, _ := DX3000Profile(src)
		if got, err := p.Reader.Read(context.Background(), offload.FIBv4); err != nil || got.Known {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func TestDX3000HealthyRouterHasNoFindings(t *testing.T) {
	a := AssessDX3000(dxHealthy())
	if len(a.Findings) != 0 || len(a.Freezes) != 0 || a.MaxRun != offload.Report || a.IPv4Hosts != 212 {
		t.Fatalf("assessment = %+v", a)
	}
}

// Every pre-check the profile lists, the LPM ones and the MAC range, has a
// fixture that raises it alone.
func TestDX3000EachPreCheckHasAFixture(t *testing.T) {
	fixtures := map[string]func(*routeros.L3HW){
		CheckVRF:           func(l *routeros.L3HW) { l.VRFs = 1 },
		CheckRoutingRules:  func(l *routeros.L3HW) { l.RoutingRules = 1 },
		CheckMangleMarks:   func(l *routeros.L3HW) { l.MarkRoutingRules = 1; l.MangleRules = 1 },
		CheckForwardBypass: func(l *routeros.L3HW) { l.NATRules = 1 },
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
		CheckMACRange:     func(l *routeros.L3HW) { l.VLANs[0].MAC = "02:00:5E:00:54:02" },
	}
	p, _ := DX3000Profile(nil)
	for _, id := range p.PreChecks {
		mutate, ok := fixtures[id]
		if !ok {
			t.Errorf("pre-check %q has no fixture", id)
			continue
		}
		t.Run(id, func(t *testing.T) {
			l := dxHealthy()
			mutate(&l)
			a := AssessDX3000(l)
			if got := codes(a); !reflect.DeepEqual(got, []string{id}) {
				t.Fatalf("findings = %v, want only %q", got, id)
			}
			if !hasFreeze(a, offload.FreezePreCheck) || a.Findings[0].Severity != Freeze || a.Findings[0].Detail == "" || a.MaxRun != offload.Report {
				t.Fatalf("assessment = %+v", a)
			}
		})
	}
	if len(fixtures) != len(p.PreChecks) {
		t.Errorf("%d fixtures for %d pre-checks", len(fixtures), len(p.PreChecks))
	}
}

func TestDX3000MACRange(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*routeros.L3HW)
		want   []string
	}{
		{"only the last octet differs", func(l *routeros.L3HW) { l.VLANs[0].MAC = "02:00:5E:00:53:FF" }, nil},
		{"bridge in another prefix", func(l *routeros.L3HW) { l.Bridges[0].MAC = "02:00:5E:01:53:01" }, []string{CheckMACRange}},
		{"first octet differs", func(l *routeros.L3HW) { l.VLANs[0].MAC = "06:00:5E:00:53:02" }, []string{CheckMACRange}},
		{"disabled vlan is ignored", func(l *routeros.L3HW) {
			l.VLANs = append(l.VLANs, routeros.Iface{Name: "old", Disabled: true, MAC: "0A:00:00:00:00:01"})
		}, nil},
		{"no MAC read", func(l *routeros.L3HW) { l.Bridges[0].MAC, l.VLANs[0].MAC = "", "" }, nil},
	}
	for _, c := range cases {
		l := dxHealthy()
		c.mutate(&l)
		a := AssessDX3000(l)
		if got := codes(a); !slices.Equal(got, c.want) {
			t.Errorf("%s: findings = %v, want %v", c.name, got, c.want)
		}
	}
	l := dxHealthy()
	l.VLANs[0].MAC = "02:00:5E:00:54:02"
	if d := AssessDX3000(l).Findings[0].Detail; !strings.Contains(d, "bridge1") || !strings.Contains(d, "vlan100") {
		t.Errorf("detail = %q", d)
	}
}

func TestDX3000ECMPTruncationWarns(t *testing.T) {
	l := dxHealthy()
	l.ECMP = &routeros.ECMP{Routes: 2, MaxPaths: 9, WidestDst: "203.0.113.0/24"}
	a := AssessDX3000(l)
	if !slices.Equal(codes(a), []string{CodeECMPCut}) || a.Findings[0].Severity != Warn || len(a.Freezes) != 0 {
		t.Fatalf("assessment = %+v", a)
	}
	if d := a.Findings[0].Detail; !strings.Contains(d, "203.0.113.0/24") || !strings.Contains(d, "9 paths") || !strings.Contains(d, "first 8") {
		t.Errorf("detail = %q", d)
	}
	l.ECMP = nil
	if a := AssessDX3000(l); len(a.Findings) != 0 {
		t.Errorf("no multipath route: %+v", a.Findings)
	}
}

func TestDX3000TableFillWarnsThenFreezes(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*routeros.L3HW)
		dim    offload.Dimension
	}{
		{"routes and hosts", func(l *routeros.L3HW) { l.Monitor.IPv4RoutesHW, l.Monitor.IPv4Hosts = 10000, 700 }, offload.FIBv4},
		{"ipv6", func(l *routeros.L3HW) { l.Monitor.IPv6RoutesHW = 2700 }, offload.FIBv6},
		{"next hops", func(l *routeros.L3HW) { l.Monitor.NexthopUsage = 3300 }, offload.NextHops},
	}
	for _, c := range cases {
		l := dxHealthy()
		c.mutate(&l)
		a := AssessDX3000(l)
		if !slices.Equal(codes(a), []string{CodeTableWarn}) || len(a.Freezes) != 0 {
			t.Errorf("%s at 80%%: %+v", c.name, a)
		}
		full := dxReading(l, c.dim).Total
		switch c.dim {
		case offload.FIBv4:
			l.Monitor.IPv4RoutesHW = int64(full) - l.Monitor.IPv4Hosts
		case offload.FIBv6:
			l.Monitor.IPv6RoutesHW = int64(full)
		default:
			l.Monitor.NexthopUsage = int64(full)
		}
		a = AssessDX3000(l)
		if !slices.Equal(codes(a), []string{CodeTableFull}) || !slices.Equal(a.Freezes, []offload.Freeze{{Reason: offload.FreezePreCheck, Dimension: c.dim}}) {
			t.Errorf("%s full: %+v", c.name, a)
		}
	}
}

func TestDX3000VersionAndApplicability(t *testing.T) {
	cases := []struct {
		version    string
		applicable bool
		maxRun     offload.RunLevel
		want       []string
	}{
		{"7.20.1", true, offload.Report, nil},
		{"7.2", true, offload.Refuse, []string{CodeVersionRefused}},
		{"7.8", true, offload.Report, []string{CodeVersionReportOnly}},
		{"7.17", true, offload.Report, []string{CodeVersionWarn}},
		{"7.20.1", false, offload.Refuse, []string{CodeNotApplicable}},
		{"7.5", false, offload.Report, []string{CodeNotApplicable, CodeVersionReportOnly}},
	}
	for _, c := range cases {
		l := dxHealthy()
		l.Version, l.Applicable = c.version, c.applicable
		if !c.applicable {
			l = routeros.L3HW{Version: c.version}
		}
		a := AssessDX3000(l)
		slices.Sort(c.want)
		if a.MaxRun != c.maxRun || !slices.Equal(codes(a), c.want) {
			t.Errorf("%q applicable=%v: maxRun %s findings %v, want %s %v", c.version, c.applicable, a.MaxRun, codes(a), c.maxRun, c.want)
		}
	}
}

func TestDX3000DefaultPolicy(t *testing.T) {
	l := dxHealthy()
	l.DefaultRoutes[0].HFlag = true
	if a := AssessDX3000(l); !slices.Equal(codes(a), []string{CodeDefaultInHW}) || !hasFreeze(a, offload.FreezeDefaultPolicy) {
		t.Errorf("default in hardware: %+v", a)
	}
	l = dxHealthy()
	l.DefaultRoutes[1].SuppressHWOffload = false
	if a := AssessDX3000(l); !slices.Equal(codes(a), []string{CodeDefaultEligible}) {
		t.Errorf("default not suppressed: %+v", a)
	}
}

const dxLab = labBase + `offload_aware:
  enabled: true
  run: %s
  routers:
    - neighbor: 192.0.2.1
      profile: mikrotik-l3hw-dx3000
      reader: routeros
      url: https://192.0.2.254
      username_env: PK_L3HW_USER
      password_env: PK_L3HW_PASSWORD
`

// -check parses the config with the same validation: a profile at report
// refuses dry_run and enforce, and the default stays refused too.
func TestDX3000ConfigRefusesHigherRunLevels(t *testing.T) {
	for _, run := range []string{"dry_run", "enforce"} {
		doc := strings.Replace(dxLab, "%s", run, 1)
		if run == "enforce" {
			doc = strings.Replace(doc, "mode: observe", "mode: inject", 1)
		}
		_, err := config.Parse([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), `profile "mikrotik-l3hw-dx3000" allows at most report, requested `+run) {
			t.Errorf("run %s: err = %v", run, err)
		}
	}
	// The profile is known to the registry: a disabled block still parses.
	off := strings.Replace(strings.Replace(dxLab, "%s", "dry_run", 1), "enabled: true", "enabled: false", 1)
	if _, err := config.Parse([]byte(off)); err != nil {
		t.Errorf("disabled block: %v", err)
	}
}
