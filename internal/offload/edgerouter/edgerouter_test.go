package edgerouter

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/GrandArcher/Packeteer/internal/config"
	"github.com/GrandArcher/Packeteer/internal/offload"
)

// The fixtures follow the `show configuration commands` layout of EdgeOS. The
// vendor page could not be opened, so the exact lines are lab values.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func codes(a Assessment) []string {
	var out []string
	for _, f := range a.Findings {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

func TestParseConfig(t *testing.T) {
	f, err := ParseConfig(fixture(t, "config-offload-default.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := (Facts{HWNAT: true, IPv4Forwarding: true, IPv6Forwarding: true}); f != want {
		t.Errorf("facts = %+v, want %+v", f, want)
	}
	if !f.Offloading() {
		t.Error("Offloading() = false")
	}

	f, err = ParseConfig(fixture(t, "config-offload-netflow.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := (Facts{HWNAT: true, IPv4Forwarding: true, NetFlow: true}); f != want {
		t.Errorf("facts = %+v, want %+v", f, want)
	}

	f, err = ParseConfig(fixture(t, "config-offload-off.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := (Facts{NetFlow: true}); f != want || f.Offloading() {
		t.Errorf("facts = %+v, want %+v", f, want)
	}

	// An unfiltered `show configuration commands` with no offload line means
	// offload is off.
	f, err = ParseConfig(fixture(t, "config-no-offload-lines.txt"))
	if err != nil || f != (Facts{}) {
		t.Errorf("no offload lines: %+v, %v", f, err)
	}
}

func TestParseConfigRejectsTextThatIsNotAReading(t *testing.T) {
	for _, text := range []string{"", "Invalid command: [match]\n", "set\nset system\n", "ubnt@er-lab:~$ show version\n"} {
		if f, err := ParseConfig(text); err == nil {
			t.Errorf("ParseConfig(%q) = %+v, want an error", text, f)
		}
	}
}

// Each warning has a fixture that triggers it, and a quiet fixture raises
// none.
func TestAssess(t *testing.T) {
	for _, tc := range []struct {
		name string
		file string
		opts Options
		want []string
	}{
		{"default flush and no cap", "config-offload-default.txt", Options{}, []string{CheckFIBFlush, CheckSwapCap}},
		{"flush with a cap", "config-offload-default.txt", Options{SwapsPerMinute: 2}, []string{CheckFIBFlush}},
		{"flush switched off", "config-offload-default.txt", Options{FlushDisabled: true}, nil},
		{"netflow with offload", "config-offload-netflow.txt", Options{FlushDisabled: true}, []string{CheckNetFlow}},
		{"all three", "config-offload-netflow.txt", Options{}, []string{CheckFIBFlush, CheckNetFlow, CheckSwapCap}},
		{"offload off: no flow cache", "config-offload-off.txt", Options{}, nil},
		{"no offload lines", "config-no-offload-lines.txt", Options{}, nil},
	} {
		f, err := ParseConfig(fixture(t, tc.file))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		a, err := Assess(f, tc.opts)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := codes(a); !slices.Equal(got, tc.want) {
			t.Errorf("%s: findings %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAssessCarriesFlowTableSize(t *testing.T) {
	f, err := ParseConfig(fixture(t, "config-offload-default.txt"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Assess(f, Options{})
	if err != nil || a.FlowBuckets != 8192 || !a.Offloading {
		t.Fatalf("default: %+v, %v", a, err)
	}
	if len(a.Findings) == 0 {
		t.Fatal("default: no findings")
	}
	if !strings.Contains(a.Findings[0].Detail, "8192-bucket") {
		t.Errorf("flush detail %q does not name the table size", a.Findings[0].Detail)
	}
	a, err = Assess(f, Options{FlowBuckets: 16384})
	if err != nil || a.FlowBuckets != 16384 || len(a.Findings) == 0 || !strings.Contains(a.Findings[0].Detail, "16384-bucket") {
		t.Errorf("custom size: %+v, %v", a, err)
	}
}

func TestOptionsAreChecked(t *testing.T) {
	for _, o := range []Options{{FlowBuckets: -1}, {FlowBuckets: MaxFlowBuckets + 1}, {SwapsPerMinute: -1}} {
		if _, err := Assess(Facts{HWNAT: true}, o); err == nil {
			t.Errorf("Assess(%+v) accepted", o)
		}
	}
	for _, o := range []Options{{}, {FlowBuckets: MaxFlowBuckets, SwapsPerMinute: 1000}} {
		if _, err := Assess(Facts{HWNAT: true}, o); err != nil {
			t.Errorf("Assess(%+v): %v", o, err)
		}
	}
}

// MaxRun is Report: the profile reports and refuses every higher level.
func TestMaxRunIsReport(t *testing.T) {
	p, err := Profile()
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "ubiquiti-edgerouter" || p.MaxRun != offload.Report || p.Status != offload.Partial {
		t.Fatalf("profile = %s %s %s", p.ID, p.MaxRun, p.Status)
	}
	if p.DefaultPolicy.Kind != offload.NotApplicable || p.Miss != offload.FlowCache || p.Selection != offload.ObserveFlags || p.Reader != nil || !p.Flow.NeedsFlow {
		t.Errorf("default %s, miss %s, selection %s, reader %v, needs flow %v", p.DefaultPolicy.Kind, p.Miss, p.Selection, p.Reader, p.Flow.NeedsFlow)
	}
	if !slices.Equal(p.Dimensions, []offload.Dimension{offload.FlowTable}) ||
		!slices.Equal(p.PreChecks, []string{CheckFIBFlush, CheckSwapCap, CheckNetFlow}) {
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

// The profile never writes router config: it has no reader or runner, and the
// package imports nothing that can reach a router, a file or a process.
func TestNeverWritesRouterConfig(t *testing.T) {
	p, err := Profile()
	if err != nil || p.Reader != nil {
		t.Fatalf("profile reader %v, %v", p.Reader, err)
	}
	forbidden := []string{"net", "net/http", "os/exec", "os", "io/ioutil", "syscall", "golang.org/x/crypto/ssh"}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range af.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if slices.Contains(forbidden, path) || strings.HasPrefix(path, "net/") {
				t.Errorf("%s imports %q", file, path)
			}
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
      profile: ubiquiti-edgerouter
      capacity: 1000
`

// `-check` (config.Parse) refuses every run level above Report. With no `mode`
// key the mode stays observe, enabled block or not.
func TestConfigRefusesHigherRunLevels(t *testing.T) {
	for _, tc := range []struct{ name, extra, want string }{
		{"default run", "", `profile "ubiquiti-edgerouter" allows at most report, requested dry_run`},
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
	noMode := strings.Replace(labConfig, "mode: observe\n", "", 1)
	cfg, err := config.Parse([]byte(strings.Replace(noMode, "enabled: true", "enabled: false", 1)))
	if err != nil || cfg.Mode != config.ModeObserve {
		t.Errorf("disabled block with no mode key: mode %q, %v", cfg.Mode, err)
	}
}
