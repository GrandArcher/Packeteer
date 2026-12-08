package switchdev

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

// devlink-doc.txt is the example in the kernel's devlink-resource page. The
// other devlink fixtures follow its layout, with netdevsim's resource names
// from the netdevsim page; the counts, sizes and prefixes are lab values.
func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func resources(t *testing.T, name string) []Resource {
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

// fakeHost answers each command from a map and records what was sent.
type fakeHost struct {
	out  map[string]string
	err  map[string]error
	sent []string
}

func (f *fakeHost) run(_ context.Context, command string) (string, error) {
	f.sent = append(f.sent, command)
	return f.out[command], f.err[command]
}

// host serves a devlink fixture as devlink does: `devlink dev show` lists the
// device handles, and `devlink resource show <handle>` prints that device's
// block (with any port blocks that follow it).
func host(t *testing.T, devlink, kernel, notify string, routes4, routes6 string) *fakeHost {
	t.Helper()
	f := &fakeHost{out: map[string]string{
		cmdKernel: kernel,
		cmdNotify: notify,
		cmdRoute4: routes4,
		cmdRoute6: routes6,
	}}
	var devices []string
	for _, line := range strings.SplitAfter(fixture(t, devlink), "\n") {
		if h := strings.TrimSuffix(strings.TrimSpace(line), ":"); !strings.HasPrefix(line, " ") && handleRe.MatchString(h) {
			devices = append(devices, h)
		}
		if len(devices) > 0 {
			f.out[cmdResources+devices[len(devices)-1]] += line
		}
	}
	f.out[cmdDevices] = strings.Join(devices, "\n") + "\n"
	return f
}

// cmdRead is the resource read of the device every KVD fixture names.
const cmdRead = cmdResources + "pci/0000:03:00.0"

func TestParseResourcesKernelDocExample(t *testing.T) {
	got := resources(t, "devlink-doc.txt")
	want := []Resource{
		{Device: "pci/0000:03:00.0", Path: "/kvd", Size: 245760},
		{Device: "pci/0000:03:00.0", Path: "/kvd/linear", Size: 98304, Occ: 0, HasOcc: true},
		{Device: "pci/0000:03:00.0", Path: "/kvd/hash_double", Size: 60416},
		{Device: "pci/0000:03:00.0", Path: "/kvd/hash_single", Size: 87040},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	// The pending-resize layout of the same page puts `resources:` level with
	// the parent, and size_new beside size.
	got = resources(t, "kvd-pending-resize.txt")
	if len(got) != 4 || got[1] != (Resource{Device: "pci/0000:03:00.0", Path: "/kvd/linear", Size: 98304, Occ: 5000, HasOcc: true}) {
		t.Errorf("pending resize: %+v", got)
	}
}

func TestParseResourcesNetdevsimPaths(t *testing.T) {
	got := map[string]Resource{}
	for _, r := range resources(t, "netdevsim-v4-full.txt") {
		got[r.Path] = r
	}
	for path, want := range map[string][2]uint64{
		"/IPv4/fib": {100, 85}, "/IPv6/fib": {64, 5}, "/IPv4/fib-rules": {16, 0}, "/nexthops": {16, 0},
	} {
		r, ok := got[path]
		if !ok || r.Size != want[0] || r.Occ != want[1] || !r.HasOcc || r.Device != "netdevsim/netdevsim0" {
			t.Errorf("%s = %+v, want size %d occ %d", path, r, want[0], want[1])
		}
	}
	// Port-level resources of a full dump are separate devices.
	for _, r := range resources(t, "devlink-no-fib.txt") {
		if r.Path != "/max_local_SFs" && r.Path != "/max_SFs" {
			t.Errorf("unexpected %+v", r)
		}
	}
}

// ParseDevices reads `devlink dev show`, including the nested_devlink lines
// newer iproute2 prints under a device, and refuses anything that is not a
// handle so a host cannot extend the resource command.
func TestParseDevices(t *testing.T) {
	got, err := ParseDevices("pci/0000:03:00.0\nnetdevsim/netdevsim0\npci/0000:08:00.0:\n  nested_devlink:\n    auxiliary/mlx5_core.eth.0\nauxiliary/mlx5_core.eth.0\n")
	if want := []string{"pci/0000:03:00.0", "netdevsim/netdevsim0", "pci/0000:08:00.0", "auxiliary/mlx5_core.eth.0"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
	for _, text := range []string{"", "\n", "Cannot get devlink devices\n", "pci/0000:03:00.0;reboot\n", "pci/0000:03:00.0/196608\n", "pci\n"} {
		if got, err := ParseDevices(text); err == nil {
			t.Errorf("ParseDevices(%q) = %q", text, got)
		}
	}
}

// A device without resources (the kernel answers EOPNOTSUPP) is skipped and
// the switch beside it still reads; the read fails only when no device has
// resources.
func TestResourcesSkipADeviceWithoutResources(t *testing.T) {
	ctx := context.Background()
	const nic = "auxiliary/mlx5_core.eth.0"
	f := host(t, "kvd-hash-full.txt", "6.1.0", "1", "", "")
	f.out[cmdDevices] = nic + "\n" + f.out[cmdDevices]
	f.err = map[string]error{cmdResources + nic: errors.New("exit status 1: kernel answers: Operation not supported")}
	got, err := readResources(ctx, readOnly(f.run))
	if err != nil || len(got) != 4 || got[0].Device != "pci/0000:03:00.0" {
		t.Errorf("got %+v, %v", got, err)
	}
	if want := []string{cmdDevices, cmdResources + nic, cmdRead}; !slices.Equal(f.sent, want) {
		t.Errorf("sent %q, want %q", f.sent, want)
	}
	f.err[cmdRead] = errors.New("exit status 1: kernel answers: Operation not supported")
	if got, err := readResources(ctx, readOnly(f.run)); err == nil || !strings.Contains(err.Error(), nic) {
		t.Errorf("no device with resources: %+v, %v", got, err)
	}
	// The resources are attributed to the handle asked for even when devlink
	// prints no device line.
	f.err = nil
	f.out[cmdDevices] = "pci/0000:03:00.0\n"
	f.out[cmdRead] = "  name kvd size 10 occ 9 unit entry\n"
	if got, err := readResources(ctx, readOnly(f.run)); err != nil || len(got) != 1 || got[0] != (Resource{Device: "pci/0000:03:00.0", Path: "/kvd", Size: 10, Occ: 9, HasOcc: true}) {
		t.Errorf("no device line: %+v, %v", got, err)
	}
}

// A second switch whose read fails for any other reason, or a cancelled
// context, fails the whole read: the first switch alone is not a reading.
func TestResourcesNeverPartial(t *testing.T) {
	const second = "pci/0000:04:00.0"
	twoSwitches := func(err error) *fakeHost {
		f := host(t, "kvd-green.txt", "6.1.0", "1", "", "")
		f.out[cmdDevices] += second + "\n"
		f.out[cmdResources+second] = strings.Replace(f.out[cmdRead], "pci/0000:03:00.0", second, 1)
		f.err = map[string]error{cmdResources + second: err}
		return f
	}
	ctx := context.Background()
	if got, err := readResources(ctx, readOnly(twoSwitches(nil).run)); err != nil || len(got) != 8 || got[4].Device != second {
		t.Fatalf("two switches: %+v, %v", got, err)
	}
	f := twoSwitches(errors.New("session lost"))
	if got, err := readResources(ctx, readOnly(f.run)); err == nil || got != nil || !strings.Contains(err.Error(), second) {
		t.Errorf("second switch lost: %+v, %v", got, err)
	}
	p, err := Profile(f.run)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := p.Reader.Read(ctx, offload.FIBv4); err == nil || r.Known {
		t.Errorf("reader with a switch lost: %+v, %v", r, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	f = twoSwitches(errors.New("kernel answers: Operation not supported"))
	if p, err = Profile(f.run); err != nil {
		t.Fatal(err)
	}
	if r, err := p.Reader.Read(cancelled, offload.FIBv4); err == nil || r.Known || !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), second) {
		t.Errorf("cancelled read: %+v, %v", r, err)
	}
}

func TestParseRejectsOutputThatIsNotAReading(t *testing.T) {
	for _, text := range []string{
		"",
		"Cannot get devlink resources\n",
		"pci/0000:03:00.0:\n",
		"  name kvd size 10 unit entry\n",
		"pci/0000:03:00.0:\n  name kvd unit entry\n",
		"pci/0000:03:00.0:\n  name kvd size 10 occ -1\n",
		fixture(t, "kvd-bad-count.txt"),
	} {
		if r, err := ParseResources(text); err == nil {
			t.Errorf("ParseResources(%q) = %+v", text, r)
		}
	}
	for _, text := range []string{"", "x", "Linux 5.15", "v5"} {
		if k, err := ParseKernel(text); err == nil {
			t.Errorf("ParseKernel(%q) = %+v", text, k)
		}
	}
	for _, text := range []string{"", "3", "-1", "on", "sysctl: cannot stat"} {
		if v, err := ParseNotify(text); err == nil {
			t.Errorf("ParseNotify(%q) = %d", text, v)
		}
	}
}

func TestParseKernelAndNotify(t *testing.T) {
	for text, want := range map[string]Kernel{
		"5.15.0-91-generic\n": {5, 15}, "6.1.0-rc1+": {6, 1}, "4.19.0": {4, 19}, "5.12": {5, 12},
	} {
		if got, err := ParseKernel(text); err != nil || got != want {
			t.Errorf("ParseKernel(%q) = %+v, %v", text, got, err)
		}
	}
	for _, tc := range []struct {
		k      Kernel
		before bool
	}{{Kernel{4, 19}, true}, {Kernel{5, 11}, true}, {Kernel{5, 12}, false}, {Kernel{6, 0}, false}} {
		if got := tc.k.Before(5, 12); got != tc.before {
			t.Errorf("%s.Before(5.12) = %v", tc.k, got)
		}
	}
	for text, want := range map[string]int{"0\n": 0, "1": 1, " 2 ": 2} {
		if got, err := ParseNotify(text); err != nil || got != want {
			t.Errorf("ParseNotify(%q) = %d, %v", text, got, err)
		}
	}
}

func TestParseRoutesCountsFlags(t *testing.T) {
	if got := ParseRoutes(fixture(t, "routes4-green.txt")); got != (Routes{Total: 5, Offload: 5}) {
		t.Errorf("green = %+v", got)
	}
	if got := ParseRoutes(fixture(t, "routes4-failed.txt")); got != (Routes{Total: 3, Offload: 1, Failed: 2, FirstFailed: "203.0.113.0/24"}) {
		t.Errorf("failed = %+v", got)
	}
	// rt_offload_failed is a route flag, printed on the first line; the
	// per-nexthop words offload and trap are not counted.
	if got := ParseRoutes(fixture(t, "routes4-multipath-failed.txt")); got != (Routes{Total: 1, Failed: 1, FirstFailed: "192.0.2.64/26"}) {
		t.Errorf("multipath = %+v", got)
	}
	if got := ParseRoutes(fixture(t, "routes4-trap.txt")); got != (Routes{Total: 2, Offload: 1, Trap: 1}) {
		t.Errorf("trap = %+v", got)
	}
	// The flag precedes `pref medium` in IPv6 output.
	if got := ParseRoutes(fixture(t, "routes6-failed.txt")); got != (Routes{Total: 2, Offload: 1, Failed: 1, FirstFailed: "2001:db8:2::/48"}) {
		t.Errorf("v6 = %+v", got)
	}
	// An interface or protocol named like a flag is not a flag.
	if got := ParseRoutes(fixture(t, "routes4-named-like-flags.txt")); got != (Routes{Total: 1}) {
		t.Errorf("named like flags = %+v", got)
	}
	if got := ParseRoutes(""); got != (Routes{}) {
		t.Errorf("empty = %+v", got)
	}
}

func snap(t *testing.T, devlink string, routes string) Snapshot {
	t.Helper()
	return Snapshot{Resources: resources(t, devlink), Routes: ParseRoutes(fixture(t, routes)), Kernel: Kernel{6, 1}, Notify: 1}
}

// Each warning and freeze has a fixture that triggers it, and a healthy
// router triggers none.
func TestAssess(t *testing.T) {
	preCheck := []offload.Freeze{{Reason: offload.FreezePreCheck}}
	missing := []offload.Freeze{{Reason: offload.FreezeMissing}}
	insane := []offload.Freeze{{Reason: offload.FreezeInsane}}
	for _, tc := range []struct {
		name    string
		devlink string
		routes  string
		edit    func(*Snapshot)
		codes   []string
		freezes []offload.Freeze
	}{
		{"mlxsw green", "kvd-green.txt", "routes4-green.txt", nil, nil, nil},
		{"netdevsim green", "netdevsim-green.txt", "routes4-green.txt", nil, nil, nil},
		{"linear pool at 84.999 percent", "kvd-linear-84.txt", "routes4-green.txt", nil, nil, nil},
		{"linear pool at 85 percent", "kvd-linear-85.txt", "routes4-green.txt", nil, []string{CodeResourceFull}, preCheck},
		{"hash pool at 85 percent", "kvd-hash-full.txt", "routes4-green.txt", nil, []string{CodeResourceFull}, preCheck},
		{"netdevsim IPv4 FIB at 85 percent", "netdevsim-v4-full.txt", "routes4-green.txt", nil, []string{CodeResourceFull}, preCheck},
		{"netdevsim IPv6 FIB at 85 percent", "netdevsim-v6-full.txt", "routes4-green.txt", nil, []string{CodeResourceFull}, preCheck},
		{"kernel doc example reports no occupancy for two pools", "devlink-doc.txt", "routes4-green.txt", nil, []string{CheckOccUnread}, nil},
		{"no judged resource", "devlink-no-fib.txt", "routes4-green.txt", nil, []string{CodeNoCapacity}, missing},
		{"pool of size 0", "kvd-zero-size.txt", "routes4-green.txt", nil, []string{CodeUnreadable}, insane},
		{"pool above its size", "kvd-above-max.txt", "routes4-green.txt", nil, []string{CodeUsedAboveMax}, insane},
		{"failed routes", "kvd-green.txt", "routes4-failed.txt", nil, []string{CodeOffloadFailed}, preCheck},
		{"failed IPv6 route", "kvd-green.txt", "routes6-failed.txt", nil, []string{CodeOffloadFailed}, preCheck},
		{"trapping routes", "kvd-green.txt", "routes4-trap.txt", nil, []string{CheckTrapping}, nil},
		{"notify off", "kvd-green.txt", "routes4-green.txt", func(s *Snapshot) { s.Notify = 0 }, []string{CodeNotifyOff}, preCheck},
		{"notify for failures only", "kvd-green.txt", "routes4-green.txt", func(s *Snapshot) { s.Notify = 2 }, nil, nil},
		{"kernel 5.12", "kvd-green.txt", "routes4-green.txt", func(s *Snapshot) { s.Kernel = Kernel{5, 12} }, nil, nil},
		{"kernel 5.11", "kvd-green.txt", "routes4-green.txt", func(s *Snapshot) { s.Kernel, s.Notify = Kernel{5, 11}, NotifyUnread },
			[]string{CodeKernelOld}, []offload.Freeze{{Reason: offload.FreezeKnownBad}}},
		{"kernel 5.4 and notify off", "kvd-green.txt", "routes4-green.txt", func(s *Snapshot) { s.Kernel, s.Notify = Kernel{5, 4}, 0 },
			[]string{CodeKernelOld}, []offload.Freeze{{Reason: offload.FreezeKnownBad}}},
	} {
		s := snap(t, tc.devlink, tc.routes)
		if tc.edit != nil {
			tc.edit(&s)
		}
		a := Assess(s)
		if got := codes(a); !slices.Equal(got, tc.codes) {
			t.Errorf("%s: findings %v, want %v", tc.name, got, tc.codes)
		}
		if !slices.Equal(a.Freezes, tc.freezes) {
			t.Errorf("%s: freezes %+v, want %+v", tc.name, a.Freezes, tc.freezes)
		}
		for _, f := range a.Findings {
			wantFreeze := f.Code != CheckOccUnread && f.Code != CheckTrapping
			if f.Freeze != wantFreeze {
				t.Errorf("%s: %s freeze = %v", tc.name, f.Code, f.Freeze)
			}
		}
	}
}

// The findings say what the vendor behavior is and where it was found.
func TestFindingDetails(t *testing.T) {
	detail := func(devlink, routes string, edit func(*Snapshot), code string) string {
		t.Helper()
		s := snap(t, devlink, routes)
		if edit != nil {
			edit(&s)
		}
		for _, f := range Assess(s).Findings {
			if f.Code == code {
				return f.Detail
			}
		}
		t.Fatalf("%s: no %s finding", devlink, code)
		return ""
	}
	if d := detail("kvd-hash-full.txt", "routes4-green.txt", nil, CodeResourceFull); !strings.Contains(d, "pci/0000:03:00.0 /kvd/hash_single") ||
		!strings.Contains(d, "74000 of 87040") || !strings.Contains(d, "85%") {
		t.Errorf("full detail = %q", d)
	}
	if d := detail("kvd-green.txt", "routes4-failed.txt", nil, CodeOffloadFailed); !strings.Contains(d, "2 of 3 routes") ||
		!strings.Contains(d, "203.0.113.0/24") || !strings.Contains(d, "unverified") {
		t.Errorf("failed detail = %q", d)
	}
	old := func(s *Snapshot) { s.Kernel, s.Notify = Kernel{5, 10}, NotifyUnread }
	if d := detail("kvd-green.txt", "routes4-green.txt", old, CodeKernelOld); !strings.Contains(d, "5.10") ||
		!strings.Contains(d, "aborts irreversibly") || !strings.Contains(d, "only a reload recovers") {
		t.Errorf("kernel detail = %q", d)
	}
	if d := detail("devlink-doc.txt", "routes4-green.txt", nil, CheckOccUnread); !strings.Contains(d, "/kvd/hash_double") || !strings.Contains(d, "/kvd/hash_single") || strings.Contains(d, "linear") {
		t.Errorf("occupancy detail = %q", d)
	}
	if d := detail("kvd-green.txt", "routes4-trap.txt", nil, CheckTrapping); !strings.Contains(d, "1 of 2") {
		t.Errorf("trap detail = %q", d)
	}
}

func TestReaderGivesTheBusiestPool(t *testing.T) {
	ctx := context.Background()
	read := func(devlink string, d offload.Dimension) (offload.Reading, []string) {
		f := host(t, devlink, "6.1.0", "1", "", "")
		p, err := Profile(f.run)
		if err != nil {
			t.Fatal(err)
		}
		r, err := p.Reader.Read(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		return r, f.sent
	}
	// mlxsw: one KVD pool set serves both families, the fullest pool wins.
	for _, d := range []offload.Dimension{offload.FIBv4, offload.FIBv6} {
		got, sent := read("kvd-hash-full.txt", d)
		if got != (offload.Reading{Used: 74000, Total: 87040, Known: true}) || !slices.Equal(sent, []string{cmdDevices, cmdRead}) {
			t.Errorf("%s on mlxsw = %+v, sent %q", d, got, sent)
		}
	}
	// netdevsim: one FIB per family.
	if got, _ := read("netdevsim-v4-full.txt", offload.FIBv4); got != (offload.Reading{Used: 85, Total: 100, Known: true}) {
		t.Errorf("netdevsim v4 = %+v", got)
	}
	if got, _ := read("netdevsim-v4-full.txt", offload.FIBv6); got != (offload.Reading{Used: 5, Total: 64, Known: true}) {
		t.Errorf("netdevsim v6 = %+v", got)
	}
	// A pool without occupancy is skipped; the kernel doc example has one.
	if got, _ := read("devlink-doc.txt", offload.FIBv4); got != (offload.Reading{Used: 0, Total: 98304, Known: true}) {
		t.Errorf("doc example = %+v", got)
	}
	if got, sent := read("kvd-green.txt", offload.CPU); got.Known || len(sent) != 0 {
		t.Errorf("cpu = %+v, sent %q", got, sent)
	}
}

func TestReaderIsUnknownNotZero(t *testing.T) {
	ctx := context.Background()
	read := func(f *fakeHost) (offload.Reading, error) {
		p, err := Profile(f.run)
		if err != nil {
			t.Fatal(err)
		}
		return p.Reader.Read(ctx, offload.FIBv4)
	}
	for _, cmd := range []string{cmdDevices, cmdRead} {
		failing := host(t, "kvd-green.txt", "6.1.0", "1", "", "")
		failing.err = map[string]error{cmd: errors.New("session lost")}
		if r, err := read(failing); err == nil || r.Known || !strings.Contains(err.Error(), cmd) {
			t.Errorf("failed %s: %+v, %v", cmd, r, err)
		}
	}
	notAReading := host(t, "kvd-green.txt", "6.1.0", "1", "", "")
	notAReading.out[cmdRead] = "Cannot get devlink resources\n"
	if r, err := read(notAReading); err == nil || r.Known {
		t.Errorf("not a reading: %+v, %v", r, err)
	}
	if r, err := read(host(t, "devlink-no-fib.txt", "6.1.0", "1", "", "")); err != nil || r.Known {
		t.Errorf("no pool: %+v, %v", r, err)
	}
	// A pool of size 0 is skipped, not divided by; the other pools still read.
	if r, err := read(host(t, "kvd-zero-size.txt", "6.1.0", "1", "", "")); err != nil || r != (offload.Reading{Used: 100, Total: 60416, Known: true}) {
		t.Errorf("zero-size pool: %+v, %v", r, err)
	}
	p, err := Profile(nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := p.Reader.Read(ctx, offload.FIBv4); err != nil || r.Known {
		t.Errorf("no runner: %+v, %v", r, err)
	}
}

func TestPollReadsEverythingAssessNeeds(t *testing.T) {
	ctx := context.Background()
	f := host(t, "kvd-hash-full.txt", "5.15.0-91-generic\n", "1\n", fixture(t, "routes4-failed.txt"), fixture(t, "routes6-failed.txt"))
	got, err := Poll(ctx, f.run)
	if err != nil {
		t.Fatal(err)
	}
	if got.Kernel != (Kernel{5, 15}) || got.Notify != 1 || len(got.Resources) != 4 {
		t.Errorf("poll = %+v", got)
	}
	if want := (Routes{Total: 5, Offload: 2, Failed: 3, FirstFailed: "203.0.113.0/24"}); got.Routes != want {
		t.Errorf("routes = %+v, want %+v", got.Routes, want)
	}
	if want := []string{cmdKernel, cmdDevices, cmdRead, cmdRoute4, cmdRoute6, cmdNotify}; !slices.Equal(f.sent, want) {
		t.Errorf("sent %q, want %q", f.sent, want)
	}
	if codes := codes(Assess(got)); !slices.Equal(codes, []string{CodeOffloadFailed, CodeResourceFull}) {
		t.Errorf("findings %v", codes)
	}
}

// A kernel too old to have the sysctl is judged without reading it.
func TestPollSkipsTheSysctlOnAnOldKernel(t *testing.T) {
	f := host(t, "kvd-green.txt", "5.10.0\n", "", "", "")
	f.err = map[string]error{cmdNotify: errors.New("cannot stat")}
	got, err := Poll(context.Background(), f.run)
	if err != nil || got.Notify != NotifyUnread || slices.Contains(f.sent, cmdNotify) {
		t.Fatalf("poll = %+v, %v, sent %q", got, err, f.sent)
	}
	if a := Assess(got); !slices.Equal(codes(a), []string{CodeKernelOld}) {
		t.Errorf("findings %v", codes(a))
	}
}

func TestPollFailures(t *testing.T) {
	ctx := context.Background()
	good := func() *fakeHost { return host(t, "kvd-green.txt", "6.1.0", "1", "", "") }
	if _, err := Poll(ctx, good().run); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{cmdKernel, cmdDevices, cmdRead, cmdRoute4, cmdRoute6, cmdNotify} {
		f := good()
		f.err = map[string]error{cmd: errors.New("down")}
		if _, err := Poll(ctx, f.run); err == nil || !strings.Contains(err.Error(), cmd) {
			t.Errorf("%s failure: %v", cmd, err)
		}
	}
	for cmd, text := range map[string]string{cmdKernel: "unknown", cmdDevices: "", cmdRead: "nothing", cmdNotify: "maybe"} {
		f := good()
		f.out[cmd] = text
		if _, err := Poll(ctx, f.run); err == nil {
			t.Errorf("%s: %q accepted", cmd, text)
		}
	}
}

// The profile never writes router config: a poll and every read send only the
// read commands, and any other command is refused before the runner.
func TestNeverWritesRouterConfig(t *testing.T) {
	ctx := context.Background()
	f := host(t, "kvd-green.txt", "6.1.0", "1", fixture(t, "routes4-green.txt"), fixture(t, "routes6-green.txt"))
	if got, err := Poll(ctx, f.run); err != nil || got.Routes != (Routes{Total: 6, Offload: 6}) {
		t.Fatalf("poll = %+v, %v", got.Routes, err)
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
	allowed := []string{cmdDevices, cmdRead, cmdRoute4, cmdRoute6, cmdKernel, cmdNotify}
	for _, c := range f.sent {
		if !slices.Contains(allowed, c) {
			t.Errorf("sent %q", c)
		}
	}
	for _, c := range []string{
		"devlink resource set pci/0000:03:00.0 path /kvd/linear size 1", "devlink dev reload pci/0000:03:00.0",
		"ip route add 192.0.2.0/24 via 198.51.100.1", "ip route flush all", "ip route del default",
		"sysctl -w net.ipv4.fib_notify_on_flag_change=1", "sysctl -n net.ipv4.ip_forward",
		"ip route show table all", cmdRoute4 + " ; reboot", " " + cmdDevices, cmdKernel + "\nreboot", "",
		"devlink resource show", cmdResources, cmdRead + " ; reboot", cmdRead + " path /kvd", cmdRead + "\nreboot",
		cmdResources + "pci/0000:03:00.0/196608", cmdResources + "$(reboot)/x",
	} {
		called := false
		_, err := readOnly(func(context.Context, string) (string, error) { called = true; return "", nil })(ctx, c)
		if err == nil || called {
			t.Errorf("%q reached the host (err %v)", c, err)
		}
	}
}

// MaxRun is DryRun: the profile allows reading, reporting and the dry run,
// and refuses enforce.
func TestProfileShape(t *testing.T) {
	p, err := Profile(nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "linux-switchdev" || p.MaxRun != offload.DryRun || p.Status != offload.Partial {
		t.Fatalf("profile = %s %s %s", p.ID, p.MaxRun, p.Status)
	}
	if p.DefaultPolicy.Kind != offload.InHW || p.Miss != offload.Unknown || p.Selection != offload.WithholdOnly {
		t.Errorf("default %s, miss %s, selection %s", p.DefaultPolicy.Kind, p.Miss, p.Selection)
	}
	if !strings.Contains(p.DefaultPolicy.Reason, "undecided until the lab test") {
		t.Errorf("reason = %q", p.DefaultPolicy.Reason)
	}
	if p.Thresholds != (offload.Thresholds{Warn: 0.85, Full: 0.85}) {
		t.Errorf("thresholds %+v", p.Thresholds)
	}
	if !slices.Equal(p.Dimensions, []offload.Dimension{offload.FIBv4, offload.FIBv6}) ||
		!slices.Equal(p.PreChecks, []string{CodeKernelOld, CodeNotifyOff}) {
		t.Errorf("dimensions %v, pre-checks %v", p.Dimensions, p.PreChecks)
	}
	for _, level := range []offload.RunLevel{offload.Refuse, offload.Report, offload.DryRun} {
		if got, err := offload.CheckRun(p, level); err != nil || got != level {
			t.Errorf("CheckRun(%s) = %s, %v", level, got, err)
		}
	}
	if _, err := offload.CheckRun(p, offload.Enforce); !errors.Is(err, offload.ErrRefused) {
		t.Errorf("CheckRun(enforce) = %v, want a refusal", err)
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
      profile: linux-switchdev
      capacity: 1000
`

// `-check` (config.Parse) refuses enforce by the profile's MaxRun, and
// refuses dry_run because the controller does not read this profile yet.
func TestConfigRefusesUnreadableAndHigherRunLevels(t *testing.T) {
	notRead := "is not read by offload_aware yet"
	for _, tc := range []struct{ name, extra, want string }{
		{"default run", "", notRead},
		{"dry_run", "  run: dry_run\n", notRead},
		{"enforce", "  run: enforce\n", `profile "linux-switchdev" allows at most dry_run, requested enforce`},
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
