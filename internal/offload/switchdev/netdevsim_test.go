package switchdev

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// execRunner runs a profile command on this host, which the lab test owns.
func execRunner(ctx context.Context, command string) (string, error) {
	f := strings.Fields(command)
	out, err := exec.CommandContext(ctx, f[0], f[1:]...).Output()
	if ee, ok := err.(*exec.ExitError); ok {
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(ee.Stderr)))
	}
	return string(out), err
}

// labDo runs one setup command of the lab on the netdevsim device. These are
// the test's own writes to a disposable simulated device, never the profile's.
func labDo(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
}

func labWrite(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o200); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestNetdevsim is the lab test of #754: the profile reads a real netdevsim
// device in the kernel, the devlink resource names exist, offloaded routes are
// flagged, and fail_route_offload makes the profile freeze. It needs root and
// the netdevsim module, so it skips otherwise (the CI test job runs it with
// sudo; the runner kernel may lack the module). It touches only a netdevsim
// device it creates, with documentation addresses.
func TestNetdevsim(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, tool := range []string{"devlink", "ip", "sysctl", "modprobe"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	_ = exec.Command("modprobe", "netdevsim").Run()
	const id = "1754"
	newDevice := "/sys/bus/netdevsim/new_device"
	if _, err := os.Stat(newDevice); err != nil {
		t.Skip("kernel has no netdevsim module")
	}
	labWrite(t, newDevice, id+" 1")
	t.Cleanup(func() { _ = os.WriteFile("/sys/bus/netdevsim/del_device", []byte(id), 0o200) })

	_ = exec.Command("udevadm", "settle").Run()
	ports, err := filepath.Glob("/sys/bus/netdevsim/devices/netdevsim" + id + "/net/*")
	if err != nil || len(ports) != 1 {
		t.Fatalf("netdevsim port: %v, %v", ports, err)
	}
	port := filepath.Base(ports[0])
	failRoute := "/sys/kernel/debug/netdevsim/netdevsim" + id + "/fib/fail_route_offload"
	if _, err := os.Stat(failRoute); err != nil {
		_ = exec.Command("mount", "-t", "debugfs", "none", "/sys/kernel/debug").Run()
		if _, err := os.Stat(failRoute); err != nil {
			t.Skipf("no %s", failRoute)
		}
	}
	prevNotify, err := exec.Command("sysctl", "-n", "net.ipv4.fib_notify_on_flag_change").Output()
	if err != nil {
		t.Skip("kernel has no fib_notify_on_flag_change")
	}
	t.Cleanup(func() {
		_ = exec.Command("sysctl", "-w", "net.ipv4.fib_notify_on_flag_change="+strings.TrimSpace(string(prevNotify))).Run()
	})
	labDo(t, "sysctl", "-w", "net.ipv4.fib_notify_on_flag_change=1")
	labDo(t, "ip", "link", "set", "dev", port, "up")
	labDo(t, "ip", "addr", "add", "198.51.100.2/24", "dev", port)
	labDo(t, "ip", "route", "add", "192.0.2.0/24", "via", "198.51.100.1", "dev", port)

	ctx := context.Background()
	var snap Snapshot
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		snap, err = Poll(ctx, execRunner)
		if err != nil {
			t.Fatal(err)
		}
		if snap.Routes.Offload > 0 || time.Now().After(deadline) {
			break
		}
	}
	paths := map[string]Resource{}
	for _, r := range snap.Resources {
		if r.Device == "netdevsim/netdevsim"+id {
			paths[r.Path] = r
		}
	}
	for _, p := range []string{"/IPv4/fib", "/IPv6/fib"} {
		if r := paths[p]; !r.HasOcc || r.Size == 0 {
			t.Errorf("%s = %+v: the kernel's resource name or occupancy differs from the fixtures", p, r)
		}
	}
	if snap.Routes.Offload == 0 || snap.Routes.Failed != 0 {
		t.Errorf("routes = %+v, want an offloaded route and none failed", snap.Routes)
	}
	a := Assess(snap)
	for _, c := range codes(a) {
		if c == CodeOffloadFailed || c == CodeResourceFull || c == CodeNotifyOff {
			t.Errorf("healthy device: %v", a.Findings)
		}
	}
	p, err := Profile(execRunner)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := p.Reader.Read(ctx, offload.FIBv4); err != nil || !r.Known || r.Total == 0 {
		t.Errorf("FIBv4 = %+v, %v", r, err)
	}

	labWrite(t, failRoute, "Y")
	labDo(t, "ip", "route", "add", "203.0.113.0/24", "via", "198.51.100.1", "dev", port)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		snap, err = Poll(ctx, execRunner)
		if err != nil {
			t.Fatal(err)
		}
		if snap.Routes.Failed > 0 || time.Now().After(deadline) {
			break
		}
	}
	if snap.Routes.Failed == 0 || !strings.Contains(snap.Routes.FirstFailed, "203.0.113.0/24") {
		t.Fatalf("routes = %+v, want 203.0.113.0/24 flagged rt_offload_failed", snap.Routes)
	}
	a = Assess(snap)
	if !slices.Contains(codes(a), CodeOffloadFailed) || !slices.Contains(a.Freezes, offload.Freeze{Reason: offload.FreezePreCheck}) {
		t.Errorf("failed route did not freeze: %+v", a)
	}
}
