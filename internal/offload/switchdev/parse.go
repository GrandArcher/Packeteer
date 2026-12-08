package switchdev

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Resource is one devlink resource of one device.
type Resource struct {
	Device string
	// Path is the resource id, for example /kvd/linear or /IPv4/fib.
	Path string
	Size uint64
	// Occ is the entries in use. It is meaningful only when HasOcc: a driver
	// that does not report occupancy leaves it out.
	Occ    uint64
	HasOcc bool
}

// Routes counts the offload flags of a route dump.
type Routes struct {
	Total   int
	Offload int
	Trap    int
	Failed  int
	// FirstFailed is the prefix of the first route flagged rt_offload_failed.
	FirstFailed string
}

// Kernel is the running kernel's major and minor release.
type Kernel struct{ Major, Minor int }

// Before reports whether k is older than major.minor.
func (k Kernel) Before(major, minor int) bool {
	return k.Major < major || k.Major == major && k.Minor < minor
}

func (k Kernel) String() string { return fmt.Sprintf("%d.%d", k.Major, k.Minor) }

var kernelRe = regexp.MustCompile(`^(\d+)\.(\d+)`)

// handleRe is a devlink device handle, bus/device, such as pci/0000:03:00.0
// or netdevsim/netdevsim0. It admits no space or shell character, so a handle
// read from the host cannot extend the resource command.
var handleRe = regexp.MustCompile(`^[a-z0-9_]+/[A-Za-z0-9_.:@-]+$`)

// ParseDevices reads `devlink dev show`: one handle per line, with nested
// details indented below it. A line that is not a handle is an error.
func ParseDevices(text string) ([]string, error) {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		h := strings.TrimSuffix(strings.Fields(line)[0], ":")
		if !handleRe.MatchString(h) {
			return nil, fmt.Errorf("switchdev: %q is not a devlink device handle", h)
		}
		out = append(out, h)
	}
	if len(out) == 0 {
		return nil, errors.New("switchdev: no devlink device")
	}
	return out, nil
}

// ParseResources reads `devlink resource show`: a `bus/device:` line per
// device, then one `name N size S ...` line per resource, nested by
// indentation, with the pairs size, occ and others. A resource's path joins
// the names of its parents. A size or occ that is not a count is an error: a
// skipped row could hide a full table. Output with no resource is an error,
// never an empty reading.
func ParseResources(text string) ([]Resource, error) {
	type parent struct {
		indent int
		name   string
	}
	var out []Resource
	var stack []parent
	device := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, " \t\r")
		body := strings.TrimLeft(line, " \t")
		if body == "" {
			continue
		}
		indent := len(line) - len(body)
		if indent == 0 && strings.HasSuffix(body, ":") {
			device, stack = strings.TrimSuffix(body, ":"), nil
			continue
		}
		f := strings.Fields(body)
		if len(f) < 2 || f[0] != "name" {
			continue
		}
		if device == "" {
			return nil, fmt.Errorf("switchdev: resource %q before any device line", f[1])
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		path := "/" + f[1]
		for i := len(stack) - 1; i >= 0; i-- {
			path = "/" + stack[i].name + path
		}
		stack = append(stack, parent{indent, f[1]})
		r := Resource{Device: device, Path: path}
		sawSize := false
		for i := 2; i+1 < len(f); i += 2 {
			switch f[i] {
			case "size", "occ":
				v, err := strconv.ParseUint(f[i+1], 10, 64)
				if err != nil {
					return nil, fmt.Errorf("switchdev: %s %s: %s %q is not a count", device, path, f[i], f[i+1])
				}
				if f[i] == "size" {
					r.Size, sawSize = v, true
				} else {
					r.Occ, r.HasOcc = v, true
				}
			}
		}
		if !sawSize {
			return nil, fmt.Errorf("switchdev: %s %s: no size", device, path)
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, errors.New("switchdev: no resource in the devlink output")
	}
	return out, nil
}

// flagKeys are the route keys whose next word is a value, never a flag: an
// interface or protocol may be named like a flag.
var flagKeys = map[string]bool{"dev": true, "proto": true, "table": true, "via": true, "src": true, "scope": true, "metric": true}

// ParseRoutes counts the route flags rt_offload, rt_trap and rt_offload_failed
// (RTM_F_OFFLOAD, RTM_F_TRAP, RTM_F_OFFLOAD_FAILED) in the output of
// `ip route show` or `ip -6 route show`. The per-nexthop words offload and
// trap are not route flags and are ignored. A route starts on a line that
// does not begin with white space; continuation lines (the nexthop lines of a
// multipath route) belong to it, and a flag on any of them counts once for the
// route. Empty output is a valid dump of no routes.
func ParseRoutes(text string) Routes {
	var r Routes
	var offload, trap, failed bool
	prefix := ""
	flush := func() {
		if r.Total == 0 {
			return
		}
		if offload {
			r.Offload++
		}
		if trap {
			r.Trap++
		}
		if failed {
			r.Failed++
			if r.FirstFailed == "" {
				r.FirstFailed = prefix
			}
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if line[0] != ' ' && line[0] != '\t' {
			flush()
			r.Total++
			offload, trap, failed = false, false, false
			prefix = routePrefix(f)
		}
		for i, w := range f {
			if i > 0 && flagKeys[f[i-1]] {
				continue
			}
			switch w {
			case "rt_offload":
				offload = true
			case "rt_trap":
				trap = true
			case "rt_offload_failed":
				failed = true
			}
		}
	}
	flush()
	return r
}

// routePrefix is the destination of a route line: the first word that is
// default or contains a slash, else the first word.
func routePrefix(f []string) string {
	for _, w := range f {
		if w == "default" || strings.Contains(w, "/") {
			return w
		}
	}
	return f[0]
}

// ParseKernel reads `uname -r`.
func ParseKernel(text string) (Kernel, error) {
	m := kernelRe.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return Kernel{}, fmt.Errorf("switchdev: %q is not a kernel release", strings.TrimSpace(text))
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return Kernel{major, minor}, nil
}

// ParseNotify reads `sysctl -n net.ipv4.fib_notify_on_flag_change`: 0, 1 or 2.
func ParseNotify(text string) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil || v < 0 || v > 2 {
		return 0, fmt.Errorf("switchdev: %q is not a fib_notify_on_flag_change value (0, 1 or 2)", strings.TrimSpace(text))
	}
	return v, nil
}
