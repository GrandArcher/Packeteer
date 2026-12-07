package junosmx

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// region is one PFE memory region of `show system resource-monitor fpc`.
type region int

const (
	regionHeap region = iota
	regionEncap
	regionNH
	regionFilter
	numRegions
)

func (r region) String() string {
	return [numRegions]string{"heap", "encap", "next-hop", "filter"}[r]
}

// Free is one memory region's free percentage on one PFE. Known is false for
// NA, which is unknown and never zero. Reached is the asterisk the router puts
// beside a region whose configured watermark is reached.
type Free struct {
	Pct     int
	Known   bool
	Reached bool
}

// Row is one PFE line of the table.
type Row struct {
	Slot, PFE int
	Free      [numRegions]Free
}

// Mark is one configured watermark. Set is false when the output has no line
// for it.
type Mark struct {
	Pct int
	Set bool
}

// Monitor is a parsed `show system resource-monitor fpc`. The encap region
// has no watermark.
type Monitor struct {
	Marks [numRegions]Mark
	Rows  []Row
}

var markRe = regexp.MustCompile(`(?i)^Free\s+(Heap|NH|FW|Filter)\s+Mem(?:ory)?\s+Watermark\s*:\s*(\d+)`)

// ParseMonitor reads the watermark lines and the Slot #, PFE #, Heap, Encap,
// NH and Filter / FW % free table of `show system resource-monitor fpc` (the
// field list of Juniper's show system resource-monitor reference). A line that
// starts with a number is a table row and must be two integers and four
// percentages, each a number with an optional asterisk or NA; a row that does
// not parse is an error, never a skipped row, because a skipped row could hide
// a full region. Output with no row is an error, never an empty table.
func ParseMonitor(text string) (Monitor, error) {
	var m Monitor
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if sub := markRe.FindStringSubmatch(line); sub != nil {
			pct, err := strconv.Atoi(sub[2])
			if err != nil {
				return Monitor{}, fmt.Errorf("junosmx: watermark %q: %w", line, err)
			}
			m.Marks[markRegion(sub[1])] = Mark{Pct: pct, Set: true}
			continue
		}
		if line == "" || line[0] < '0' || line[0] > '9' {
			continue
		}
		row, err := parseRow(strings.Fields(line))
		if err != nil {
			return Monitor{}, fmt.Errorf("junosmx: row %q: %w", line, err)
		}
		m.Rows = append(m.Rows, row)
	}
	if len(m.Rows) == 0 {
		return Monitor{}, errors.New("junosmx: no Slot # PFE # rows in the output")
	}
	return m, nil
}

func markRegion(name string) region {
	switch strings.ToLower(name) {
	case "heap":
		return regionHeap
	case "nh":
		return regionNH
	}
	return regionFilter
}

func parseRow(f []string) (Row, error) {
	if len(f) != 2+int(numRegions) {
		return Row{}, fmt.Errorf("want slot, PFE and %d percentages, got %d fields", numRegions, len(f))
	}
	slot, err1 := strconv.Atoi(f[0])
	pfe, err2 := strconv.Atoi(f[1])
	if err := errors.Join(err1, err2); err != nil {
		return Row{}, err
	}
	row := Row{Slot: slot, PFE: pfe}
	for i, s := range f[2:] {
		free, err := parseFree(s)
		if err != nil {
			return Row{}, err
		}
		row.Free[i] = free
	}
	return row, nil
}

func parseFree(s string) (Free, error) {
	if strings.EqualFold(s, "NA") {
		return Free{}, nil
	}
	num, reached := strings.CutSuffix(s, "*")
	pct, err := strconv.Atoi(num)
	if err != nil {
		return Free{}, fmt.Errorf("%q is not a percentage or NA", s)
	}
	return Free{Pct: pct, Known: true, Reached: reached}, nil
}

// ParseForwarding reads `show route forwarding-table destination PREFIX`: the
// Destination column of the table under the "Destination Type RtRef Next hop"
// header. A host route prints without its length, so a bare address is read as
// a host prefix. Text without the header is an error; a header with no row is
// a valid answer, the empty table.
func ParseForwarding(text string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	header := false
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "Destination" && len(f) > 1 && f[1] == "Type" {
			header = true
			continue
		}
		if !header {
			continue
		}
		if p, ok := destination(f[0]); ok {
			out = append(out, p)
		}
	}
	if !header {
		return nil, errors.New("junosmx: no Destination Type RtRef header in the forwarding table output")
	}
	return out, nil
}

// destination reads the first column of a forwarding-table row. Names such as
// default or a protocol label are not a prefix and are skipped.
func destination(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}
