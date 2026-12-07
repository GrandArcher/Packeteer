package aristaeos

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Row is one line of `show hardware capacity`: one feature of one chip.
type Row struct {
	Table   string
	Feature string
	Chip    string
	Used    uint64
	// Max is the maximum entries (maxLimit).
	Max uint64
}

func (r Row) String() string {
	return fmt.Sprintf("%s %s on %s (%d of %d)", r.Table, r.Feature, r.Chip, r.Used, r.Max)
}

// family is the address family a routing row counts: 4, 6, or 0 when the
// feature name says neither.
func (r Row) family() int {
	f := strings.ToLower(r.Feature)
	switch {
	case strings.Contains(f, "ipv6"):
		return 6
	case strings.Contains(f, "ipv4"):
		return 4
	}
	return 0
}

// routing reports whether the row is in the Routing table, the only table
// the profile judges.
func (r Row) routing() bool { return strings.EqualFold(r.Table, "routing") }

// Capacity is a parsed `show hardware capacity`.
type Capacity struct {
	Rows []Row
}

type capacityJSON struct {
	Tables []struct {
		Table    *string `json:"table"`
		Feature  *string `json:"feature"`
		Chip     *string `json:"chip"`
		Used     *uint64 `json:"used"`
		MaxLimit *uint64 `json:"maxLimit"`
	} `json:"tables"`
}

// ParseCapacity reads the eAPI result of `show hardware capacity`: a `tables`
// array whose items carry table, feature, chip, used and maxLimit. A row that
// lacks one of them, or whose number is not a count, is an error: a skipped
// row could hide a table that is full. Output with no row is an error, never
// an empty reading.
func ParseCapacity(text string) (Capacity, error) {
	var in capacityJSON
	if err := json.Unmarshal([]byte(text), &in); err != nil {
		return Capacity{}, fmt.Errorf("aristaeos: capacity is not eAPI JSON: %w", err)
	}
	var c Capacity
	for i, t := range in.Tables {
		switch {
		case t.Table == nil || t.Feature == nil || t.Chip == nil:
			return Capacity{}, fmt.Errorf("aristaeos: capacity row %d has no table, feature or chip", i)
		case t.Used == nil:
			return Capacity{}, fmt.Errorf("aristaeos: capacity row %d (%s %s) has no used count", i, *t.Table, *t.Feature)
		case t.MaxLimit == nil:
			return Capacity{}, fmt.Errorf("aristaeos: capacity row %d (%s %s) has no maxLimit", i, *t.Table, *t.Feature)
		}
		c.Rows = append(c.Rows, Row{Table: *t.Table, Feature: *t.Feature, Chip: *t.Chip, Used: *t.Used, Max: *t.MaxLimit})
	}
	if len(c.Rows) == 0 {
		return Capacity{}, errors.New("aristaeos: no row in the capacity output")
	}
	return c, nil
}

// worst returns the routing row of the address family with the highest use
// across chips, or false when no chip reports it.
func (c Capacity) worst(family int) (Row, bool) {
	var best Row
	found := false
	for _, r := range c.Rows {
		if !r.routing() || r.family() != family {
			continue
		}
		if !found || r.Max == 0 || (best.Max != 0 && float64(r.Used)/float64(r.Max) > float64(best.Used)/float64(best.Max)) {
			best, found = r, true
		}
	}
	return best, found
}

// VRFCount is how many routes of one VRF the router holds but did not
// program in hardware.
type VRFCount struct {
	VRF   string
	Count uint64
}

type summaryJSON struct {
	VRFs map[string]struct {
		Unprogrammed *uint64 `json:"unprogrammedRoutes"`
	} `json:"vrfs"`
}

// ParseUnprogrammed reads the eAPI result of `show ip route summary`: a
// `vrfs` object whose entries carry unprogrammedRoutes. A VRF without the
// count, or output with no VRF, is an error: a missing count is never zero.
// The result is sorted by VRF name.
func ParseUnprogrammed(text string) ([]VRFCount, error) {
	var in summaryJSON
	if err := json.Unmarshal([]byte(text), &in); err != nil {
		return nil, fmt.Errorf("aristaeos: route summary is not eAPI JSON: %w", err)
	}
	if len(in.VRFs) == 0 {
		return nil, errors.New("aristaeos: no VRF in the route summary")
	}
	out := make([]VRFCount, 0, len(in.VRFs))
	for name, v := range in.VRFs {
		if v.Unprogrammed == nil {
			return nil, fmt.Errorf("aristaeos: VRF %s has no unprogrammedRoutes count", name)
		}
		out = append(out, VRFCount{VRF: name, Count: *v.Unprogrammed})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VRF < out[j].VRF })
	return out, nil
}
