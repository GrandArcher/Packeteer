package ncs5500

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Block is one resource of one NPU in `show controllers npu resources`: the
// OOR summary and the total in use.
type Block struct {
	// Name is the lower-cased resource name, for example lpm, lem, fec,
	// ecmp_fec.
	Name string
	NPU  int
	// Max is the estimated maximum number of entries.
	Max uint64
	// Used is the total in use.
	Used uint64
	// State is the OOR state as printed, upper-cased.
	State string
}

// Resources is a parsed `show controllers npu resources all`.
type Resources struct {
	Blocks []Block
}

var (
	nameRe  = regexp.MustCompile(`(?i)^Name\s*:\s*(\S+)`)
	npuRe   = regexp.MustCompile(`(?i)^NPU-(\d+)\s*$`)
	maxRe   = regexp.MustCompile(`(?i)^Estimated Max Entries\s*:\s*(\S+)`)
	stateRe = regexp.MustCompile(`(?i)^OOR State\s*:\s*(\S+)`)
	usedRe  = regexp.MustCompile(`(?i)^Total In-Use\s*:\s*(\S+)`)
)

// ParseResources reads the output of `show controllers npu resources all`:
// a `Name` line per resource, then for each NPU an OOR summary (Estimated Max
// Entries, OOR State) and a Current Usage block whose first line is Total
// In-Use. A block that lacks its maximum, state or total, or whose number does
// not parse, is an error: a skipped block could hide a table that is full.
// A resource Name with no NPU block after it, as in cut-off output, is an
// error too. Output with no block is an error, never an empty reading.
func ParseResources(text string) (Resources, error) {
	var r Resources
	var name string
	var cur *Block
	named := false // the current Name has produced an NPU block
	var hasMax, hasState, hasUsed bool
	finish := func() error {
		if cur == nil {
			return nil
		}
		switch {
		case !hasMax:
			return fmt.Errorf("ncs5500: %s NPU-%d has no Estimated Max Entries", cur.Name, cur.NPU)
		case !hasState:
			return fmt.Errorf("ncs5500: %s NPU-%d has no OOR State", cur.Name, cur.NPU)
		case !hasUsed:
			return fmt.Errorf("ncs5500: %s NPU-%d has no Total In-Use", cur.Name, cur.NPU)
		}
		r.Blocks = append(r.Blocks, *cur)
		cur = nil
		return nil
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if m := nameRe.FindStringSubmatch(line); m != nil {
			if err := finish(); err != nil {
				return Resources{}, err
			}
			if name != "" && !named {
				return Resources{}, fmt.Errorf("ncs5500: resource %s has no NPU block", name)
			}
			name, named = strings.ToLower(m[1]), false
			continue
		}
		if m := npuRe.FindStringSubmatch(line); m != nil {
			if err := finish(); err != nil {
				return Resources{}, err
			}
			if name == "" {
				return Resources{}, fmt.Errorf("ncs5500: NPU-%s before any resource Name", m[1])
			}
			npu, _ := strconv.Atoi(m[1])
			cur, named = &Block{Name: name, NPU: npu}, true
			hasMax, hasState, hasUsed = false, false, false
			continue
		}
		if cur == nil {
			continue
		}
		var err error
		switch {
		case maxRe.MatchString(line):
			cur.Max, err = strconv.ParseUint(maxRe.FindStringSubmatch(line)[1], 10, 64)
			hasMax = true
		case stateRe.MatchString(line):
			cur.State = strings.ToUpper(stateRe.FindStringSubmatch(line)[1])
			hasState = true
		case usedRe.MatchString(line) && !hasUsed:
			cur.Used, err = strconv.ParseUint(usedRe.FindStringSubmatch(line)[1], 10, 64)
			hasUsed = true
		}
		if err != nil {
			return Resources{}, fmt.Errorf("ncs5500: %s NPU-%d: %q is not a count", cur.Name, cur.NPU, line)
		}
	}
	if err := finish(); err != nil {
		return Resources{}, err
	}
	if name != "" && !named {
		return Resources{}, fmt.Errorf("ncs5500: resource %s has no NPU block", name)
	}
	if len(r.Blocks) == 0 {
		return Resources{}, errors.New("ncs5500: no NPU resource block in the output")
	}
	return r, nil
}

// worst returns the block of the named resource with the highest use, or
// false when no NPU reports it.
func (r Resources) worst(name string) (Block, bool) {
	var best Block
	found := false
	for _, b := range r.Blocks {
		if b.Name != name {
			continue
		}
		if !found || b.Max == 0 || (best.Max != 0 && float64(b.Used)/float64(b.Max) > float64(best.Used)/float64(best.Max)) {
			best, found = b, true
		}
	}
	return best, found
}
