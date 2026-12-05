package asr9k

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Green is the only state the Cisco CEF resource output documents as normal.
// Any other word (RED, YELLOW, RSRC_LOW, OOR, a word nobody has seen) is
// treated as a resource shortage: an unknown state is never read as healthy.
const Green = "GREEN"

// Memory is one shared memory pool (ipv4, ipv6, mpls or common) of
// `show cef resource`.
type Memory struct {
	Name    string
	Mode    string
	UtilPct int
}

// Hardware is one `<TYPE> hardware resource: <STATE>` line.
type Hardware struct {
	Name  string
	State string
}

// Resource is a parsed `show cef resource`.
type Resource struct {
	// Summary is the CEF resource availability summary state.
	Summary  string
	Memory   []Memory
	Hardware []Hardware
}

var (
	summaryRe  = regexp.MustCompile(`(?i)^CEF resource availability summary state:\s*(\w+)`)
	poolRe     = regexp.MustCompile(`(?i)^(\w+) shared memory resource:`)
	hardwareRe = regexp.MustCompile(`(?i)^(\w+) hardware resource:\s*(\w+)`)
	modeRe     = regexp.MustCompile(`(?i)\bCurrMode\s+(\w+)`)
	utilRe     = regexp.MustCompile(`(?i)\bCurrUtil\s+(\d+)\s*%`)
)

// ParseResource reads the output of `show cef resource`, in the layout of the
// IOS XR CEF command reference (summary state, shared memory pools with
// CurrMode and CurrUtil, then one hardware line per table). Output without
// the summary state is an error: it is not a reading, and is never read as
// healthy.
func ParseResource(text string) (Resource, error) {
	var r Resource
	pool := -1
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if m := summaryRe.FindStringSubmatch(line); m != nil {
			r.Summary = strings.ToUpper(m[1])
			continue
		}
		if m := poolRe.FindStringSubmatch(line); m != nil {
			r.Memory = append(r.Memory, Memory{Name: strings.ToLower(m[1])})
			pool = len(r.Memory) - 1
		} else if m := hardwareRe.FindStringSubmatch(line); m != nil {
			r.Hardware = append(r.Hardware, Hardware{Name: strings.ToUpper(m[1]), State: strings.ToUpper(m[2])})
			pool = -1
			continue
		}
		if pool < 0 {
			continue
		}
		if m := modeRe.FindStringSubmatch(line); m != nil {
			r.Memory[pool].Mode = strings.ToUpper(m[1])
		}
		if m := utilRe.FindStringSubmatch(line); m != nil {
			r.Memory[pool].UtilPct, _ = strconv.Atoi(m[1])
		}
	}
	if r.Summary == "" {
		return Resource{}, errors.New("asr9k: no CEF resource availability summary state in the output")
	}
	for _, m := range r.Memory {
		if m.Mode == "" {
			return Resource{}, fmt.Errorf("asr9k: %s shared memory resource has no CurrMode", m.Name)
		}
	}
	return r, nil
}

// Row is one object of `show cef platform resource summary`.
type Row struct {
	Used uint64
	Max  uint64
}

// Table is a parsed `show cef platform resource summary`, keyed by the
// upper-cased object name (IPV4_LEAF_P).
type Table map[string]Row

// ParseTable reads the OBJECT USED MAX AVAILABLE table of
// `show cef platform resource summary`. A table with no row is an error.
func ParseTable(text string) (Table, error) {
	t := Table{}
	inTable := false
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && strings.EqualFold(f[0], "OBJECT") && strings.EqualFold(f[1], "USED") && strings.EqualFold(f[2], "MAX") {
			inTable = true
			continue
		}
		if !inTable || len(f) < 3 {
			continue
		}
		used, err1 := strconv.ParseUint(f[1], 10, 64)
		max, err2 := strconv.ParseUint(f[2], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		t[strings.ToUpper(f[0])] = Row{Used: used, Max: max}
	}
	if len(t) == 0 {
		return nil, errors.New("asr9k: no OBJECT USED MAX rows in the output")
	}
	return t, nil
}
