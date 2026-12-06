package junosqfx

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Row is one line of `show pfe route summary hw`: a route type with its
// Max and Used entry counts.
type Row struct {
	// Type is the lower-cased type column, for example "ipv4 lpm" or
	// "ipv6 lpm(< 64)".
	Type string
	Max  uint64
	Used uint64
}

// Table is a parsed `show pfe route summary hw`.
type Table struct {
	// Profile is the active UFT profile when the output names one.
	Profile string
	Rows    []Row
}

var profileRe = regexp.MustCompile(`(?i)^Profile active:\s*([\w-]+)`)

// ParseTable reads the Type, Max, Used, Free and % free table of
// `show pfe route summary hw` (Juniper show pfe route reference, QFX Series
// and EX4600). Header lines (Slot, Unit, the column titles and the rule) are
// skipped. A row is its type words followed by four numbers; Free and % free
// are not used, because Max and Used are the documented counts. Output with
// no row is an error, never an empty table.
func ParseTable(text string) (Table, error) {
	var t Table
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if m := profileRe.FindStringSubmatch(line); m != nil {
			t.Profile = strings.ToLower(m[1])
			continue
		}
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		n := len(f)
		if _, err := strconv.ParseFloat(f[n-1], 64); err != nil {
			continue
		}
		max, err1 := strconv.ParseUint(f[n-4], 10, 64)
		used, err2 := strconv.ParseUint(f[n-3], 10, 64)
		_, err3 := strconv.ParseUint(f[n-2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		t.Rows = append(t.Rows, Row{Type: strings.ToLower(strings.Join(f[:n-4], " ")), Max: max, Used: used})
	}
	if len(t.Rows) == 0 {
		return Table{}, errors.New("junosqfx: no Type Max Used Free rows in the output")
	}
	return t, nil
}

// kind is which table a row belongs to.
type kind int

const (
	kindOther kind = iota
	kindIPv4LPM
	kindIPv6LPM
	kindHost
)

func (r Row) kind() kind {
	switch {
	case strings.HasPrefix(r.Type, "ipv4 lpm"):
		return kindIPv4LPM
	case strings.HasPrefix(r.Type, "ipv6 lpm"):
		return kindIPv6LPM
	case strings.HasSuffix(r.Type, " host"):
		return kindHost
	}
	return kindOther
}

// sum adds the rows of one kind. ok is false when the table has none, so a
// missing row is unknown and never zero.
func (t Table) sum(k kind) (used, max uint64, ok bool) {
	for _, r := range t.Rows {
		if r.kind() == k {
			used += r.Used
			max += r.Max
			ok = true
		}
	}
	return used, max, ok
}

func (r Row) String() string { return fmt.Sprintf("%s %d of %d", r.Type, r.Used, r.Max) }
