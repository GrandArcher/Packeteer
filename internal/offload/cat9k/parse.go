package cat9k

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Row is one line of the TCAM utilization table of one ASIC.
type Row struct {
	ASIC int
	// Table is the table name as printed, for example "IP Route Table".
	Table string
	// Subtype is EM or TCAM, upper-cased.
	Subtype string
	Max     uint64
	Used    uint64
	V4      uint64
	V6      uint64
}

// SDM is the part of `show sdm prefer` the profile reads.
type SDM struct {
	// Template is the lower-cased template name, for example access.
	Template string
	// DirectRoutes and IndirectRoutes are the template's route sizes.
	DirectRoutes   uint64
	IndirectRoutes uint64
}

var (
	asicRe     = regexp.MustCompile(`(?i)^CAM Utilization for ASIC\s*\[(\d+)\]`)
	templateRe = regexp.MustCompile(`(?i)^This is the (\S+) template`)
	directRe   = regexp.MustCompile(`(?i)^Directly connected routes:\s*(\S+)`)
	indirectRe = regexp.MustCompile(`(?i)^Indirect routes:\s*(\S+)`)
)

// ParseTCAM reads the output of `show platform hardware fed switch active
// fwd-asic resource tcam utilization`: a `CAM Utilization for ASIC [N]` header
// per ASIC, then one row per table and subtype with the columns Max, Used,
// %Used, V4, V6, MPLS and Other. A row is a line whose fifth field from the
// end ends in a percent sign; lines before the first ASIC header or that are
// not rows are skipped. A row whose counts do not parse is an error: a skipped
// row could hide a table that is full. Output with no row is an error, never
// an empty reading.
func ParseTCAM(text string) ([]Row, error) {
	var rows []Row
	asic := -1
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if m := asicRe.FindStringSubmatch(line); m != nil {
			asic, _ = strconv.Atoi(m[1])
			continue
		}
		f := strings.Fields(line)
		if len(f) < 10 || !strings.HasSuffix(f[len(f)-5], "%") {
			continue
		}
		if asic < 0 {
			return nil, fmt.Errorf("cat9k: row %q before any ASIC header", line)
		}
		n := len(f)
		r := Row{ASIC: asic, Table: strings.Join(f[:n-9], " "), Subtype: strings.ToUpper(f[n-9])}
		counts := []*uint64{&r.Max, &r.Used, nil, &r.V4, &r.V6}
		for i, dst := range counts {
			if dst == nil {
				continue
			}
			v, err := strconv.ParseUint(f[n-7+i], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("cat9k: ASIC %d %s %s: %q is not a count", asic, r.Table, r.Subtype, f[n-7+i])
			}
			*dst = v
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 {
		return nil, errors.New("cat9k: no TCAM utilization row in the output")
	}
	return rows, nil
}

// ParseSDM reads the output of `show sdm prefer`: the template name and the
// directly connected and indirect route sizes. Output without all three is an
// error.
func ParseSDM(text string) (SDM, error) {
	var s SDM
	var hasDirect, hasIndirect bool
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		var err error
		switch {
		case templateRe.MatchString(line):
			s.Template = strings.ToLower(templateRe.FindStringSubmatch(line)[1])
		case directRe.MatchString(line):
			s.DirectRoutes, err = strconv.ParseUint(directRe.FindStringSubmatch(line)[1], 10, 64)
			hasDirect = true
		case indirectRe.MatchString(line):
			s.IndirectRoutes, err = strconv.ParseUint(indirectRe.FindStringSubmatch(line)[1], 10, 64)
			hasIndirect = true
		}
		if err != nil {
			return SDM{}, fmt.Errorf("cat9k: %q is not a count", line)
		}
	}
	switch {
	case s.Template == "":
		return SDM{}, errors.New("cat9k: no SDM template name in the output")
	case !hasDirect || !hasIndirect:
		return SDM{}, fmt.Errorf("cat9k: SDM template %s lacks its directly connected or indirect routes", s.Template)
	}
	return s, nil
}
