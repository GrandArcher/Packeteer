package edgerouter

import (
	"errors"
	"strings"
)

// Facts are the offload and flow-accounting settings read from
// `show configuration commands` lines.
type Facts struct {
	// HWNAT is `set system offload hwnat enable`. It is counted as offload
	// because it also bypasses the normal forwarding path; whether it is the
	// same engine as the forwarding switches is unverified.
	HWNAT bool
	// IPv4Forwarding and IPv6Forwarding are the offload forwarding switches.
	IPv4Forwarding bool
	IPv6Forwarding bool
	// NetFlow is a `set system flow-accounting netflow` line.
	NetFlow bool
}

// Offloading reports whether any offload switch is on.
func (f Facts) Offloading() bool { return f.HWNAT || f.IPv4Forwarding || f.IPv6Forwarding }

// ParseConfig reads `set system offload ...` and `set system flow-accounting
// ...` lines. Lines it does not know are skipped, and a switch that is not
// stated is off. Text with no `set` line is an error: it is not a reading and
// is never taken as "offload off".
func ParseConfig(text string) (Facts, error) {
	var f Facts
	seen := false
	for _, line := range strings.Split(text, "\n") {
		w := strings.Fields(line)
		if len(w) < 4 || w[0] != "set" || w[1] != "system" {
			continue
		}
		seen = true
		on := w[len(w)-1] == "enable"
		switch {
		case w[2] == "offload" && len(w) == 5 && w[3] == "hwnat":
			f.HWNAT = on
		case w[2] == "offload" && len(w) == 6 && w[4] == "forwarding":
			switch w[3] {
			case "ipv4":
				f.IPv4Forwarding = on
			case "ipv6":
				f.IPv6Forwarding = on
			}
		case w[2] == "flow-accounting" && w[3] == "netflow":
			f.NetFlow = true
		}
	}
	if !seen {
		return Facts{}, errors.New("edgerouter: no `set system` line in the configuration text")
	}
	return f, nil
}
