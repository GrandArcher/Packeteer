package edgerouter

import (
	"fmt"
)

// Warning codes. Each has a fixture in the tests that triggers it. The profile
// has no freeze: at Report it plans nothing.
const (
	// CheckFIBFlush warns: every FIB change flushes the offloaded flows, so
	// each fix is a CPU spike while the flow cache refills.
	CheckFIBFlush = "fib_change_flushes_flows"
	// CheckSwapCap warns: the flush is on and no swap-rate cap is planned.
	CheckSwapCap = "swap_rate_uncapped"
	// CheckNetFlow warns: NetFlow is configured but does not see offloaded
	// flows, so it cannot rank prefixes by volume.
	CheckNetFlow = "netflow_not_offloaded"
)

// Finding is one warning.
type Finding struct {
	Code   string
	Detail string
}

// Assessment is what the facts allow.
type Assessment struct {
	// Offloading is whether any offload engine is on. When it is off there is
	// no flow cache and nothing to warn about.
	Offloading  bool
	FlowBuckets int
	Findings    []Finding
}

// Assess applies the warning rules to the operator's facts.
func Assess(f Facts, opts Options) (Assessment, error) {
	if err := opts.validate(); err != nil {
		return Assessment{}, err
	}
	a := Assessment{Offloading: f.Offloading(), FlowBuckets: opts.buckets()}
	if !a.Offloading {
		return a, nil
	}
	if !opts.FlushDisabled {
		a.Findings = append(a.Findings, Finding{CheckFIBFlush, fmt.Sprintf(
			"every FIB change flushes the offloaded flows and the %d-bucket flow table refills through the CPU: each fix is a CPU spike",
			a.FlowBuckets)})
		if opts.SwapsPerMinute == 0 {
			a.Findings = append(a.Findings, Finding{CheckSwapCap,
				"no swap-rate cap is planned: set one before any route change is made on this router"})
		}
	}
	if f.NetFlow {
		a.Findings = append(a.Findings, Finding{CheckNetFlow,
			"NetFlow does not see offloaded traffic: use a flow source on another device for volume"})
	}
	return a, nil
}
