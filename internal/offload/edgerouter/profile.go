// Package edgerouter is the ubiquiti-edgerouter offload profile: an EdgeRouter
// whose offload engine forwards from a flow cache, not from a FIB. It ships at
// Report and only warns. It has no reader: a caller passes the facts (the
// offload and flow-accounting configuration lines and the flow table size), so
// nothing is ever sent to a router and nothing is written to one. Nothing in
// the controller calls ParseConfig or Assess yet, and no config key supplies
// these facts. A route change flushes the offloaded flows, so a fix costs CPU work
// instead of table space, and NetFlow does not see offloaded traffic.
// Source: Ubiquiti UISP help, "EdgeRouter Hardware Offloading", as scoped in
// issue #751. The vendor page could not be opened (HTTP 403), so the
// behaviors below are unverified against it; see docs/design/offload-edge-cases.md.
package edgerouter

import (
	"fmt"

	"github.com/GrandArcher/Packeteer/internal/offload"
)

// ID is the profile's registry ID.
const ID = "ubiquiti-edgerouter"

// DefaultFlowBuckets is the flow table size an EdgeRouter starts with.
const DefaultFlowBuckets = 8192

// MaxFlowBuckets bounds the caller-supplied flow table size.
const MaxFlowBuckets = 1 << 24

// Options is what the caller supplies for one router.
type Options struct {
	// FlowBuckets is the flow table size. 0 means DefaultFlowBuckets.
	FlowBuckets int
	// FlushDisabled says the flow flush on a route change is switched off. The default is a flush on every FIB change.
	FlushDisabled bool
	// SwapsPerMinute is the planned cap on route swaps per minute, like
	// offload.PlannerConfig.MaxSwapsPerMinute. 0 means no cap.
	SwapsPerMinute int
}

func (o Options) validate() error {
	if o.FlowBuckets < 0 || o.FlowBuckets > MaxFlowBuckets {
		return fmt.Errorf("edgerouter: flow buckets %d must be 0 to %d", o.FlowBuckets, MaxFlowBuckets)
	}
	if o.SwapsPerMinute < 0 {
		return fmt.Errorf("edgerouter: swaps per minute %d must not be negative", o.SwapsPerMinute)
	}
	return nil
}

func (o Options) buckets() int {
	if o.FlowBuckets == 0 {
		return DefaultFlowBuckets
	}
	return o.FlowBuckets
}

// Profile returns the profile. MaxRun is Report: raising it needs vendor
// documentation for every behavior and a lab or bench test.
func Profile() (offload.Profile, error) {
	p := offload.Profile{
		ID:     ID,
		Status: offload.Partial,
		MaxRun: offload.Report,
		DefaultPolicy: offload.DefaultPolicy{
			Kind:   offload.NotApplicable,
			Reason: "not applicable: offload is a flow cache, not a FIB, so no route sits in hardware",
		},
		Miss:       offload.FlowCache,
		Dimensions: []offload.Dimension{offload.FlowTable},
		Selection:  offload.ObserveFlags,
		PreChecks:  []string{CheckFIBFlush, CheckSwapCap, CheckNetFlow},
		Flow:       offload.Flow{NeedsFlow: true},
	}
	return p, p.Validate()
}
