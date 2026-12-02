package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/GrandArcher/Packeteer/internal/offload"
	"github.com/GrandArcher/Packeteer/internal/offload/mikrotik"
)

type l3hwStage struct {
	Stage    string         `json:"stage"`
	Monitor  map[string]any `json:"monitor"`
	Advanced map[string]any `json:"advanced"`
}

// benchRouter is a dry run of one CCR2216 behind a fake RouterOS REST API
// with the L3HW reader.
func benchRouter(t *testing.T) (*fakeRouterOS, *offloadAware, *offloadRouter) {
	t.Helper()
	router := &fakeRouterOS{}
	rd := openFakeRouterOS(t, router)
	oa := &offloadAware{recheck: time.Minute, now: time.Now, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		wanted:  func() []offload.Wanted { return nil },
		learned: func(netip.Prefix) bool { return false },
		volumes: func(string) map[netip.Prefix]float64 { return nil }}
	r, err := oa.addRouter("192.0.2.1", mikrotik.Options{Model: mikrotik.CCR2216}, rd.ReadL3HW)
	if err != nil {
		t.Fatal(err)
	}
	oa.routers = []*offloadRouter{r}
	return router, oa, r
}

// poll serves the stage's monitor replies and reads the router once.
func poll(t *testing.T, router *fakeRouterOS, oa *offloadAware, r *offloadRouter, s l3hwStage) {
	t.Helper()
	mon, _ := json.Marshal([]any{s.Monitor})
	adv, _ := json.Marshal([]any{s.Advanced})
	router.mu.Lock()
	router.monitor, router.advanced = string(mon), string(adv)
	router.mu.Unlock()
	r.refresh(t.Context(), time.Minute, oa.now, oa.log)
}

// report is the router's dry-run report, decided again.
func report(t *testing.T, oa *offloadAware, stage string) offload.RouterReport {
	t.Helper()
	oa.at = time.Time{}
	rep := oa.Report()
	if len(rep.Routers) != 1 || rep.Routers[0].Error != "" {
		t.Fatalf("stage %s: report = %+v", stage, rep)
	}
	return rep.Routers[0]
}

// replayStages polls each stage, rebuilt from the CCR2216 bench counters in
// #781, in order, on one dry run, and returns the router report after each.
func replayStages(t *testing.T, stages []l3hwStage) map[string]offload.RouterReport {
	t.Helper()
	router, oa, r := benchRouter(t)
	out := map[string]offload.RouterReport{}
	for _, s := range stages {
		poll(t, router, oa, r, s)
		out[s.Stage] = report(t, oa, s.Stage)
	}
	assertOnlyReads(t, router)
	return out
}

func findingCodes(r offload.RouterReport) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Code)
	}
	return out
}

// Monitor replies rebuilt from the CCR2216 bench counters in #781, read
// through the REST reader: overflow at
// the first stage past the IPv4 cliff, before ipv4-shortest-hw-prefix moves,
// and at the next-hop cap. An IPv6 share that takes the hardware total past
// the IPv4 cliff with no spill still fits: lpm-usage alone predicts nothing.
func TestOffloadOverflowOnTheCCR2216Bench(t *testing.T) {
	raw, err := os.ReadFile("testdata/l3hw-ccr2216-781.json")
	if err != nil {
		t.Fatal(err)
	}
	var bench struct {
		IPv4Ramp   []l3hwStage `json:"ipv4_ramp"`
		IPv6Share  []l3hwStage `json:"ipv6_share"`
		NexthopCap []l3hwStage `json:"nexthop_cap"`
	}
	if err := json.Unmarshal(raw, &bench); err != nil {
		t.Fatal(err)
	}

	t.Run("ipv4 ramp", func(t *testing.T) {
		got := replayStages(t, bench.IPv4Ramp)
		for stage, want := range map[string]string{
			"idle": offload.VerdictFits, "91000": offload.VerdictFits,
			"92000": offload.VerdictOverflow, "92500": offload.VerdictOverflow, "95000": offload.VerdictOverflow,
			"recovered": offload.VerdictFits,
		} {
			if got[stage].Verdict != want {
				t.Errorf("stage %s: verdict %q, want %q (findings %+v)", stage, got[stage].Verdict, want, got[stage].Findings)
			}
		}
		first := got["92000"]
		if first.Counters == nil || first.Counters.ShortestHWPrefix != 0 || !slices.Contains(findingCodes(first), mikrotik.CodeCPUGrowth) {
			t.Errorf("first bad stage: counters %+v findings %v", first.Counters, findingCodes(first))
		}
		// The LPM dimension still shows room at the cliff.
		for _, d := range first.Dimensions {
			if d.Dimension == offload.FIBv4 && (!d.Known || d.Free == 0) {
				t.Errorf("fib_v4 at the cliff = %+v", d)
			}
		}
		// The LPM reading follows the router after recovery.
		if rec := got["recovered"]; !slices.ContainsFunc(rec.Dimensions, func(d offload.DimensionReport) bool {
			return d.Dimension == offload.FIBv4 && d.Known && d.Used == 13
		}) {
			t.Errorf("fib_v4 after recovery = %+v", rec.Dimensions)
		}
		if spill := got["95000"]; !slices.Contains(findingCodes(spill), mikrotik.CodeSHWP) || spill.Counters.IPv4RoutesCPU != 26086 {
			t.Errorf("spill stage: counters %+v findings %v", spill.Counters, findingCodes(spill))
		}
	})

	// Every poll counts, not only those a report reads: the first report
	// after the ramp past the cliff is overflow.
	t.Run("spill before the first report", func(t *testing.T) {
		router, oa, r := benchRouter(t)
		for _, s := range bench.IPv4Ramp[:3] {
			poll(t, router, oa, r, s)
		}
		if got := report(t, oa, "92000"); got.Verdict != offload.VerdictOverflow || !slices.Contains(findingCodes(got), mikrotik.CodeCPUGrowth) {
			t.Errorf("verdict %q findings %v", got.Verdict, findingCodes(got))
		}
		assertOnlyReads(t, router)
	})

	t.Run("ipv6 share", func(t *testing.T) {
		got := replayStages(t, bench.IPv6Share)
		r := got["ipv6-16000"]
		if r.Verdict != offload.VerdictFits || r.Counters.IPv4RoutesHW+r.Counters.IPv6RoutesHW < 96000 || len(r.Freezes) != 0 {
			t.Errorf("ipv6 share: verdict %q counters %+v freezes %+v", r.Verdict, r.Counters, r.Freezes)
		}
	})

	t.Run("nexthop cap", func(t *testing.T) {
		got := replayStages(t, bench.NexthopCap)
		if r := got["nexthop-8000"]; r.Verdict != offload.VerdictFits || !slices.Contains(findingCodes(r), mikrotik.CodeNexthopWarn) {
			t.Errorf("below the cap: verdict %q findings %v", r.Verdict, findingCodes(r))
		}
		r := got["nexthop-8192"]
		if r.Verdict != offload.VerdictOverflow || !slices.Contains(findingCodes(r), mikrotik.CodeNexthopFull) {
			t.Errorf("at the cap: verdict %q findings %v", r.Verdict, findingCodes(r))
		}
	})
}
