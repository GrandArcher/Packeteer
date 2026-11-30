package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GrandArcher/Packeteer/internal/config"
	"github.com/GrandArcher/Packeteer/internal/offload"
	"github.com/GrandArcher/Packeteer/internal/offload/mikrotik"
	"github.com/GrandArcher/Packeteer/internal/plugins/routercheck/routeros"
	"github.com/GrandArcher/Packeteer/pkg/plugin"
)

type l3hwStage struct {
	Stage    string         `json:"stage"`
	Monitor  map[string]any `json:"monitor"`
	Advanced map[string]any `json:"advanced"`
}

// replayStages reads each stage of the CCR2216 bench (#781) from a fake
// RouterOS REST API with the L3HW reader, in order, on one dry run, and
// returns the router report after each.
func replayStages(t *testing.T, stages []l3hwStage) map[string]offload.RouterReport {
	t.Helper()
	router := &fakeRouterOS{}
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	rd, err := routeros.Open(mikrotik.RESTConfig(config.OffloadRouter{URL: srv.URL, UsernameEnv: "PK_L3HW_USER", PasswordEnv: "PK_L3HW_PASSWORD"}),
		plugin.Env{Getenv: func(k string) string {
			return map[string]string{"PK_L3HW_USER": "pk-reader", "PK_L3HW_PASSWORD": "lab-only"}[k]
		}})
	if err != nil {
		t.Fatal(err)
	}
	oa := &offloadAware{recheck: time.Minute, now: time.Now, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		wanted:  func() []offload.Wanted { return nil },
		learned: func(netip.Prefix) bool { return false },
		volumes: func(string) map[netip.Prefix]float64 { return nil }}
	r, err := oa.addRouter("192.0.2.1", mikrotik.Options{Model: mikrotik.CCR2216}, rd.ReadL3HW)
	if err != nil {
		t.Fatal(err)
	}
	oa.routers = []*offloadRouter{r}

	out := map[string]offload.RouterReport{}
	for _, s := range stages {
		mon, _ := json.Marshal([]any{s.Monitor})
		adv, _ := json.Marshal([]any{s.Advanced})
		router.mu.Lock()
		router.monitor, router.advanced = string(mon), string(adv)
		router.mu.Unlock()
		r.refresh(t.Context(), time.Minute, oa.now, oa.log)
		oa.at = time.Time{}
		rep := oa.Report()
		if len(rep.Routers) != 1 || rep.Routers[0].Error != "" {
			t.Fatalf("stage %s: report = %+v", s.Stage, rep)
		}
		out[s.Stage] = rep.Routers[0]
	}
	router.mu.Lock()
	defer router.mu.Unlock()
	for _, req := range router.seen {
		method, rest, _ := strings.Cut(req, " ")
		if method != http.MethodGet && !(method == http.MethodPost && strings.HasSuffix(rest, `{"once":""}`)) {
			t.Errorf("request that is not a read: %s", req)
		}
	}
	return out
}

func findingCodes(r offload.RouterReport) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Code)
	}
	return out
}

// The CCR2216 bench of #781 replayed through the REST reader: overflow at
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
		if spill := got["95000"]; !slices.Contains(findingCodes(spill), mikrotik.CodeSHWP) || spill.Counters.IPv4RoutesCPU != 26086 {
			t.Errorf("spill stage: counters %+v findings %v", spill.Counters, findingCodes(spill))
		}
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
