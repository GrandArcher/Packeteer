package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/GrandArcher/Packeteer/internal/offload"
	"github.com/GrandArcher/Packeteer/internal/offload/mikrotik"
)

func env(k string) string {
	return map[string]string{"PACKETEER_ROUTER_READ_USER": "pk-reader", "PACKETEER_ROUTER_READ_PASSWORD": "lab-only-password"}[k]
}

// A CHR answers the resource read and has no switch menu.
func chr(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case "/rest/system/resource":
		_, _ = w.Write([]byte(`{"version":"7.23.7 (long-term)","board-name":"CHR"}`))
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func TestChrPrintsNotApplicable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(chr))
	defer srv.Close()
	var out bytes.Buffer
	if err := run([]string{"-url", srv.URL}, env, &out); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Version    string `json:"version"`
		Applicable bool   `json:"applicable"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Applicable || got.Version != "7.23.7" {
		t.Errorf("got %+v", got)
	}
	if strings.Contains(out.String(), "lab-only-password") {
		t.Error("output holds the password")
	}
}

func TestMissingLoginIsAnError(t *testing.T) {
	err := run([]string{"-url", "http://127.0.0.1:1"}, func(string) string { return "" }, &bytes.Buffer{})
	if err == nil {
		t.Fatal("no credentials must be an error")
	}
}

// dryRun runs the tool with -dryrun against h and returns the reports.
func dryRun(t *testing.T, h http.Handler) []offload.RouterReport {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	var out bytes.Buffer
	if err := run([]string{"-dryrun", "-url", srv.URL}, env, &out); err != nil {
		t.Fatal(err)
	}
	var reps []offload.RouterReport
	if err := json.Unmarshal(out.Bytes(), &reps); err != nil {
		t.Fatal(err)
	}
	if len(reps) != 2 {
		t.Fatalf("reports = %+v", reps)
	}
	return reps
}

func codes(r offload.RouterReport) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Code)
	}
	return out
}

// On a CHR both dry runs have no reading of a chip: never an overflow.
func TestChrDryRunIsUnavailable(t *testing.T) {
	for i, r := range dryRun(t, http.HandlerFunc(chr)) {
		if r.Verdict != offload.VerdictUnavailable || slices.Contains(codes(r), mikrotik.CodeCPUGrowth) || r.Version != "7.23.7" {
			t.Errorf("report %d: verdict %q version %q findings %v", i, r.Verdict, r.Version, codes(r))
		}
	}
}

// chip is a switch-chip router whose second monitor read has 500 more IPv4
// routes on the CPU: routes past the cliff.
type chip struct {
	mu    sync.Mutex
	reads int
}

func (c *chip) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/rest")
	switch {
	case r.Method == http.MethodPost && path == "/interface/ethernet/switch/l3hw-settings/monitor":
		c.mu.Lock()
		cpu := 21 + 500*c.reads
		c.reads++
		c.mu.Unlock()
		_, _ = fmt.Fprintf(w, `[{"ipv4-routes-total":"%d","ipv4-routes-hw":"91506","ipv4-routes-cpu":"%d","ipv4-shortest-hw-prefix":"0","nexthop-cap":"8192","nexthop-usage":"90"}]`, 91506+cpu, cpu)
	case r.Method == http.MethodPost && path == "/interface/ethernet/switch/l3hw-settings/advanced/monitor":
		_, _ = w.Write([]byte(`[{"error-code":"0","lpm-cap":"27200","lpm-usage":"16168"}]`))
	case r.Method != http.MethodGet:
		w.WriteHeader(http.StatusMethodNotAllowed)
	case path == "/system/resource":
		_, _ = w.Write([]byte(`{"version":"7.25.2 (stable)"}`))
	case path == "/interface/ethernet/switch":
		_, _ = w.Write([]byte(`[{"name":"switch1"}]`))
	case path == "/interface/ethernet/switch/l3hw-settings":
		_, _ = w.Write([]byte(`{"ipv6-hw":"false"}`))
	case path == "/interface/ethernet/switch/l3hw-settings/advanced":
		w.WriteHeader(http.StatusNotFound)
	default:
		_, _ = w.Write([]byte(`[]`))
	}
}

// The second read of a chip with more routes on the CPU is an overflow.
func TestChipDryRunReportsCPUGrowth(t *testing.T) {
	reps := dryRun(t, &chip{})
	if reps[0].Verdict != offload.VerdictFits || reps[1].Verdict != offload.VerdictOverflow || !slices.Contains(codes(reps[1]), mikrotik.CodeCPUGrowth) {
		t.Fatalf("verdicts %q %q, findings %v %v", reps[0].Verdict, reps[1].Verdict, codes(reps[0]), codes(reps[1]))
	}
}
