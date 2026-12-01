// Command checkl3hw reads a RouterOS router's hardware routing state with
// the read-only L3HW reader (#736) and prints it as JSON. lab/e2e-chr.sh
// runs it against the disposable CHR, which has no switch chip, and expects
// "applicable": false. With -dryrun it reads the router twice and prints the
// mikrotik-l3hw-lpm dry-run report of each read, so the CHR job checks that
// a router with no switch chip never reads as an overflow (#781). The login
// comes from PACKETEER_ROUTER_READ_USER and PACKETEER_ROUTER_READ_PASSWORD;
// it is never printed.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/GrandArcher/Packeteer/internal/offload"
	"github.com/GrandArcher/Packeteer/internal/offload/mikrotik"
	"github.com/GrandArcher/Packeteer/internal/plugins/routercheck/routeros"
	"github.com/GrandArcher/Packeteer/pkg/plugin"
)

func main() {
	if err := run(os.Args[1:], os.Getenv, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "checkl3hw:", err)
		os.Exit(1)
	}
}

func run(args []string, getenv func(string) string, stdout io.Writer) error {
	fs := flag.NewFlagSet("checkl3hw", flag.ContinueOnError)
	url := fs.String("url", "", "RouterOS REST base URL (https, or http to a loopback host)")
	wait := fs.Duration("timeout", time.Minute, "time limit for the whole read")
	dry := fs.Bool("dryrun", false, "read twice and print the offload dry-run report of each read")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rd, err := routeros.Open(routeros.Config{
		URL: *url, UsernameEnv: "PACKETEER_ROUTER_READ_USER", PasswordEnv: "PACKETEER_ROUTER_READ_PASSWORD",
	}, plugin.Env{Getenv: getenv})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *wait)
	defer cancel()
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if !*dry {
		got, err := rd.ReadL3HW(ctx)
		if err != nil {
			return err
		}
		return enc.Encode(got)
	}
	ev, err := mikrotik.NewEvaluator(mikrotik.Options{}, time.Minute)
	if err != nil {
		return err
	}
	var reps []offload.RouterReport
	for range 2 {
		got, err := rd.ReadL3HW(ctx)
		if err != nil {
			return err
		}
		ev.Observe(got)
		now := time.Now()
		reps = append(reps, ev.Evaluate(mikrotik.Input{Now: now, Snap: &mikrotik.Snapshot{L3HW: got}, At: now}))
	}
	return enc.Encode(reps)
}
