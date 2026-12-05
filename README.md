<p align="center"><img src="docs/assets/logo.png" alt="Packeteer logo" width="160"></p>

# Packeteer

Open-source BGP path performance controller for multi-homed networks. One container, a mounted config file, and the edge router you already run.

Packeteer sits off to the side of the edge. It probes each upstream from that upstream's source address, scores loss, latency, and jitter, and learns today's exit from iBGP. In the default mode it only reports. If you later turn injection on, it advertises a better exit back to the edge for prefixes you allowlisted. If Packeteer stops, those routes go away and the router's own BGP decision stands.

The feature matrix is [docs/FEATURES.md](docs/FEATURES.md).

## What it does

- **Measure.** Probes (`icmp`, `tcp`, `udp`, `https`) from each provider's `source_ip`, targets from static lists, NetFlow, IPFIX, sFlow, a mirror port, traceroute, VIPs, and outage lists, scores loss, latency, and jitter. The per-provider path check (#150) marks a provider down when its probes do not leave through its `next_hop`. Providers and exchange peers may share one `source_ip` with a distinct `fwmark` or `dscp`, and `packeteer -pbr <format>` prints the Linux or router policy-routing config without applying it (#157).
- **Learn.** An iBGP session, or BMP with add-path, gives the router's own exits. An opt-in `rpki` block reads an RTR server and labels each learned path `valid`, `invalid`, `notfound`, or `unknown`; `avoid_invalid` refuses a new steer onto an invalid path (#158).
- **Recommend or steer.** `observe` and `suggest` announce nothing. `inject` advertises an allowlisted, learned prefix with your community and `no-export`. The opt-in `synthesize` block (off by default, lab-proven only) also announces measured sub-ranges that are NOT in the learned RIB; read the warning in [docs/CONFIG.md](docs/CONFIG.md#synthesize) first. Cost and commit control, 95th-percentile telemetry over SNMP, inbound optimization, RTBH and FlowSpec mitigation, anomaly detection, flap quarantine, leak watch, HA, and multi-POP federation are listed in [docs/FEATURES.md](docs/FEATURES.md).
- **Internet exchanges, as an edge network.** An `exchanges` block adds peers, LAN health probes, route-server vs bilateral views, transit-to-IX offload and potential-peers reports, and a shared port (`exchanges[].port`: capacity, commit, flat `port_cost`; the commit and cost scorers plan no move past it).
- **Internet exchanges, as the operator.** An `ixp` block is observe-only. `members` imports the IX-F member list (#161), `vantages` and `fabric` measure member LAN loss, RTT, and jitter (#162), `routeservers` polls Birdseye with GET only and flags new origins, more-specific bursts, and blackhole routes (#164, #165), `correlate` separates a fabric problem from a member problem (#163), and `core` with the top-level `federation` block joins one instance per site (#167). Member pages are at `/ixp/member/{asn}` (#166). Nothing is announced.
- **Events.** Notifier events carry a plain headline, a link to what to do, and a details fold. `provider.down`, `provider.degraded`, and `bgp.session_not_established` come from measurements (#347, [docs/EVENTS.md](docs/EVENTS.md)).
- **Herd (opt-in).** Share what your probes measure with a few other operators ([below](#herd-opt-in)).
- **Onboarding.** `scripts/install.sh` starts the stock image in observe, the Settings page runs blocking preflight checks with a fix for each, `packeteer -snippet <vendor>` prints router config, and `packeteer -pbr linux -apply` shows a diff before it sets up host policy routing. Settings and the API refuse to turn injection on until the checks pass ([docs/onboarding.md](docs/onboarding.md)).
- **Settings forms.** The Settings page edits most blocks of the config with guided inputs (federation and the inbound and mitigation inject and exec plugins stay YAML), a Preview diff, and the raw YAML under Advanced ([docs/ui.md](docs/ui.md#settings-form)).
- **Explain and check (v0.9).** Every decision lists its checks in order with a counterfactual (the Why? panel, #201). Samples and candidates carry a confidence level, and `thresholds.require_evidence` refuses an ICMP-only performance move (#202). Opt-in `verify` checks that traffic moved after a steer and backs out an inbound one that did not (#305). `packeteer whatif` and the blast-radius preview show what a change would do before it is applied (#204, #227). The provider scorecard ranks transits by measured loss and latency (#209).
- **Registries (v0.9).** `rpki` labels each provider's learned path from your RTR or VRP JSON data (#200), `irr` adds an IRR origin check beside it (#214), and `registry` finds stale or missing IRR, RPKI, as-set, and PeeringDB records, with an admin-confirmed push for RIPE and PeeringDB that is off by default (#289). `inventory` reads providers, next hops, and communities from NetBox or Peering Manager (#208).
- **Probing (v0.9).** An `https` prober (#306), passive problem scoring from sampled flow and sFlow (#133), an opt-in 3-million-prefix real-table lab profile with a `sim` prober (#103), reordering per provider path (#224), `probe.exclude` and `probe.per_asn_pps` (#203), probe agents inside your own network over mutual TLS (#230), an optional eBPF data path (#229), and a GeoIP database download (#135). Steering also gained inbound MED (#303) and overload protection per provider (#307).
- **Outputs (v0.9).** `exporters` push events, decisions, and flows to Kafka, NATS, OTLP, InfluxDB, or IPFIX (#207, #287). A read-only SNMP agent with a MIB, SNMP informs, and a `syslog` notifier serve an existing NMS (#212). The `external_policy` feed publishes the routes inject would announce for your own BIRD, OpenBGPD, or ExaBGP (#232; only BIRD is lab-tested). A `timeseries` report email carries before and after charts (#136). BMP alone can be the whole RIB view (#237). `grpc` plugins keep a prober, source, or notifier running (#286, [guide](docs/PLUGIN_AUTHORING.md)).
- **Opt-in outside data (v0.9).** The herd page (#296), RIPE Atlas measurements (#213), the NLNOG RING looking-glass panel (#283), and threat-intelligence feeds that become mitigation rules only through explicit rules (#134). All are off by default and display only, except a threat rule you write.

Everything in v0.9 and v1.0 is lab-proven (simulated routers or sink containers, documentation prefixes) or tested on fixtures only; [docs/FEATURES.md](docs/FEATURES.md) says which for each row. Registry hygiene, onboarding, herd, and the eBPF data path are partial. Nothing is field-proven (#54); `packeteer report --share` writes a redacted summary to paste into a field-report issue ([docs/field-report.md](docs/field-report.md)).

![Overview](docs/assets/ui-overview.png)

The overview in observe mode, from the lab config with fixed probe results on documentation addresses.

![Settings forms](docs/assets/ui-settings-forms.png)

Settings: guided forms over the mounted file. Save merges the form into the file text, runs the start checks, and writes it. Preview shows the diff first.

![Exchange view](docs/assets/ui-exchanges.png)

Exchange view for an edge network's own peering, on lab fixture data (documentation prefixes and ASNs).

![IXP member page](docs/assets/ui-ixp-member.png)

The IXP member page for an exchange operator: fabric by vantage, route-server session, and filter history. It only reads.

## Safety model

Read this before you change `mode`.

- The default mode is `observe`. The file in this repository stays `observe`. `suggest` probes and recommends, and announces nothing.
- An `ixp: {}` block is an exchange operator, not an edge that injects. It refuses `mode: inject`, `announcer`, `mitigation`, `inbound`, `synthesize`, and `more_specific`, and it does not need `bgp.neighbors` ([design](docs/design/ixp.md)). Optional `ixp.members` (`type: ixf`) imports the IX-F member list and announces nothing. Optional `ixp.vantages` and `ixp.fabric` (`type: icmp`) record member LAN loss, RTT, and jitter from those vantages and announce nothing. Optional `ixp.routeservers` (`type: birdseye`) polls Birdseye with GET only, keeps per-session history and alerts, and with `route_signals` flags new origins and more-specific bursts, and counts blackhole routes. Optional `ixp.correlate` (`type: topology`) groups the fabric probes by switch, colo, and core bundle and alerts on a fabric problem or a member problem.
- `inject` is a separate config: `mode: inject`, a non-empty allowlist, `packeteer_community`, `local_pref`, a positive `hold_time`, positive loss and latency thresholds, an iBGP neighbor, and `announcer.type: gobgp`.
- Packeteer announces a prefix only when that exact prefix is in the RIB it learned from the router. It does not invent a more-specific. A config that sets `more_specific_bits` is rejected. The one exception is the opt-in `synthesize` block, off by default and lab only ([design](docs/design/more-specific.md)). The optional `more_specific` block (off by default) also announces the more-specifics a neighbor already advertises inside an improvement's prefix, under a route cap ([design](docs/design/more-specific.md)).
- Active improvements are capped (`max_improvements`, default 50).
- A new improvement waits for a real gain (the thresholds) and then stays up for at least `hold_time`.
- Every injected route carries your community and the well-known `no-export` community. The edge must accept only that community from Packeteer, and must reject it on every eBGP session. `no-export` is the second layer.
- Packeteer withdraws its routes on shutdown, when a probe source dies, when measurements go stale (including when a probe round never finishes), when every iBGP session drops, and when a prefix the router was still advertising leaves the RIB. Graceful restart is never enabled. A kill is covered by the BGP hold timer (Packeteer proposes 90 seconds; a shorter timer from the router wins).
- This repository uses documentation prefixes (RFC 5737, RFC 3849) and the private ASN 64512. Keep real prefixes and real ASNs out of commits, issues, and logs you paste in public.

Threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Agent rules: [AGENTS.md](AGENTS.md).

## Try the demo

To see Packeteer work without touching a router, run the one-command lab from a clone. It starts an FRR edge, two simulated transits, and Packeteer in `observe` with sign-in on, all on a Docker bridge with documentation addresses; no probe packet leaves it.

```sh
git clone https://github.com/GrandArcher/Packeteer.git
cd Packeteer
./scripts/demo.sh        # prints the dashboard URL (127.0.0.1:18080) and a generated admin password
./scripts/demo.sh stop   # removes the containers
```

About 30 seconds after the start, Overview recommends transit-b for `198.51.100.0/24` while the edge keeps transit-a and holds no route from Packeteer. [docs/demo.md](docs/demo.md) is a five-minute script to follow on screen, with the expected output of each step; CI runs it on Linux with Docker Engine; Docker Desktop on macOS and Windows (WSL2) is allowed but unverified, see [Platforms](docs/demo.md#platforms). For a host install, use [docs/quickstart.md](docs/quickstart.md). For observe, suggest, and inject on a simulated network, use [docs/walkthrough.md](docs/walkthrough.md).

## Install

The image is `ghcr.io/grandarcher/packeteer`, linux/amd64 and linux/arm64. It runs as root inside the container so it can open raw ICMP sockets and, if you ask it to, TCP port 179. Give it `NET_RAW` and `NET_ADMIN`. It needs host networking: probes must leave from each provider's source address, the iBGP session must reach the router, and a flow collector binds host UDP ports.

| Tag | What it is |
|---|---|
| `1.14.0` | The last release. Pin this one. |
| `latest` | The same release, updated when a release tag is published. |
| `edge` | The build from `main`. |

**Step by step: [docs/quickstart.md](docs/quickstart.md).** It goes from an empty directory to a running instance in observe, with a first run on loopback, `docker run` and Compose, and the stop. CI runs every command on that page against the image built from the same commit.

The short version, pinned to 1.14.0, the last release. Take the example config from the same tag as the image: the file on `main` can carry keys a release does not know yet, and unknown keys refuse startup. For `:edge`, use `main` in both places.

```sh
IMAGE=ghcr.io/grandarcher/packeteer:1.14.0
curl -fsSLo config.yaml https://raw.githubusercontent.com/GrandArcher/Packeteer/v1.14.0/config.example.yaml
# Edit providers and source IPs. Leave mode: observe.
mkdir -p plugins

docker run --rm \
  -v "$PWD/config.yaml:/etc/packeteer/config.yaml:ro" \
  "$IMAGE" -check

docker run -d --name packeteer --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  --restart unless-stopped \
  -v "$PWD/config.yaml:/etc/packeteer/config.yaml:ro" \
  -v "$PWD/plugins:/etc/packeteer/plugins:ro" \
  -v packeteer-data:/var/lib/packeteer \
  "$IMAGE"
```

`-check` prints `mode: observe` and `check: ok (no probes sent, no BGP sessions opened)`. The image does not contain your config. It does contain the example at `/etc/packeteer/config.example.yaml`:

```sh
docker run --rm -e PACKETEER_CONFIG=/etc/packeteer/config.example.yaml \
  ghcr.io/grandarcher/packeteer:1.14.0 -check
```

The default config path inside the container is `/etc/packeteer/config.yaml` (`PACKETEER_CONFIG`, or `-config`).

The dashboard and API require sign-in (#328). On the first start the controller writes a generated admin password to `/var/lib/packeteer/first-run-admin-password` (`docker exec packeteer cat /var/lib/packeteer/first-run-admin-password`; the log names the file, never the password), and the sign-in page makes you choose a new one. Set `PACKETEER_ADMIN_PASSWORD` to pick it yourself. Details and the opt-out: [docs/auth.md](docs/auth.md#first-run).

Without `NET_RAW`, or where ICMP is filtered, the probe falls back to TCP port 443 (the log shows `prober=tcp`). With the example config (providers in 192.0.2.0/24) the signed-in admin is sent to the setup wizard after changing the generated password, with no config edit: the settings form, wizard, and config editor are on until a config is saved or setup is skipped (and until the next restart), then off unless you set `http.config_editor: true`. A config with a real provider keeps them off, and `false` keeps them off (sign-in is on by default; [docs/ui.md](docs/ui.md), [docs/auth.md](docs/auth.md)). Every environment variable: [docs/ENV.md](docs/ENV.md).

The `packeteer-data` volume keeps report history (`storage: {type: sqlite}`, file `/var/lib/packeteer/packeteer.db`) across container restarts and upgrades, and the open billing period of SNMP 95th-percentile samples when telemetry is configured. Without the volume, reports and that window start empty after the container is recreated. Leave out `storage` to turn history off; the probe and decision loop does not depend on it, and the 95th window then lives in memory only. Sign-in on by default (no `auth.enabled`, no `PACKETEER_HTTP_USER`) adds `sqlite` when `storage` is left out.

[docker-compose.yml](docker-compose.yml) runs the same container with Compose: host networking, the two capabilities, the mounts, and `restart: unless-stopped` ([quickstart, step 5](docs/quickstart.md#5-or-run-it-with-compose)). Its `image` line pins `ghcr.io/grandarcher/packeteer:1.14.0`; use `:edge` for the build from `main`. There is no `ports:` map: with host networking, `http.listen` is already an address on the host. Stop with `docker compose stop -t 30` (see [Rollback](#rollback)).

## Minimum config

The smallest file that validates, probes, and serves the dashboard is below. Addresses are documentation ranges. Replace `source_ip` and `next_hop` with addresses that exist on your host and on your transits. Leave `mode: observe`.

```yaml
mode: observe
asn: 64512
router_id: 192.0.2.10
providers:
  - name: transit-a
    source_ip: 192.0.2.11
    next_hop: 192.0.2.1
  - name: transit-b
    source_ip: 192.0.2.12
    next_hop: 192.0.2.2
probe:
  interval: 30s
  timeout: 2s
  packets: 10
sources:
  - type: static
    config:
      targets:
        - prefix: 198.51.100.0/24
          host: 198.51.100.1
http:
  listen: "127.0.0.1:8080"
```

One provider passes validation. Two is the useful case: Packeteer compares the same destination out of each. The file above omits `thresholds`, so both deltas stay `0` and no improvement is recorded. [config.example.yaml](config.example.yaml) sets `min_loss_delta_pct: 1` and `min_rtt_delta_ms: 15` and comments the rest of the keys.

Every key, default, and bound is in [docs/CONFIG.md](docs/CONFIG.md).

## Host policy routing

A probe toward a destination is sent with that provider's `source_ip`. The host routing table has to send packets from that address out of the matching transit. Otherwise every provider measures the same path. If `source_ip` is not configured on the host, that provider is marked down and left out.

The container uses `--network host`, so the rules live on the host. Full steps, reverse-path filtering, IPv6, and the MikroTik equivalent: [docs/policy-routing.md](docs/policy-routing.md). The addresses in that guide are a separate subnet per transit. The minimum config above uses one documentation subnet so the YAML stays short; on a real host, `source_ip` and `next_hop` have to be the addresses in the rules.

```sh
ip addr add 192.0.2.11/24 dev eth1
ip addr add 198.51.100.11/24 dev eth2
echo "101 transit-a" >> /etc/iproute2/rt_tables
echo "102 transit-b" >> /etc/iproute2/rt_tables
ip route add default via 192.0.2.1 dev eth1 table transit-a
ip route add default via 198.51.100.1 dev eth2 table transit-b
ip rule add from 192.0.2.11 lookup transit-a priority 1001
ip rule add from 198.51.100.11 lookup transit-b priority 1002
ip route get 203.0.113.1 from 192.0.2.11
ip route get 203.0.113.1 from 198.51.100.11
```

`packeteer -pbr linux -apply` and the Settings page (Host policy routing) set these up from the config: they show the plan first and change nothing until you confirm ([docs/onboarding.md](docs/onboarding.md#host-policy-routing)).

Use the `source_ip` and `next_hop` values from your config. Make the rules persistent with the host's network config. On the probe interfaces, loose reverse-path filtering avoids dropping replies that arrive on a different interface than the default route:

```sh
sysctl -w net.ipv4.conf.all.rp_filter=2
```

## Router setup

You can run observe with no BGP session. Packeteer then ranks paths and does not know which exit the router uses, so it will not recommend a move.

To learn current exits, peer iBGP, same ASN, between the router and Packeteer. In observe and suggest, Packeteer announces nothing on that session. Before inject, install both filters:

1. From Packeteer, accept only routes that carry `packeteer_community`.
2. Toward every eBGP neighbor, reject that community.

Leave graceful restart off on the session. Guides:

- [docs/adopting.md](docs/adopting.md) - moving from or alongside an existing route optimizer: concepts mapped to config and an observe-first cut-over plan
- [docs/roi.md](docs/roi.md) - worksheet to estimate the return: transit cost, commit relief, and measured gain
- [docs/walkthrough.md](docs/walkthrough.md) - observe, suggest, inject, and roll back on a simulated FRR edge, then the same steps on a real one. CI runs every command
- [docs/nonbgp.md](docs/nonbgp.md) - flow-driven static routes for a dual-ISP site whose router has no BGP (opt-in, read the warning first)
- [docs/only-invalid.md](docs/only-invalid.md) - RPKI-invalid routes that are the only path to a destination, classed likely stale ROA or likely hijack with evidence, and opt-in admin-approved SLURM exceptions
- [docs/mikrotik.md](docs/mikrotik.md) - RouterOS 7 iBGP, filters, Traffic Flow, port mirroring, and SNMP
- [docs/frr.md](docs/frr.md) - FRR; the walkthrough lab runs this configuration in CI
- [docs/junos.md](docs/junos.md) - Juniper Junos
- [docs/cisco.md](docs/cisco.md) - Cisco IOS and IOS-XE
- [docs/routers.md](docs/routers.md) - what every router guide shares, what happens when the native path disappears, and exchange peers
- [docs/route-reflector.md](docs/route-reflector.md) - several edge routers, per-router provider reachability, route reflectors, Internet exchange peers, and SIGHUP reload of neighbors, thresholds, policies, and sources
- [docs/multi-pop.md](docs/multi-pop.md) - several POPs (routing domains) federated over mutual TLS: inter-DC RTT in the path cost, global commit across POPs, and the central view. Lab-proven only
- [docs/external-policy.md](docs/external-policy.md) - publish the routes inject would announce for your own BGP daemon (BIRD, OpenBGPD, ExaBGP) instead of peering Packeteer as an announcer; TLS, token, TTL. Lab-proven with BIRD
- [docs/agents.md](docs/agents.md) - probe agents you run inside your own network (other POPs, sites), controlled by one controller over mutual TLS with per-agent identity and revocation. Probing only. Tested in process and in a Docker lab with two agents
- [docs/mcp.md](docs/mcp.md) - an MCP server so AI assistants can read Packeteer through its REST API: read tools by default, write tools (maintenance, pins, pause, alert acknowledgement) off, a token scope for each, stdio and HTTP
- [docs/leak-watch.md](docs/leak-watch.md) - how Packeteer keeps its routes inside your AS: the rails, and `leak_watch`, which withdraws and holds out a route seen outside the AS. Lab-proven only
- [docs/precedence.md](docs/precedence.md) - which surface owns a prefix when mitigation, inbound, outbound, a leak hold, flap quarantine, and HA all want it, how the shared cap is spent, and which test proves each pair
- [docs/policy-routing.md](docs/policy-routing.md) - probe sources behind the router
- [docs/inventory.md](docs/inventory.md) - read providers, next hops, and communities from NetBox or Peering Manager, with `config plan`, `diff`, and `apply`
- [docs/registry.md](docs/registry.md) - find stale or missing IRR route objects, RPKI ROAs, as-set members, and PeeringDB records, with the exact fix; an admin-confirmed push for RIPE and PeeringDB, off by default
- [docs/vrf.md](docs/vrf.md) - transit sessions in an internet VRF, probe routing per VRF, and partial-table or default-only providers
- [docs/geoip.md](docs/geoip.md) - mount or download a country database for country policies
- [docs/atlas.md](docs/atlas.md) - opt-in RIPE Atlas ping and traceroute of a prefix's test address
- [docs/ebpf.md](docs/ebpf.md) - optional eBPF capture for `span` and unsampled counting for `flow`; falls back when unsupported
- [docs/export.md](docs/export.md) - push events, decisions, and flows to Kafka, NATS, OTLP, InfluxDB, or IPFIX
- [docs/monitoring.md](docs/monitoring.md) - the SNMP agent and MIB, SNMP informs, and syslog for an existing NMS
- [docs/threat-feeds.md](docs/threat-feeds.md) - threat-intelligence lists as mitigation rules, through explicit rules only
- [docs/reordering.md](docs/reordering.md) - packet reordering per provider path (RFC 4737) with the shipped TWAMP-Light reflector, the ICMP estimate and its caveat, and the optional score weight
- [docs/ui.md](docs/ui.md) - config editor and first-run wizard, custom dashboards, email report subscriptions, and improvement weights

A flow export (NetFlow, IPFIX, or sFlow) is optional. It only adds probe targets. It does not inject routes. With host networking the collector's UDP port is a host port; firewall it to the exporter.

Optional probers, target sources, and probe tuning (`udp`, `traceroute`, `vip`, `outage`, retries, dispersion): [docs/operating.md](docs/operating.md#probing-options).

## Start in observe

1. Mount the minimum config, or `config.example.yaml`, with `mode: observe`.
2. `docker run ... -check` (or `go run ./cmd/controller -check -config config.yaml` from a checkout).
3. Start the container.
4. Open the dashboard at `http://127.0.0.1:8080/` when `http.listen` is the default. Until the instance is fully set up it shows a setup checklist: what to add to the mounted file next (sources, `bgp.neighbors`, storage) and what looks broken (a provider whose probes all fail, no iBGP session). Logs show one line per probe (`loss_pct`, `rtt_avg`, `jitter`) and, once a session is up, `bgp session` state and a periodic `rib ready=true`.

```sh
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/api/providers
curl -fsS http://127.0.0.1:8080/metrics
```

`/healthz` stays up while the process is serving. `/readyz` returns 503 until startup finishes, and until an iBGP session is up when `bgp.neighbors` is set. No neighbors means ready as soon as startup finishes.

Stay here until the numbers match what you expect from each transit. A `probe failed` line whose error contains `probe source address unavailable` means that `source_ip` is missing on the host or the policy route is wrong. A successful probe with high `loss_pct` is a measurement of that transit.

## Suggest, then inject

`mode: suggest` recommends and announces nothing. `mode: inject` needs the allowlist, `packeteer_community`, `local_pref`, `hold_time`, non-zero thresholds, an iBGP neighbor, `announcer.type: gobgp`, and the router filters from the guides. The full list, what to check on the router, and the lab run: [docs/operating.md](docs/operating.md#suggest-then-inject) and [docs/walkthrough.md](docs/walkthrough.md).

## Rollback

Stopping the container withdraws every Packeteer route. Give it 30 seconds; Docker's default 10 races the withdraw.

```sh
docker stop -t 30 packeteer
# or, from the Compose directory:
docker compose stop -t 30
```

`docker kill` does not withdraw: the routes stay until the router's hold timer expires, and the Compose restart policy starts the container again. Switching back to `mode: observe` and restarting also withdraws. HA pairs, the other automatic withdraws, and the show commands to confirm: [docs/operating.md](docs/operating.md#rollback).

## Dashboard, API, and metrics

`http.listen` defaults to `127.0.0.1:8080`. Set it to `""`, or set `PACKETEER_HTTP_LISTEN=off`, to disable it. Any other value of `PACKETEER_HTTP_LISTEN` replaces `http.listen`. The image exposes port 8080 as documentation; with host networking you do not publish it.

The server is read-only (GET and HEAD), except for these calls:

- On-demand maintenance windows (`POST` and `DELETE` on `/api/maintenance`), which need basic auth or an operator and can only exclude providers.
- Threat mitigation rules (`POST` and `DELETE` on `/api/mitigations`), which need basic auth or an operator and announce only when `mitigation.mode` is `inject`.
- The troubleshooting tools (`POST` on `/api/troubleshoot/probe`, `traceroute`, and `whois`), which measure or look up and change nothing, and `/api/troubleshoot/optimize`, which only queues a learned prefix for measuring.
- Prefix pins (`POST` and `DELETE` on `/api/pins`), which need basic auth or an operator, a learned and allowlisted prefix, and announce only in inject under a static rule's rails.
- Pausing and resuming optimization (`POST` and `DELETE` on `/api/optimization/pause`; a pause withdraws every improvement), and acknowledging an alert (`POST /api/alerts/ack`).
- `POST /mcp` with `mcp.enabled` (read tools; the write tools need `mcp.write_tools` and an `mcp:write` token, [docs/mcp.md](docs/mcp.md)).
- With `rpki.only_invalid.slurm`, an operator's proposal and an admin's approval or removal of a SLURM exception (`POST /api/rpki/only-invalid/propose` and `/api/rpki/exceptions`, `DELETE /api/rpki/exceptions/<id>`; they change the file the RTR cache reads, not the learned RIB, [docs/only-invalid.md](docs/only-invalid.md)).
- With `upgrade.enabled`, an admin's confirmed upgrade or rollback of the Packeteer binary (`POST` on `/api/upgrade/check`, `apply`, and `rollback`; the controller withdraws every route first, [docs/ui.md](docs/ui.md#upgrade-from-the-ui)).
- With `auth`, users and API tokens.

Every change is written to the audit log and sent to the notifiers. The dashboard loads no remote assets and refreshes every 5 seconds.

Every endpoint, with its body and the role it needs, is in [docs/API.md](docs/API.md).
Sign-in (`auth`) is on unless `auth.enabled: false` is written or both `PACKETEER_HTTP_USER` and `PACKETEER_HTTP_PASSWORD` are set; those two keep the single basic-auth account. Setting only one of them refuses to start. The password is not read from the config file and is not written to the log.

`auth` (#32, on by default since #328) gives users with roles (`viewer`, `operator`, `admin`) kept in the storage plugin, API tokens for scripts and Prometheus, an audit log of every change (stored, on `/api/audit`, and sent to the notifiers as `audit.recorded`), optional OIDC single sign-on, and `http.allow_from` to restrict client addresses. The first admin comes from `PACKETEER_ADMIN_PASSWORD`, or a generated password that must be changed at first sign-in. Guide: [docs/auth.md](docs/auth.md). Rollback: `auth.enabled: false` and restart; the log then warns and the UI shows a banner.

The Prometheus metric names are listed in [docs/API.md](docs/API.md#metrics).

Scrape `http://127.0.0.1:8080/metrics` on the host with an API token (`Authorization: Bearer`, [docs/auth.md](docs/auth.md#api-tokens)) or the basic-auth account.

`PACKETEER_LOG_LEVEL=debug` adds detail. `log.format: json` or `PACKETEER_LOG_FORMAT=json` switches the log to JSON.

## Plugins

Almost every part of Packeteer is a plugin selected by `type` in the config. Unknown types and unknown keys inside a plugin `config` block refuse startup. The built-ins, by kind:

- **Probers:** `icmp`, `tcp`, `udp`, `https`, `twamp` (reordering trains to a reflector), `agent` (probe agents at your own sites, [agents.md](docs/agents.md)), `sim` and `fixed` (labs only).
- **Target sources:** `static`, `flow` (NetFlow, IPFIX, sFlow), `traceroute`, `vip`, `outage`, `span` (mirror port or pcap; needs `NET_RAW`).
- **Route feeds:** rib_source `bmp` (BMP and add-path from the routers, or BMP alone).
- **Scorers:** `weighted` (default), `commit`, `cost`.
- **Policies:** `rules` (ignore, allow, deny, static, or VIP by prefix, origin ASN, or country) and `maintenance`.
- **Announcers:** `gobgp` for outbound, plus the `gobgp` inbound and mitigation announcers ([inbound.md](docs/inbound.md), [mitigation.md](docs/mitigation.md)).
- **Notifiers:** `webhook` (JSON, Slack, Teams, PagerDuty, templates), `smtp`, `snmptrap` (traps and informs), `syslog` ([EVENTS.md](docs/EVENTS.md), [docs/monitoring.md](docs/monitoring.md)).
- **Exporters:** `kafka`, `nats`, `otlp`, `influxdb`, `ipfix`, `snmpagent` (a read-only SNMP agent with a MIB for any NMS) (events, decisions, flows tagged with the chosen provider, and metric snapshots, [docs/export.md](docs/export.md)).
- **Telemetry:** `snmp` and `fixed` (labs only).
- **Storage:** `sqlite` (report history, users, audit log, dashboards).
- **Detection and safety:** detector `baseline` (flow anomaly detection, [anomaly.md](docs/anomaly.md)), threat_feed `http` (threat-intelligence lists, [threat-feeds.md](docs/threat-feeds.md)), and leak_source `bmp` and `rislive` ([leak-watch.md](docs/leak-watch.md)).
- **Clusters:** elector `lease` (active/standby, [ha.md](docs/ha.md)) and federation `mtls` (several POPs, [multi-pop.md](docs/multi-pop.md)).
- **Sign-in and lookups:** sso `oidc` ([auth.md](docs/auth.md)) and whois `rdap` (troubleshooting).
- **Origin data and registries:** rpki `rtr`, `json`, and `ripestat` (display only); irr `whois`, `file`; registry `peeringdb`, `ripe`; inventory `netbox`, `peeringmanager` ([registry.md](docs/registry.md), [inventory.md](docs/inventory.md)). They read, and only a confirmed registry push writes outside.

Only the announcers and the plugins that feed route decisions can put a route on the session, and those are compiled in only. An `exec` plugin is any executable you mount at `/etc/packeteer/plugins`; it works in the stock image as a prober, a target source, or a notifier, speaking one JSON request and one JSON reply per call. A `grpc` plugin is the same kind of program kept running over gRPC, for probers that hold state. None of them is an announcer.

Interfaces, the exec protocol, and a shell example: [docs/PLUGINS.md](docs/PLUGINS.md). To write one: [docs/PLUGIN_AUTHORING.md](docs/PLUGIN_AUTHORING.md). Keys: [docs/CONFIG.md](docs/CONFIG.md).

## Herd (opt-in)

Off by default. A `herd:` block lets a few operators share what their probes measure: each member stores its own per-round records, serves them signed over mutual TLS pinned to per-node keys, and pulls its peers' records. It is advisory. Herd never announces, and no herd data is read by `Decide`, a scorer, a policy, or the announcer. If herd fails once running, probing and BGP carry on as if it were off.

A record holds the time, packets sent, reply RTTs, loss, RTT min, average, max and jitter, your declared country, the probe method, the origin ASN, and your provider's ASN. It holds no provider names, probed host addresses, SNMP or usage data, config, or free text. A prefix is shared only when it is in your learned RIB view, is not a default or private route, is not in `herd.share.exclude`, is not yours or your customers', and a target source listed in `herd.share.sources` produced it. Peers come from `herd.peers`, and optionally from a public hub list that is a seed list, not an identity check.

```yaml
herd:
  enabled: true
  vantage: {country: US}
  peers:
    - url: https://192.0.2.30:9444
      key: ed25519:<base64 of the 32-byte public key>
  hub:
    url: https://hub.example.net/herd.json
```

Herd needs `storage` type `sqlite` and `bgp.neighbors`. Details: [docs/herd.md](docs/herd.md), [docs/herd-hub.md](docs/herd-hub.md), [CONFIG.md](docs/CONFIG.md#herd), and the [design](docs/design/herd.md). The hub repository `GrandArcher/packeteer-herd` is not live unless it exists when the release is tagged; the examples use `example.net` and the list built into the image is empty. The herd page is `/herd.html` (members, world view, mesh, country map, monitors, search); the data is also at `GET /api/herd` ([docs/herd.md](docs/herd.md)).

## FAQ

Symptoms, log lines, and fixes: [docs/troubleshooting.md](docs/troubleshooting.md).

**The container exits immediately.** The log line `refusing to start` is a config or plugin error. Run `-check`. Unknown YAML keys, a missing provider, and an inject file that omits the allowlist or the community all fail closed.

**The dashboard has no prefixes.** Add a `sources` entry. Prefixes that sit only in the RIB are not listed. A failed probe is a source address, a missing `NET_RAW`, or a filter in the path. ICMP falls back to TCP port 443 when ICMP cannot run.

**`/readyz` stays 503.** Neighbors are configured and no session is established. Check ASN, reachability, and whether Packeteer should connect out (`listen_port` 0) or wait (`passive` plus `listen_port`). Filters do not stop the session from coming up; they stop routes.

**Nothing is recommended.** Thresholds are still `0`, the prefix is not in the RIB, the RIB next hop matches no provider, the gain is inside the thresholds (including `min_rtt_delta_pct` when it is set), `confirm_rounds` has not been met (`confirming` in `/api/decisions`; the default 1 does not wait), `thresholds.require_evidence` is on and the current or the better path has no evidence beyond ICMP (`require_evidence:` in the reason), or the provider is excluded.

**Inject is on and the router shows no route.** The prefix is not in the learned RIB, it is outside the allowlist, the cap is full, or the router rejected the community. Packeteer will not announce a prefix it has not learned.

**Will a stop leak routes to transit?** The route is withdrawn and tagged `no-export`. The eBGP community filter in the router guides is what you control if `no-export` is stripped. After `docker stop -t 30`, the community lookup on the router should be empty.

**Can I put my config in this git repo?** Keep it on the host you mount into the container. Do not commit real prefixes, ASNs, SNMP communities, or hook tokens.

## Features

Status on main after the 1.14.0 release, capability rows per milestone and how many are done, from the summary in [docs/FEATURES.md](docs/FEATURES.md#summary):

| Milestone | Rows | Done |
|---|---|---|
| v0.1 | 24 | 24 |
| v0.2 | 25 | 25 |
| v0.3 | 17 | 17 |
| v0.4 | 13 | 12 |
| v0.6 | 7 | 7 |
| v0.7 | 3 | 3 |
| v0.8 | 20 | 19 |
| v0.9 | 31 | 28 |
| v1.1 | 3 | 1 |
| v1.4 | 1 | 1 |
| v1.5 | 1 | 1 |
| v1.14 | 1 | - |
| won't do | 2 | - |
| **Total** | 148 | 138 |

v0.1 is the outbound loop: probes, static and flow targets, an iBGP RIB, scoring with hysteresis, optional injection, the read-only UI and API, the container, and the FRR lab. v0.2 adds cost and commit control, SNMP, policies, alerts, and reports. v0.3 adds inbound optimization, BMP and add-path, multiple routers and IX, RTBH/FlowSpec mitigation, transit classification, and capped more-specific injection, all lab-proven. v0.4 adds multi-POP federation, active/standby HA and backup, RBAC/SSO/audit, flow-baseline anomaly detection that mitigates only on explicit rules, and the remaining UI rows. v0.5 is hardening on that matrix: dashboard clarity and a first-run checklist, CI-tested install and walkthrough docs, load and soak budgets, a MikroTik CHR lab in CI, and a scheduled router interop matrix. Field feedback from real observe-mode deployments (#54) is still open. v0.6 closes the gaps from the 2026-10-07 review of prefix selection, measurement, and the UI, adds flap quarantine, live apply, scale budgets up to multi-million path tables, upgrade from the UI, and a failure-mode e2e matrix. v0.7 adds exchange (IX) visibility for an edge network: an exchange view, IX LAN health probes, route-server vs bilateral prefix views, offload and potential-peers reports, dashboard widgets, Commit & Cost, Reports, search, System, and maintenance pages, and link-outs.

v0.8 is about Internet exchanges and shared measurements: IXP observe-only mode with IX-F import, fabric probes, Birdseye route-server history and signals, fabric incident correlation, member pages, and multi-site health; RPKI origin labels; probe multiplexing with a PBR generator and a probe-path check; a shared IX port; PeeringDB lookup; BMP exchange peer monitoring; events from measured provider health; settings forms for most blocks of the config (the raw YAML covers the rest); and the opt-in herd with its hub. Herd is partial (phase 1 and the hub; the hub and the dashboard world view are lab-proven with a local hub stand-in, #659, and no public hub repository exists). The rows say what is missing. No row is field-proven yet (#54), and none of it relaxes the safety rules above.

v0.9 is about evidence, explanations, and plugins: the Why? panel and confidence on every decision, steer verification, RPKI and IRR per provider path, registry hygiene, NetBox and Peering Manager inventory, exporters, an SNMP agent, gRPC plugins, probe agents, an external policy feed, BMP alone, MED and overload protection, and a refreshed UI (plain language, phone layout, keyboard and screen reader access, provider latency and loss). The opt-in `synthesize` block is lab only. Three v0.9 rows are partial (the eBPF data path, registry hygiene, and onboarding, which does not read the router over NETCONF or run a live test-route withdrawal) and herd keeps its v0.8 gaps. Nothing is field-proven (#54). The shipped config and every example stay `mode: observe`.

v1.0 adds no capability rows. It is the pre-release audit and review pass over v0.9: fixes to the allowlist and announce path, mitigation, the BMP, flow, and policy-feed inputs, sign-in and SSO, the probe agents, HA step-down, the signed upgrade, and probe and RIB cost at 100k targets, with fuzz targets for the decoders in CI ([CHANGELOG](CHANGELOG.md#100---2026-11-04), audit #486-#494 and #501-#510, review #215). The feature counts above are unchanged. Nothing is field-proven (#54). The shipped config stays `mode: observe`, sign-in stays on by default, and injection stays off by default.

v1.0.1 was a patch with no new capability rows and no new config keys: hardening of the sign-in lockout and password hashing, the external policy feed, the herd hub endpoint checks, webhook and `otlp` tokens over https, HA step-down and reload, PBR rollback, flow exporter CIDRs, and the Dockerfile builder pin ([CHANGELOG](CHANGELOG.md#101---2026-11-09), #527-#536). The feature counts above are unchanged. The shipped config stays `mode: observe`.

v1.1.0 added three capability rows, all opt-in and all partial at that release: an MCP server for AI assistants ([docs/mcp.md](docs/mcp.md), #302), RPKI-invalid only paths with evidence and admin-approved SLURM exceptions ([docs/only-invalid.md](docs/only-invalid.md), #401, with an opt-in Qrator Radar link-out, #402), and a non-BGP mode that installs flow-driven static routes on a router with no BGP session ([docs/nonbgp.md](docs/nonbgp.md), #300). The non-BGP routes are not from a learned RIB view: an owner-approved exception for that mode only, off by default, lab-proven with the `linux` steerer only. The counts above include the three rows ([CHANGELOG](CHANGELOG.md#110---2026-11-10)). Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default.

v1.2.0 added no new capability rows and no config keys. It added steering calls for an operator: pin a prefix to a provider (`/api/pins`), pause and resume optimization (`/api/optimization/pause`), and acknowledge an alert (`/api/alerts/ack`). The same calls, plus two read tools (`pins`, `optimization_status`), are MCP tools; the write ones stay off unless `mcp.write_tools` is set and the token has the `mcp:write` scope ([docs/mcp.md](docs/mcp.md#steering-through-the-api), #558). A pin is refused unless its prefix is in the learned RIB view and `allowlist.prefixes`, and is announced only in `mode: inject`, under a static rule's rails. This completed the MCP row: 131 done at 1.2.0, up from 130 at 1.1.0 ([CHANGELOG](CHANGELOG.md#120---2026-11-11)). Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default.

v1.3.0 added no capability rows and no config keys, so the counts did not change at 1.3.0. Pins, the optimization pause, and alert acknowledgements are now saved, with `ha` or `storage: {type: sqlite}`, and restored on restart and HA takeover, and a start that loses them sends `steering.lost` ([docs/mcp.md](docs/mcp.md#steering-through-the-api), #565, #566). The Overview and Settings pages changed: on the example install the first sign-in opens the setup wizard with the running values filled in (#575, [docs/ui.md](docs/ui.md#setup-wizard)), the guided inject step adds the gobgp announcer (#568), the Router config panel follows unsaved wizard answers (#569, [docs/onboarding.md](docs/onboarding.md)), and a Save of a gated change such as Hold time opens one review dialog (#576). A provider whose `source_ip` is not on the host is now marked down on the System page, as preflight reports (#581, [docs/CONFIG.md](docs/CONFIG.md#probepath_check)). Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#130---2026-11-13)).

v1.4.0 added one capability row, the lab-only path-scoring harness, and no config keys: the counts above include it (132 done at 1.4.0, up from 131 at 1.3.0). It also added:

- You can finish observe setup from the GUI: the Settings Host policy routing panel plans, applies, and verifies the `ip rule` and `ip route` for each probe source, and the Overview checklist reads "Setup complete, still observe" once the session is up, a prefix is learned, and every provider has answered; the `firstrun-gui` CI job walks a stock image there in under 15 minutes with no YAML edit ([docs/onboarding.md](docs/onboarding.md#setup-complete), #582, #587).
- `/value.html` shows a manager what Packeteer did for them from the new `value` report, loss and latency avoided per provider and per day; it needs sqlite storage, and observe figures are recommended and estimated, not announced ([docs/ui.md](docs/ui.md#the-value-page), #583, #588).
- `scripts/demo.sh` starts a one-command observe-only demo lab, with a five-minute script in [docs/demo.md](docs/demo.md) (#586, #590).
- A chaos soak on the HA lab checks the safety invariants on the edge through a session flap, a probe-source failure, SIGTERM, and SIGKILL; CI runs a short profile; the weekly 5h run and a multi-day run are documented in [lab/chaos/README.md](lab/chaos/README.md) (#585, #589).
- `lab/evolve` is experimental and lab only: it replays recorded rounds under config variants and scores them, writes no config, and never changes a default ([lab/evolve/README.md](lab/evolve/README.md), #584).

Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#140---2026-11-14)).

v1.4.1 was a patch with no new capability rows and no config keys, so the counts above are unchanged. It fixes the quickstart (one password variable, no `openssl`, the Compose file pinned to the release) and makes `scripts/demo.sh` check Docker, port 18080, and the 192.0.2.0/24 bridge before it starts (#612). Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#141---2026-11-14)).

v1.5.0 added one capability row, the field-report kit, and two opt-in config keys, `preflight.router_check` and `span` `ebpf_track`; the counts above include the row, two v0.8 rows (exchange autoconfig, potential peers, #629) and one v0.4 row (central management, #628) that moved from partial to done (136 done, up from 132 at 1.4.1). What an operator looked for:

- `packeteer report --share` and a Settings panel write a redacted summary of an observe install to paste into a field-report or bug issue, preview first, with addresses, prefixes, and AS numbers replaced by documentation placeholders (pattern based; read it before pasting) and nothing uploaded ([docs/field-report.md](docs/field-report.md), #625).
- The opt-in `preflight.router_check` (`frr` or `bird`) reads the router's import and eBGP export policy with allowlisted read-only commands and backs the `import_filter` onboarding check. It changes nothing on the router and is off by default ([docs/onboarding.md](docs/onboarding.md), #626).
- The `only-invalid` CI job runs RPKI-invalid only paths and an approved SLURM exception against Routinator fed only local data, in observe ([docs/only-invalid.md](docs/only-invalid.md), #627).
- The multi-POP lab pushes `thresholds` and `policies` between the two POPs in observe; the peer refuses `mode`, the allowlist, announcers, and invalid sections ([docs/multi-pop.md](docs/multi-pop.md), #628).
- The potential-peers report and the exchange autoconfig member list show the cached PeeringDB network name next to each ASN, without a fetch (#629).
- `scripts/demo.sh` runs on Docker Desktop with a note and refuses native Windows shells and Windows containers; it is not run in CI there and not verified ([docs/demo.md](docs/demo.md), #630).
- `span` `ebpf_track: true` follows TCP connections, retransmissions, resets, and handshake RTT in the kernel, and falls back to the userspace tracker ([docs/ebpf.md](docs/ebpf.md), #631).
- The Go toolchain is 1.27 (#623).

Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#150---2026-11-16)).

v1.6.0 added no capability row and no new top-level config key; the shared IX port row moved from partial to done (137 done, up from 136 at 1.5.0), and `preflight.router_check` gained the `routeros` type. What an operator looked for:

- Performance moves, `static` rules, and pins (`/api/pins`) onto a peer of an exchange with an `exchanges[].port` block now need headroom on that port; a pin that does not fit is refused naming the port, and `/api/exchanges` carries an `over_commit` flag per port ([docs/CONFIG.md](docs/CONFIG.md), [docs/performance.md](docs/performance.md), #643, the last gap of #151).
- `preflight.router_check` type `routeros` reads RouterOS 7 BGP connections and filter rules over the REST API with GET only, from a fixed path list, for the `import_filter` onboarding check; it is off by default, and the `chr` CI job runs it against a CHR ([docs/onboarding.md](docs/onboarding.md), [docs/mikrotik.md](docs/mikrotik.md), #637).
- The `upgrade-release` CI job upgrades from the v1.5.0 image to the build under test on one data volume, then downgrades, and checks that state is kept, the mode is `observe`, and nothing is announced ([lab/README.md](lab/README.md), #644).
- `scripts/demo.sh --report` runs the demo and prints an address-free pass or fail block to paste into a field report. No Docker Desktop run has been recorded yet, so Docker Desktop on macOS and Windows stays "allowed, not verified" ([docs/demo.md](docs/demo.md#platforms), #646).
- `scripts/check-paragraphs.sh` warns in CI about README and docs lines over 1,500 characters, and the oversized paragraphs are now bullets with the same meaning (#645).

Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#160---2026-11-17)).

v1.7.0 added no capability row and no config key. The flow-based target discovery row moved from partial to done (138 done, up from 137 at 1.6.0); it was a status change only, no behavior changed. What an operator looked for:

- The `federation` block (peers, `accept_settings_from`, certificate paths, timing) and the Push of `thresholds` and `policies` have a form on the Settings page; it never edits `mode`, the allowlist, or the announcer, and a change needs a restart ([docs/ui.md](docs/ui.md), [docs/multi-pop.md](docs/multi-pop.md), #658).
- The `chr` CI job runs non-BGP mode with the `mikrotik` steerer on a throwaway RouterOS CHR: the tagged static route is installed, removed on SIGTERM, and swept after `kill -9`. The steerer now sends the RouterOS row id unescaped, because RouterOS rejected the percent-encoded `*` and SIGTERM left the route ([docs/nonbgp.md](docs/nonbgp.md), [docs/mikrotik.md](docs/mikrotik.md), #655).
- The `registry` CI job runs the registry scan and confirmed pushes against in-lab IRR, VRP, PeeringDB, and RIPE REST stand-ins on an internal network; no live registry is contacted ([docs/registry.md](docs/registry.md), #657).
- `lab/e2e-herd.sh` runs three members, each in its own AS, that find each other through a local hub stand-in only; a tampered and an expired entry are refused, and `/herd.html` lists all three. There is no public hub ([docs/herd-hub.md](docs/herd-hub.md), #659).
- The `upgrade-release` CI job now starts from the v1.6.0 image, pinned by digest, instead of v1.5.0 (#656). `CONTRIBUTING.md` lists the known CI flakes and the fuzz and HA lab hardening (#660).
- Docker Desktop on macOS and Windows stays "allowed, not verified": no `scripts/demo.sh --report` result has been recorded ([docs/demo.md](docs/demo.md#platforms)).

Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#170---2026-11-18)).

v1.8.0 added no capability row; the counts stayed at 138 done. It added config keys, off unless you set them except for one herd change (the second bullet below), and moved lab proof and Settings forms forward. What an operator looked for:

- `rpki.only_invalid.origin_collectors` (an `origin_collector` plugin, `json`) adds an `origin_agreement` signal to an RPKI-invalid only case (#401): whether the origins a public collector set (RIS, RouteViews) sees agree. Packeteer ships no client for a public service; the key points at an endpoint you run or trust. The `origin-agreement` CI job proves it against stand-ins ([docs/only-invalid.md](docs/only-invalid.md), [docs/CONFIG.md](docs/CONFIG.md#origin-collector-json), #671). That row stays partial.
- Herd phase 2 runs in the lab: peer exchange from the hub's peers (`herd.hub.exchange_peers`), a `herd.identity` source of RPKI checklists, the `herd_hints` target source, and the crowd threshold `herd.share.crowd_k`. With `herd.hub` set, peer exchange is on by default: the node reads its peers' peer lists, learns up to 16 more members (`exchange_peers`, 1 to 64; no off switch) whose keys may pull what you share, and serves its own peer list, and `crowd_k` defaults to 2 and holds only routes that `flow` or `span` alone listed. It stays advisory: herd data never reaches a decision, and nothing is announced. There is no public hub, and the node does not validate RPKI objects itself ([docs/herd.md](docs/herd.md), [docs/herd-hub.md](docs/herd-hub.md), #672).
- The Settings page has forms for `rpki` (with `only_invalid`), `registry`, `mcp`, `verify`, `herd`, and `preflight.router_check`. Each is off until switched on and needs a restart; none edits `mode`, the allowlist, the announcer, SLURM exceptions, `registry.push_enabled`, or `verify.backout` ([docs/ui.md](docs/ui.md), #670).
- The `registry` CI job now proves the stale-object delete push and its wrong-digest refusal against the in-lab stand-ins. To allow that, `registry.interval` may be 1m to 168h while `registry.irr.source` is `TEST`; otherwise it stays 1h to 168h ([docs/registry.md](docs/registry.md), #673).
- The `upgrade-release` CI job started from the v1.7.0 image, pinned by digest, instead of v1.6.0 (#669).
- Docker Desktop on macOS and Windows stays "allowed, not verified": no `scripts/demo.sh --report` result has been recorded ([docs/demo.md](docs/demo.md#platforms)).

Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#180---2026-11-19)).

v1.9.0 added no capability row; the counts stayed at 138 done. It added two opt-in herd keys and Settings forms, and finished the herd local uses in the lab. What an operator looked for:

- `herd.block` and `herd.down_weight` change only this node's view of other members: a blocked member is neither pulled nor shown, a down-weighted one is shown and never counted. The herd world view says whether a degraded target points at the destination, the provider ASN, or this edge, and an `outage` incident carries how many members see the same ASN degraded. All of it is advisory: no herd data reaches a decision, and nothing is announced ([docs/herd.md](docs/herd.md#local-view), [docs/CONFIG.md](docs/CONFIG.md#herd), #686).
- The Settings page has forms for the herd `outside` sources (Atlas, RIS, RPKI, link-outs), the herd `limits`, and the `linkouts` block. Each needs a restart; none edits `mode`, the allowlist, or the announcer ([docs/ui.md](docs/ui.md), #687).
- The `upgrade-release` CI job started from the v1.8.0 image, pinned by digest, instead of v1.7.0 (#685).
- The older release summaries in the [CHANGELOG](CHANGELOG.md) became one short sentence each (#688).
- Docker Desktop on macOS and Windows stays "allowed, not verified": no `scripts/demo.sh --report` result has been recorded ([docs/demo.md](docs/demo.md#platforms)).

Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#190---2026-11-20)).

v1.10.0 added no capability row and no config key; the counts stayed at 138 done. It added Settings forms for keys that already existed and moved the upgrade test forward. What an operator looked for:

- The Settings page had form fields for `herd.block` and `herd.down_weight` (ASNs, key ids, endpoints; this node's view only, empty by default) and for the `rpki.only_invalid.origin_collectors` rows (type `json`, name, URL, rate). Each had Preview and Save, needed a restart, and none edited `mode`, the allowlist, or the announcer; no collector was contacted ([docs/ui.md](docs/ui.md), #694, #695).
- The `upgrade-release` CI job started from the v1.9.0 image, pinned by digest, instead of v1.8.0 (#693).
- `TestExternalPolicyBesideInject` reads the watch stream to EOF after the expired shutdown set; a test change only (#700).
- The two longest [FEATURES](docs/FEATURES.md) table rows (Web UI dashboard, Configuration editor) became shorter; no capability or issue link was dropped (#696).
- Docker Desktop on macOS and Windows stayed "allowed, not verified": no `scripts/demo.sh --report` result had been recorded ([docs/demo.md](docs/demo.md#platforms)).

Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#1100---2026-11-20)).

v1.11.0 added no capability row and no config key; the counts stayed at 138 done. It added lab proof for an existing herd key and a CI check on documentation addresses. What an operator looked for:

- `herd.identity` was lab-proven against checklists that an in-lab rpki-client validates offline, with a tampered and an expired one refused (`lab/mkrpki`, #708). The node does not validate RPKI objects itself, and no public relying party publishes the checklist schema ([docs/herd.md](docs/herd.md)).
- The `upgrade-release` CI job started from the v1.10.0 image, pinned by digest, instead of v1.9.0 (#707).
- `internal/doccheck` failed on a public IP or a non-documentation, non-private ASN in the lab, examples, docs, scripts, and workflow files (#704), and `publish.yml` actions were pinned by commit SHA (#703).
- Docker Desktop on macOS and Windows stayed "allowed, not verified": no `scripts/demo.sh --report` result had been recorded ([docs/demo.md](docs/demo.md#platforms)).

Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#1110---2026-11-21)).

v1.12.0 added no capability row and no config key; the counts stayed at 138 done. What an operator looked for:

- The outbound announcer deleted its routes by path, not by UUID. GoBGP scans the whole table for a UUID delete, so with 1,000,000 learned prefixes the SIGTERM withdraw of 1,000 inject routes outlasted the 30 s stop grace; the by-path delete is a keyed lookup (#719). Nothing was announced differently.
- The `upgrade-release` CI job started from the v1.11.0 image, pinned by digest, instead of v1.10.0 (#714).
- `scripts/check-paragraphs.sh` also scanned `lab/*.md`, still warning-level; one `lab/README.md` paragraph was split with its text unchanged (#715).
- Docker Desktop on macOS and Windows stayed "allowed, not verified": no `scripts/demo.sh --report` result had been recorded ([docs/demo.md](docs/demo.md#platforms)).

Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#1120---2026-11-22)).

v1.13.0 added no capability row and no config key; the counts stayed at 138 done. What an operator looked for:

- The `upgrade-release` CI job started from the v1.12.0 image, pinned by digest, instead of v1.11.0 (#729).
- Dependencies were updated: nats.go 1.56.0, golang.org/x/net 0.63.0, golang.org/x/crypto 0.59.0, modernc.org/sqlite 1.62.0, maxminddb-golang 2.9.1, and the setup-go action 7.1.0 (#722-#727).
- Docker Desktop on macOS and Windows stayed "allowed, not verified": no `scripts/demo.sh --report` result had been recorded ([docs/demo.md](docs/demo.md#platforms)).

Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#1130---2026-11-22)).

v1.14.0 (this release) adds one capability row, the opt-in offload-aware mode, partial: 148 rows, 138 done. What an operator will look for:

- `offload_aware` is a new opt-in config block, off by default and commented out in `config.example.yaml`. In v1.14 it is dry run only: it reads a MikroTik CCR2216 or CCR2116 over a read-only REST login and reports; `enforce` is not available ([docs/mikrotik.md](docs/mikrotik.md#offload-aware-setup-ccr2216-and-ccr2116), [docs/design/offload-aware.md](docs/design/offload-aware.md)). A config without an `offload_aware` entry behaves as before.
- The report shows per router the verdict, budget, pre-checks, version verdict and each fix's state in `GET /api/offload`, the Blast radius panel and `packeteer_offload_*` metrics (#738). It ranks the router's default routes and prints review-only failover plans (#739).
- `packeteer -snippet mikrotik` prints `suppress-hw-offload` rules keyed on an `offload_community`, for review only (#740). The hardware flag flip is not yet checked on a switch-chip router (#776).
- Packeteer announces nothing new, writes nothing to a router, and never touches a default route.
- Docker Desktop on macOS and Windows stays "allowed, not verified": no `scripts/demo.sh --report` result has been recorded ([docs/demo.md](docs/demo.md#platforms)).

Nothing is field-proven (#54). The shipped config stays `mode: observe`, and injection stays off by default ([CHANGELOG](CHANGELOG.md#1140---2026-12-04)).

## Upgrades

Pulling a newer image and recreating the container is the plain upgrade. Your config and the `packeteer-data` volume carry over.

The Settings page can also upgrade in place (#196). It is off by default. It needs `upgrade.enabled: true`, the release public key in `upgrade.public_key` ([CONFIG.md](docs/CONFIG.md#upgrade)), an admin login (auth or basic auth), and the `packeteer-data` volume to keep the new version across restarts. The public key is printed in the [v0.6.0 release notes](https://github.com/GrandArcher/Packeteer/releases/tag/v0.6.0). Every route is withdrawn before the switch, and a release whose signature or checksum does not match is refused. Details: [docs/ui.md](docs/ui.md#upgrade-from-the-ui).

### From 1.13.0 to 1.14.0

- One config key is new, `offload_aware`, and it is optional; a config that omits it behaves as before. A downgrade needs `offload_aware` removed first, because 1.13.0 refuses unknown keys.

### From 1.12.0 to 1.13.0

- No config key changed. Dependencies were updated (see the CHANGELOG). Nothing to remove before a downgrade.

### From 1.11.0 to 1.12.0

- No config key changed. The SIGTERM withdraw is faster under a very large RIB (#719). Nothing to remove before a downgrade.

### From 1.10.0 to 1.11.0

- No config key and no behavior changed. Nothing to remove before a downgrade.

### From 1.9.0 to 1.10.0

- No config key and no behavior changed; the new Settings form fields write keys 1.9.0 already reads. Nothing to remove before a downgrade.

### From 1.8.0 to 1.9.0

- No existing config key changed. `herd.block` and `herd.down_weight` are new and empty by default. With `herd` and an `outage` source set, `outage.as` and `outage.circuit` events gain `herd_asn`, `herd_reporting`, and `herd_degraded`, and the world view gains `points_at`; they are additions only and no decision reads them. Before a downgrade to 1.8.0 remove the two keys, because 1.8.0 refuses unknown keys.

### From 1.7.0 to 1.8.0

- No existing config key changed. One behavior did: with `herd.hub` set, peer exchange is now on, so the node reads each peer's peer list and learns up to `herd.hub.exchange_peers` (default 16) more members, whose keys may then pull what you share, and serves its own peer list at `GET /herd/v1/peers`; it is advisory and changes no decision. Lower `exchange_peers` to limit it.
- New keys: `rpki.only_invalid.origin_collectors`, `herd.identity`, the `herd_hints` source, and the optional `herd.hub.exchange_peers` and `herd.share.crowd_k`. Before a downgrade to 1.7.0 remove any of them you set, because 1.7.0 refuses unknown keys.
- A `registry.interval` under 1h is valid only with `registry.irr.source: TEST`; 1.7.0 refused it either way.

### From 1.6.0 to 1.7.0

- No config key changed and no existing config behaves differently. The Settings form writes the same `federation` keys as before. A downgrade to 1.6.0 needs no config change.
- With the `mikrotik` steerer in non-BGP mode, a route that an earlier run could not remove (RouterOS refused the escaped row id) is swept on the next start, because it carries the `packeteer-steer` comment.

### From 1.5.0 to 1.6.0

- No existing config key changed. `preflight.router_check` type `routeros` (`url`, `username_env`, `password_env`, optional `ca_file`) is new and off by default; before a downgrade to 1.5.0 remove it, because 1.5.0 refuses it.
- With an `exchanges[].port` block, a pin (`POST /api/pins`, the MCP `pin_prefix` tool) onto a peer of that exchange that worked before can now be refused: it is refused with the port as the reason when the prefix's volume would push the port past `capacity_mbps` or `commit_mbps`, when the port has no fresh telemetry reading, or when no target source reports the prefix's volume (#643). Performance moves and `static` rules onto the peer follow the same check every round. Without a `port` block nothing changes.

### From 1.4.1 to 1.5.0

- No existing config key changed and no existing config behaves differently. `preflight.router_check` and `span` `ebpf_track` are new and off by default. A downgrade to 1.4.1 needs no config change unless you set either key: remove it first, because 1.4.1 refuses unknown keys.
- `GET /api/exchanges/potential-peers?format=csv` has a new `name` column after `asn` (#629), so every later column moves one place right. Read the CSV by header name, not position.

### From 1.4.0 to 1.4.1

- No config key changed and no existing config behaves differently. Only docs, `scripts/demo.sh`, and the version pins changed, so a downgrade to 1.4.0 needs no config change.

### From 1.3.0 to 1.4.0

- No config key changed and no existing config behaves differently. The setup wizard now writes `storage: {type: sqlite}` history under `/var/lib/packeteer` unless it is told not to, so keep the `packeteer-data` volume. Policy routing is applied only when an administrator confirms it in Settings or runs `-pbr linux -apply -yes`. A downgrade to 1.3.0 needs no config change: it loses `/value.html`, `/api/reports/value`, and the Settings policy routing panel, and routes the panel applied stay until removed ([docs/onboarding.md](docs/onboarding.md#host-policy-routing)).

### From 1.2.0 to 1.3.0

- No config key changed. Pins, a pause, and acknowledgements now survive a restart: with `ha` in a file beside the lease, otherwise in `storage: {type: sqlite}`. With memory storage they are still lost, and each start then sends `steering.lost` while someone can sign in to set them. Resume and unpin before a downgrade to 1.2.0 if you do not want them restored when you upgrade again ([docs/mcp.md](docs/mcp.md#steering-through-the-api)).
- A provider whose `source_ip` is not an address of the host is marked down, where 1.2.0 left it up. If that is deliberate, for example a documentation address in a lab, set `path_check: false` on the provider ([docs/CONFIG.md](docs/CONFIG.md#probepath_check)).

### From 1.1.0 to 1.2.0

- No config key changed and no existing config behaves differently. Pins, a pause, and alert acknowledgements are in memory: a restart clears them. A downgrade to 1.1.0 loses the new calls and needs no config change ([docs/mcp.md](docs/mcp.md#steering-through-the-api)).

### From 1.0.1 to 1.1.0

- No config key changed and no existing config behaves differently. The `mcp`, `nonbgp`, and `rpki.only_invalid` blocks are off until you set them; the image now also carries the `packeteer-mcp` stdio bridge.
- Before going back to 1.0.1, revoke `mcp` and `mcp:write` tokens: 1.0.1 ignores the token scope and treats such a token as a full API token at its role ([docs/mcp.md](docs/mcp.md#rollback)).

### From 1.0.0 to 1.0.1

- An `otlp` exporter with `headers`, and a webhook with `headers`, `routing_key_env`, userinfo, or a variable in `url`, now need an `https` URL; `http` is only for a loopback host. Run `-check` before the upgrade (#535).
- A herd hub endpoint in 0.0.0.0/8, 100.64.0.0/10, 198.18.0.0/15 or a NAT64 prefix is now refused (#532).

### From 0.9 to 1.0

- No config key was renamed. Some configs that 0.9 loaded are now refused or behave differently, so run `docker run --rm -v "$PWD/config.yaml:/etc/packeteer/config.yaml:ro" ghcr.io/grandarcher/packeteer:<new tag> -check` first. The default stays `mode: observe` and sign-in stays on by default.
- `allowlist.prefixes` no longer accepts `0.0.0.0/0` or `::/0`; a config with one does not load (#486). An entry shorter than /8 loads with a warning. An IX-F export with a peering LAN wider than /16 (v4) or /48 (v6) is refused (#508).
- A `bmp` RIB or leak source without `listen` binds `127.0.0.1` (`:11019`, leak `:11020`). Set `listen` to the address your routers connect to, or `:11019` for every interface (#490).
- `influxdb` exporters need an `https` `url`, and so does a threat feed with `token_env`; `http` is only for a loopback host (#504). In the config editor a new `*_env` name must use its plugin's prefix, such as `PACKETEER_SNMP_` ([ENV.md](docs/ENV.md#referenced-from-config)), and `upgrade.*` cannot be changed there (#501).
- Every `agent` prober `agents` entry needs a `site`, and each provider probed by agents needs the `site` that agent declares. `-check` does not compare the two: a provider whose site matches no agent loads, then fails closed while running ("no usable probe agent at site"). An agent that polls for another site gets 403 (#492).
- List your flow routers under the flow source's `exporters`. Without it every source is still accepted and a warning is logged (#493).
- Webhook and `otlp` `${VAR}` expansion reads only `PACKETEER_WEBHOOK_*` and `PACKETEER_OTLP_*` variables; rename the others, or the start fails. Cross-host redirects are refused by the webhook, exporters, feed, RPKI, OIDC, RIS Live, and agent (#489).
- OIDC with the default `username_claim: email` needs `email_verified: true` in the ID token; use `username_claim: sub` for a provider that omits it (#489). The first-run admin password is only in its 0600 file, not in the log.
- `packeteer-policy` exits with code 2 without `-community` (your `packeteer_community`) or with a non-loopback `http` `-url`; add `-community`, and `-allow` with your allowlist (#488).
- On an iBGP-only RIB view, a mitigation route is withdrawn briefly every `mitigation.hide_window` (default 5m) while its prefix is missing from the RIB (#487).
- `upgrade/apply` refuses an older version; use rollback (#508). The signed `SHA256SUMS` names its version, and the new binary's `-version` output must name that version exactly (`packeteer 0.9.10` does not satisfy 0.9.1) (#493).
- Report CSVs have a new `static` column: before `total` in causes and before `active` in summary, so a reader that uses column positions shifts by one (#509). A cell that starts with `=`, `+`, `-` or `@` now begins with a `'`, which changes the cell value (#493).
- A token minted from an SSO session is capped at 7 days; a `ttl` above that returns 400, so lower it in any script that mints one (#508).
- `packeteer-policy` templates no longer get `.Provider`, `.Cause` or `.Reason` on a route; they are empty. Only `.Prefix`, `.NextHop`, `.LocalPref`, `.Communities` and `.ASPath` are passed on, so remove the others from a custom template (#488).
- Failed passwords are counted per user and address and never lock out a valid session or token (#506). Report, what-if, and config-write errors return a generic message; the detail is in the log (#510).

### From 0.8 to 0.9

- No config key was removed or renamed since 0.8, and the default stays `mode: observe`. Run `docker run --rm -v "$PWD/config.yaml:/etc/packeteer/config.yaml:ro" ghcr.io/grandarcher/packeteer:<new tag> -check` first.
- Every new block is off until you add it: `synthesize`, `verify`, `atlas`, `ring_lg`, `exporters`, `threat_feeds`, `inventory`, `registry`, `external_policy`, `irr`, `geoip`, `probe.reorder`, and the `agent` prober. New secrets are environment variables only ([ENV.md](docs/ENV.md)).
- `thresholds.med_tie_break` is on by default with `med_margin: 20`: a neighbor's MED can break ties between its exits and change an outbound decision. Set `med_tie_break: false` to keep the 0.8 decisions (#303).
- A configured flow `problems` block now also scores sFlow and sampled NetFlow and IPFIX, on inbound resets only (#133).
- New keys default to off or unset: `thresholds.require_evidence`, `probe.exclude`, `probe.per_asn_pps` (0), `providers[].asn`, `type`, `site`, and `interface_capacity_threshold_pct` (all `providers[]` keys), and the `geoip` download. Flow and SNMP `workers` are 4 (#384, #385). Every key and default: [CONFIG.md](docs/CONFIG.md).
- `http.config_editor` is unset by default instead of `false`. The config editor and setup wizard open for an admin only while the first-run setup is pending (every provider `source_ip` in 192.0.2.0/24); a real config keeps them off, and `false` forces them off (#416).
- The `icmp` prober sends each run as one train and waits `timeout` after the last send, so a slow reply that was counted as loss may now count as a reply (#224).
- A provider that never answers holds only its share of the probe workers, and no performance move is made for a prefix until one round measures every provider (#381).
- An `rpki` source counts as fresh by its data time, not its last fetch, so a server that keeps serving old data falls through to the next source (#200).
- Some dashboard labels changed (for example "Connecting (Active)") and Overview no longer has a Mode tile. Read the API, not page text, in scripts (#349, #351).

### From 0.7 to 0.8

- **Sign-in is now on for every install, upgrades included (#328).** A config without an `auth` block now requires sign-in, and `storage` defaults to `sqlite` to keep users. Prometheus scrapers and API clients without a token, for example on `/metrics`, get `401` until you give them an API token ([auth.md](docs/auth.md)). On first start without `PACKETEER_ADMIN_PASSWORD`, a one-time admin password is generated ([auth.md](docs/auth.md#first-run)). To keep the old open behavior, add this to the config and restart:

  ```yaml
  auth:
    enabled: false
  ```

- No config key was removed or renamed since 0.7. Run `docker run --rm -v "$PWD/config.yaml:/etc/packeteer/config.yaml:ro" ghcr.io/grandarcher/packeteer:<new tag> -check` first.
- Provider health labels on the dashboard now follow measured loss: no reply or loss at `probe.down_loss_pct` is `down`, loss at `probe.degraded_loss_pct` is `degraded` (#343). They do not change a decision.
- The probe-path check (#150) is on by default. A provider whose probes do not leave through its `next_hop` is marked down with the reason `probe path mismatch`, for example one reached across another router. Set `path_check: false` on that provider or exchange peer, or `probe.path_check.enabled: false` for all ([CONFIG.md](docs/CONFIG.md#probepath_check)).
- New events reach every notifier that does not filter them: `provider.down`, `provider.degraded`, and `bgp.session_not_established` (#347). Limit them with the notifier's `events` and `min_severity` ([CONFIG.md](docs/CONFIG.md#notifier-filters-every-notifier)).
- Herd, `ixp`, and `rpki` are off unless you add the block.

## Roadmap and contributing

Questions, ideas, or just want to talk routing? Join the [Packeteer Discord](https://discord.gg/MWCCGw8Rq6).

- What is done, partial, and planned: [docs/FEATURES.md](docs/FEATURES.md) and the [milestones](https://github.com/GrandArcher/Packeteer/milestones).
- How to send a change: [CONTRIBUTING.md](CONTRIBUTING.md). Safety and doc rules for every change: [AGENTS.md](AGENTS.md).
- Writing a plugin: [docs/PLUGIN_AUTHORING.md](docs/PLUGIN_AUTHORING.md); plugins by other people: [docs/COMMUNITY_PLUGINS.md](docs/COMMUNITY_PLUGINS.md).

Bug reports and field reports from observe-mode deployments (#54) are the most useful contribution right now.

## Build from source

Go 1.27.

```sh
go build -o packeteer ./cmd/controller
./packeteer -check -config config.example.yaml
./packeteer -version
docker build -t packeteer .
```

`go test ./...`, `go vet ./...`, and an empty `gofmt -l .` are the local bar. BGP behavior is tested against the FRR lab in CI (`bash lab/e2e.sh`), not against a live edge. See [lab/README.md](lab/README.md). Memory, CPU, and flow-ingest budgets under a full-table-sized synthetic RIB are in [docs/performance.md](docs/performance.md); CI fails when one regresses.

## Layout

```
cmd/controller/     # entrypoint
internal/httpapi/   # health, metrics, JSON API, embedded dashboard
internal/probe/     # per-provider sourced measurements
internal/policy/    # score + hysteresis
internal/announce/  # inject-mode gate in front of the announcer plugin
internal/rib/       # learn-only iBGP view (embedded GoBGP)
internal/plugins/   # probers, target sources, scorer, announcer, notifier, telemetry
docs/CONFIG.md      # config reference
lab/                # FRR e2e lab (CI job e2e); lab/soak load and soak harness (CI job load)
```

## Support the project

Packeteer is free and open source. If it helps your network, you can chip in to cover development and lab costs through [PayPal](https://paypal.me/GrandArcher) or the **Sponsor** button at the top of this page.

## License

Apache-2.0. See [LICENSE](LICENSE).
