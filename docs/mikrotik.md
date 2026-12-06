# MikroTik RouterOS 7

This guide grows with each milestone. It currently covers:

1. **Probe sourcing**: see [policy-routing.md](policy-routing.md#mikrotik-routeros-7-probe-box-behind-the-router).
2. **iBGP session** so Packeteer can see the paths the router advertises: below.
3. **Injected routes**: accept only the Packeteer community from that session, and never export it to eBGP. The same for [FRR](frr.md), [Junos](junos.md), and [Cisco IOS](cisco.md).
4. **Traffic Flow** (NetFlow / IPFIX) so Packeteer can pick probe targets from real traffic, and optionally score failing destinations: below.
5. **Port mirroring** for the `span` source (passive problem detection): below.
6. **SNMP** so Packeteer can read interface counters for 95th-percentile tracking: below. The community stays in the container environment.
7. **Offload-aware mode** for routers with a hardware routing table (CCR2216, CCR2116), dry run only: [below](#offload-aware-setup-ccr2216-and-ccr2116).

## iBGP session to Packeteer

Packeteer learns the **paths this router advertises** (its best path per prefix) to know which provider each prefix uses today. It peers over iBGP with the router's own ASN. In `observe` and `suggest` it announces nothing. In `inject` it announces only allowlisted improvements, each tagged with `packeteer_community` and `no-export`.

<!-- lab-file: lab/chr/edge.rsc (the block between its docs/mikrotik.md markers) -->
```routeros
# Router ASN 64512, router address 192.0.2.254, Packeteer at 192.0.2.10.
# Community 64512:666 must match packeteer_community in config.yaml.
/routing bgp instance add name=edge as=64512 router-id=192.0.2.254
/routing bgp connection add name=packeteer instance=edge \
    local.address=192.0.2.254 local.role=ibgp \
    remote.address=192.0.2.10 remote.as=64512 \
    output.redistribute=bgp output.default-originate=never \
    input.filter=packeteer-in

# From Packeteer: accept only routes that carry the Packeteer community.
/routing filter rule add chain=packeteer-in \
    rule="if (bgp-communities includes 64512:666) { accept }"
/routing filter rule add chain=packeteer-in rule="reject"

# Toward every eBGP peer: never export that community, even if no-export
# were missing. Attach ebgp-out to each transit/peer/IX connection.
/routing filter rule add chain=ebgp-out \
    rule="if (bgp-communities includes 64512:666) { reject }"
/routing filter rule add chain=ebgp-out rule="accept"
/routing bgp connection set [find where local.role=ebgp] output.filter-chain=ebgp-out
```

- `output.redistribute=bgp` sends the eBGP-learned best paths (the full table if you take one) to Packeteer. It is best-path-only. Once an injected route wins, RouterOS stops advertising that prefix back to Packeteer. Packeteer keeps the improvement; it does not withdraw and re-announce. A provider withdraw after that point is caught at `improvement_ttl`, not immediately. Immediate withdraw needs the router to keep sending the native path (FRR and Cisco: `advertise-best-external`, or add-path to Packeteer, or BMP; Packeteer receives both, see [CONFIG.md](CONFIG.md#add-path). The lab proves them on FRR only; check what your RouterOS version can send). Details: [routers.md](routers.md#when-the-native-path-disappears).
- This is the current RouterOS 7 syntax (tested on 7.23.7): the AS and router ID live on `/routing bgp instance` and each connection names its `instance`. Older 7.x releases without `/routing bgp instance` put them on `/routing bgp template` (`as=`, `router-id=`) and connections used `templates=`; the filter rules and `output.filter-chain` are the same.
- Select the eBGP connections with `local.role=ebgp`. `[find where remote.as!=64512]` (an unquoted number) matches every connection on 7.23, including the Packeteer session.
- Route reflection is not needed for a single edge. For iBGP-learned routes, make the router a route reflector for this session or feed the other paths with BMP (`rib_sources`) where the router can send it.
- Keep graceful restart **off** on this session. Packeteer never enables it, so its routes can never linger after it dies.

Packeteer side (`config.yaml`):

```yaml
mode: observe                 # inject only after the filters above are in place
asn: 64512
router_id: 192.0.2.10
packeteer_community: "64512:666"
local_pref: 250               # required for mode: inject; higher than the native paths
bgp:
  listen_port: 179            # optional: let the router connect in
  neighbors:
    - address: 192.0.2.254
      description: edge1
announcer:
  type: gobgp
```

`local_pref` and `announcer` are used only when `mode: inject`. An injected route is the exact prefix learned from this session, unless the opt-in `synthesize` block is on (see [CONFIG.md](CONFIG.md#synthesize) and the marker filter in [routers.md](routers.md#synthesized-routes)). `more_specific_bits` is not a setting; a config that includes it is rejected. Inject also requires a non-empty allowlist, at least one BGP neighbor, a positive hold time, and positive loss and latency thresholds.

RouterOS 7 syntax changes between minor releases, so check these commands against your version. CI runs them on a free MikroTik CHR (RouterOS 7.23.7 long-term) in QEMU: see [Tested in CI](#tested-in-ci-chr-in-qemu).

Check the session with `/routing bgp session print`. Packeteer logs `bgp session ... state=ESTABLISHED`, then a periodic `rib ready=true prefixes=N`. In inject mode an accepted route shows up in `/routing route print where bgp.communities~"64512:666"` (`bgp.communities` with a dot; `bgp-communities` is the name inside filter rules and matches nothing in `print`). `/routing route print detail where dst-address=198.51.100.0/24` shows `.communities=no-export,64512:666 .local-pref=250` and `belongs-to="bgp-IP-192.0.2.10"`. Clearing it is `mode: observe` (Packeteer withdraws) or stopping the container (the session drops; graceful restart is off, so the route does not stick).

RouterOS offers the graceful-restart capability (`gr` under `local.capabilities` in the session print); Packeteer never does, so it is never negotiated. Do not add Packeteer to any graceful-restart setup.

### Tested in CI (CHR in QEMU)

`lab/e2e-chr.sh` (CI job `chr`) boots the free CHR image (downloaded from MikroTik at run time, checksum pinned, free license level, no key) in QEMU, applies [lab/chr/edge.rsc](../lab/chr/edge.rsc), which is this section's configuration plus lab transits, and runs the Packeteer image in inject mode against it. Documentation prefixes and private ASNs only; lab only. It proves that RouterOS:

- accepts Packeteer's route for the exact learned prefix, with `64512:666` and `no-export`, local preference 250, next hop of the chosen transit, and makes it the active route over the eBGP paths (RouterOS compares BGP paths by local preference first; the iBGP distance of 200 against eBGP 20 does not decide it)
- rejects an iBGP route without the community on the same `packeteer-in` chain (it shows as filtered)
- never sends Packeteer's route to an eBGP peer. While it is best, the router stops advertising that prefix to eBGP peers at all (BGP sends only the best path), and the native path returns when Packeteer withdraws. Plan for this if the edge gives a full table to customers.
- never receives an allowlisted prefix that is not in Packeteer's learned RIB
- drops the route on flip-back, on SIGTERM (Packeteer withdraws first), on a frozen process (the router's 9s hold timer expires), and on SIGKILL (the session closes)

The same job runs the read-only router check (`preflight.router_check` type `routeros`, GET requests only) as a `read`-group user: see [onboarding.md](onboarding.md#read-only-router-check).

The job then reads the CHR with the L3HW reader below (`lab/checkl3hw`): a CHR has no switch chip, so the reader reports `applicable: false`, two dry runs on it (`-dryrun`) read `unavailable` and never `overflow`, and `/export` is the same before and after.

It then runs non-BGP mode ([nonbgp.md](nonbgp.md), #300) with the `mikrotik` steerer, the BGP speakers stopped, logged in as a user of a `read,write,api,rest-api` group made for the run ([lab/chr/packeteer-nonbgp.yaml](../lab/chr/packeteer-nonbgp.yaml), inject with `nonbgp.install_routes: true`, lab only). RouterOS gets exactly one static route, `203.0.113.0/24` via 192.0.2.2 with the comment `packeteer-steer`, active; SIGTERM removes it; after SIGKILL it stays, and the next start, with no flow, sweeps it.

Once Packeteer's route is best, the router stops advertising the prefix to Packeteer (best path only), as described above; the improvement stays.

FRR, Junos, and IOS equivalents: [frr.md](frr.md), [junos.md](junos.md), [cisco.md](cisco.md). The whole observe -> suggest -> inject sequence, with the checks at each step: [walkthrough.md](walkthrough.md).

## Hardware routing (L3HW) reader

The `routeros` router check's login also feeds a read-only reader of RouterOS hardware routing state (#736, `Reader.ReadL3HW` in `internal/plugins/routercheck/routeros`). It decides nothing itself: it returns typed readings for the opt-in `offload_aware` mode (off by default; the profile below is the first consumer; it polls the reader every `offload_aware.recheck` for the dry-run report). Point it only at a lab router or a router you chose; it writes nothing.

It sends GET requests, and `POST` only to `l3hw-settings/monitor` and `l3hw-settings/advanced/monitor` with the body `{"once":""}`. Every path is on a fixed list and anything else is refused in code. It reads:

- `/system/resource` (version), `/interface/ethernet/switch` and `.../port` (`l3-hw-offloading`), `l3hw-settings` (`ipv6-hw`, `fasttrack-hw`, `autorestart`) and `l3hw-settings/advanced` (`shwp-reset-counter`, `route-index-delay-min` and `-max`, `route-queue-limit-high` and `-low`)
- the monitor counts: `ipv4-routes-total`, `-hw` and `-cpu`, `ipv4-shortest-hw-prefix`, `ipv4-hosts`, the IPv6 counts, `nexthop-cap` and `nexthop-usage`; the advanced monitor adds `error-code` and `lpm-cap` and `lpm-usage`
- bridges, VLAN interfaces (with their parent `interface`), bonds (with `mode`), VRRP interfaces, routing rules, VRFs other than the `main` table, enabled mangle rules (and how many are `mark-routing`), enabled `forward` filter rules, and enabled NAT rules (counted, not copied)
- every `0.0.0.0/0` and `::/0` route, active or not: gateway, distance, protocol (`belongs-to`), `bgp-local-pref`, `suppress-hw-offload`, and the `H` flag

How to read it:

- The `H` flag only means a route is eligible for hardware. The monitor counts say what is in hardware.
- An offload is partial when `ipv4-shortest-hw-prefix` is above 0 or any route is on the CPU. `nexthop-usage` equal to `nexthop-cap` (8192 of 8192 in a public report) collapsed offload there.
- The basic monitor of some versions (7.17.2) has no LPM fields; only the advanced monitor has `lpm-cap`. When the account may not read the advanced monitor, the advanced settings, or the switch ports, the reading says so in `unread` and carries on.
- A router with no switch chip (the CHR) answers 400 or 404 on the L3HW menus or has no switch: the reading is `applicable: false` and nothing more is read.
- A refused login or a missing `rest-api` or `read` policy is `ErrAuth`; the error holds the path and the HTTP status, never the login. Without `api` RouterOS answers 500 "not allowed (9)", which is an error, not `ErrAuth`.

The login comes from the same environment variables as the router check. RouterOS's default `read` group includes the `sensitive` policy, which can expose secrets stored on the router; the reader reads no secret field, but give it a group without `sensitive`:

```
# Run on the router. Lab addresses and names only.
/user group add name=pk-l3hw-read policy=read,api,rest-api,!sensitive,!write,!policy
/user add name=pk-reader group=pk-l3hw-read password="<set on the router, never in git>"
```

`go run ./lab/checkl3hw -url https://192.0.2.254` prints the reading as JSON, and with `-dryrun` reads twice and prints the dry-run report of each read (login from `PACKETEER_ROUTER_READ_USER` and `PACKETEER_ROUTER_READ_PASSWORD`). Tests use a fake REST server with documented outputs: a CCR2216 with 942,338 routes and 942,326 in hardware, one with 37,729 in hardware at shortest prefix 30 and `lpm-cap` 27200, and a table of 174,000 routes with none in hardware at prefix 24 and next hops 8192 of 8192.

Rollback: nothing is configured by the reader. Remove the user and group above if you made them; revert #736 to drop the code.

## Offload-aware setup (CCR2216 and CCR2116)

For a router whose switch chip forwards from a small hardware table (the CCR2216, the CCR2116 and the CRS models on the same chips). Design: [design/offload-aware.md](design/offload-aware.md). Every case below has a source in [design/offload-edge-cases.md](design/offload-edge-cases.md); a claim with no public source is marked unverified there.

The mode is opt-in and off by default, and in v1.14 it is dry run only: it reads the router and reports. `enforce` is not available. It changes no decision, announces nothing, and Packeteer never writes router config or touches a default route. Try it on a lab router first.

1. **Read-only REST group.** Make the user and group from [Hardware routing (L3HW) reader](#hardware-routing-l3hw-reader) (`read,api,rest-api,!sensitive,!write,!policy`) and export the login in the container as `PACKETEER_ROUTER_READ_USER` and `PACKETEER_ROUTER_READ_PASSWORD`. The reader sends GET requests and two monitor `once` POSTs.
2. **Config.** Add the block below to the mounted file, with `mode` as you have it (`observe` stays the default) and a router that is already in `bgp.neighbors`:

   ```yaml
   offload_aware:
     enabled: true
     run: dry_run
     routers:
       - neighbor: 192.0.2.254
         profile: mikrotik-l3hw-lpm
         reader: routeros
         model: ccr2216                 # or ccr2116
         url: https://192.0.2.254
         username_env: PACKETEER_ROUTER_READ_USER
         password_env: PACKETEER_ROUTER_READ_PASSWORD
         volume_source: flows           # optional: a sources entry, see the Traffic-Flow warning
         offload_community: "64512:777"  # optional, for the snippet
   ```

   `packeteer -check` refuses a bad block ([CONFIG.md](CONFIG.md#offload_aware)). The block is restart-only.
3. **Snippet (optional).** With `offload_community` set, `packeteer -snippet mikrotik` prints the [`suppress-hw-offload` rules](#hardware-offload-selection-snippet) next to the iBGP session. Read them and apply them yourself. Default routes must stay out of hardware: the rule for `ebgp-in` and `suppress-hw-offload=yes` on a static default.
4. **Read the report** at `GET /api/offload`, in the Blast radius panel, or in `packeteer_offload_*` ([below](#offload-dry-run-report)).

Warnings:

- **Firewall bypass.** Hardware-routed packets skip the CPU, so firewall and NAT rules do not see them ([MikroTik manual](https://manual.mikrotik.com/docs/bridging-and-switching/l3-hardware-offloading): "choose either HW-accelerated routing or firewall"); mangle is not mentioned there, so it is unverified (G14 in the [catalog](design/offload-edge-cases.md)). The profile freezes while such rules are enabled. Mixed `l3-hw-offloading` settings on the ports can bypass the firewall too.
- **Traffic-Flow blind spot.** Traffic-Flow does not report hardware-offloaded traffic, so it cannot rank fixes by volume or measure the CPU path. Name a `volume_source` (sFlow or IPFIX from another device) to get volume ranking; without one the report says so and ranks by path gain.
- **VRF, VRRP and policy routing.** The profile does not model a VRF other than `main`, a VRRP interface, a routing rule or a `mark-routing` rule, and freezes while any is present. The manual lists hardware VRF and VRRP (master state) on these chips, so the freeze is caution, not a claim that they are never offloaded.
- **IPv6 is off by default** (unverified: the manual states no default, see M7 in the [catalog](design/offload-edge-cases.md)). `ipv6-hw` has to be on for IPv6 routes to use the hardware table, and then IPv6 shares the IPv4 pool. The profile reads `ipv6-hw` from the router: while it is off an IPv6 fix is shown as `software` and gets no headroom. The `ipv6_offload` key does not change this.
- **One hardware bridge, no VLAN interface on a port or bond, bonds in `802.3ad` or `balance-xor`.** Anything else freezes the budget.
- **Default routes stay out of hardware.** A default with the `H` flag set raises an alarm and freezes installs and sheds.
- **Old RouterOS.** 7.2 and older are refused, older than 7.10 is report only, and 7.16 to 7.18 warn. These version rules are unverified.

What the dry run shows: per router the verdict (`fits`, `overflow`, `frozen`, or no reading), the default policy and whether it is met, LPM, next-hop and CPU-path headroom with the age of each reading, every pre-check finding and freeze, the version verdict, and each fix as `offload`, `withhold`, `blocked` or `software`. Details are in the sections below.

Rollback: `offload_aware.enabled: false` and a restart. Remove the read-only user and group on the router if you made them. Nothing else was written.

## Offload profile mikrotik-l3hw-lpm

Profile `mikrotik-l3hw-lpm` (#737, `internal/offload/mikrotik`) covers RouterOS L3HW on the indexed-LPM switch chips: CCR2216, CCR2116 and the CRS models that share them. It is opt-in with `offload_aware`, never changes `mode`, never writes router config and never touches a default route. Its maximum run level is `dry_run`: enforcing waits for the bench-gated enforce issue (#743). At `dry_run` it only reports ([below](#offload-dry-run-report)).

- Default route: out of hardware. Defaults must carry `suppress-hw-offload=yes`; misses go to the CPU and the full RIB. A default whose `H` flag is set raises an alarm and freezes installs and sheds; a default that does not carry `suppress-hw-offload=yes` freezes too. When the default routes change between two readings (`DefaultsChanged`: a gateway, distance, local-pref, activity or suppression change, or a route added or removed), installs and sheds freeze as `settling` until a reading is taken after the timing below has passed ([ranked backup defaults](#ranked-backup-defaults)).
- Budget dimensions: `lpm-usage` of `lpm-cap` (20% reserve; the CCR2216 aims at 100,000 routes, so a table above that reads as full), next hops (`nexthop-cap`, 8192 in public reports; warn at 90%, freeze at 100%; the 10% reserve also stops installs at 90% and lets the planner shed the lowest-ranked fixes while usage stays above it) and the CPU path against the lane bandwidth (CCR2116 4x10G, CCR2216 4x25G, 20% reserve). The CPU-path rate comes from an external volume source, because Traffic-Flow does not see hardware-forwarded traffic. With no source named, ranking falls back to path gain and the CPU path is not budgeted, since nothing measures it; with a source named but no rate yet, the budget freezes. A shortest hardware prefix above 0 freezes. IPv6 shares the LPM pool only with `ipv6-hw` on (each route assumed to cost 2 entries until the bench measures it); with it off IPv6 gets no headroom. The host-entry count (`ipv4-hosts`) is reported but not budgeted, and the ECMP limit is unknown; neither has a published cap, so neither is read as one. An IPv4 /32 is a host entry, not an LPM route (RouterOS 7.25.2 on the CCR2216 raises `ipv4-hosts` and leaves `lpm-usage` unchanged), so a /32 fix is not charged to the LPM dimension; only other prefix lengths use LPM headroom. A /32 is not shed when the LPM is full and is displaced only by another /32.
- Pre-checks, each freezing while it fails: a VRF other than `main`, a routing rule or a `mark-routing` mangle rule (only the main table is offloaded); enabled forward filter, NAT or mangle rules, in any mangle chain (bypassed in hardware); more than one enabled bridge; a VLAN interface on a port or bond; `l3-hw-offloading` on some switch ports and off on others, or off on all; a bond not in `802.3ad` or `balance-xor`; a VRRP interface; an L3HW monitor state other than `ok`, or a driver error code. A monitor with no `state` field (RouterOS 7.25.2 on the CCR2216 has none) passes while hardware routes, host entries or `lpm-cap` show the chip is offloading, and freezes when none of them does.
- RouterOS versions: 7.2 and older refuse (undefined behavior on overflow); older than 7.10 report only (no monitor, so the version is read without one); 7.16 to 7.18 warn (field reports of BGP lock-ups); an unreadable version reports only (refused when there is no monitor).
- Timing: an install or a removal is trusted after 15 s (`route-index-delay-max` of 10 s plus an allowance for the route queue). A router whose `route-index-delay-max` is above 10 s, or set to a value that cannot be parsed, freezes; an advanced menu that could not be read is listed as unread and does not freeze. A planning round stays under 128 changes, the point where RouterOS re-indexes the table: at most 64 installs, 16 swaps (two changes each) and 16 sheds.

Rollback: nothing is written to the router or the config. Revert #737 to drop the profile.

## Offload profile mikrotik-l3hw-dx3000

Profile `mikrotik-l3hw-dx3000` (#745, `internal/offload/mikrotik`) covers RouterOS L3HW on the small-table switch chips 98DX3236, 98DX226S, 98DX224S and 98DX2528 (CRS304, CRS305, CRS310, CRS318, CRS320, CRS326-24G, CRS328 and CRS418). It ships at `report`, its maximum run level, and never suggests or selects. `-check` and the loader refuse `run: dry_run` and `run: enforce` for it, and the config has no `report` run level yet, so no config can run it today: the profile is registered and its checks are tested, but nothing reads a router with it yet. Raising it needs a vendor-doc source for every behavior below and a lab or bench test. It never writes router config and never touches a default route.

- Default route and miss: out of hardware as the LPM profile; a miss goes to the CPU (assumed, unverified on these chips). Selection is the `suppress-hw-offload` community snippet.
- Dimensions, with the caps fixed in the profile because no monitor of these chips has been captured: IPv4 routes in hardware plus connected hosts (`ipv4-hosts`) against 13,312, one entry each; IPv6 routes in hardware against 3,328 (read only with `ipv6-hw` on); next hops against 4,096 (read only when the monitor has a `nexthop-cap` field). The manual says IPv4 and IPv6 share the routing memory, so both near their caps cannot fit; the profile does not model that split. A dimension at 80% (the 20% reserve) warns as `table_warn`; at 100% it freezes as `table_full`.
- Pre-checks, timing and versions: the L2 and feature pre-checks and the RouterOS version rules of the LPM profile (`vrf`, `routing_rules`, `mangle_marks`, `forward_bypass`, `multiple_bridges`, `vlan_on_port_or_bond`, `asymmetric_l3hw`, `bond_mode`, `vrrp`, `l3hw_disabled`), the same 15 s timing (assumed, not measured here), and one more pre-check, `mac_last_octet`: these chips take only the last octet of an interface MAC per interface, so the enabled bridge and VLAN interfaces must share the other five octets (MT-L3HW, "L3HW MAC Address Range Limitation"). Standalone routed ports are not read. The `shwp_above_zero`, route-index and CPU-growth checks of the LPM profile do not apply.
- ECMP: a route with more than 8 paths offloads only the first 8. The `ReadL3HWMultipath` read (a separate GET, never part of the LPM profile's read) lists the IPv4 routes with `ecmp=true` and counts the gateways of each; the widest one above 8 raises the `ecmp_truncated` warning, which limits nothing. The `ecmp=true` query and the comma-separated `gateway` field are unverified on these chips and wait for a CHR or bench check; an account that cannot read them leaves the check as unread.

Rollback: nothing is written to the router or the config. Revert #745 to drop the profile.

## Offload profile mikrotik-l3hw-dx7335

Profile `mikrotik-l3hw-dx7335` (#746, `internal/offload/mikrotik`) covers RouterOS L3HW on the 98DX7335 switch chip (CRS812 and CRS804). It ships at `report`, its maximum run level: it reads and reports, and never suggests or selects. `-check` and the loader refuse `run: dry_run` and `run: enforce` for it, and the config has no `report` run level yet, so no config can run it today. Raising it needs a vendor-doc source for every behavior below and a lab or bench test. It never writes router config and never touches a default route.

- Default route and miss: out of hardware as the LPM profile; a miss goes to the CPU (assumed, unverified on this chip). Selection is the `suppress-hw-offload` community snippet.
- Dimensions: IPv4 routes in hardware against 240,000 and IPv6 routes in hardware against 40,000 (the manual's "up to" figures, which depend on the table's shape; IPv6 read only with `ipv6-hw` on), and next hops against the `nexthop-cap` the router reports (16K in the manual). This chip keeps connected hosts and /32 and /128 entries in the FDB, so hosts are not counted against the routes. IPv4 and IPv6 share the routing memory, which the profile does not model. No monitor of this chip has been captured, so the route caps are the profile's, not read from the router.
- Thresholds: those of the LPM profile. A dimension at 90% warns (`table_warn`, `nexthop_warn`) and at 100% freezes (`table_full`, `nexthop_exhausted`); a shortest hardware prefix above 0 freezes (`shwp_above_zero`).
- Pre-checks, timing and versions: the L2 and feature pre-checks, the 15 s timing (assumed, not measured here) and the RouterOS version rules of the LPM profile. The manual lists FastTrack and NAT connection offloading as "to be announced" for this chip and says the software support is still in development, so every applicable router gets a `software_in_development` warning, and one with `fasttrack-hw` on or a NAT rule also gets `fasttrack_nat_tba`. Neither limits anything.

Rollback: nothing is written to the router or the config. Revert #746 to drop the profile.

## Offload dry-run report

With `offload_aware.enabled: true` and `profile: mikrotik-l3hw-lpm` (#738), Packeteer reads each listed router every `recheck` with the L3HW reader above and builds a report of what the router's hardware table would take if the fixes `inject` wants were installed. It works in `observe`, `suggest` and `inject`, and only reports: it announces nothing, installs nothing, writes nothing to a router and never edits a default route. The fixes are the improvements Decide holds when the latest round is decided again under inject on a copy of the state, minus those the announcer would refuse (not in the learned RIB, leak-watch hold, inbound or mitigation reservation), so the report and the Blast radius preview name the same prefixes. Fixes are prefixes in the learned RIB, plus sub-ranges the opt-in `synthesize` block would announce under its #122 rails. A router with no `offload_aware` entry is not read and is not in the report.

Read it at `GET /api/offload` ([API.md](API.md)), in the Blast radius panel of Settings, and in `/metrics` (`packeteer_offload_*`). Per router it shows:

- **Verdict.** `fits` (no freeze, nothing cut short), `overflow`, `frozen` (any other freeze), or no reading. `overflow` comes from the router's own spill signals, not from `lpm-usage`: `ipv4-shortest-hw-prefix` above 0, `nexthop-usage` at `nexthop-cap`, or more IPv4 routes on the CPU (`ipv4-routes-cpu`) than the fewest seen in any poll since Packeteer started, read or not, counting only polls whose hardware and CPU counts add up to the total (finding `ipv4_cpu_growth`). Each also freezes. On a CCR2216 with RouterOS 7.25 (#781) the IPv4 table stopped near 91,500 /24s while `ipv4-shortest-hw-prefix` was still 0, and 80,000 IPv4 /24s plus 16,000 IPv6 /48s all fit, so no `lpm-usage` budget predicts that cliff. A route the chip never offloads (a connected route off the switch, a static with `suppress-hw-offload`, or a Packeteer route that the [offload selection snippet](#hardware-offload-selection-snippet) keeps off the chip) also raises `ipv4-routes-cpu`: the verdict stays `overflow` until the count falls back or Packeteer restarts. A router that has already spilled with `ipv4-shortest-hw-prefix` 0 when Packeteer starts sets the floor, so that spill is not seen.
- **Profile, status and run level.** The level is the lower of `dry_run` and what the RouterOS version allows; a version that refuses or reports only blocks every fix.
- **Default policy and whether it is met.** Met when every default route read carries `suppress-hw-offload=yes` and has no `H` flag.
- **Dimensions.** Used, cap, reserve and free for the LPM, next hops and, with a volume source, the CPU path, each with the age of its reading and why it is not trusted (missing, stale or insane).
- **Counters.** Routes in hardware and on the CPU, host entries (`hosts`, from `ipv4-hosts`, never added to the LPM usage), the shortest hardware prefix and the route queue limits.
- **Pre-check findings, version verdict and freezes.**
- **Each fix's state.** `offload`: the planner would install it (an IPv4 /32 is planned like any other fix but takes no LPM headroom: it still counts against the next-hop reserve, the CPU-path check and the install cap). `withhold`: no headroom or an install cap this round. `blocked`: a freeze, the run level, or no reading stops it. `software`: the platform does not offload it (an IPv6 fix while `ipv6-hw` is off), so the CPU carries it. The planner state comes from the same budget and planner configs the profile ships, with nothing installed yet, so the first round is shown.
- **Volume source and blind spots.** The report names `volume_source`. Without one, it says that RouterOS Traffic-Flow does not see hardware-forwarded traffic, so fixes rank by path gain and the CPU path is not budgeted. A named source that reports no traffic is a blind spot too, and the CPU dimension then has no reading.
- **Hardware-forwarded share.** Traffic to destinations no learned BGP route covers (connected, IGP, static; a learned default does not count) is already forwarded in hardware: `hardware_share_min` is that share of the source's total, a lower bound because some BGP routes are in hardware too. The rest, `bgp_mbps`, is the upper bound of the CPU path and is what the CPU dimension reads.

Not shown: a `covered_by_default` fix state. This profile keeps the default route out of hardware, so no default covers a fix. A reading that fails keeps the last snapshot, which the budget calls stale after three rechecks.

Rollback: set `offload_aware.enabled: false` (restart) or remove the block. Nothing was written to a router, so there is nothing to undo there.

## Ranked backup defaults

With `offload_aware` on, the `mikrotik-l3hw-lpm` report ranks the router's default routes (#739). It recommends only: the result is text for an operator to review. Packeteer never announces or removes a default route and never edits a default's distance or local-pref, and nothing is sent to the router.

- **Which defaults.** Each `0.0.0.0/0` and `::/0` route the reader finds, active or not. A route belongs to the provider whose `providers[].next_hop` equals its gateway. A gateway that is no provider's next_hop is listed but not ranked. An IPv6 gateway with a zone (`addr%iface`) is ranked only when a provider's next_hop has the same zone; an IPv4 `addr%iface` or a list of gateways is listed but not ranked. The score of a provider covers its IPv4 and IPv6 measurements together, and the same rank applies to its IPv4 and IPv6 defaults.
- **Ranking.** Providers are ordered by their measured score (lower is better) averaged over the prefixes of the latest decision round, each weighted by its traffic rate from the router's `volume_source`. With no `volume_source`, every prefix weighs the same. The report shows each provider's weighted score, loss and RTT. A provider with no measurement ranks last and blocks the proposal until it has one. The order changes only when a provider beats the one above it by more than 25%, and then stays for 15 minutes.
- **Snippet.** RouterOS prefers the lower distance across protocols and uses `bgp-local-pref` only between BGP routes of one distance. So a snippet is offered only when one attribute decides every ranked default: all static, or all BGP at the same distance. With static and BGP defaults mixed, or BGP defaults of different distances, `defaults.note` says so and nothing is proposed, ranked per route or planned as a failover. `defaults.snippet` in `GET /api/offload` is headed "Generated for review: nothing is applied". A static default gets `distance` equal to its rank (`/ip route set` or `/ipv6 route set`). A BGP default gets `bgp-local-pref` 200 for rank 1 and 10 less for each further rank, as a routing filter rule to add to the input chain of the connection it is learned over (the chain is named after the provider; rename it). Each default keeps `suppress-hw-offload=yes`, so backups stay on the CPU path. The commands are not checked against every RouterOS release; try them on a disposable CHR first. More than 16 providers on defaults are not ranked.
- **Failover plans.** For each backup default, `defaults.failovers` shows what changes if it became the active one: the providers ranked ahead of it and the one active now are taken as lost, the fixes that steer to them are dropped (`dropped`, and `freed` of them held a hardware entry), and the rest are planned again on the same budget (`offload`, `software`, `withhold`, `blocked`). Only active routes are in the forwarding table, so the new default is forwarded after the route-index delay and queue (`settle_seconds`); forwarding during that gap has not been verified.
- **Settling.** When the default routes differ from the previous reading, the plan and the failover plans are recomputed, installs and sheds freeze as `settling`, the ranking is held, and no snippet is offered, until a reading is taken once the settle time has passed.

Rollback: nothing is configured or written. Revert #739 to drop it.

## Hardware offload selection snippet

With `offload_aware.enabled: true` and an `offload_community` on a router entry (#740), `packeteer -snippet mikrotik` (and Settings, `POST /api/snippets`) adds RouterOS filter rules that turn the community into the hardware decision. The text is for operator review: Packeteer never applies it and never writes router config. Without the setting, or with `offload_aware` off, the snippet is unchanged, and no other vendor's snippet changes.

- **Packeteer routes.** Two rules on `packeteer-in`, before the accept: a route with the Packeteer community gets `set suppress-hw-offload yes`, and one that also carries `offload_community` gets `set suppress-hw-offload no`. Both only set the attribute; the accept and reject decide as before, so a route with the offload community but not the Packeteer community is still rejected. RouterOS fills hardware by install order, so which routes are marked is the decision. Packeteer does not attach `offload_community` yet, so every Packeteer route stays on the CPU and, once announced, raises `ipv4-routes-cpu` and turns the dry-run verdict to `overflow`.
- **Defaults.** A rule for `ebgp-in` (rename it to the input chain of each transit connection): `if (dst == 0.0.0.0/0) { set suppress-hw-offload yes }`, and the same for `::/0` when the session or a provider is IPv6. A static default needs `suppress-hw-offload=yes` on the route itself.
- **Never exported.** `ebgp-out` rejects the offload community, as it does the Packeteer community, so the filter does not rely on `no-export` alone.

`offload_community` must differ from `packeteer_community`: with the same value every Packeteer route would ask for hardware, and the loader refuses it. A large community is matched with `bgp-large-communities`, independently of the Packeteer community's kind. The `routeros` router check follows these rules: a rule that only sets an attribute decides nothing, so `import_filter` still passes.

The CHR job ([Tested in CI](#tested-in-ci-chr-in-qemu)) applies [lab/chr/offload.rsc](../lab/chr/offload.rsc), which a snippet test keeps equal to the generated rules. It shows that the rules apply cleanly, that a lab iBGP route keeps the Packeteer community (`64512:666`), and that an eBGP route carrying the offload community reaches the collector before the rules and not after. CHR has no switch chip, and from RouterOS 7.21 `suppress-hw-offload` is hidden on devices without one, so the CHR job does not assert the flag flip; that check belongs on a switch-chip router (L3HW hardware bench, follow-up tied to #776). Documentation prefixes and ASNs only.

Rollback: remove the rules from the router, or set `offload_community` empty and print the snippet again. Revert #740 to drop the generator.

## Exchange peers

Exchange peers (`exchanges`, #27) are used only when Packeteer sees each peer's own path for the prefix, which needs the router to send every path (BGP add-path) or a BMP feed. Check that your RouterOS version offers one of them toward Packeteer. Without it, the route check keeps every exchange peer unusable (fail closed); transits still work. The peering LAN itself is not a probe target (#145). Per-peer probe sources are in [policy-routing.md](policy-routing.md#internet-exchange-peers).

## Traffic Flow (NetFlow / IPFIX)

RouterOS exports NetFlow v5, NetFlow v9, and IPFIX. It does not export sFlow. Point the target at Packeteer's address and at a `listen` port on the `flow` source. Packeteer runs with `--network host`, so that port is a port on the host: do not publish it with Docker `-p`.

```routeros
# Packeteer at 192.0.2.10, router at 192.0.2.254. Documentation addresses.
/ip traffic-flow
set enabled=yes interfaces=all cache-entries=16k \
    active-flow-timeout=1m inactive-flow-timeout=15s
/ip traffic-flow target
add dst-address=192.0.2.10 port=2055 version=9 src-address=192.0.2.254 \
    v9-template-timeout=5m
```

`version=5` and `version=ipfix` (port 4739 is the usual IPFIX port) work too. v9 and IPFIX resend templates; Packeteer keeps them in memory per exporter and does not store the raw records. Check the export with `/ip traffic-flow print` and `/ip traffic-flow target print`.

Packeteer drops RFC1918 and IPv6 ULA destinations, then keeps the top prefixes by bytes over `window`. If you enable `packet-sampling`, byte totals are multiplied by the sampling interval only when the export carries it (NetFlow v5 header, or information element 34, 50, or 305). If the top prefixes look too small by a constant factor, the exporter omitted that field.

```yaml
sources:
  - type: static          # listed first: its host wins when a prefix is in both
    config:
      targets:
        - {prefix: 198.51.100.0/24, host: 198.51.100.1}
  - type: flow
    config:
      listen: ["0.0.0.0:2055"]
      window: 5m
      top_n: 100
      max_targets: 100            # 0 matches top_n. Raise it, and set tail_interval, to probe past the priority tier
      min_bytes: 1000000          # or min_pct: 1. Either enabled bar keeps a prefix. 0 disables that bar
      exclude: ["192.0.2.0/24"]
```

Allow UDP/2055 on the host firewall from the router only. The socket is not authenticated. Flow targets are probe targets: they are not announced unless they are also in the learned RIB and pass the inject checks.

To also score failing destinations from the same export, add a `problems` block. It needs v5, v9, or IPFIX records that carry the source address, protocol, and TCP flags. With `packet-sampling` off, an outbound record with SYN and no ACK is a handshake that was never answered, and an inbound RST is a remote reset. With sampling on, only inbound RSTs count, as a share of sampled records, with lower confidence (see [CONFIG.md](CONFIG.md)).

```yaml
  - type: flow
    config:
      listen: ["0.0.0.0:2055"]
      problems:
        local: ["192.0.2.0/24"]   # your own networks
        failure_pct: 20
        min_flows: 10
```

## Port mirroring (span source)

The `span` source reads a mirror of the uplink on a spare port of the Packeteer host. It sees retransmissions and handshake RTT, which flow records do not carry. On RouterOS devices with a switch chip, mirror the uplink to the port the Packeteer host is plugged into:

```routeros
# ether1 is the uplink, ether5 goes to the Packeteer host's mirror NIC.
/interface ethernet switch set switch1 mirror-source=ether1 mirror-target=ether5
```

The mirror target carries only copies. Give the host's mirror NIC no address, then point the source at it. The container needs `--network host` and `--cap-add NET_RAW`.

```yaml
sources:
  - type: span
    config:
      interface: eth1              # the mirror NIC inside the container
      local: ["192.0.2.0/24", "2001:db8:1::/48"]
      window: 5m
```

Switch-chip mirroring syntax differs between models and RouterOS releases (some use `/interface ethernet switch rule` with `mirror=yes`); check yours. `/tool sniffer` streaming (TZSP) is not a mirror port and is not read by this source. Span targets are probe targets only; nothing is announced unless the normal inject checks pass.

## SNMP interface counters

Packeteer's `snmp` telemetry plugin reads `ifHCInOctets` and `ifHCOutOctets` (the interface name is `ifName`, which on RouterOS is `ether1` and the like). It does not announce. Put the community in `PACKETEER_SNMP_COMMUNITY` (or whatever name `community_env` uses) on the container. Do not commit it.

```routeros
# Packeteer at 192.0.2.10. Replace CHANGE-ME on the router only.
# The same string goes in the container environment, not in config.yaml.
/snmp set enabled=yes
/snmp community add name=CHANGE-ME addresses=192.0.2.10 read-access=yes write-access=no
```

Restrict `addresses` to Packeteer. Disable the default community if it is still enabled (`/snmp community print`). `interface` in the telemetry config is the RouterOS interface name. `commit_mbps` and `billing_day` are recorded for the 95th-percentile window. They do not steer traffic.

```yaml
telemetry:
  - type: snmp
    config:
      interval: 5m
      hosts:
        - name: edge1
          address: 192.0.2.254
          version: 2c
          community_env: PACKETEER_SNMP_COMMUNITY
      providers:
        - name: transit-a
          host: edge1
          interface: ether1
          commit_mbps: 1000
          billing_day: 1
          percentile: greater_separate
```

`percentile: greater_separate` is the greater of the inbound 95th and the outbound 95th. `separate` keeps the two directions apart. `greater` takes max(in, out) on each sample and then the 95th. The billing day is 00:00 UTC. The window is in memory. With `storage` configured it is written to that database and loaded again on start; without storage it starts over on restart. `/api/telemetry` shows the latest rates. SNMPv3 uses `username_env`, `auth_env`, and `priv_env` the same way: names in the file, values in the environment.
