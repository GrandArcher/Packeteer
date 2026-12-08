# Offload edge-case catalog (#741)

Cases where a router's hardware forwarding table behaves in a way that breaks a naive "install the route, traffic improves" assumption. They shape [offload-aware.md](offload-aware.md) and the `mikrotik-l3hw-lpm` profile ([../mikrotik.md](../mikrotik.md#offload-profile-mikrotik-l3hw-lpm)).

IDs: `G` cases apply to any platform, `M` cases to MikroTik RouterOS. The IDs are the labels the v1.14 issues (#732-#740) cite. The issues give a meaning for only some of them (G1, G5 to G8, G10, G11, G13 to G18, G20, G21, G23 to G26, M2, M5, M15, M17). For the others the wording here comes from the public sources below and the shipped code. The M IDs no v1.14 issue cites (M4, M12, M13, M20, M22, M26 to M29) have no entry: their meaning is in the project's notes, which this catalog does not reproduce.

How to read a row:

- **Source** names where the number or claim comes from. A claim with no public source is marked **unverified**: it comes from the project's lab and field notes, not a page anyone can open, and a profile must not rely on it beyond a warning and a freeze.
- **Handling** says what Packeteer does: `handled` (code and tests), `report` (shown in the dry-run report), `docs only` (nothing in code), or `not built`.
- Project CI measured nothing on hardware: the CHR job cannot show hardware behavior, because CHR has no switch chip. The RouterOS 7.25.2 readings (tag LAB) come from a switch-chip router the owner read by hand, and G1 is a field report; both are single observations.

## Sources

| Tag | Source | Read |
|---|---|---|
| MT-L3HW | [MikroTik manual, L3 Hardware Offloading](https://manual.mikrotik.com/docs/bridging-and-switching/l3-hardware-offloading) | 2026-11-30, page labelled version 7.26 |
| MT-F1 | [MikroTik forum: L3HW IPv6 ignoring "suppress-hw-offload" attribute](https://forum.mikrotik.com/t/l3hw-ipv6-ignoring-suppress-hw-offload-attribute/169787) | community report, RouterOS 7.11.2 |
| MT-F2 | [MikroTik forum: CCR2216 L3HW acceptable configuration combinations](https://forum.mikrotik.com/t/ccr2216-l3hw-acceptable-configuration-combinations/182856) | community report, RouterOS 7.18.2 |
| FRR-BGP | [FRR BGP, "Suppressing routes not installed in FIB"](https://docs.frrouting.org/en/latest/bgp.html) | 2026-11-30 |
| FRR-ZEBRA | [FRR zebra](https://docs.frrouting.org/en/latest/zebra.html) | 2026-11-30 |
| UISP-ER | [Ubiquiti: EdgeRouter Hardware Offloading](https://help.uisp.com/hc/en-us/articles/22591077433879-EdgeRouter-Hardware-Offloading) | not opened (HTTP 403 from the build host); known from a search result summary only, so **unverified** |
| LAB | Readings of a CCR2216 on RouterOS 7.25.2 (#736, #772, #773) | owner bench, not CI; repeatable with `lab/checkl3hw` on a switch-chip router |
| CISCO-CEF | [Cisco IOS XR IP Addresses and Services Command Reference for ASR 9000, Cisco Express Forwarding commands](https://www.cisco.com/c/en/us/td/docs/routers/asr9000/software/ip-addresses/command/reference/b-ip-addresses-cr-asr9000/b-ipaddr-cr-asr9k_chapter_011.html) | 2026-12-04, page updated 2026-03-02; the sample output of `show cef ipv4 resource detail`, no state definitions |
| CISCO-TN | [Cisco TechNote 116999: Internet Routing Table Growth Causes %ROUTING-FIB-4-RSRC_LOW on Trident-Based Line Cards](https://www.cisco.com/c/en/us/support/docs/routers/asr-9000-series-aggregation-services-routers/116999-problem-line-card-00.html) | 2026-12-04, published 2014-01-06 (old releases) |
| JUNOS-PFE | [Juniper show pfe route](https://www.juniper.net/documentation/us/en/software/junos/traffic-mgmt-nfx/topics/ref/command/show-pfe-route.html) | 2026-12-05: the `summary hw` field list (Type, Max, Used, Free, % free); the page's sample output could not be copied, so the fixture layout is **unverified** |
| JUNOS-UFT | [Juniper Unified Forwarding Table for QFX Series](https://www.juniper.net/documentation/en_US/junos/topics/topic-map/unified-forwarding-table-D15-qfx-series.html) | 2026-12-05: profile names, table sizes, and the caution that a profile change restarts the PFE |
| JUNOS-RM | [Juniper show system resource-monitor](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-system-resource-monitor.html) | 2026-12-06: the field list (three watermarks, Slot #, PFE #, Heap, Encap, NH and Filter / FW % free, the asterisk for a reached watermark), introduced in Junos 15.1; the page's sample blocks could not be copied, so the fixture layout is **unverified** |
| ARISTA-EOS | Arista EOS documentation and community pages (`show hardware capacity`, FlexRoute, parent-drop, `update wait-install`) | not opened (arista.com blocks automated fetches and the community site needs a login, 2026-12-07): everything below that cites it is known from the issue text and third-party reports only, so **unverified**, and the JSON layouts are reconstructed |
| CISCO-CAT9K | Cisco Catalyst 9000 documentation and TAC pages (`show platform hardware fed switch active fwd-asic resource tcam utilization`, `show sdm prefer`, `FED_L3_ERRMSG-3-RSRC_ERR`), and a Cisco Live slide on miss behavior | not opened (cisco.com could not be fetched from the build host, 2026-12-07): everything below that cites it is known from the issue text only, so **unverified**, and both output layouts are reconstructed, including whether an adjacency row exists |
| CISCO-NCS | Cisco IOS XR documentation for NCS 5500 and NCS 540 (`show controllers npu resources`, out-of-resource handling) | not opened (cisco.com was unreachable from the build host): everything below that cites it is known from the issue text and project notes only, so **unverified**, and the fixture layout is reconstructed |
| NOTES | The project's scoping and field notes | not public, **unverified** |

A community report is a single person's account on a public forum. It is cited as a hint and is **unverified** until the lab reproduces it.

## Generic cases (G)

| ID | Case | Source | Handling |
|---|---|---|---|
| G1 | A default route in hardware captures traffic for more-specific routes that were suppressed from hardware; seen on a CCR2216 on RouterOS 7.24.2 in an operator field report. | NOTES: **unverified** | handled: the default is kept out of hardware; a default with the hardware flag freezes installs and sheds. |
| G2 | What a miss does differs by platform: punt to the CPU, drop, or undefined. MikroTik routes that do not fit go to the CPU. | MT-L3HW ("Partial offloading"); other platforms **unverified** | handled: `Miss` is part of the profile, and `unknown` is allowed (`arista-eos` declares `parent_drop`, `arista-eos-7050x` `unknown`; see AR2). The planner leads with volume when a miss punts and with gain when it drops. |
| G3 | A platform that keeps its default in hardware makes every withheld fix follow the default's next hop; on a platform that drops on overflow, a prefix CEF did not program is lost instead. | Design; CISCO-TN (a prefix that is not programmed can lose traffic) | report: `cisco-asr9k` and `cisco-ncs5500` (N2) declare `in_hw` and `drop` and stop at `report`, so nothing is withheld or shed on its account ([offload-aware.md](offload-aware.md#default-out-and-default-in-rules)). |
| G4 | A published capacity is a ceiling, not a promise: the manual prints "up to 120K" IPv4 routes for the CCR2216 and "up to 36K" for the CCR2116. | MT-L3HW ("L3HW Device Support") | handled: the cap is read from the router (`lpm-cap`), never from a model table; the CCR2216 aims at 100,000 routes, below the printed ceiling. No monitor of the 98DX7335 has been captured, so `mikrotik-l3hw-dx7335` (#746) compares routes in hardware against the printed "up to 240K" IPv4 and "up to 40K" IPv6 ceilings. |
| G5 | Hardware fills by prefix length and install order, not by traffic. The manual says routes with longer prefixes are offloaded first on the DX8xxx chips (/30, /29, /28 and so on) and the CPU handles the shorter ones. | MT-L3HW (DX8xxx note under "Partial offloading") | handled: Packeteer chooses which fixes enter hardware; this is its value-add. |
| G6 | Capacity depends on the table's shape, not its route count. The manual's CCR2216 example holds 942,338 IPv4 routes with 942,326 in hardware when a default route and shared next hops are present, and 37,729 in hardware with shortest prefix 30 in the worst case. | MT-L3HW ("Partial offloading") | handled: the budget uses the router's own `lpm-usage` and `lpm-cap`; a shortest hardware prefix above 0 freezes. |
| G7 | A fix with a different next hop costs an extra table entry, unlike a route that shares one. | MT-L3HW (the shared-next-hop example above); size per entry **unverified** | not built: no cost learning. The budget assumes 1 entry per IPv4 route and 2 per IPv6 route, and budgets next hops as their own dimension. |
| G8 | Next hops (FEC, adjacency) run out before route space. The CCR2216 and CCR2116 list 8K next hops. | MT-L3HW ("L3HW Device Support"); #781 bench (CCR2216, RouterOS 7.25): at 8192 of 8192 routes past the cap stayed active but stopped counting as hardware-offloaded | handled: warn at 90%, freeze and verdict `overflow` at 100% (#781), 10% reserve. `mikrotik-l3hw-dx7335` (#746) takes the same thresholds against the router's `nexthop-cap` (16K in the manual for the 98DX7335). |
| G9 | ECMP: a route with more paths than the hardware limit offloads only the first paths, and a group with one path on a port that is not offloading goes entirely to the CPU. The manual gives no ECMP limit for the DX8xxx, DX4xxx or DX325x chips. | MT-L3HW ("L3HW Feature Support") | report: the limit is unknown, so it is not budgeted. On the DX3000-class chips the manual gives 8 paths per prefix: `mikrotik-l3hw-dx3000` warns (`ecmp_truncated`, #745) when a route lists more; the path count and the `ecmp=true` query are unverified. |
| G10 | IPv6 shares the IPv4 hardware memory on MikroTik (the manual says the tables share the same memory) and costs more entries per route. How many is not published for these chips. | MT-L3HW (footnotes on shared memory); entries per IPv6 route **unverified** | handled: a shared pool with weight 2 until the bench measures it; while the router reports `ipv6-hw` off, IPv6 gets no headroom. |
| G11 | Host entries (ARP, neighbors, /32 and /128 routes) share table memory, and on the DX4xxx and DX8xxx chips they share the FDB with L2 MAC entries. The CCR2216 lists "up to 64K" IPv4 hosts. | MT-L3HW (footnote 5); an IPv4 /32 is a host entry: LAB (#773) | handled: `ipv4-hosts` is reported, a /32 fix takes no LPM headroom but still counts against next hops and the install cap. On the DX3000-class chips routes and connected hosts share one 13,312-entry dimension (`mikrotik-l3hw-dx3000`, #745). |
| G12 | A control-plane flag is not proof of hardware install: MikroTik's `H` flag only means a route may be selected for hardware; FRR's zebra flags a failed offload with `o` and a failed FIB install with `r`. A Cisco RIB route can be missing from CEF. | MT-L3HW (H flag note); FRR-ZEBRA (`show ip route` legend); CISCO-TN ("mismatch between RIB/CEF") | handled: `mikrotik-l3hw-lpm` reads the monitor counts, not the flag; `cisco-asr9k` reads CEF's own resource states and leaf counts, not the RIB; `junos-qfx` reads the PFE hardware table counts (J1 to J4). |
| G13 | Flow blindness: RouterOS Traffic-Flow does not report L3HW-offloaded traffic. | MT-L3HW ("L3HW Feature Support", Traffic-Flow row) | report: a named external `volume_source` is required for volume ranking and the CPU dimension; without one ranking falls back to path gain and the report says so. |
| G14 | Hardware routing bypasses the firewall: "choose either HW-accelerated routing or firewall". | MT-L3HW ("L3HW Feature Support"); the manual does not mention mangle, so that part is **unverified** | handled: enabled forward filter, NAT or mangle rules freeze installs and sheds. |
| G15 | Policy routing leaks: traffic steered by a routing rule or mark does not follow the hardware table. The manual does not mention routing rules or `mark-routing`. | NOTES: **unverified** | handled: any routing rule or `mark-routing` mangle rule freezes. |
| G16 | Reprogramming delay and failover gap: after a default changes, the new default is forwarded only once it is installed. How long traffic is lost in between is not verified. | NOTES: **unverified** | handled: installs and sheds freeze as `settling` until a reading after the settle time; each failover plan shows `settle_seconds`. |
| G17 | MikroTik re-indexes the table after 128 changes in one batch. The manual says only that adding route entries causes an index rebuild that grows hardware memory by 0 to 5 entries; it gives no 128. | 128: NOTES, **unverified**; rebuild: MT-L3HW ("Partial offloading", DX8xxx note) | handled: a round makes at most 64 installs, 16 swaps (two changes each) and 16 sheds, under 128. The per-minute swap cap exists in the planner but this profile does not set it. |
| G18 | Advertise before install: a BGP speaker can advertise a route to its peers before the route is in the forwarding table. FRR has an opt-in `bgp suppress-fib-pending` that waits for the FIB, and it does not withdraw a route later deleted from the dataplane. | FRR-BGP | docs only: Packeteer neither changes this nor waits for hardware before an announcement, and the dry run announces nothing. `arista-eos` warns when the operator has not said `update wait-install` is set (AR5). |
| G19 | Install confirmation is asynchronous: FRR zebra's kernel ACK says nothing about the offload state, and offload notification arrives later. | FRR-ZEBRA (`--asic-offload`) | handled: a reading is trusted only after the profile's timing (15 s for `mikrotik-l3hw-lpm`). |
| G20 | A flow cache is flushed on every FIB change: EdgeRouter offload clears its flows when the routing table changes, with a switch to disable the flush (as summarized by a search result). | UISP-ER: **unverified** | report: `ubiquiti-edgerouter` warns `fib_change_flushes_flows` while offload is on and the flush is not switched off, and `swap_rate_uncapped` when no swap cap is planned. It stops at `report`, so nothing is swapped. The setting that switches the flush off is not named. The `FlushDisabled` option of `edgerouter.Assess` says so, but nothing calls `Assess` yet and no config key sets it, so no warning is produced at run time. |
| G21 | Usage displays can be wrong: a Juniper QFX5200 showed a used count above its maximum. | NOTES: **unverified** | handled: used above cap is an insane reading and freezes; `junos-qfx` does the same at `report` (J3). |
| G22 | A software version can change offload behavior: on RouterOS 7.11.2 IPv6 routes ignored `suppress-hw-offload`, which the poster says 7.12rc1 fixed. | MT-F1 (community report): **unverified** | docs only: the version rules of M30 to M32 do not cover 7.11.x. |
| G23 | A reader that is unavailable gives unknown, never zero: a missing reading freezes and never sheds. | Design (#732, #733) | handled: the budget freezes on a missing, stale or insane reading. |
| G24 | L2 topology decides L3 offload: one hardware bridge, VLAN placement, bonding mode, per-port settings. | MT-L3HW ("Layer 2 Dependency") | handled: see M10, M11, M14 and M19. |
| G25 | Maintenance flips offload: L3HW is switched off while bridge, VLAN, MTU or MAC settings change, and a driver error can disable it. | MT-L3HW (page-wide advice); driver-error disable **unverified** | handled: a monitor state other than `ok`, or an error code, freezes. |
| G26 | The CPU path has a ceiling: whatever is not in hardware goes through the CPU, bounded by the lanes to it. | NOTES: **unverified** (CCR2116 4x10G, CCR2216 4x25G) | handled with a volume source: the CPU dimension is budgeted against the lane bandwidth; without one it is not measured. |

## MikroTik cases (M)

| ID | Case | Source | Handling |
|---|---|---|---|
| M1 | The `H` flag only says a route can be selected for hardware. | MT-L3HW (danger note) | handled: see G12. |
| M2 | Hardware fills by install order and prefix length, so which routes get an entry is not Packeteer's to assume. | MT-L3HW ("Partial offloading") | handled: selection is the value-add, see G5. |
| M3 | Partial offload: `ipv4-shortest-hw-prefix` above 0 means the shortest prefixes, the default included, ride the CPU. | MT-L3HW (sample: 0 normally, 30 in the worst case) | handled: freezes, verdict `overflow` (#781). |
| M5 | A route can be kept out of hardware with `suppress-hw-offload=yes`, on a static route or through a routing filter. | MT-L3HW ("Suppressing HW Offload", "Routing Filters") | handled: `packeteer -snippet mikrotik` prints the filter rules for review ([../mikrotik.md](../mikrotik.md#hardware-offload-selection-snippet)). |
| M6 | The next-hop table has 8K entries on these chips. | MT-L3HW | handled: see G8. |
| M7 | IPv6 offload is a separate setting, `ipv6-hw`, added in RouterOS 7.6. The page states no default; the project's notes say it is off. | MT-L3HW (feature table, release 7.6); default **unverified** | handled: the profile reads `ipv6-hw` from the router, and an IPv6 fix is shown as `software` while it is off. The `ipv6_offload` config key is not read by any profile yet. |
| M8 | `suppress-hw-offload` was not honored for IPv6 on 7.11.2. | MT-F1: **unverified** | docs only: see G22. |
| M9 | Host entries: the CCR2216 lists up to 64K IPv4 hosts, sharing memory with L2 MAC entries. | MT-L3HW | handled: see G11. |
| M10 | Only one hardware bridge; other bridges go to the CPU, and several can give undefined behavior. | MT-L3HW ("L3HW Feature Support") | handled: more than one enabled bridge freezes. |
| M11 | A VLAN interface directly on a port or bond is not offloaded on these chips. | MT-L3HW ("L3HW Feature Support") | handled: freezes. |
| M14 | Only the `802.3ad` and `balance-xor` bonding modes are offloaded. | MT-L3HW | handled: another mode freezes. |
| M15 | Changing the offload community on a route is a route update, so each swap is a real change to the router. | Design (#740) | handled: swaps are capped per round and by the hold time and margin. |
| M16 | VRF, VRRP and policy routing. The manual lists hardware VRF on the DX8xxx, DX4xxx and DX325x chips (fasttrack and NAT only in `main`) and VRRP in master state. Routing rules and `mark-routing` are not mentioned. | MT-L3HW (VRF, VRRP rows); routing rules **unverified** | handled: the profile does not model them, so a VRF other than `main`, a VRRP interface, a routing rule or a `mark-routing` rule freezes. The freeze is Packeteer's caution, not a claim that these are never offloaded. |
| M17 | Failover gap: only active routes are in the forwarding table, so a backup default is installed after the route-index delay plus the queue. Traffic during that gap is unverified. | NOTES: **unverified** | handled: see G16. |
| M18 | Firewall bypass on the egress side: with `l3-hw-offloading=no` set only on the ingress port, packets "might completely bypass the CPU/firewall". | MT-L3HW ("Switch Port Configuration") | handled: see M19 and G14. |
| M19 | `l3-hw-offloading` must agree on the ports. Mixed settings are "unpredictable"; one user reports MikroTik called a mixed setup undefined behavior. | MT-L3HW; MT-F2: **unverified** | handled: on some ports and off on others, or off on all, freezes. |
| M21 | Traffic-Flow does not see L3HW-offloaded traffic. | MT-L3HW | report: see G13. |
| M23 | The route-index delay and route-queue limits are advanced settings the manual says not to change without MikroTik guidance, and it gives no values. | MT-L3HW (advanced settings); values 1 s to 10 s **unverified** | handled: a `route-index-delay-max` above 10 s, or one that cannot be parsed, freezes; an advanced menu the account cannot read is listed as unread. |
| M24 | The 128-change batch limit as it applies to RouterOS. | NOTES: **unverified** | handled: see G17. |
| M25 | The L3HW monitor can be missing a field or report an error. On RouterOS 7.25.2 on a CCR2216 the monitor has no `state` field. | LAB (#772) | handled: no `state` passes only while hardware routes, host entries or `lpm-cap` show the chip is offloading; a bad state or an error code freezes. |
| M30 | RouterOS 7.2 and older: undefined behavior when the table overflows. | NOTES: **unverified** | handled: refuse. |
| M31 | Older than RouterOS 7.10: no L3HW monitor. | NOTES: **unverified** | handled: report only. |
| M32 | RouterOS 7.16 to 7.18: field reports of BGP lock-ups with L3HW. | NOTES: **unverified** | handled: warn. |

## Cisco ASR 9000 cases (A)

| ID | Case | Source | Handling |
|---|---|---|---|
| A1 | When a Trident-based line card runs low on a CEF resource it logs `%ROUTING-FIB-4-RSRC_LOW` and begins resource constrained forwarding: only route deletes are handled, RIB and CEF may differ, traffic to some prefixes can be lost, and CEF resumes by itself when use returns to normal. | CISCO-TN | handled at `report`: any CEF resource state other than GREEN freezes (`cef_out_of_resource`, `cef_memory_low`, `cef_hardware_low`). The words RED, RSRC_LOW and OOR are lab values: the vendor pages document GREEN, not the other states of `show cef resource`. |
| A2 | Capacity is per line card: a Trident card holds 512,000 L3 prefixes by default (the sample shows Max Entries 524288), a Typhoon card four million IPv4 and two million IPv6. | CISCO-TN | handled: the reader reads `IPv4_LEAF_P` and `IPv6_LEAF_P` used and max for one line card (`location`); no model table. |
| A3 | A Trident card's scale profile (`hw-module profile scale`: `default`, `l3`, `l3xl`) takes effect only after the line card reloads. | CISCO-TN | handled: with `ScaleProfile` set to `l3` or `l3xl`, a card that still reports the default maximum warns `scale_profile_mismatch`. The profile never configures it. |
| A4 | `show cef platform resource location` can take up to 15 minutes on 4.3.2 and later; the `summary` form is the one for those releases. | CISCO-TN | handled: only the `summary` form is read. |
| A5 | Everything else about ASR 9000 offload: Typhoon thresholds, the state names, behavior of other IOS XR releases, `show cef platform oor`. | none: not opened | not built: not read, so not claimed. |

## Ubiquiti EdgeRouter cases (E)

The page UISP-ER could not be opened, so every row is **unverified**: the scope comes from issue #751, and the fixtures are lab values in the `show configuration commands` layout.

| ID | Case | Source | Handling |
|---|---|---|---|
| E1 | Offload is a flow cache, not a FIB: a flow-cache miss goes to the CPU, and there is no route budget. The flow table has 8192 buckets by default. | UISP-ER: **unverified** | report: profile `ubiquiti-edgerouter` has the `flow_table` dimension, miss `flow_cache`, and default policy not applicable. It has no reader; the size is the `FlowBuckets` option of `edgerouter.Assess`, which nothing calls yet and no config key sets. |
| E2 | Every FIB change flushes the offloaded flows, so each fix is a CPU spike (G20). | UISP-ER: **unverified** | report: warns `fib_change_flushes_flows` and `swap_rate_uncapped`. |
| E3 | NetFlow does not see offloaded traffic, so it cannot rank by volume (G13). | UISP-ER: **unverified** | report: warns `netflow_not_offloaded` when a `flow-accounting netflow` line is present and offload is on. |

## Juniper QFX and EX4600 cases (J)

| ID | Case | Source | Handling |
|---|---|---|---|
| J1 | The UFT profile splits one table into MAC, host and LPM space, so the same switch holds different route counts under different profiles (for example 16K IPv4 LPM under `l3-profile`, more under `lpm-profile`). | JUNOS-UFT | handled: the reader reads Max and Used from the router, never a model table. |
| J2 | Committing a UFT profile change restarts the PFE and every data interface goes down and back up; on a Virtual Chassis the change waits for the next reboot. | JUNOS-UFT | handled at `report`: with `UFTProfile` set, an active profile that differs warns `uft_profile_change`. The profile never configures it. |
| J3 | A QFX5200 has shown Used above Max (G21, KB94266 as cited by the project, not opened). | NOTES: **unverified** | handled at `report`: any LPM or host row with used above max freezes (`used_above_max`). |
| J4 | LPM or host table at or above 80%: the owner proposed this line; a route is not installed once LPM is full (Juniper KB, not opened). | NOTES: **unverified** | handled at `report`: freezes (`table_full`). The 80% is untested on hardware. |
| J5 | An FPC crashed on large-scale next-hop changes (PR 1854995, KB94708, cited by the project, not opened). Fixed releases are not known. | NOTES: **unverified** | declared on the profile as a known-bad entry with a proposed cap of 6 swaps per minute; nothing plans at `report`, so nothing is capped yet. |
| J6 | Default policy and miss behavior: LPM follows the covering route (in hardware) and, without a cover, a packet drops. | inferred, **unverified** | declared as `in_hw` and `drop`; stops at `report`. |
| J7 | Everything else: Virtual Chassis, `num-65-127-prefix` and `prefix-65-127-disable` variants, ECMP and next-hop tables, other Junos platforms. | none: not built | not read, so not claimed. IPv6 LPM rows (up to /64 and above) are summed into one reading. The host rows are judged by the assessment only: the reader reads the LPM dimensions. Output with no IPv4 LPM row freezes (`lpm_missing`), and an LPM or host row that does not parse is an error. |

## Juniper MX and PTX cases (X)

| ID | Case | Source | Handling |
|---|---|---|---|
| X1 | MX has no fixed route maximum, only memory regions per PFE with operator-set free-memory watermarks. | JUNOS-RM | handled at `report`: `junos-mx` declares no dimension and no reader; it reads the watermarks and the heap, next-hop and filter free percentages from the router, and a free percentage at or below its watermark, or marked with the asterisk, freezes (`memory_watermark`). Encap memory has no watermark and is not judged. The freeze point is the router's watermark and is untested on hardware. |
| X2 | New installs on MX fail on memory exhaustion (a drop on overflow, related to G3). | NOTES (field reports): **unverified**, not found in Juniper docs | declared only as `miss: unknown`; nothing is withheld or shed at `report`. |
| X3 | An NA region, a missing watermark line, or a number above 100 is not a reading. | Design (G23) | handled at `report`: freezes (`memory_unreadable`, `watermark_missing`, `percent_above_100`). A row that does not parse is an error, never skipped. |
| X4 | PTX does not install BGP routes in the FIB by default (`no-install-to-fib` default policy), so a route Packeteer originates can be absent from hardware (related to G19). | NOTES: **unverified**, no Juniper page opened | handled at `report`: the `junos-ptx` pre-check asks `show route forwarding-table destination PREFIX` for each Packeteer route; a prefix with no row of its own (a covering route does not count) freezes (`routes_not_installed`). A failed read or output that is not a forwarding table is an error, never "installed". |
| X5 | PTX capacity dimensions and a reader. | none | not built: unverified, so `junos-ptx` has no dimension and no reader. |
| X6 | Default policy for both: in hardware, inferred; miss behavior is unknown rather than guessed. | inferred, **unverified** | declared as `in_hw` and `unknown`; both stop at `report`. |

## Cisco NCS 5500 and NCS 540 cases (N)

| ID | Case | Source | Handling |
|---|---|---|---|
| N1 | Capacity is in several NPU tables: LEM, LPM, eTCAM, FEC, ECMP FEC and EEDB. Each NPU reports an estimated maximum, an OOR state and a total in use. | CISCO-NCS: **unverified** | handled at `report`: `ParseResources` reads every resource of every NPU. The FIB dimensions read the LPM resource of the busiest NPU (IPv4 and IPv6 share it); the other resources are judged by the assessment only. The fixture resource names are `lem`, `lpm`, `etcam`, `fec`, `ecmp_fec` and `eedb`; the router's real names for eTCAM and EEDB are unverified. |
| N2 | At Red (95%) new prefixes get a pre-created drop FEC and are dropped; recovery is below Yellow (80%). The default is in hardware. Related to G3. | CISCO-NCS: **unverified** | declared as `in_hw` and `drop`. Handled at `report`: a resource at Yellow (or 80% in use) freezes (`oor_yellow`); at Red (or 95% in use) freezes (`oor_red`), the router's own refusal. The worse of the router's state and the count wins. The 80% and 95% are the owner's reading of Cisco's levels, untested on hardware. |
| N3 | An OOR state that is not Green, Yellow or Red, a zero maximum, or a count above the maximum is not a reading (G23). | Design | handled at `report`: freezes (`oor_unreadable`, `used_above_max`), and so is output with no `lpm` resource (`lpm_missing`). A block that does not parse is an error, never skipped. |
| N4 | ECMP FEC out of resource: a route uses only its first path. Related to G9. | CISCO-NCS: **unverified** | handled at `report`: a warning (`ecmp_first_path_only`) when the `ecmp_fec` resource is Yellow or Red, beside the freeze. |
| N5 | The internet-optimized route scale profile needs a reload and splits a /23 into two /24 entries, so entries exceed routes. Related to G12. | CISCO-NCS: **unverified** | handled at `report`: with `InternetOptimized` set, a warning (`internet_optimized_reload`). The profile never configures it, and the output has no field that shows which profile is active. |
| N6 | NetFlow sampling is punted through a policer (133 Mbit/s per NPU, 200 Mbit/s on fixed platforms), so volume from it is lossy. Related to G13. | CISCO-NCS: **unverified** | handled at `report`: with `NetFlowVolume` set, a warning (`netflow_lossy`). |
| N7 | Reader: the CLI command. gNMI is unverified. | CISCO-NCS: **unverified** | handled: only `show controllers npu resources all`, with an optional `location NODE`, is ever sent; any other command is refused before the runner. gNMI is not built. |
| N8 | Everything else: Jericho, Jericho+ and Jericho2 differences, the router's real resource names beyond those in N1, timing and software versions. | none | not built: no timing and no known-bad versions are declared, so none is claimed. |

## Cisco Catalyst 9300/9400/9500 cases (C9)

| ID | Case | Source | Handling |
|---|---|---|---|
| C9-1 | The default is in hardware. A prefix that the ASIC did not program is not reachable after `FED_L3_ERRMSG-3-RSRC_ERR`, per a TAC document; a Cisco Live slide says software fallback or drop. The two disagree. Related to G3. | CISCO-CAT9K: **unverified** | declared as `in_hw` and `drop`; the conflict is in the profile's default-policy reason, so every refusal and report shows it. Raising MaxRun needs the conflict settled by a lab or bench test. |
| C9-2 | Capacity depends on the SDM template (`show sdm prefer`). A template change needs a reload. Related to G12. | CISCO-CAT9K: **unverified** | handled at `report`: `ParseSDM` reads the template name and route sizes, freeze details name the template, and `sdm_change_reload` warns when the operator says a change is planned (`Options.SDMChange`). |
| C9-3 | Routes sit in an exact-match (EM) table that overflows into TCAM, not the reverse. | CISCO-CAT9K: **unverified** | handled at `report`: a TCAM at 80% or both IP Route Table rows together at 80% freeze (`route_table_full`); EM alone at 80% only warns (`em_overflowing`). Judged per ASIC; the reader gives the busiest ASIC's EM plus TCAM. |
| C9-4 | IPv6 entries take twice the space of IPv4 entries (the `show sdm prefer` note). Related to G10. | CISCO-CAT9K: **unverified** | handled at `report`: the profile's cost is 1 per IPv4 and 2 per IPv6 route, and `ipv6_double_size` warns while IPv6 routes are present. |
| C9-5 | Adjacency exhaustion blocks forwarding even with FIB space. Related to G8. | CISCO-CAT9K: **unverified** | handled at `report`: an Adjacency row at 80% freezes (`adjacency_full`). Whether the TCAM utilization output has such a row is unverified; without one, `adjacency_unread` warns and the operator checks adjacency by hand. |
| C9-6 | A row with a zero maximum, used above its maximum, or no IP Route Table row at all is not safe to install into (G21, G23). | Design | handled at `report`: freezes (`table_unreadable`, `used_above_max`, `route_table_missing`); the reader gives unknown, never zero. |
| C9-7 | Reader: CLI text. Only the two `show` commands are sent. | CISCO-CAT9K: **unverified** | handled: any other command is refused before the runner. Nothing writes config. A stack member other than `active` is not read. |

## Arista EOS cases (AR)

| ID | Case | Source | Handling |
|---|---|---|---|
| AR1 | Capacity is in `show hardware capacity`, per chip and feature, and depends on the MDB profile and FlexRoute. 7050X numbers are unverified. | ARISTA-EOS: **unverified** | handled at `report`: `ParseCapacity` reads the eAPI `tables` array; the FIB dimensions read the busiest chip's IPv4 and IPv6 routing rows, so the router's own maximum is used and no model table is. A row without a count or maximum is an error, never skipped. A routing row is IPv4 or IPv6 by "ipv4" or "ipv6" in its feature name; a name with neither is judged but feeds no dimension, and no IPv4 name freezes (`routing_missing`). |
| AR2 | Parent-drop: by default a more-specific route that cannot be programmed makes its parent route, or the default, a drop route. This is G2 and the worst trap in the catalog. | ARISTA-EOS (third-party reports): **unverified** | declared as `parent_drop` for `arista-eos`; `arista-eos-7050x` declares `unknown` because no source covers it. At `report` a `parent_drop` warning stays until the operator sets `ParentDropChecked`. Raising MaxRun needs an Arista document. |
| AR3 | Any route the router holds but did not program is a miss that can drop traffic for its parent. | ARISTA-EOS: **unverified** | handled at `report`: a non-zero `unprogrammedRoutes` count in any VRF of `show ip route summary` freezes (`routes_unprogrammed`); a missing count is an error. The command exists; the field name is reconstructed. |
| AR4 | A routing row at 80% of its maximum, above its maximum, or with a zero maximum, or no IPv4 routing row at all, is not safe to install into (G21, G23). | Design (#752 proposes 80%) | handled at `report`: freezes (`table_full`, `used_above_max`, `routing_unreadable`, `routing_missing`). |
| AR5 | `update wait-install` under `router bgp` keeps BGP from advertising a route before it is in hardware (G18). | ARISTA-EOS: **unverified** | handled at `report`: Packeteer cannot read it, so `advertise_before_install` warns until the operator sets `WaitInstall`. |
| AR6 | A 7050X with a full table likely cannot hold the required set, so the default-in fit test would refuse. | NOTES: **unverified** | not built: the fit test (#744) runs at `dry_run`, above the `report` ceiling of both profiles; the 80% freeze is all that applies today. |
| AR7 | Reader: eAPI read-only `show` commands. Selective route download and RIB-FIB policy are later work. | ARISTA-EOS: **unverified** | handled: only `show hardware capacity` and `show ip route summary` are ever sent; any other command is refused before the runner. Nothing writes config. |

## Adding a case

Give it the next free ID, a source link or the word **unverified**, and its handling. A number without a link is a defect.
