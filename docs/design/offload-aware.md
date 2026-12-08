# Offload-aware mode (#741)

Design of the opt-in `offload_aware` mode (epic: #732-#740, #771-#773). Operator guide for the first profile: [../mikrotik.md](../mikrotik.md#offload-aware-setup-ccr2216-and-ccr2116). Cross-vendor cases: [offload-edge-cases.md](offload-edge-cases.md).

Some routers forward from a small hardware table and send everything else through a slow CPU path. Packeteer's fixes are extra routes, so on such a router they compete with the rest of the table for hardware entries. The mode reads that table, budgets it, and reports what would fit.

## Status in v1.14

- Opt-in and off by default. It is `dry_run` only: it reads, plans and reports. `enforce` is not available, because no profile allows it (the bench-gated issue is #743), and the settings editor and a federation push refuse it.
- It works in every `mode`. A profile never changes `mode`; the shipped default stays `observe`.
- It never announces or edits a default route (`0.0.0.0/0`, `::/0`), a distance or a local-pref, and never writes router config. Snippets are text for an operator to review. The only exception under review, not built, is [default-route attribute enforcement](default-route-attributes.md) (#757): opt-in, off by default, for `distance` and local-pref on operator-tagged defaults.
- Packeteer announces only prefixes in the learned RIB view, as before. The mode adds no announcement.
- The mode is refused together with `ixp:`.

## Shared core

`internal/offload` holds what every platform shares. It is pure: no I/O, no clock of its own.

- **Profile and registry.** A `Profile` describes one platform (fields below). The registry is keyed by profile ID and an unknown ID is an error. `none` (software routers, CPU-only MikroTik, CHR) reports "not applicable" and stops at `report`. `refuse` (platforms nobody has verified) evaluates nothing. An `unverified` profile must be `refuse`, so an unverified platform ships as a refusal, not a guess.
- **Run levels.** `refuse`, `report`, `dry_run`, `enforce`, in that order. `CheckRun` refuses a level above the profile's `MaxRun`.
- **Budget.** Per dimension, `free = cap - used - reserve`, with the reserve a share of the cap. Install headroom is the smallest `free` across the profile's dimensions. A dimension with no reading, a reading older than 3 x `recheck`, or an insane one (used above cap, a zero or negative value, a cap that changed with no version or profile change) freezes the budget. A frozen budget installs nothing and sheds nothing: a dead reader can never cause a shed. IPv6 is either its own pool or a weighted share of the IPv4 pool.
- **Freeze reasons.** `missing`, `stale`, `insane`, `pre_check_failed`, `settling`, `known_bad_version`, `default_policy_violated`, `status_below_run_level`.
- **Planner.** Turns the wanted fixes, the budget and the profile's timing into install, keep, swap, shed and withhold decisions. Ranking is by improvement weight (`improvement_weights`, #34), with cause precedence, volume, age and prefix as deterministic tie-breaks; a profile whose miss goes to the CPU leads with volume, one whose miss drops leads with gain. A challenger displaces an installed fix only when it is at least 25% heavier and the installed fix passed `hold_time`. Swaps and sheds are capped per round, lowest rank is shed first, and mitigation routes are never shed. A freeze means no installs and no sheds.
- **Report.** The dry-run report (`GET /api/offload`, Blast radius, `packeteer_offload_*`) gives per router the verdict, default policy, dimensions, pre-checks, version verdict, each fix's state and the volume blind spots ([../mikrotik.md](../mikrotik.md#offload-dry-run-report)).

## Default-in core

`EvaluateDefaultIn` (`internal/offload/defaultin.go`, #744) is the pure check for a profile whose default stays in hardware, where a miss follows the default and the table must be held whole. No shipped profile uses it yet.

- **Required set R.** Every route of the learned RIB view (BMP, add-path), the defaults among them, plus every wanted fix whose next-hop set differs from the learned route of its prefix (the view excludes Packeteer's own announcements). A fix is exactly a RIB prefix, so it replaces that route: it adds no entry of its own, only its next hops (a hop only the old route used stops counting).
- **Fit test.** On every dimension that counts routes (`fib_v4`, `fib_v6`, `next_hops`, `ecmp_groups`), `cost(R) + reserve <= cap`. Otherwise the router is refused: "router cannot forward this table correctly; Packeteer will not add routes", with the numbers.
- **Refuse also when** the learned RIB is incomplete, the view has no routes, a family with routes has no default of its own, a cap is unknown, or the budget is frozen. A zero entry cost or shared IPv6 weight is an input error, not a fit. Installed fixes count first, so a table already over the cap by its fixes refuses.
- **Fix states.** `covered` (same next hops as the learned route of its prefix: not announced), `needs_slot`, `withheld` (no room, not exactly a prefix of the RIB view, or a default).
- **Shedding stays allowed.** Under a refusal every installed fix is listed to come out, since that only lowers R; outside one, an installed fix that became covered, or is no longer a RIB prefix, is listed.
- **Never supplies a route.** Only a prefix that is exactly in the RIB view can need a slot: a default, an aggregate or a filler is withheld. A missing default refuses; it is never invented.

## Profile interface

| Field | Meaning |
|---|---|
| `ID`, `Status` | Registry key; `verified`, `partial` or `unverified` for how far the platform was proven in the lab. |
| `MaxRun` | Highest run level the platform may reach. |
| `DefaultPolicy` | Where a prefix no rule covers goes: `out_of_hw`, `in_hw` or `not_applicable`, with the words a report uses. |
| `Miss` | What a packet does when its route is not in hardware: `cpu_punt`, `drop`, `parent_drop`, `follow_covering`, `flow_cache` or `unknown`. `unknown` is a valid answer. |
| `Dimensions`, `Cost` | The hardware resources a reader can measure, and the entries one route uses. |
| `Reader` | Measures the dimensions. An unreadable dimension is unknown, never zero. |
| `Selection` | How advice reaches the operator: `community_snippet`, `withhold_only` or `observe_flags`. |
| `Thresholds` | The fractions at which a dimension is "filling up" and "full". |
| `PreChecks`, `Flow`, `Timing`, `KnownBad` | Configuration that makes offload unreliable, whether per-prefix flow data is needed, how long a change takes to install or age out, and software versions with a documented defect. |

`mikrotik-l3hw-lpm` (`internal/offload/mikrotik`) fills the interface for real hardware up to `dry_run`. `arista-eos` and `arista-eos-7050x` (`internal/offload/aristaeos`), `cisco-asr9k` (`internal/offload/asr9k`), `cisco-cat9k` (`internal/offload/cat9k`), `cisco-ncs5500` (`internal/offload/ncs5500`), `junos-qfx` (`internal/offload/junosqfx`) and `junos-mx` and `junos-ptx` (`internal/offload/junosmx`) fill it at `report`: a read-only reader and an assessment, no planning. `mikrotik-l3hw-dx3000` and `mikrotik-l3hw-dx7335` (`internal/offload/mikrotik`) are at `report` too, with nothing reading a router yet. `linux-switchdev` (`internal/offload/switchdev`) has a `dry_run` ceiling and the same read-only reader and assessment, but the controller does not start it, so a config that enables it is refused.

## Default-out and default-in rules

A default route is the one prefix that matches everything, so where it lives decides what a table overflow does.

- **Default OUT of hardware** (`out_of_hw`). The default carries a "keep out of hardware" mark. Every miss goes to the CPU and the full RIB, so a prefix that was withheld or shed is still forwarded correctly by the best learned route. A default seen in hardware raises an alarm and freezes installs and sheds. This is the rule for `mikrotik-l3hw-lpm`, decided 2026-11-22, because a hardware default can capture traffic for more-specific routes that were suppressed (case G1).
- **Default IN hardware** (`in_hw`). The default is in the table and a missed prefix follows it. A fix then has a `covered_by_default` state: leaving it out of hardware sends its traffic to the default's next hop, which may be the wrong provider. `arista-eos`, `arista-eos-7050x`, `cisco-asr9k`, `cisco-cat9k`, `cisco-ncs5500`, `junos-qfx`, `junos-mx` and `junos-ptx` declare it and stop at `report`; `linux-switchdev` declares it as undecided until its lab test. The dry-run report has no `covered_by_default` state yet, so nothing is planned under this rule. The shared logic for such a profile is [below](#default-in-core).
- **Not applicable.** Software routers have no table (`none`), and unverified platforms are not evaluated (`refuse`).

Under either rule Packeteer only recommends today. It never edits a default's distance or local-pref (see [default-route-attributes.md](default-route-attributes.md) for the reviewed opt-in exception that is not built): [ranked backup defaults](../mikrotik.md#ranked-backup-defaults) print a snippet for review.

## Profile table

| Profile ID | Platforms | Status | Max run | Default | Miss | Selection |
|---|---|---|---|---|---|---|
| `none` | Software routers, CPU-only MikroTik, CHR | verified | `report` | not applicable | unknown | `observe_flags` |
| `refuse` | Nokia 7250/7750, Cisco Nexus 3k/9k, Juniper ACX and non-4600 EX, Extreme, UniFi | unverified | `refuse` | not applicable | unknown | `observe_flags` |
| `arista-eos` | Arista 7280R/R3, 7500R, 7800R3 (EOS) | partial | `report` | in hardware | `parent_drop` | `withhold_only` |
| `arista-eos-7050x` | Arista 7050X/X3 (EOS) | partial | `report` | in hardware | `unknown` | `withhold_only` |
| `cisco-asr9k` | Cisco ASR 9000, IOS XR (Trident and Typhoon line cards) | partial | `report` | in hardware | `drop` | `withhold_only` |
| `cisco-cat9k` | Cisco Catalyst 9300, 9400, 9500, IOS XE | partial | `report` | in hardware | `drop` (sources conflict) | `withhold_only` |
| `cisco-ncs5500` | Cisco NCS 5500, NCS 540, IOS XR | partial | `report` | in hardware | `drop` | `withhold_only` |
| `junos-qfx` | Juniper QFX5100, QFX5200, QFX5120, EX4600 | partial | `report` | in hardware (inferred) | `drop` (inferred) | `withhold_only` |
| `junos-mx` | Juniper MX (Trio) | partial | `report` | in hardware (inferred) | `unknown` | `withhold_only` |
| `junos-ptx` | Juniper PTX | partial | `report` | in hardware (inferred) | `unknown` | `withhold_only` |
| `linux-switchdev` | Linux switchdev: NVIDIA Spectrum (mlxsw), netdevsim in the lab | partial | `dry_run` | in hardware (undecided) | `unknown` | `withhold_only` |
| `ubiquiti-edgerouter` | Ubiquiti EdgeRouter (offload flow cache) | partial | `report` | not applicable | `flow_cache` | `observe_flags` |
| `mikrotik-l3hw-lpm` | MikroTik CCR2216, CCR2116 and the CRS models on the same chips (98DX8xxx, 98DX4xxx, 98DX325x, 98CX8410, among them the 98DX8525 of the CCR2216 and the 98DX8216 of the CRS317) | partial | `dry_run` | out of hardware | `cpu_punt` | `community_snippet` |
| `mikrotik-l3hw-dx3000` | MikroTik CRS304, 305, 310, 318, 320, 326-24G, 328 and 418 (98DX3236, 98DX226S, 98DX224S, 98DX2528) | partial | `report` | out of hardware | `cpu_punt` (assumed) | `community_snippet` |
| `mikrotik-l3hw-dx7335` | MikroTik CRS812 and CRS804 (98DX7335) | partial | `report` | out of hardware | `cpu_punt` (assumed) | `community_snippet` |

The chip list for the MikroTik row is the manual's L3HW device table ([MT-L3HW](offload-edge-cases.md#sources)). Platforms in the `refuse` row have no profile because no one has run them in the lab; a new profile needs a reader, fixtures that trigger each pre-check, and a source for every number (see [offload-edge-cases.md](offload-edge-cases.md)).

## Rails

- No real device is read in CI or in this repository's tests. Readers are tested against fakes and a disposable CHR; hardware behavior that a CHR cannot show (it has no switch chip) is marked unverified until a bench run.
- Credentials for a reader come from environment variables.
- Documentation prefixes and ASNs only.

## Not built

- `enforce`: installing and withholding for real (#743).
- Applying a default's distance or local-pref (#757 design, a separate implementation issue): it needs the owner sign-off on the design first.
- Learning the cost of a fix with a different next hop from the change in usage after an install (G7). The budget assumes 1 entry per IPv4 route and 2 per IPv6 route, and the next-hop dimension is budgeted on its own.
- Reading any platform other than RouterOS L3HW and, at `report` only, the Arista EOS `show hardware capacity` and `show ip route summary` results (eAPI JSON), the ASR 9000 CEF resources, the Catalyst 9000 `show platform hardware fed switch active fwd-asic resource tcam utilization` and `show sdm prefer` text, the NCS 5500 and NCS 540 NPU resources, the QFX/EX4600 `show pfe route summary hw` table, the MX `show system resource-monitor fpc` watermarks and the PTX forwarding-table check. The EdgeRouter profile `ubiquiti-edgerouter` has no reader at all: its functions take the `show configuration commands` lines and the flow table size as arguments, and it only warns (`internal/offload/edgerouter`). Nothing in the controller calls them yet, and no config key supplies those facts. The other profiles have no transport: a caller supplies a `Runner`, and each profile refuses any command it does not use (Arista EOS: any but `show hardware capacity` and `show ip route summary`; ASR 9000: any that is not `show`; NCS 5500: any but `show controllers npu resources all`, optionally with `location NODE`; QFX: any but `show pfe route summary hw`; MX and PTX: any but `show system resource-monitor fpc` and `show route forwarding-table destination PREFIX` with one canonical, non-default prefix). Nothing in the controller polls it yet, and a config that enables one of them is refused, because `report` is below the lowest `run` (`dry_run`).
- Starting `linux-switchdev` (`internal/offload/switchdev`, up to `dry_run`) from the controller. Its `Poll` takes a `Runner` and sends only `devlink dev show`, `devlink resource show <handle>` for each listed device, `ip route show`, `ip -6 route show`, `uname -r` and `sysctl -n net.ipv4.fib_notify_on_flag_change`; it reads the main routing table only. Nothing in the controller calls it, so a config that enables it is refused by the profile's own router check, not by its run level.
