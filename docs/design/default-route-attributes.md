# Default-route attribute enforcement (#757)

Safety review for one opt-in exception: with `offload_aware` on, Packeteer may adjust the distance (static) or local-pref (BGP) of the operator's existing default routes on RouterOS. This file is the review that must pass before any enforcement code. It is a charter and design only: no code is built here. The implementation is a separate issue that starts only after the owner signs off on this file on #757.

Context: [offload-aware.md](offload-aware.md) (the mode), [offload-edge-cases.md](offload-edge-cases.md) (cases G1, G16, G23, M3, M17), [../mikrotik.md](../mikrotik.md#ranked-backup-defaults) (the review-only snippet this exception would apply).

## Owner decision

The owner approved this exception on 2026-11-22 (11:12 AM ET), modeled on the `synthesize` (#114, #122) and non-BGP (#300) exceptions: opt-in, off by default, a warning, rollback and a lab job. It is recorded in the issue text of #757. It covers adjusting `distance` or `bgp-local-pref` on existing operator defaults on RouterOS and nothing else. Owner sign-off on this file is recorded on #757 before the implementation issue starts; until then no enforcement code merges.

## What changes in the charter

Before: Packeteer never announces or edits a default route, a distance or a local-pref, and never writes router config in the offload-aware mode.

After, only in this mode and only with the rails below:

- It may set `distance` on a static default, or the `bgp-local-pref` value of a routing filter rule, that the operator already created and tagged.
- It still never adds, removes, enables, disables or announces a default (`0.0.0.0/0`, `::/0`), never writes anything else on the router, and never changes `mode`.
- Every other rail in AGENTS.md and BOT.md is unchanged, including: observe is the default, no shipped example enables this, inject is never a default, no graceful restart, announce only prefixes in the learned RIB view.

## Rails

1. **Off by default.** `offload_aware.default_routes.enforce: false`. It takes effect only with `mode: inject`. With `observe` or `suggest` the report shows the values Packeteer would set (marked "would set") and makes no new change; the only write is restoring originals that an earlier inject run recorded (rails 5 and 6). A reload into inject does not start enforcement; that needs a restart. It never appears enabled in a shipped example or in `config.example.yaml`. The shipped default stays `mode: observe`. The settings editor and a federation push refuse the key, as they refuse `offload_aware.run: enforce`.
2. **Warning.** When `enforce: true`, `-check`, the UI (a banner on every page and in the config editor) and a WARN log line at start say: "Packeteer will change distance/local-pref on your existing default routes." In `observe` and `suggest` a second sentence adds: "No new change is made in observe or suggest mode; values recorded by an earlier run are restored."
3. **Only existing, tagged defaults.** Packeteer never adds, removes or announces a default. It adjusts only:
   - `distance` of a static `0.0.0.0/0` or `::/0` route, or
   - the `set bgp-local-pref` value of a routing filter rule that selects a BGP default,

   on RouterOS, and only on an object whose `comment` is `packeteer`, which the operator added by hand. An untagged default is never written. A tagged object that is not a default (a prefix other than `0.0.0.0/0` or `::/0`, or a rule that does not match one) is refused and logged. Two ways to apply, both starting from the same ranking and values as the review-only snippet:
   - **Snippet.** Packeteer prints the generated text and the operator applies it. Packeteer writes nothing, keeps no state, and rails 5 to 7 do not apply. Rails 4 and 8 do: no snippet is offered while a freeze reason holds or when it would leave no active default.
   - **REST.** Packeteer sends the change itself to the RouterOS REST API (a `PATCH` of one tagged object). `enforce: true` selects this path and needs a separate write login (see [Credentials](#credentials-and-audit)); without it the loader refuses the config.
4. **Always one active default.** Before a write Packeteer computes the default set that would result. A write is refused, and nothing is sent, when that set would have no active default, or when the default it would make preferred is not one the reader shows as enabled with a resolvable gateway and a provider with fresh measurements. After the write it reads the router again and verifies the result. A failed verification restores the previous values at once and starts the quarantine below. (Which RouterOS route flags show "gateway unreachable" is checked in the lab job; it is not verified here.)
5. **Originals are recorded first.** Before the first change to an object Packeteer reads its current value and stores it, with the router, object id, address family, kind (`distance` or `local-pref`) and tag, in a state file on the data volume (written to a temporary file, synced and renamed). No write is sent if the record cannot be stored. Rollback to the recorded values runs:
   - on SIGTERM and shutdown, before the process exits;
   - on a reload that leaves `mode: inject`, before the mode changes (as for routes, [../CONFIG.md](../CONFIG.md));
   - after a crash, at the next start (the sweep below);
   - on stale data: the reader's reading, or the measurements behind the decision, older than the limit (the reader limit is 3 x `recheck`, as in the budget; the measurement limit is the existing max result age).
6. **Start-up sweep.** On every start, before the first round, Packeteer compares the state file with the router. It runs whenever the state file records a changed value, whatever `enforce` and `mode` are set to now, so a crash followed by a restart with enforcement off or in `observe` still cleans up. It only restores: it never makes a new change. It needs the write login and the router in the config; when the state file records a changed value and either is missing, the loader refuses to start and names the router, so the cleanup cannot be skipped by removing them. It reads every `packeteer`-tagged default on each router in the state file (and on every configured router when enforcement is on). A tagged default whose value differs from the recorded original, with no current decision (a new process has none), is restored. States are in the next section.
7. **Rate limits.** At most one change per router per `change_interval` (proposed 10 minutes, not below 5). This file reads "a change" as one batch, because swapping two ranks needs two writes; the owner confirms that reading at sign-off. If the owner holds to one write per interval, a swap takes two intervals through an intermediate value that rail 4 accepts, and rail 4 is checked on each write. A batch is the defaults of one ranking decision for that router, written in an order that keeps rail 4 true after every single write. After any failover there is a cooldown (proposed 10 minutes) with no change. A flap quarantine stops changes after two reversals in an hour (see [Flap quarantine](#flap-quarantine)). Ranking keeps its own hysteresis: a provider must beat the one above it by more than 25%, and the order then holds for 15 minutes ([../mikrotik.md](../mikrotik.md#ranked-backup-defaults)).
8. **Freeze on unknown.** The reasons below freeze changes: no new write, no snippet. The rollback rules (rail 5) still apply while frozen.
9. **Lab job.** The implementation needs the lab job described below, green in CI, before it merges.
10. **Threat model.** [../THREAT_MODEL.md](../THREAT_MODEL.md#default-route-attribute-enforcement) has an entry for it.

## State machine

One machine per router. The state file holds the originals, the last value written per object, and a pending write.

| State | Meaning | Moves on |
|---|---|---|
| `off` | `enforce` is false, or the mode is not `inject`. No new change is written. | Start with `enforce: true` and `mode: inject`: `sweep`. Start with the state file holding a changed value: `sweep` in restore-only mode. A reload into inject stays `off`: enforcement begins only at a start in inject. |
| `sweep` | Start-up. Read the tagged defaults and the state file. | Done and verified: `idle` when `enforce: true` and `mode: inject`, otherwise (restore-only) `off`; a router with an `unrecorded_tag` also goes to `idle` but stays frozen and writes nothing. A restore that fails: stays here, retried each round, no change allowed. |
| `idle` | Every tagged object equals its original. | A ranking decision that passes rails 4, 7 and 8, with `enforce: true` and `mode: inject`: `apply`. A reload that leaves `mode: inject`: `off`. |
| `apply` | Record originals (first time), write the pending intent to the state file, send one write, read back, store the written value. | Verified: `applied`. Refused or failed: `restore`. |
| `applied` | At least one object differs from its original on purpose. | A new decision that passes rails 4, 7 and 8, with `enforce: true` and `mode: inject`: `apply`. SIGTERM, stale data, quarantine, or a reload that leaves `mode: inject`: `restore`. (The `offload_aware` block is restart-only, so turning `enforce` off goes through a restart and the sweep.) |
| `restore` | Write the recorded originals, read back, clear the differences. Idempotent: it writes the original whatever the current value. | Verified: `idle` while `enforce: true` and `mode: inject` (after stale data, changes wait for fresh data and the rate limits), otherwise `off`. A write that fails: stays here, retried each round, the intent is kept in the state file for the next start. |

How the sweep treats each tagged object it finds:

| Found on the router | Action |
|---|---|
| Equals the original | Nothing. |
| Equals the last written value, or the pending intent | Restore the original. A crash between "intent stored" and "write sent" ends here too. |
| Equals neither | Restored to the original, as the rail says, and logged with before and after. A tagged object belongs to Packeteer: an operator who wants to change its value removes the `packeteer` tag first (an untagged object is never written). |
| Tagged but absent from a readable state file | Nothing. Packeteer stores the intent before any write, so it never changed this object; its current value is the original and is recorded at the first change (rail 5). |
| In the state file but gone from the router | Dropped from the record, logged. |
| State file missing or unreadable | Nothing is written. Every tagged object is `unrecorded_tag`. A first start is the same case: the operator checks the tagged values by hand and creates an empty state file, which declares the current values to be the originals. The owner confirms this first-start step at sign-off. |

`kill -9` leaves the changed values on the router until the next start. That is the same exposure as the other exceptions after SIGKILL: the router keeps working with the values Packeteer set, which are valid distances and local-prefs on routes the operator already runs. The sweep is the cleanup.

## Freeze reasons

A frozen router gets no new change and no snippet. Reasons that already exist in `internal/offload` keep their names; the rest are new for this exception.

| Reason | Trigger |
|---|---|
| `missing` | No reading of the defaults, or the reader is unavailable (G23). |
| `stale` | The reading or the measurements are older than the limit in rail 5. |
| `insane` | A reading that cannot be true: no default at all, defaults of more than 16 providers, a tagged object read twice, a distance outside 0-255, a local-pref outside the 32-bit range. |
| `default_policy_violated` | A default is seen in hardware (the default-OUT policy of `mikrotik-l3hw-lpm`, case G1). Defaults stay `suppress-hw-offload`. |
| `unmapped_next_hop` | A default's gateway matches no provider's `next_hop`, or is a list or an IPv4 zone form that is not ranked. |
| `settling` | The default routes differ from the previous reading, so a failover or an earlier change is still settling (G16, M17). It clears with a reading taken after the settle time. |
| `cooldown` | Within the cooldown after a failover. |
| `quarantine` | A flap quarantine is running (below). |
| `mixed_attributes` | Static and BGP defaults are mixed, or BGP defaults have different distances, so no single attribute decides (the snippet already refuses this). |
| `unrecorded_tag` | The state file is missing or unreadable (first start, or lost). It clears when the operator creates an empty state file after checking the tagged values. |
| `pre_check_failed`, `known_bad_version`, `status_below_run_level` | As in [offload-aware.md](offload-aware.md#shared-core). |

## Flap quarantine

A reversal is a change that returns an object to the value it had before the previous change. Two reversals on one router within an hour start a quarantine of one hour: the router is restored to its originals (`restore`) and nothing is changed until it ends. A failed verification (rail 4) also starts it. A quarantine is not cleared by a restart, because it is kept in the state file.

## Credentials and audit

- The write login is separate from the read-only reader login. It comes from environment variables (proposed `PACKETEER_ROUTER_WRITE_USER` and `PACKETEER_ROUTER_WRITE_PASSWORD`), never from the config file, over https (http only to a loopback host), and is never logged or returned by the API.
- RouterOS user groups are limited by policy, not by object, so the REST user cannot be confined to the tagged routes by RouterOS itself. The group gets only the policies a route and filter edit needs (`read`, `write`, `rest-api`; nothing for `ftp`, `ssh`, `policy`, `sensitive` or `password`), and Packeteer enforces the tag, the default-prefix and the one-attribute limits in code. Whether a narrower group works is checked in the lab job.
- Every change and restore is an audit record to the store and the notifiers, with the router, object id, kind, before and after values, the reason (`decision`, `restore:shutdown`, `restore:stale`, `restore:sweep`, `restore:quarantine`) and the result of the read-back. A refused change is logged with its freeze reason.
- Nothing in the repository names a production device, address or login. Fixtures use documentation prefixes and ASNs.

## Lab job

A CI job on a disposable RouterOS CHR (as `lab/e2e-chr.sh`) with FRR as the upstream, documentation prefixes (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and ASNs 64496-64511 only. Each step asserts the router's values over REST:

1. **Apply.** The job creates the empty state file first (the first-start step). Two tagged static defaults (and, in a second run, a tagged filter rule on two BGP defaults). A measured ranking change under `mode: inject` changes the values once; a read-back matches; an untagged default is untouched; one active default remains throughout.
2. **Refusal.** A change that would leave no active default (the preferred gateway made unreachable) is not sent. An untagged default and a non-default tagged object are not written.
3. **Failover.** Taking the active default's gateway down freezes changes until the settle time and the cooldown pass, and nothing flaps.
4. **Rollback.** SIGTERM restores every tagged value. Stale measurements (probe source stopped) and a stale reader (REST blocked) restore too.
5. **Crash.** `kill -9` leaves the changed values; the next start restores them before the first round, also when that start has `enforce: false` or `mode: observe`.
6. **Sweep edge cases.** A tagged value edited while Packeteer is down is restored; a missing state file writes nothing and freezes `unrecorded_tag` until the operator creates an empty one (the first start in step 1 does this). When the state file records a changed value and the write login or the router is gone from the config, the loader refuses to start.
7. **Mode change.** A reload from `inject` to `observe` restores every tagged value before the mode changes.
8. **Observe and suggest.** With `enforce: true` and `mode: observe` or `suggest`, and after a reload into inject, no new change reaches the router. The only writes are restores of recorded originals (the start-up sweep, or the retry after a reload that left inject).

CHR has no switch chip, so hardware offload behavior is not part of this job (see [offload-aware.md](offload-aware.md)); it stays a bench item.

## Not in this exception

- Adding, removing, enabling or disabling a route, or changing a gateway, a prefix, `suppress-hw-offload` or any other attribute.
- Any router other than RouterOS, or a profile other than `mikrotik-l3hw-lpm`.
- Applying anything to a production edge. Lab only.
- Enabling it by profile, by a federation push, or from the settings editor.
