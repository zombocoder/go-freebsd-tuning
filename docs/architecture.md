# Architecture

```
Profile ──► Validate ──► computeBudget ──► rules (dependency order) ──► gates ──► Plan
 hw.Inventory              ResourceBudget     RuleResult                 verification,
 Capabilities              Assumptions        Settings, advice           risk, reboot,
 Workload, Constraints     Issues                                         conflicts
```

`Calculate` is a pure function of the profile and the catalog. Capture
(`Capture`) is the only code that reads a system, and it only reads.

## Budget formulas

| Budget | Formula | Range |
|---|---|---|
| Packets/s | bits/s / (8 x (frame + 20)), frame from header to FCS, +4 with VLANs on data interfaces | low: MTU-size frames; expected: mean frame (minimum if unknown); high: 64-byte frames |
| Processed packets/s | (ingress + egress) x legs; a proxy has 2 legs | as above |
| Sockets | ceil((clients + backends + 4096 reserve) x headroom) | low: without headroom |
| TIME_WAIT | connections/s x 2 x MSL (`net.inet.tcp.msl`) | high: x legs; warns when above the ephemeral port range |
| Descriptors | sockets + 2048 system reserve | |
| Per worker | ceil(connections / workers x headroom) + 256 | never the aggregate |
| PF states | (flows + connections/s x legs x closing timeout) x headroom | low: no headroom, 45 s; high: 90 s |
| BDP per flow | per-flow bits/s x RTT / 8 | unknown: autotuning kept |
| Memory | sockets x (socket + tcp_inpcb), states x (pf_states + 2 x pf_state_keys), socket buffers, NIC rings, TLS sessions, proxy heap, ZFS ARC minimum, reserve | item sizes from `vm.uma.<zone>.size`; per-connection application memory is an assumption |
| CPU | packets, requests and handshakes per usable CPU | capacity needs a benchmark |

Socket buffers: low and expected use Little's law (throughput x RTT x
legs, the bytes actually held), high assumes every connection holds a
whole message up to its initial buffers. Infeasible when the high case
exceeds physical memory or memory is unknown.

The ZFS ARC shrinks under pressure, so only `c_min` is committed; when
`c_max` plus the rest exceeds RAM the plan warns to cap the ARC.

## Rules

A `Rule` returns proposals; the engine then:

1. skips rules outside their `MinOSRelDate`..`MaxOSRelDate`;
2. downgrades `change` to `recommend` for rules not verified for the
   target release (`RuleMeta.VerifiedReleases`), risk above
   `Constraints.MaxRisk` (default low) and loader changes without
   `AllowReboot`;
3. reports two different values for one key as a conflict and applies
   neither;
4. drops interface changes to protected interfaces;
5. sorts settings by phase and, within a phase, in rule dependency order
   (the order the kernel accepts them); issues by severity.

`Export` renders the settings of one phase for its boot file
(`sysctl.conf` for runtime, `loader.conf` for loader) and is the only
place plan text becomes file text.

The phase comes from the kernel's flags: writable means runtime,
read-only but tunable means loader (reboot), neither is an error.

## Plan identity

`Plan.ID` is the sha256 of the canonical JSON of the schema version,
catalog version, role, workload, sorted interfaces and constraints, the
target capabilities, and the hardware facts the plan depends on (release,
CPU, usable CPUs, memory, NIC identities, queues and capabilities, disks,
crypto). Counters, free memory, link state and timestamps are excluded so
rediscovering an unchanged machine gives the same ID.
`TargetFingerprint` hashes only the hardware identity.

## Applying

`Apply` is a pipeline of read-only checks followed by one guarded batch:

1. `CheckPlan`: digest, schema and rule set, then every `change` against
   the catalog and the plan's `Constraints` (verified for the release,
   owned key, risk, phase, integer raise).
2. Approval: `ApplyOptions.ApprovedDigest` must be the plan's `Digest`
   (not needed for a dry run).
3. `ReadState` and `Diff`: host ID, `kern.osreldate`, hardware
   fingerprint and current values. Any mismatch, or a value that holds
   neither the plan's before nor after value, stops here (`ErrConflict`).
4. One `sysctl.Apply` batch of the pending runtime changes, in plan
   order, with `Expected` set to the before value, read-back and
   rollback. Values already at their after value are skipped, so a
   repeat is a no-op.

Loader tunables never go through `Apply`; `Install` stages them, with the
runtime settings, in boot files under a target root, and `Verify` reports
them as `pending-reboot` until the machine has restarted.
