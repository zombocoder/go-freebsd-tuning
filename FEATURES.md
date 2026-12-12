# go-freebsd-tuning Features

Requirements from the P0 specification (TUN-xx), what covers them, and
the milestone. "Unverified" rules only recommend until their kernel
handler, range and phase are checked for each supported release.

| Requirement | Covered by | Status |
|---|---|---|
| TUN-01 inventory, target capabilities, workload; offline planning | `Profile`, `Capabilities`, `Capture` | M1 done |
| TUN-02 workload inputs | `Workload` (zero = unknown) | M1 done |
| TUN-03 budgets with assumptions and uncertainty | `ResourceBudget`, `Estimate`, `Assumption` | M1 done |
| TUN-04 versioned rules, dependencies, capability predicates, conflicts | `Catalog`, `Rule`, engine | M2 done: 7 rules verified for 14.5 and 15.1 ([audit](docs/rule-audit.md)) |
| TUN-05 phases | `Phase` from kernel flags | M1 done (runtime, loader); pre-driver adapters later |
| TUN-06 plan with reason, evidence, risk, phase, reversibility, reboot | `Plan`, `Setting`, `Explain` | M1 done |
| TUN-07 deterministic JSON; safe loader/sysctl export | plan ID, golden tests, `Export`, `ParseProfile` | M2 done |
| TUN-08 diff, dry run, authorized apply, verification | `Diff`, `CheckPlan`, `Apply`, `Verify`, `Install` | M3 done (runtime sysctl apply; boot files staged into a target root) |
| TUN-09 benchmark import and comparison | `Benchmark`, `Compare`, `CompareToPlan` | M3 done |
| TUN-10 HA sizing, local profile, management access | `ha.sizing`, `mgmt.access`, `CheckPair` | M3 done |

## Milestones

- **M1:** model, budgets, rule engine, built-in catalog as
  recommendations, golden plans, `tuningctl calculate|explain|capture`.
- **M2:** verify each rule against the FreeBSD 15.1 and 14.x kernel
  source (handler, range, phase) and mark it `verified`; export to
  `loader.conf` and `sysctl.conf`; YAML profiles.
- **M3:** diff, dry run and apply of runtime sysctls through
  `sysctl.Apply` (stale-plan check, host binding, verification,
  rollback); boot files written atomically to a target root only;
  benchmark import; HA pair checks.

Not provided, by design: rebooting, PF configuration changes, iflib
queue overrides, kernel builds, traffic generation, throughput promises.
