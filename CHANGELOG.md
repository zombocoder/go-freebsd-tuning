# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-12

First release.

### Added

- Profile model: role, hardware inventory, target capabilities, workload,
  interface roles and constraints, with strict validation and bounds.
- `Capture` of target kernel capabilities (parameters with kind, runtime
  and loader flags, current values; kernel object sizes) and their JSON
  form for offline planning.
- Resource budget with low/expected/high estimates and formulas: packet
  rates, sockets, TIME_WAIT and ephemeral ports, descriptors, PF states,
  per-flow BDP, memory by consumer (ZFS ARC minimum only, with a warning
  when its ceiling competes), per-CPU demand; checked arithmetic.
- Rule engine: versioned catalog with dependency order and cycle
  detection, release ranges, conflict detection, verification, risk and
  reboot gates, protected interfaces.
- Built-in catalog: descriptor, socket, listen queue, mbuf cluster, TCP
  hash and buffer ceilings, verified against the FreeBSD 14.5 and 15.1
  kernel source (`docs/rule-audit.md`, evidence in `tests/results/`);
  netisr, NIC queue, PF, TLS, HA and management advice (unverified,
  advisory only).
- Per-release verification: `RuleMeta.VerifiedReleases`; a verified rule
  only recommends on other releases (`not-verified-for-release`).
- Kernel bounds in the rules: `kern.ipc.soacceptqueue` at most
  `UINT_MAX/3`, `kern.ipc.maxsockbuf` at least `MSIZE + MCLBYTES`,
  `net.inet.tcp.tcbhashsize` a power of two of at least 16, and
  `kern.ipc.nmbufs` raised before `kern.ipc.nmbclusters`.
- `Export` to `loader.conf` and `sysctl.conf`, with optional commented
  recommendations; injection-safe.
- `ParseProfile`, `ParseCapabilities`, `ParsePlan`: strict JSON or YAML.
- Plans bound to a host (`TargetHostID`, sha256 of `kern.hostuuid`),
  release and hardware, carrying their `Workload`, `Constraints` and a
  content `Digest`.
- `CheckPlan`, `ReadState`, `Diff`, `Apply` (runtime settings only,
  approved by digest, stale-plan check, guarded writes, read-back,
  rollback, per-setting outcome and recovery) and `Verify`.
- `Install`: loader drop-in and a managed `sysctl.conf.local` block
  written atomically under an explicit target root.
- Benchmark import (`ParseBenchmark`), `Compare` and `CompareToPlan`.
- `CheckPair` for HA pairs.
- Deterministic plans with a content-addressed ID and a hardware
  fingerprint; `Explain`.
- `tuningctl capture | calculate | explain | export | validate | diff |
  apply | verify | install | compare | pair`; `calculate` takes
  `--hardware` and `--capabilities` to combine a workload file with
  machine facts.

[Unreleased]: https://github.com/zombocoder/go-freebsd-tuning/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/zombocoder/go-freebsd-tuning/releases/tag/v0.1.0
