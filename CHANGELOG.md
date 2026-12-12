# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
- Built-in catalog (all `unverified`): descriptor, socket, listen queue,
  mbuf cluster, TCP hash and buffer ceilings; netisr, NIC queue, PF, TLS,
  HA and management advice.
- Deterministic plans with a content-addressed ID and a hardware
  fingerprint; `Explain`.
- `tuningctl capture | calculate | explain`.
