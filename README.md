# go-freebsd-tuning

[![CI](https://github.com/zombocoder/go-freebsd-tuning/actions/workflows/ci.yml/badge.svg)](https://github.com/zombocoder/go-freebsd-tuning/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/zombocoder/go-freebsd-tuning.svg)](https://pkg.go.dev/github.com/zombocoder/go-freebsd-tuning)
[![Go Report Card](https://goreportcard.com/badge/github.com/zombocoder/go-freebsd-tuning)](https://goreportcard.com/report/github.com/zombocoder/go-freebsd-tuning)
[![License](https://img.shields.io/badge/license-BSD--2--Clause-green.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-%3E%3D1.25-00ADD8.svg)](https://golang.org/)

A deterministic, explainable capacity and tuning planner for FreeBSD
network appliances, in pure Go.

You describe the machine and the workload; the planner computes what the
workload needs (sockets, descriptors, PF states, packet rates, memory,
per-CPU demand) and which kernel parameters must change to provide it,
with the reason, the evidence, the phase and the risk of each.

- **Budgets as ranges.** Every figure is a low / expected / high
  estimate with its formula. Memory coefficients come from the target
  kernel's own object sizes (`vm.uma.<zone>.size`), not from folklore.
- **Unknown stays unknown.** A missing workload field makes the figures
  that need it unknown or conservative, and the plan lists every
  assumption it made. Link speed is never treated as service capacity.
- **Conservative.** Values are only raised, and only when the current
  value does not cover the need. Netisr, NIC queues, pfsync and CARP keep
  their defaults unless a measurement says otherwise.
- **Phases.** Each change is runtime, loader (needs a reboot),
  pre-driver, PF or service, taken from the kernel's own flags.
- **Guarded.** Rules not yet verified against the kernel source of the
  target release only recommend; so do changes above the operator's risk
  limit or needing a reboot they did not allow. Conflicting rules cancel
  each other and say so.
- **Deterministic.** The same profile always yields the same plan and
  plan ID (sha256 of the normalized input and the rule-set version).
- **Offline.** Plan for a machine you are installing, from its inventory
  and captured kernel capabilities, without touching it.

Inventories come from [go-freebsd-hw](https://github.com/zombocoder/go-freebsd-hw);
kernel capabilities from [go-freebsd-sysctl](https://github.com/zombocoder/go-freebsd-sysctl).

> **Status:** milestone 2 of the [plan](FEATURES.md): budgets, rules,
> plans, explanations, `loader.conf` / `sysctl.conf` export and YAML
> profiles. Seven setting rules are verified against the FreeBSD 14.5 and
> 15.1 kernel source ([audit](docs/rule-audit.md)); on other releases
> they only recommend. The library never applies anything yet: guarded
> apply of runtime settings follows in milestone 3.

## Requirements

- Go 1.25 or later. The planner is pure Go and runs anywhere; capturing
  capabilities needs FreeBSD 14.x or 15.x (tested on 15.1-RELEASE-p8).
- No privileges: capture and planning only read.

## Installation

```sh
go get github.com/zombocoder/go-freebsd-tuning
```

## Quick start

```go
ctx := context.Background()

h, _ := hw.New()
inv, _ := h.Discover(ctx, hw.DiscoverOptions{})

s, _ := sysctl.New()
caps, _ := tuning.Capture(ctx, s, tuning.CaptureNames(tuning.DefaultCatalog()))

e := tuning.NewEngine()
plan, err := e.Calculate(ctx, tuning.Profile{
	SchemaVersion: tuning.SchemaVersion,
	Role:          tuning.RoleAPIGateway,
	Hardware:      inv,
	Target:        caps,
	Workload: tuning.Workload{
		IngressMbps: 900, EgressMbps: 900, MeanFrameBytes: 800,
		Clients: 20000, Backends: 10000, ConnectionsPerSecond: 2000,
		RTTMillis: 20, Workers: 8, TLSTermination: true,
	},
	Interfaces:  []tuning.InterfaceProfile{{Name: "ix0", Role: tuning.IfWAN}, {Name: "ix1", Role: tuning.IfLAN}},
	Constraints: tuning.Constraints{ReservedMemoryBytes: 8 << 30},
})
if err != nil {
	return err // invalid profile
}
fmt.Println(e.Explain(plan).Summary)
for _, s := range plan.Settings {
	fmt.Println(s.Status, s.Key, s.Before, "->", s.After, s.Phase, s.Evidence)
}
```

A plan that does not fit the machine is returned with `Feasible: false`
and the reasons in `Issues` (for example `memory-overcommit` when the high
case exceeds RAM).

### Export and the command line

`Export` renders the `change` settings of a plan for a boot file: runtime
settings for `sysctl.conf(5)`, loader tunables for `loader.conf(5)`, in
the order the kernel needs. `ExportOptions.IncludeRecommended` adds the
recommendations as commented lines to enable one by one. Only integers
with validated names are written, so a plan cannot inject lines.

```sh
tuningctl capture --output caps.json                 # on the target, read-only
hwctl discover --json --output hw.json               # go-freebsd-hw
tuningctl calculate --profile workload.yaml --hardware hw.json \
    --capabilities caps.json --output plan.json
tuningctl explain --plan plan.json
tuningctl export --plan plan.json --format sysctl.conf --recommended
tuningctl export --plan plan.json --format loader.conf
```

Profiles may be JSON or YAML ([example](testdata/workload-api-gateway.yaml));
`ParseProfile` rejects unknown fields and duplicate keys.

## What a plan contains

| Field | Content |
|---|---|
| `Budget` | packet rates per direction and in total, sockets, TIME_WAIT, descriptors (total and per worker), PF states, per-flow BDP, memory by consumer, per-CPU demand |
| `Settings` | key, status (`change`, `recommend`, `satisfied`), before/after, reason, evidence, phase, risk, reversibility, reboot |
| `Firewall`, `ProcessLimits` | PF state limit and per-worker `nofile`, always recommendations for their owners |
| `Assumptions` | every value the planner had to assume, with the reason |
| `Issues` | errors (plan infeasible), warnings and notes, each tied to a field or rule |
| `ID`, `TargetFingerprint`, `RuleSetVersion` | identity of the plan, the hardware it is for, and the rules used |

## Command-line tool

```sh
tuningctl capture --output caps.json            # this machine's kernel capabilities (read-only)
tuningctl calculate --profile profile.json --output plan.json   # exit 1 if infeasible
tuningctl explain --plan plan.json
```

A profile is the JSON form of `Profile`; see
[testdata/profile-api-gateway.json](testdata/profile-api-gateway.json).

## How it works

See [docs/architecture.md](docs/architecture.md) for the formulas, the
rule engine and the plan identity.

## Development

```sh
make fmt-check vet test-unit test-race   # test-race: Linux/macOS
make test-fuzz FUZZTIME=30s
go test -run TestGolden -update          # after an intended plan change
make remote TEST_HOST=myhost T=test-unit
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

BSD 2-Clause. See [LICENSE](LICENSE).
