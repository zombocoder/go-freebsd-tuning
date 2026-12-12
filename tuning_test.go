package tuning

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zombocoder/go-freebsd-hw"
	"github.com/zombocoder/go-freebsd-sysctl"
	"github.com/zombocoder/go-freebsd-sysctl/sysctltest"
)

var update = flag.Bool("update", false, "rewrite golden files")

var ctx = context.Background()

func readJSON(t testing.TB, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// hostProfile is the example profile on the real inventory and kernel
// capabilities of the FreeBSD 15.1 test host.
func hostProfile(t testing.TB) Profile {
	var p Profile
	readJSON(t, "testdata/profile-api-gateway.json", &p)
	readJSON(t, "testdata/hw-i7-6700.json", &p.Hardware)
	readJSON(t, "testdata/capabilities-15.1-amd64.json", &p.Target)
	return p
}

func known[T any](v T) hw.Observation[T] { return hw.Observation[T]{Value: &v, State: hw.Known} }

// synthetic builds a small, fully controlled profile.
func synthetic(cpus int, ram uint64) Profile {
	usable := make([]int, cpus)
	for i := range usable {
		usable[i] = i
	}
	sc := func(kind sysctl.Kind, w, tun bool, v int64) SysctlCap {
		val := sysctl.Value{Kind: kind}
		if kind.IsSigned() {
			val.Int = v
		} else {
			val.Uint = uint64(v)
		}
		return SysctlCap{Kind: kind, Writable: w, Tunable: tun, Value: val}
	}
	return Profile{
		SchemaVersion: SchemaVersion,
		Role:          RoleAPIGateway,
		Hardware: hw.Inventory{
			Domains: []hw.DomainStatus{{Domain: hw.DomainCPU, Collected: true}, {Domain: hw.DomainMemory, Collected: true}, {Domain: hw.DomainNetwork, Collected: true}},
			System:  hw.SystemInfo{KernelRelease: "15.1-RELEASE", MachineArch: "amd64"},
			CPU:     hw.CPUInfo{Model: "Test", Logical: cpus, Usable: known(usable), Features: []string{"aes"}},
			Memory:  hw.MemoryInfo{Physical: ram},
			Network: []hw.NIC{
				{Name: "ix0", Kind: hw.KindDevice, Driver: "ix", StableID: "pci:pci0:1:0:0", Queues: hw.Queues{RX: known(8), TX: known(8)}},
				{Name: "ix1", Kind: hw.KindDevice, Driver: "ix", StableID: "pci:pci0:1:0:1", Queues: hw.Queues{RX: known(8), TX: known(8)}},
				{Name: "igb0", Kind: hw.KindDevice, Driver: "igb", StableID: "pci:pci0:2:0:0"},
			},
			Crypto: hw.CryptoInfo{Instructions: []string{"aes"}},
		},
		Target: Capabilities{
			OSRelease: "15.1-RELEASE", OSRelDate: 1501000, MachineArch: "amd64", HostID: testHostID,
			Sysctls: map[string]SysctlCap{
				"kern.maxfiles":            sc(sysctl.KindInt, true, true, 100000),
				"kern.maxfilesperproc":     sc(sysctl.KindInt, true, true, 90000),
				"kern.ipc.maxsockets":      sc(sysctl.KindInt, true, true, 100000),
				"kern.ipc.soacceptqueue":   sc(sysctl.KindUint, true, false, 128),
				"kern.ipc.nmbclusters":     sc(sysctl.KindInt, true, true, 1000000),
				"kern.ipc.nmbufs":          sc(sysctl.KindInt, true, true, 1500000),
				"kern.ipc.nmbjumbop":       sc(sysctl.KindInt, true, true, 100000),
				"kern.ipc.nmbjumbo9":       sc(sysctl.KindInt, true, true, 50000),
				"kern.ipc.nmbjumbo16":      sc(sysctl.KindInt, true, true, 25000),
				"net.inet.tcp.tcbhashsize": sc(sysctl.KindInt, false, true, 65536),
				"net.inet.tcp.sendbuf_max": sc(sysctl.KindInt, true, false, 2097152),
				"net.inet.tcp.recvbuf_max": sc(sysctl.KindInt, true, false, 2097152),
				"kern.ipc.maxsockbuf":      sc(sysctl.KindULong, true, false, 2097152),
			},
			ZoneSizes: map[string]uint64{"socket": 1024, "tcp_inpcb": 1304, "pf_states": 384, "pf_state_keys": 88, "mbuf": 256, "mbuf_cluster": 2048},
		},
		Interfaces:  []InterfaceProfile{{Name: "ix0", Role: IfWAN}, {Name: "ix1", Role: IfLAN}, {Name: "igb0", Role: IfMgmt}},
		Constraints: Constraints{ReservedMemoryBytes: 8 << 30, ProtectedInterfaces: []string{"igb0"}},
	}
}

// specExample is the illustrative workload from the specification.
func specExample() Profile {
	p := synthetic(32, 256<<30)
	p.Workload = Workload{IngressMbps: 25000, EgressMbps: 25000, Clients: 250000, Backends: 125000, ConnectionsPerSecond: 15000,
		RequestsPerSecond: 80000, MeanFrameBytes: 800, MTU: 1500, TLSTermination: true, TLSHandshakesPerSecond: 5000,
		RTTMillis: 20, HAMode: HAActivePassive, HeadroomBasisPoints: 3000, ProxyMode: ProxyHTTP, Workers: 16}
	return p
}

func mustPlan(t testing.TB, p Profile, opts ...Option) Plan {
	t.Helper()
	plan, err := NewEngine(opts...).Calculate(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func hasIssue(p Plan, code string) *Issue {
	for i := range p.Issues {
		if p.Issues[i].Code == code {
			return &p.Issues[i]
		}
	}
	return nil
}

func setting(p Plan, key string) *Setting {
	for i := range p.Settings {
		if p.Settings[i].Key == key {
			return &p.Settings[i]
		}
	}
	return nil
}

func TestSpecExampleSockets(t *testing.T) {
	plan := mustPlan(t, specExample())
	// ceil((250000 + 125000 + 4096) x 1.3) = 492825
	if s := plan.Budget.Sockets; s.Expected != 492825 || s.Low != 379096 {
		t.Errorf("sockets %+v", s)
	}
	if !plan.Feasible {
		t.Errorf("infeasible: %+v", plan.Issues)
	}
}

func TestPacketRate(t *testing.T) {
	p := synthetic(8, 64<<30)
	p.Workload = Workload{IngressMbps: 10000, MeanFrameBytes: 64, Clients: 10}
	plan := mustPlan(t, p)
	// 10 Gb/s of 64-byte frames: 10e9 / (8 x 84) = 14,880,952.4
	if r := plan.Budget.IngressPPS; r.Expected != 14880953 || r.High != 14880953 || r.Low != 812744 {
		t.Errorf("pps %+v", r)
	}
	if plan.Budget.EgressPPS.Known {
		t.Error("egress without bandwidth is known")
	}
	// An API gateway proxies: two legs.
	if r := plan.Budget.ProcessedPPS; r.Expected != 2*14880953 {
		t.Errorf("processed %+v", r)
	}

	p.Workload.MTU = 9000
	p.Workload.MeanFrameBytes = 0
	plan = mustPlan(t, p)
	// Jumbo: low case uses 9018-byte frames; expected falls back to the minimum.
	if r := plan.Budget.IngressPPS; r.Low != 138305 || r.Expected != r.High || hasIssue(plan, "frame-size-unknown") == nil {
		t.Errorf("jumbo %+v", r)
	}

	p.Interfaces[0].VLANs = []uint16{100}
	plan = mustPlan(t, p)
	if r := plan.Budget.IngressPPS; r.High != 14204546 { // 10e9 / (8 x 88)
		t.Errorf("vlan %+v", r)
	}
}

func TestEstimatesAreOrdered(t *testing.T) {
	plan := mustPlan(t, hostProfile(t))
	b := plan.Budget
	all := map[string]Estimate{"ingress": b.IngressPPS, "egress": b.EgressPPS, "processed": b.ProcessedPPS, "sockets": b.Sockets, "tw": b.TimeWait,
		"fd": b.Descriptors, "fdw": b.DescriptorsPerWorker, "pf": b.PFStates, "bdp": b.BDPPerFlow, "mem": b.MemoryTotal, "ppscpu": b.PPSPerCPU}
	for _, m := range b.Memory {
		all["mem."+m.Name] = m.Bytes
	}
	for name, e := range all {
		if !e.Known {
			t.Errorf("%s unknown: %s", name, e.Basis)
		}
		if e.Low > e.Expected || e.Expected > e.High {
			t.Errorf("%s not ordered: %+v", name, e)
		}
	}
}

func TestMissingConcurrency(t *testing.T) {
	p := synthetic(8, 64<<30)
	p.Workload = Workload{IngressMbps: 1000}
	plan := mustPlan(t, p)
	if plan.Feasible || hasIssue(plan, "concurrency-unknown") == nil {
		t.Errorf("missing concurrency accepted: %+v", plan.Issues)
	}
	if plan.Budget.Sockets.Known || setting(plan, "kern.ipc.maxsockets") != nil {
		t.Error("socket setting without a socket budget")
	}
}

func TestMemoryOvercommit(t *testing.T) {
	p := specExample()
	p.Hardware.Memory.Physical = 16 << 30
	plan := mustPlan(t, p)
	if plan.Feasible || hasIssue(plan, "memory-overcommit") == nil {
		t.Errorf("overcommit accepted: %+v", plan.Budget.MemoryTotal)
	}
	p.Hardware.Memory.Physical = 0
	if plan := mustPlan(t, p); plan.Feasible || hasIssue(plan, "memory-unknown") == nil {
		t.Error("unknown memory accepted")
	}
}

func TestARCMinimumOnly(t *testing.T) {
	plan := mustPlan(t, hostProfile(t))
	var arc *MemoryItem
	for i := range plan.Budget.Memory {
		if plan.Budget.Memory[i].Name == "zfs_arc_min" {
			arc = &plan.Budget.Memory[i]
		}
	}
	if arc == nil || arc.Bytes.High != 2138527232 {
		t.Fatalf("arc %+v", arc)
	}
	// The host's ARC ceiling is nearly all of RAM.
	if hasIssue(plan, "arc-competes") == nil || !plan.Feasible {
		t.Errorf("feasible=%v issues %+v", plan.Feasible, plan.Issues)
	}
}

func TestValidateRejects(t *testing.T) {
	base := specExample()
	cases := map[string]func(*Profile){
		"schema":    func(p *Profile) { p.SchemaVersion = "0" },
		"role":      func(p *Profile) { p.Role = "toaster" },
		"mbps":      func(p *Profile) { p.Workload.IngressMbps = maxMbps + 1 },
		"clients":   func(p *Profile) { p.Workload.Clients = ^uint64(0) },
		"mtu":       func(p *Profile) { p.Workload.MTU = 100 },
		"frame":     func(p *Profile) { p.Workload.MeanFrameBytes = 9000 },
		"perflow":   func(p *Profile) { p.Workload.PerFlowMbps = 60000 },
		"handshake": func(p *Profile) { p.Workload.TLSTermination = false },
		"proxy":     func(p *Profile) { p.Workload.ProxyMode = "magic" },
		"vlan":      func(p *Profile) { p.Interfaces[0].VLANs = []uint16{4095} },
		"dup-if":    func(p *Profile) { p.Interfaces[1].Name = "ix0" },
		"risk":      func(p *Profile) { p.Constraints.MaxRisk = "yolo" },
	}
	for name, mut := range cases {
		p := base
		p.Interfaces = append([]InterfaceProfile(nil), base.Interfaces...)
		mut(&p)
		if _, err := NewEngine().Calculate(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	p := base
	p.Role = RoleRouter
	if _, err := NewEngine().Calculate(ctx, p); !errors.Is(err, ErrUnsupported) {
		t.Errorf("experimental role: %v", err)
	}
	p.Constraints.AllowExperimental = true
	if _, err := NewEngine().Calculate(ctx, p); err != nil {
		t.Errorf("allowed experimental role: %v", err)
	}
}

func TestLargestInputsDoNotPanic(t *testing.T) {
	p := synthetic(1, 1<<62)
	p.Workload = Workload{IngressMbps: maxMbps, EgressMbps: maxMbps, Clients: maxCount, Backends: maxCount, ConnectionsPerSecond: maxCount,
		RequestsPerSecond: maxCount, MeanRequestBytes: maxBytes, MeanResponseBytes: maxBytes, RTTMillis: maxRTTMillis, PerFlowMbps: maxMbps,
		HeadroomBasisPoints: maxHeadroomBP, MTU: 576, MeanFrameBytes: 64}
	plan, err := NewEngine().Calculate(ctx, p)
	if err != nil && !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err == nil && plan.Feasible {
		t.Error("absurd workload is feasible")
	}
}

func TestDeterministicID(t *testing.T) {
	a := mustPlan(t, hostProfile(t))
	p := hostProfile(t)
	p.Hardware.CollectedAt = time.Now()
	p.Hardware.Interrupts = nil
	p.Hardware.Memory.Available = hw.Observation[uint64]{}
	b := mustPlan(t, p)
	if a.ID != b.ID || a.ID == "" {
		t.Errorf("volatile facts changed the ID: %s vs %s", a.ID, b.ID)
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if !bytes.Equal(ja, jb) {
		t.Error("plan JSON differs")
	}

	s := specExample()
	s2 := specExample()
	s2.Interfaces = []InterfaceProfile{s.Interfaces[2], s.Interfaces[0], s.Interfaces[1]}
	if mustPlan(t, s).ID != mustPlan(t, s2).ID {
		t.Error("interface order changed the ID")
	}
	s2.Workload.Clients++
	if mustPlan(t, s).ID == mustPlan(t, s2).ID {
		t.Error("workload change kept the ID")
	}
	s3 := specExample()
	s3.Target.Sysctls["kern.maxfiles"] = SysctlCap{Kind: sysctl.KindInt, Writable: true, Tunable: true, Value: sysctl.Value{Kind: sysctl.KindInt, Int: 1}}
	if mustPlan(t, s).ID == mustPlan(t, s3).ID {
		t.Error("target state change kept the ID")
	}
}

func TestVerifiedRulesChange(t *testing.T) {
	plan := mustPlan(t, specExample())
	status := map[string]Status{}
	var order []string
	for _, s := range plan.Settings {
		status[s.Key] = s.Status
		order = append(order, s.Key)
	}
	// Verified, low risk, runtime: changed.
	for _, k := range []string{"kern.maxfiles", "kern.ipc.maxsockets", "kern.ipc.soacceptqueue"} {
		if status[k] != StatusChange {
			t.Errorf("%s: %s", k, status[k])
		}
	}
	// Medium risk under the default low limit, or a reboot not allowed: recommended.
	for _, k := range []string{"kern.ipc.nmbclusters", "kern.ipc.nmbufs", "net.inet.tcp.tcbhashsize"} {
		if status[k] != StatusRecommend {
			t.Errorf("%s: %s", k, status[k])
		}
	}
	if status["kern.maxfilesperproc"] != StatusSatisfied {
		t.Errorf("maxfilesperproc: %s", status["kern.maxfilesperproc"])
	}
	// Kernel order: loader first, then maxfiles before maxsockets, nmbufs before nmbclusters.
	idx := map[string]int{}
	for i, k := range order {
		idx[k] = i
	}
	if idx["net.inet.tcp.tcbhashsize"] != 0 || idx["kern.maxfiles"] > idx["kern.ipc.maxsockets"] || idx["kern.ipc.nmbufs"] > idx["kern.ipc.nmbclusters"] {
		t.Errorf("order %v", order)
	}
	if plan.RebootRequired {
		t.Error("loader change recommended only, yet a reboot is required")
	}
	mf := setting(plan, "kern.maxfiles")
	if mf.After.Int != int64(plan.Budget.Descriptors.High) || mf.Before.Int != 100000 || mf.Phase != PhaseRuntime || mf.Reversibility != Reversible {
		t.Errorf("maxfiles %+v", mf)
	}
	tcb := setting(plan, "net.inet.tcp.tcbhashsize")
	if tcb.Phase != PhaseLoader || !tcb.RebootRequired || tcb.After.Int&(tcb.After.Int-1) != 0 {
		t.Errorf("tcbhashsize %+v", tcb)
	}
	if ms := setting(plan, "kern.ipc.maxsockets"); ms.Reversibility != RebootToUndo {
		t.Errorf("maxsockets %+v", ms)
	}
	// nmbufs covers the new clusters plus the jumbo pools.
	nb, nc := setting(plan, "kern.ipc.nmbufs"), setting(plan, "kern.ipc.nmbclusters")
	if nb.After.Int != nc.After.Int+100000+50000+25000 {
		t.Errorf("nmbufs %d for %d clusters", nb.After.Int, nc.After.Int)
	}
	if plan.Firewall.StateLimit != plan.Budget.PFStates.High || plan.Firewall.Status != StatusRecommend {
		t.Errorf("firewall %+v", plan.Firewall)
	}
	if len(plan.ProcessLimits) != 1 || plan.ProcessLimits[0].Soft != plan.Budget.DescriptorsPerWorker.High || plan.ProcessLimits[0].Status != StatusRecommend {
		t.Errorf("rlimits %+v", plan.ProcessLimits)
	}
}

func TestNmbufsOnlyWhenNeeded(t *testing.T) {
	p := specExample()
	p.Target.Sysctls["kern.ipc.nmbufs"] = SysctlCap{Kind: sysctl.KindInt, Writable: true, Tunable: true, Value: sysctl.Value{Kind: sysctl.KindInt, Int: 1 << 30}}
	if s := setting(mustPlan(t, p), "kern.ipc.nmbufs"); s == nil || s.Status != StatusSatisfied {
		t.Errorf("nmbufs covering the clusters: %+v", s)
	}
	p.Workload.Clients, p.Workload.Backends = 10, 10
	if plan := mustPlan(t, p); setting(plan, "kern.ipc.nmbufs") != nil || setting(plan, "kern.ipc.nmbclusters").Status != StatusSatisfied {
		t.Error("cluster rule acted although the limit is sufficient")
	}
}

func TestNotVerifiedForRelease(t *testing.T) {
	p := specExample()
	p.Target.OSRelDate = 1500000 // 15.0: not audited
	plan := mustPlan(t, p)
	for _, s := range plan.Settings {
		if s.Status == StatusChange {
			t.Errorf("change on an unaudited release: %+v", s)
		}
	}
	if hasIssue(plan, "not-verified-for-release") == nil {
		t.Error("no explanation")
	}
	p.Target.OSRelDate = 1405000 // 14.5: audited
	if s := setting(mustPlan(t, p), "kern.maxfiles"); s.Status != StatusChange {
		t.Errorf("14.5: %+v", s)
	}
	if releaseOf(1501000) != "15.1" || releaseOf(1405000) != "14.5" || releaseOf(0) != "" {
		t.Error("releaseOf")
	}
}

func TestKernelBounds(t *testing.T) {
	p := specExample()
	p.Workload.ConnectionsPerSecond = maxCount
	p.Workload.HeadroomBasisPoints = 0
	if plan := mustPlan(t, p); hasIssue(plan, "out-of-range") == nil {
		t.Error("soacceptqueue above UINT_MAX/3 accepted")
	}
	// maxsockbuf never below MSIZE + MCLBYTES.
	p = specExample()
	p.Workload.PerFlowMbps, p.Workload.RTTMillis = 1, 1
	p.Target.Sysctls["kern.ipc.maxsockbuf"] = SysctlCap{Kind: sysctl.KindULong, Writable: true, Value: sysctl.Value{Kind: sysctl.KindULong, Uint: 1000}}
	if s := setting(mustPlan(t, p), "kern.ipc.maxsockbuf"); s == nil || s.After.Uint < 2304 {
		t.Errorf("maxsockbuf %+v", s)
	}
}

func TestHostPlanKeepsSufficientValues(t *testing.T) {
	plan := mustPlan(t, hostProfile(t))
	if !plan.Feasible {
		t.Fatalf("issues %+v", plan.Issues)
	}
	// The host's limits already cover 30k connections.
	for _, k := range []string{"kern.maxfiles", "kern.maxfilesperproc", "kern.ipc.maxsockets", "net.inet.tcp.tcbhashsize", "kern.ipc.nmbclusters"} {
		if s := setting(plan, k); s == nil || s.Status != StatusSatisfied || !s.Before.Equal(s.After) {
			t.Errorf("%s: %+v", k, s)
		}
	}
	if s := setting(plan, "net.inet.tcp.tcbhashsize"); s.Phase != PhaseLoader || s.RebootRequired {
		t.Errorf("satisfied loader tunable: %+v", s)
	}
	// soacceptqueue 128 is below one second of 2000 connections/s:
	// a verified, low-risk runtime change.
	if s := setting(plan, "kern.ipc.soacceptqueue"); s == nil || s.Status != StatusChange || s.After.Uint != 2600 {
		t.Errorf("soacceptqueue %+v", s)
	}
	// 100 Mb/s x 20 ms = 250 kB per flow fits the 8 MB ceilings.
	if s := setting(plan, "net.inet.tcp.sendbuf_max"); s == nil || s.Status != StatusSatisfied {
		t.Errorf("sendbuf_max %+v", s)
	}
}

func TestMaxsocketsBoundedByMaxfiles(t *testing.T) {
	// The kernel accepts kern.ipc.maxsockets only up to kern.maxfiles, so
	// the socket rule must see the planned maxfiles.
	c, err := NewCatalog("t", fixedRule{id: "fd.maxfiles", key: "kern.maxfiles", v: 200000}, ruleByID(t, "sockets.maxsockets"))
	if err != nil {
		t.Fatal(err)
	}
	plan := mustPlan(t, specExample(), WithCatalog(c))
	if plan.Budget.Sockets.High <= 200000 || hasIssue(plan, "exceeds-dependency") == nil || setting(plan, "kern.ipc.maxsockets") != nil {
		t.Errorf("maxsockets above planned maxfiles: %+v", plan.Issues)
	}
	plan = mustPlan(t, specExample())
	ms, mf := setting(plan, "kern.ipc.maxsockets"), setting(plan, "kern.maxfiles")
	if ms == nil || mf == nil || ms.After.Int > mf.After.Int {
		t.Errorf("maxsockets %+v, maxfiles %+v", ms, mf)
	}
}

func ruleByID(t *testing.T, id string) Rule {
	for _, r := range DefaultCatalog().rules {
		if r.ID() == id {
			return r
		}
	}
	t.Fatalf("no rule %s", id)
	return nil
}

func TestPerWorkerNeverAggregate(t *testing.T) {
	p := specExample()
	p.Workload.Workers = 2 // 187,500 connections each: above the current 90,000
	plan := mustPlan(t, p)
	b := plan.Budget
	if b.DescriptorsPerWorker.High >= b.Descriptors.High {
		t.Errorf("per worker %d, total %d", b.DescriptorsPerWorker.High, b.Descriptors.High)
	}
	if s := setting(plan, "kern.maxfilesperproc"); s == nil || s.Status != StatusChange || s.After.Int != int64(b.DescriptorsPerWorker.High) {
		t.Errorf("%+v", s)
	}
}

// verifiedCatalog marks every built-in rule verified, as M2 will for the
// ones checked against the kernel source.
type verifiedRule struct{ Rule }

func (v verifiedRule) Meta() RuleMeta {
	m := v.Rule.Meta()
	m.Verification = Verified
	m.VerifiedReleases = []string{"15.1"}
	return m
}

func verifiedCatalog(t testing.TB) *Catalog {
	var rs []Rule
	for _, r := range DefaultCatalog().rules {
		rs = append(rs, verifiedRule{r})
	}
	c, err := NewCatalog("test-verified", rs...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestGates(t *testing.T) {
	p := specExample()
	plan := mustPlan(t, p, WithCatalog(verifiedCatalog(t)))
	if s := setting(plan, "kern.maxfiles"); s == nil || s.Status != StatusChange {
		t.Errorf("verified low-risk runtime change: %+v", s)
	}
	if s := setting(plan, "kern.ipc.nmbclusters"); s != nil && s.Status == StatusChange {
		t.Errorf("medium risk applied under low max_risk: %+v", s)
	}
	if s := setting(plan, "net.inet.tcp.tcbhashsize"); s == nil || s.Status != StatusRecommend || hasIssue(plan, "reboot-not-allowed") == nil {
		t.Errorf("loader change without allow_reboot: %+v", s)
	}
	if plan.RebootRequired {
		t.Error("reboot required although no loader change is applied")
	}
	p.Constraints.AllowReboot = true
	p.Constraints.MaxRisk = RiskMedium
	plan = mustPlan(t, p, WithCatalog(verifiedCatalog(t)))
	if s := setting(plan, "net.inet.tcp.tcbhashsize"); s == nil || s.Status != StatusChange || !plan.RebootRequired {
		t.Errorf("allowed loader change: %+v", s)
	}
	if plan.Firewall.Status != StatusRecommend {
		t.Error("PF limits are never applied")
	}
	p.Constraints.MaxDescriptors = 1000
	if plan := mustPlan(t, p, WithCatalog(verifiedCatalog(t))); plan.Feasible || hasIssue(plan, "constraint-exceeded") == nil {
		t.Error("descriptor limit ignored")
	}
}

func TestReadOnlyAndAbsentKeys(t *testing.T) {
	p := specExample()
	c := p.Target.Sysctls["kern.ipc.maxsockets"]
	c.Writable, c.Tunable = false, false
	p.Target.Sysctls["kern.ipc.maxsockets"] = c
	delete(p.Target.Sysctls, "kern.ipc.soacceptqueue")
	plan := mustPlan(t, p)
	if hasIssue(plan, "read-only") == nil || hasIssue(plan, "key-absent") == nil {
		t.Errorf("%+v", plan.Issues)
	}
	if setting(plan, "kern.ipc.soacceptqueue") != nil {
		t.Error("setting for an absent key")
	}
}

func TestOutOfRange(t *testing.T) {
	p := specExample()
	p.Workload.Clients = 3_000_000_000
	p.Hardware.Memory.Physical = 1 << 50
	plan := mustPlan(t, p)
	if hasIssue(plan, "out-of-range") == nil {
		t.Errorf("int overflow not caught: %+v", setting(plan, "kern.maxfiles"))
	}
}

type fixedRuleNoRelease struct{ fixedRule }

func (f fixedRuleNoRelease) Meta() RuleMeta {
	m := f.fixedRule.Meta()
	m.VerifiedReleases = nil
	return m
}

type fixedRule struct {
	id, key string
	v       int64
	deps    []string
}

func (f fixedRule) ID() string { return f.id }
func (f fixedRule) Meta() RuleMeta {
	return RuleMeta{ID: f.id, Keys: []string{f.key}, DependsOn: f.deps, Verification: Verified, VerifiedReleases: []string{"15.1"}, Risk: RiskLow}
}
func (f fixedRule) Evaluate(e EvaluationContext) (RuleResult, error) {
	c := e.Profile.Target.Sysctls[f.key]
	return RuleResult{Settings: []Setting{{Key: f.key, Status: StatusChange, Before: c.Value, After: c.valueOf(uint64(f.v)), Phase: PhaseRuntime, Risk: RiskLow}}}, nil
}

func TestConflict(t *testing.T) {
	c, err := NewCatalog("t", fixedRule{id: "a", key: "kern.maxfiles", v: 200000}, fixedRule{id: "b", key: "kern.maxfiles", v: 300000})
	if err != nil {
		t.Fatal(err)
	}
	plan := mustPlan(t, specExample(), WithCatalog(c))
	if hasIssue(plan, "conflict") == nil {
		t.Fatal("conflict not reported")
	}
	for _, s := range plan.Settings {
		if s.Status == StatusChange {
			t.Errorf("conflicting setting applied: %+v", s)
		}
	}
	c, _ = NewCatalog("t", fixedRule{id: "a", key: "kern.maxfiles", v: 200000}, fixedRule{id: "b", key: "kern.maxfiles", v: 200000})
	if plan := mustPlan(t, specExample(), WithCatalog(c)); len(plan.Settings) != 1 || hasIssue(plan, "conflict") != nil {
		t.Errorf("agreeing rules: %+v", plan.Settings)
	}
}

func TestCatalogChecks(t *testing.T) {
	if _, err := NewCatalog("t", fixedRule{id: "a", deps: []string{"b"}}, fixedRule{id: "b", deps: []string{"a"}}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "cycle") {
		t.Errorf("cycle: %v", err)
	}
	if _, err := NewCatalog("t", fixedRule{id: "a", deps: []string{"zz"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown dep: %v", err)
	}
	if _, err := NewCatalog("t", fixedRule{id: "a"}, fixedRule{id: "a"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("duplicate: %v", err)
	}
	c, err := NewCatalog("t", fixedRule{id: "c", deps: []string{"a"}}, fixedRule{id: "b"}, fixedRule{id: "a"})
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, m := range c.Rules() {
		order = append(order, m.ID)
	}
	if strings.Join(order, ",") != "a,b,c" {
		t.Errorf("order %v", order)
	}
	verified := 0
	for _, m := range DefaultCatalog().Rules() {
		if m.Description == "" || m.Domain == "" || len(m.References) == 0 && m.ID != "mgmt.access" {
			t.Errorf("built-in rule %+v", m)
		}
		if m.Verification == Verified {
			verified++
			if strings.Join(m.VerifiedReleases, ",") != "14.5,15.1" {
				t.Errorf("%s verified for %v", m.ID, m.VerifiedReleases)
			}
		}
	}
	if verified != 7 {
		t.Errorf("%d verified rules", verified)
	}
	if _, err := NewCatalog("t", fixedRuleNoRelease{fixedRule{id: "a"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("verified for no release: %v", err)
	}
}

func TestHA(t *testing.T) {
	p := specExample()
	p.Workload.HAMode = HAActiveActive
	plan := mustPlan(t, p)
	if hasIssue(plan, "ha-n-minus-1") == nil || hasIssue(plan, "no-sync-interface") == nil {
		t.Errorf("%+v", plan.Issues)
	}
	p.Interfaces = append(p.Interfaces, InterfaceProfile{Name: "ix1.100", Role: IfSync})
	p.Hardware.Network = append(p.Hardware.Network, hw.NIC{Name: "ix1.100", Kind: hw.KindVLAN})
	if plan := mustPlan(t, p); hasIssue(plan, "no-sync-interface") != nil {
		t.Error("sync interface not seen")
	}
}

func TestInterfaceAndManagementChecks(t *testing.T) {
	p := specExample()
	p.Constraints.ProtectedInterfaces = nil
	p.Interfaces = append(p.Interfaces, InterfaceProfile{Name: "ghost0", Role: IfLAN})
	plan := mustPlan(t, p)
	if hasIssue(plan, "mgmt-unprotected") == nil || hasIssue(plan, "interface-missing") == nil || plan.Feasible {
		t.Errorf("%+v", plan.Issues)
	}
	if hasIssue(plan, "queues-unknown") != nil {
		t.Error("mgmt NIC without queues reported as data path")
	}
}

func TestReleaseRange(t *testing.T) {
	r := fixedRule{id: "a", key: "kern.maxfiles", v: 200000}
	c, _ := NewCatalog("t", releaseRule{r, 1400000, 1499999})
	plan := mustPlan(t, specExample(), WithCatalog(c))
	if len(plan.Settings) != 0 || hasIssue(plan, "rule-not-for-release") == nil {
		t.Errorf("%+v", plan)
	}
}

type releaseRule struct {
	fixedRule
	min, max int64
}

func (r releaseRule) Meta() RuleMeta {
	m := r.fixedRule.Meta()
	m.MinOSRelDate, m.MaxOSRelDate = r.min, r.max
	return m
}

func TestCapture(t *testing.T) {
	tr := sysctltest.New()
	tr.AddString("kern.osrelease", "15.1-RELEASE", sysctl.FlagRead)
	tr.AddInt("kern.osreldate", sysctl.KindInt, 1501000, sysctl.FlagRead)
	tr.AddString("kern.hostuuid", "00000000-0000-0000-0000-000000000000", sysctl.FlagRead)
	tr.AddString("hw.machine_arch", "amd64", sysctl.FlagRead)
	tr.AddInt("kern.maxfiles", sysctl.KindInt, 1000, sysctl.FlagRead|sysctl.FlagWrite|sysctl.FlagTunable)
	tr.AddInt("net.inet.tcp.tcbhashsize", sysctl.KindInt, 512, sysctl.FlagRead|sysctl.FlagTunable)
	tr.AddUint("vm.uma.socket.size", sysctl.KindUint32, 1024, sysctl.FlagRead)
	s, err := sysctl.New(sysctl.WithBackend(tr))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Capture(ctx, s, []string{"kern.maxfiles", "net.inet.tcp.tcbhashsize", "kern.nonexistent"})
	if err != nil {
		t.Fatal(err)
	}
	mf := c.Sysctls["kern.maxfiles"]
	tcb := c.Sysctls["net.inet.tcp.tcbhashsize"]
	if c.OSRelDate != 1501000 || !mf.Writable || !mf.Tunable || mf.Value.Int != 1000 || tcb.Writable || !tcb.Tunable || len(c.Sysctls) != 2 || c.ZoneSizes["socket"] != 1024 {
		t.Errorf("%+v", c)
	}
	names := CaptureNames(DefaultCatalog())
	for _, want := range []string{"kern.maxfiles", "net.inet.tcp.msl", "kstat.zfs.misc.arcstats.c_min"} {
		found := false
		for _, n := range names {
			found = found || n == want
		}
		if !found {
			t.Errorf("CaptureNames lacks %s", want)
		}
	}
}

func TestGoldenHostPlan(t *testing.T) {
	plan := mustPlan(t, hostProfile(t))
	got, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	const path = "testdata/golden/plan-api-gateway-host.json"
	if *update {
		os.MkdirAll("testdata/golden", 0o755)
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -run TestGolden -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("plan differs from %s; review and run go test -run TestGolden -update", path)
	}
	var back Plan
	if err := json.Unmarshal(got, &back); err != nil {
		t.Fatal(err)
	}
	if again, _ := json.MarshalIndent(back, "", "  "); !bytes.Equal(append(again, '\n'), got) {
		t.Error("plan JSON does not round-trip")
	}
}

func TestExplain(t *testing.T) {
	e := NewEngine()
	plan := mustPlan(t, hostProfile(t))
	x := e.Explain(plan)
	if !strings.Contains(x.Summary, "feasible") || len(x.Items) < len(plan.Settings) {
		t.Errorf("%+v", x.Summary)
	}
	found := false
	for _, it := range x.Items {
		found = found || it.Subject == "kern.ipc.soacceptqueue" && strings.HasPrefix(it.Text, "set ")
	}
	if !found {
		t.Error("soacceptqueue not explained")
	}
}

func TestCancel(t *testing.T) {
	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := NewEngine().Calculate(c, specExample()); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func FuzzCalculate(f *testing.F) {
	f.Add(uint64(25000), uint64(250000), uint64(125000), uint64(15000), uint32(800), uint32(1500), uint32(20), uint32(3000), uint32(16), uint64(64<<30))
	f.Add(uint64(0), uint64(0), uint64(0), uint64(0), uint32(0), uint32(0), uint32(0), uint32(0), uint32(0), uint64(0))
	f.Fuzz(func(t *testing.T, mbps, clients, backends, cps uint64, frame, mtu, rtt, bp, workers uint32, ram uint64) {
		p := synthetic(4, ram)
		p.Workload = Workload{IngressMbps: mbps, EgressMbps: mbps / 2, Clients: clients, Backends: backends, ConnectionsPerSecond: cps,
			MeanFrameBytes: frame, MTU: mtu, RTTMillis: rtt, HeadroomBasisPoints: bp, Workers: workers, PerFlowMbps: mbps / 4}
		plan, err := NewEngine().Calculate(ctx, p)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatal(err)
			}
			return
		}
		b := plan.Budget
		for _, e := range []Estimate{b.IngressPPS, b.Sockets, b.Descriptors, b.DescriptorsPerWorker, b.PFStates, b.MemoryTotal} {
			if e.Known && (e.Low > e.Expected || e.Expected > e.High) {
				t.Fatalf("unordered %+v", e)
			}
		}
		for _, s := range plan.Settings {
			if s.Status == StatusChange && (s.Risk != RiskLow || s.Phase != PhaseRuntime) {
				t.Fatalf("change past the gates: %+v", s)
			}
		}
	})
}

// TestAuditRecords keeps the catalog and the audit evidence in step: every
// verified rule has a record for each release it is verified for.
func TestAuditRecords(t *testing.T) {
	for _, m := range DefaultCatalog().Rules() {
		for _, rel := range m.VerifiedReleases {
			b, err := os.ReadFile("tests/results/" + rel + "/amd64/rule-audit.json")
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Release string `json:"release"`
				Rules   []struct {
					ID     string `json:"id"`
					Result string `json:"result"`
				} `json:"rules"`
			}
			if err := json.Unmarshal(b, &doc); err != nil || doc.Release != rel {
				t.Fatal(rel, err)
			}
			found := false
			for _, r := range doc.Rules {
				found = found || r.ID == m.ID && r.Result == "verified"
			}
			if !found {
				t.Errorf("%s: no audit record for %s", m.ID, rel)
			}
		}
	}
}
