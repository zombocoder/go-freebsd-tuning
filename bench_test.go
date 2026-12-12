package tuning

import (
	"errors"
	"os"
	"testing"
)

func bench(runs ...float64) Benchmark {
	b := Benchmark{SchemaVersion: "1", Tool: ToolHTTP, TargetFingerprint: "sha256:a", OSRelease: "15.1-RELEASE-p8",
		Workload: BenchmarkWorkload{Direction: "bidirectional", TLSCipher: "TLS_AES_128_GCM_SHA256", Connections: 20000, DurationSeconds: 60, WarmupSeconds: 10}}
	for _, r := range runs {
		b.Runs = append(b.Runs, BenchmarkRun{RequestsPerSecond: r, LatencyP50Micros: 1e6 / r, LatencyP95Micros: 2e6 / r, LatencyP99Micros: 4e6 / r})
	}
	return b
}

func TestBenchmarkFile(t *testing.T) {
	data, err := os.ReadFile("testdata/benchmark-http.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseBenchmark(data)
	if err != nil {
		t.Fatal(err)
	}
	s := b.Summary()
	if len(s) == 0 || s[0].Name != "throughput_mbps" || s[0].Median != 940 {
		t.Errorf("%+v", s)
	}
}

func TestBenchmarkValidate(t *testing.T) {
	for name, f := range map[string]func(*Benchmark){
		"schema":      func(b *Benchmark) { b.SchemaVersion = "2" },
		"tool":        func(b *Benchmark) { b.Tool = "ab" },
		"fingerprint": func(b *Benchmark) { b.TargetFingerprint = "" },
		"duration":    func(b *Benchmark) { b.Workload.DurationSeconds = 0 },
		"direction":   func(b *Benchmark) { b.Workload.Direction = "up" },
		"no runs":     func(b *Benchmark) { b.Runs = nil },
		"negative":    func(b *Benchmark) { b.Runs[0].CPUPercent = -1 },
		"percentiles": func(b *Benchmark) { b.Runs[0].LatencyP99Micros = 1 },
	} {
		b := bench(1000)
		f(&b)
		if err := b.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseBenchmark([]byte(`{"schema_version":"1","fabricated":true}`)); !errors.Is(err, ErrInvalid) {
		t.Error("unknown field accepted")
	}
}

func TestCompare(t *testing.T) {
	c, err := Compare(bench(1000, 1100, 1050), bench(1500, 1600, 1550))
	if err != nil {
		t.Fatal(err)
	}
	var rps, p99 MetricDelta
	for _, d := range c.Deltas {
		switch d.Name {
		case "requests_per_second":
			rps = d
		case "latency_p99_us":
			p99 = d
		}
	}
	if rps.Baseline != 1050 || rps.Result != 1550 || rps.ChangeBasisPoints != 4762 || !rps.Better || rps.Overlap {
		t.Errorf("%+v", rps)
	}
	if !p99.Better {
		t.Errorf("lower latency not better: %+v", p99)
	}
	if c2, _ := Compare(bench(1000), bench(1001)); len(c2.Issues) == 0 || c2.Issues[0].Code != "few-runs" {
		t.Errorf("%+v", c2.Issues)
	}
	// Non-equivalent workloads are refused.
	for name, f := range map[string]func(*Benchmark){
		"hardware":    func(b *Benchmark) { b.TargetFingerprint = "sha256:b" },
		"tool":        func(b *Benchmark) { b.Tool = ToolIperf3 },
		"cipher":      func(b *Benchmark) { b.Workload.TLSCipher = "TLS_CHACHA20_POLY1305_SHA256" },
		"connections": func(b *Benchmark) { b.Workload.Connections = 10 },
		"offloads":    func(b *Benchmark) { b.Workload.Offloads = []string{"TSO4"} },
	} {
		r := bench(1000)
		f(&r)
		if _, err := Compare(bench(1000), r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	a, b := bench(1000), bench(1000)
	a.Workload.Offloads, b.Workload.Offloads = []string{"LRO", "TSO4"}, []string{"TSO4", "LRO"}
	if _, err := Compare(a, b); err != nil {
		t.Errorf("offload order: %v", err)
	}
}

func TestCompareToPlan(t *testing.T) {
	plan := mustPlan(t, specExample())
	b := bench(10000, 11000, 12000)
	b.TargetFingerprint = plan.TargetFingerprint
	issues, err := CompareToPlan(plan, b)
	if err != nil {
		t.Fatal(err)
	}
	if hasCode(issues, "below-target") == nil || hasCode(issues, "measured") == nil || hasCode(issues, "other-hardware") != nil {
		t.Errorf("%+v", issues)
	}
	b.TargetFingerprint = "sha256:other"
	issues, _ = CompareToPlan(plan, b)
	if hasCode(issues, "other-hardware") == nil {
		t.Error("other hardware not flagged")
	}
}

func hasCode(is []Issue, code string) *Issue {
	for i := range is {
		if is[i].Code == code {
			return &is[i]
		}
	}
	return nil
}

func TestCheckPair(t *testing.T) {
	a := specExample()
	a.Workload.HAMode = HAActivePassive
	b := a
	b.Target.HostID = "sha256:peer"
	b.Hardware.Memory.Physical *= 2 // heterogeneous
	pa, pb := mustPlan(t, a), mustPlan(t, b)
	is := CheckPair(pa, pb)
	for _, i := range is {
		if i.Severity == SeverityError {
			t.Errorf("%+v", i)
		}
	}
	if hasCode(is, "heterogeneous") == nil || hasCode(is, "rolling-update") == nil {
		t.Errorf("%+v", is)
	}
	// Peer sized for less than the cluster, or the same host twice.
	c := b
	c.Workload.Clients /= 2
	if hasCode(CheckPair(pa, mustPlan(t, c)), "workload") == nil {
		t.Error("different loads accepted")
	}
	if hasCode(CheckPair(pa, pa), "same-host") == nil {
		t.Error("same host accepted")
	}
	// A node that cannot carry the load alone.
	small := b
	small.Hardware.Memory.Physical = 4 << 30
	ps := mustPlan(t, small)
	if ps.Feasible || hasCode(CheckPair(pa, ps), "failover") == nil {
		t.Error("infeasible peer accepted")
	}
	st := specExample()
	st.Workload.HAMode = HAStandalone
	if hasCode(CheckPair(mustPlan(t, st), mustPlan(t, st)), "not-ha") == nil {
		t.Error("standalone accepted")
	}
}
