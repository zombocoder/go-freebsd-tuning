package tuning

import (
	"fmt"
	"math"
	"slices"
	"sort"
)

// BenchmarkSchemaVersion is the version of the benchmark document.
const BenchmarkSchemaVersion = "1"

// BenchmarkTool names the program that produced a result.
type BenchmarkTool string

// Benchmark tools.
const (
	ToolIperf3   BenchmarkTool = "iperf3"
	ToolTRex     BenchmarkTool = "trex"
	ToolHTTP     BenchmarkTool = "http"    // an HTTP load generator (wrk, h2load, ...)
	ToolOpenSSL  BenchmarkTool = "openssl" // openssl speed
	ToolCounters BenchmarkTool = "counters"
)

// BenchmarkWorkload is what was measured. Two results are comparable
// only when their workloads are equal.
type BenchmarkWorkload struct {
	PacketBytes     uint32   `json:"packet_bytes,omitempty"`
	Direction       string   `json:"direction"` // rx, tx or bidirectional, seen from the system under test
	Protocol        string   `json:"protocol,omitempty"`
	TLSCipher       string   `json:"tls_cipher,omitempty"`
	Connections     uint64   `json:"connections,omitempty"`
	RequestBytes    uint64   `json:"request_bytes,omitempty"`
	ResponseBytes   uint64   `json:"response_bytes,omitempty"`
	WarmupSeconds   uint32   `json:"warmup_seconds"`
	DurationSeconds uint32   `json:"duration_seconds"`
	Offloads        []string `json:"offloads,omitempty"` // enabled NIC offloads
}

// BenchmarkRun is one repetition. Zero means not measured.
type BenchmarkRun struct {
	ThroughputMbps      float64 `json:"throughput_mbps,omitempty"`
	PacketsPerSecond    float64 `json:"packets_per_second,omitempty"`
	RequestsPerSecond   float64 `json:"requests_per_second,omitempty"`
	HandshakesPerSecond float64 `json:"handshakes_per_second,omitempty"`
	LatencyP50Micros    float64 `json:"latency_p50_us,omitempty"`
	LatencyP95Micros    float64 `json:"latency_p95_us,omitempty"`
	LatencyP99Micros    float64 `json:"latency_p99_us,omitempty"`
	DroppedPackets      float64 `json:"dropped_packets,omitempty"`
	Retransmits         float64 `json:"retransmits,omitempty"`
	CPUPercent          float64 `json:"cpu_percent,omitempty"` // of all CPUs
	MemoryBytes         float64 `json:"memory_bytes,omitempty"`
}

// Benchmark is an imported measurement of one system. The engine never
// produces one: it is evidence, kept apart from the computed budget.
type Benchmark struct {
	SchemaVersion     string            `json:"schema_version"`
	Tool              BenchmarkTool     `json:"tool"`
	ToolVersion       string            `json:"tool_version,omitempty"`
	TargetFingerprint string            `json:"target_fingerprint"` // Fingerprint of the system under test
	OSRelease         string            `json:"os_release"`
	Driver            string            `json:"driver,omitempty"`
	PlanID            string            `json:"plan_id,omitempty"` // the plan applied while measuring, if any
	Workload          BenchmarkWorkload `json:"workload"`
	Runs              []BenchmarkRun    `json:"runs"`
}

// metrics lists the run fields by name, in report order.
var metrics = []struct {
	name         string
	higherBetter bool
	get          func(BenchmarkRun) float64
}{
	{"throughput_mbps", true, func(r BenchmarkRun) float64 { return r.ThroughputMbps }},
	{"packets_per_second", true, func(r BenchmarkRun) float64 { return r.PacketsPerSecond }},
	{"requests_per_second", true, func(r BenchmarkRun) float64 { return r.RequestsPerSecond }},
	{"handshakes_per_second", true, func(r BenchmarkRun) float64 { return r.HandshakesPerSecond }},
	{"latency_p50_us", false, func(r BenchmarkRun) float64 { return r.LatencyP50Micros }},
	{"latency_p95_us", false, func(r BenchmarkRun) float64 { return r.LatencyP95Micros }},
	{"latency_p99_us", false, func(r BenchmarkRun) float64 { return r.LatencyP99Micros }},
	{"dropped_packets", false, func(r BenchmarkRun) float64 { return r.DroppedPackets }},
	{"retransmits", false, func(r BenchmarkRun) float64 { return r.Retransmits }},
	{"cpu_percent", false, func(r BenchmarkRun) float64 { return r.CPUPercent }},
	{"memory_bytes", false, func(r BenchmarkRun) float64 { return r.MemoryBytes }},
}

const maxRuns = 1000

// ParseBenchmark decodes a benchmark strictly (JSON or YAML) and checks
// it: known schema and tool, a fingerprint, a duration, 1 to 1000 runs of
// finite, non-negative values with ordered latency percentiles.
func ParseBenchmark(data []byte) (Benchmark, error) {
	var b Benchmark
	if err := parseStrict(data, &b); err != nil {
		return b, err
	}
	return b, b.Validate()
}

// Validate checks a benchmark; see ParseBenchmark.
func (b Benchmark) Validate() error {
	bad := func(f string, a ...any) error {
		return fmt.Errorf("%w: benchmark: "+f, append([]any{ErrInvalid}, a...)...)
	}
	switch {
	case b.SchemaVersion != BenchmarkSchemaVersion:
		return bad("schema %q", b.SchemaVersion)
	case !slices.Contains([]BenchmarkTool{ToolIperf3, ToolTRex, ToolHTTP, ToolOpenSSL, ToolCounters}, b.Tool):
		return bad("tool %q", b.Tool)
	case b.TargetFingerprint == "":
		return bad("target_fingerprint is required")
	case b.Workload.DurationSeconds == 0:
		return bad("duration_seconds is required")
	case !slices.Contains([]string{"rx", "tx", "bidirectional"}, b.Workload.Direction):
		return bad("direction %q", b.Workload.Direction)
	case len(b.Runs) == 0 || len(b.Runs) > maxRuns:
		return bad("%d runs; 1 to %d", len(b.Runs), maxRuns)
	}
	for i, r := range b.Runs {
		for _, m := range metrics {
			if v := m.get(r); math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1e18 {
				return bad("runs[%d].%s = %v", i, m.name, v)
			}
		}
		if (r.LatencyP95Micros != 0 && r.LatencyP50Micros > r.LatencyP95Micros) || (r.LatencyP99Micros != 0 && r.LatencyP95Micros > r.LatencyP99Micros) {
			return bad("runs[%d]: latency percentiles out of order", i)
		}
	}
	return nil
}

// MetricSummary summarizes one metric over the runs.
type MetricSummary struct {
	Name   string  `json:"name"`
	Median float64 `json:"median"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
}

// Summary returns the median, minimum and maximum of every metric
// measured in all runs.
func (b Benchmark) Summary() []MetricSummary {
	var out []MetricSummary
	for _, m := range metrics {
		vs := make([]float64, 0, len(b.Runs))
		for _, r := range b.Runs {
			if v := m.get(r); v != 0 {
				vs = append(vs, v)
			}
		}
		if len(vs) == 0 || len(vs) != len(b.Runs) {
			continue
		}
		sort.Float64s(vs)
		med := vs[len(vs)/2]
		if len(vs)%2 == 0 {
			med = (vs[len(vs)/2-1] + vs[len(vs)/2]) / 2
		}
		out = append(out, MetricSummary{Name: m.name, Median: med, Min: vs[0], Max: vs[len(vs)-1]})
	}
	return out
}

// MetricDelta compares one metric of two results.
type MetricDelta struct {
	Name     string  `json:"name"`
	Baseline float64 `json:"baseline"` // median
	Result   float64 `json:"result"`   // median
	// ChangeBasisPoints is (result - baseline) / baseline in 1/10000.
	ChangeBasisPoints int64 `json:"change_basis_points"`
	// Better is true when the change is an improvement (higher rate,
	// lower latency, drops, CPU or memory).
	Better bool `json:"better"`
	// Overlap is true when the two ranges of runs overlap: the change may
	// be noise.
	Overlap bool `json:"overlap"`
}

// Comparison is the result of Compare.
type Comparison struct {
	Deltas []MetricDelta `json:"deltas"`
	Issues []Issue       `json:"issues"`
}

// Compare compares a result with a baseline of the same workload on the
// same hardware, typically before and after applying a plan. It refuses
// (ErrInvalid, listing every difference) when the tool, hardware,
// release, driver or workload differ, since such numbers do not compare.
func Compare(baseline, result Benchmark) (Comparison, error) {
	c := Comparison{Deltas: []MetricDelta{}, Issues: []Issue{}}
	for _, b := range []Benchmark{baseline, result} {
		if err := b.Validate(); err != nil {
			return c, err
		}
	}
	var diff []string
	if baseline.Tool != result.Tool {
		diff = append(diff, "tool")
	}
	if baseline.TargetFingerprint != result.TargetFingerprint {
		diff = append(diff, "hardware")
	}
	if baseline.Driver != result.Driver {
		diff = append(diff, "driver")
	}
	if !sameWorkload(baseline.Workload, result.Workload) {
		diff = append(diff, "workload")
	}
	if len(diff) > 0 {
		return c, fmt.Errorf("%w: results are not equivalent (%v differ)", ErrInvalid, diff)
	}
	if baseline.OSRelease != result.OSRelease {
		c.Issues = append(c.Issues, Issue{Severity: SeverityWarning, Code: "release-differs", Path: "os_release",
			Message: fmt.Sprintf("baseline on %q, result on %q: the kernel changed too", baseline.OSRelease, result.OSRelease)})
	}
	for _, b := range []Benchmark{baseline, result} {
		if len(b.Runs) < 3 {
			c.Issues = append(c.Issues, Issue{Severity: SeverityWarning, Code: "few-runs", Path: "runs",
				Message: fmt.Sprintf("%d run(s): run-to-run variation is unknown; use at least 3", len(b.Runs))})
			break
		}
	}
	rs := map[string]MetricSummary{}
	for _, s := range result.Summary() {
		rs[s.Name] = s
	}
	for _, bs := range baseline.Summary() {
		r, ok := rs[bs.Name]
		if !ok {
			continue
		}
		d := MetricDelta{Name: bs.Name, Baseline: bs.Median, Result: r.Median, Overlap: r.Min <= bs.Max && bs.Min <= r.Max}
		if bs.Median > 0 {
			d.ChangeBasisPoints = int64(math.Round((r.Median - bs.Median) / bs.Median * 10000))
		}
		for _, m := range metrics {
			if m.name == bs.Name {
				d.Better = (r.Median > bs.Median) == m.higherBetter && r.Median != bs.Median
			}
		}
		c.Deltas = append(c.Deltas, d)
	}
	return c, nil
}

func sameWorkload(a, b BenchmarkWorkload) bool {
	return slices.Equal(sortedCopy(a.Offloads), sortedCopy(b.Offloads)) &&
		a.PacketBytes == b.PacketBytes && a.Direction == b.Direction && a.Protocol == b.Protocol &&
		a.TLSCipher == b.TLSCipher && a.Connections == b.Connections && a.RequestBytes == b.RequestBytes &&
		a.ResponseBytes == b.ResponseBytes && a.WarmupSeconds == b.WarmupSeconds && a.DurationSeconds == b.DurationSeconds
}

// CompareToPlan sets a benchmark of the planned system beside the plan's
// workload targets. It reports, as measured evidence, where the median
// falls short of a target; it never changes the plan, and a result that
// meets the targets is no guarantee beyond the measured workload.
func CompareToPlan(p Plan, b Benchmark) ([]Issue, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	issues := []Issue{{Severity: SeverityInfo, Code: "measured", Path: "benchmark",
		Message: "measured evidence from " + string(b.Tool) + "; the plan's computed limits are unchanged"}}
	if b.TargetFingerprint != p.TargetFingerprint {
		issues = append(issues, Issue{Severity: SeverityWarning, Code: "other-hardware", Path: "benchmark.target_fingerprint",
			Message: "measured on other hardware than the plan's target: not evidence for this plan"})
	}
	if b.PlanID != "" && b.PlanID != p.ID {
		issues = append(issues, Issue{Severity: SeverityWarning, Code: "other-plan", Path: "benchmark.plan_id",
			Message: "measured with another plan applied"})
	}
	med := map[string]float64{}
	for _, s := range b.Summary() {
		med[s.Name] = s.Median
	}
	w := p.Workload
	for _, t := range []struct {
		metric, label string
		target        uint64
	}{
		{"throughput_mbps", "Mbit/s", max(w.IngressMbps, w.EgressMbps)},
		{"requests_per_second", "requests/s", w.RequestsPerSecond},
		{"handshakes_per_second", "TLS handshakes/s", w.TLSHandshakesPerSecond},
	} {
		m, ok := med[t.metric]
		if !ok || t.target == 0 {
			continue
		}
		sev, code, verb := SeverityInfo, "meets-target", "meets"
		if m < float64(t.target) {
			sev, code, verb = SeverityWarning, "below-target", "is below"
		}
		issues = append(issues, Issue{Severity: sev, Code: code, Path: "benchmark." + t.metric,
			Message: fmt.Sprintf("measured median %.0f %s %s the target %d", m, t.label, verb, t.target)})
	}
	return issues, nil
}
