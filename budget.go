package tuning

import (
	"errors"
	"fmt"
	"math/bits"
	"strconv"
)

// Estimate is a computed demand as a range. Low assumes the favorable
// case, Expected the stated workload with headroom, High the unfavorable
// case the plan must still survive. When Known is false the inputs were
// missing and the numbers are zero.
type Estimate struct {
	Known    bool   `json:"known"`
	Low      uint64 `json:"low,omitempty"`
	Expected uint64 `json:"expected,omitempty"`
	High     uint64 `json:"high,omitempty"`
	Unit     string `json:"unit"`
	Basis    string `json:"basis"` // the formula, in words
}

func est(unit, basis string, low, exp, high uint64) Estimate {
	return Estimate{Known: true, Low: low, Expected: exp, High: high, Unit: unit, Basis: basis}
}

func unknownEst(unit, why string) Estimate { return Estimate{Unit: unit, Basis: why} }

// MemoryItem is one consumer in the memory budget.
type MemoryItem struct {
	Name  string   `json:"name"`
	Bytes Estimate `json:"bytes"`
}

// ResourceBudget is what the workload needs from the machine. These are
// resource estimates, not sysctl values and not throughput promises.
type ResourceBudget struct {
	IngressPPS           Estimate     `json:"ingress_pps"`   // wire packets/s arriving from clients
	EgressPPS            Estimate     `json:"egress_pps"`    // wire packets/s leaving to clients
	ProcessedPPS         Estimate     `json:"processed_pps"` // all packets the stack handles, every leg
	Sockets              Estimate     `json:"sockets"`
	TimeWait             Estimate     `json:"time_wait"` // connections in TIME_WAIT, tracked separately
	Descriptors          Estimate     `json:"descriptors"`
	DescriptorsPerWorker Estimate     `json:"descriptors_per_worker"`
	PFStates             Estimate     `json:"pf_states"`
	BDPPerFlow           Estimate     `json:"bdp_per_flow"`
	Memory               []MemoryItem `json:"memory"`
	MemoryTotal          Estimate     `json:"memory_total"`
	PhysicalMemory       uint64       `json:"physical_memory"`
	UsableCPUs           int          `json:"usable_cpus"`
	PPSPerCPU            Estimate     `json:"pps_per_cpu"`
	RequestsPerCPU       Estimate     `json:"requests_per_cpu"`
	HandshakesPerCPU     Estimate     `json:"handshakes_per_cpu"`
}

// Defaults the planner assumes when the profile is silent. Each use is
// recorded as an Assumption.
const (
	defaultHeadroomBP       = 3000 // 30%
	defaultSocketReserve    = 4096
	defaultFDSystemReserve  = 2048
	defaultFDWorkerReserve  = 256
	defaultMTU              = 1500
	minFrame                = 64
	ethernetOverhead        = 18 // header 14 + FCS 4
	wireOverhead            = 20 // preamble, SFD, inter-frame gap
	vlanTag                 = 4
	defaultMSLMillis        = 30000
	pfFinWaitSeconds        = 45 // pf.conf(5) tcp.finwait default
	pfClosedSeconds         = 90 // pf.conf(5) tcp.closed default
	defaultRingDescriptors  = 1024
	highRingDescriptors     = 4096
	defaultSendSpace        = 32768
	defaultRecvSpace        = 65536
	listenBurstMillis       = 1000
	tcbHashLoadFactor       = 4
	sockbufClusterOverheadN = 2048 + 256 // MCLBYTES + MSIZE
	sockbufClusterOverheadD = 2048       // MCLBYTES
)

// Per-connection memory the kernel does not expose; ranges are planning
// assumptions and listed in every plan that uses them.
var (
	tlsSessionBytes = [3]uint64{16 << 10, 32 << 10, 64 << 10}
	proxyConnBytes  = [3]uint64{4 << 10, 16 << 10, 64 << 10}
)

// Fallback kernel object sizes when the target capabilities lack
// vm.uma.<zone>.size: FreeBSD 15.1 amd64 values rounded up by half.
var fallbackZoneSizes = map[string]uint64{
	"socket": 1536, "tcp_inpcb": 1956, "pf_states": 576, "pf_state_keys": 216, "mbuf": 256, "mbuf_cluster": 2048,
}

// budgetSysctls are read by the budget itself.
var budgetSysctls = []string{
	"net.inet.tcp.msl", "net.inet.tcp.sendspace", "net.inet.tcp.recvspace",
	"net.inet.ip.portrange.first", "net.inet.ip.portrange.last",
	"kstat.zfs.misc.arcstats.c_min", "kstat.zfs.misc.arcstats.c_max",
}

// errOverflow is returned when a budget does not fit in 64 bits.
var errOverflow = errors.New("budget arithmetic overflows")

// calc does checked arithmetic; the first overflow sticks.
type calc struct{ err error }

func (c *calc) mul(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 {
		c.err = errOverflow
		return 0
	}
	return lo
}

func (c *calc) add(vs ...uint64) uint64 {
	var s uint64
	for _, v := range vs {
		var carry uint64
		s, carry = bits.Add64(s, v, 0)
		if carry != 0 {
			c.err = errOverflow
			return 0
		}
	}
	return s
}

// ceilDiv returns ceil(a*b/d) without intermediate overflow of a*b.
func (c *calc) ceilMulDiv(a, b, d uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi >= d {
		c.err = errOverflow
		return 0
	}
	q, r := bits.Div64(hi, lo, d)
	if r != 0 {
		q = c.add(q, 1)
	}
	return q
}

// headroom returns ceil(v * (1 + bp/10000)).
func (c *calc) headroom(v uint64, bp uint32) uint64 {
	return c.ceilMulDiv(v, 10000+uint64(bp), 10000)
}

// budgetInput is the profile plus what the planner had to assume.
type budgetInput struct {
	p           Profile
	assumptions map[string]Assumption
	issues      []Issue
}

func (b *budgetInput) assume(id, value, reason string) {
	if b.assumptions == nil {
		b.assumptions = map[string]Assumption{}
	}
	b.assumptions[id] = Assumption{ID: id, Value: value, Reason: reason}
}

func (b *budgetInput) issue(sev Severity, code, path, format string, args ...any) {
	b.issues = append(b.issues, Issue{Severity: sev, Code: code, Path: path, Message: fmt.Sprintf(format, args...)})
}

func (b *budgetInput) capUint(name string, def uint64, why string) uint64 {
	if s, ok := b.p.Target.Sysctls[name]; ok {
		if v, ok := s.Uint(); ok && v > 0 {
			return v
		}
	}
	b.assume(name, strconv.FormatUint(def, 10), why)
	return def
}

func (b *budgetInput) zone(name string) uint64 {
	if v, ok := b.p.Target.ZoneSizes[name]; ok && v > 0 {
		return v
	}
	v := fallbackZoneSizes[name]
	b.assume("zone."+name, strconv.FormatUint(v, 10)+" bytes", "target capabilities lack vm.uma."+name+".size; FreeBSD 15.1 amd64 size plus 50%")
	return v
}

func u64(n int) uint64 { return uint64(max(n, 0)) }

// computeBudget derives the resource budget. It returns errOverflow if
// any figure does not fit in 64 bits.
func computeBudget(b *budgetInput) (ResourceBudget, error) {
	var c calc
	w := b.p.Workload
	var r ResourceBudget

	bp := w.HeadroomBasisPoints
	if bp == 0 {
		bp = defaultHeadroomBP
		b.assume("headroom", "30%", "workload.headroom_basis_points not given")
	}
	legs := uint64(1)
	switch w.ProxyMode {
	case ProxyHTTP, ProxyTCP:
		legs = 2
	case ProxyForward:
	default:
		if b.p.Role == RoleAPIGateway {
			legs = 2
			b.assume("proxy_mode", string(ProxyHTTP), "workload.proxy_mode not given; an API gateway proxies")
		}
	}

	// Packet rates.
	vlan := uint64(0)
	for _, i := range b.p.Interfaces {
		if len(i.VLANs) > 0 && (i.Role == IfWAN || i.Role == IfLAN) {
			vlan = vlanTag
		}
	}
	mtu := uint64(w.MTU)
	if mtu == 0 {
		mtu = defaultMTU
		b.assume("mtu", "1500", "workload.mtu not given")
	}
	maxFrame := mtu + ethernetOverhead + vlan
	minWire := uint64(minFrame) + vlan + wireOverhead
	maxWire := maxFrame + wireOverhead
	meanWire := minWire
	meanBasis := "mean frame unknown: expected uses minimum-size frames"
	if w.MeanFrameBytes > 0 {
		meanWire = uint64(w.MeanFrameBytes) + vlan + wireOverhead
		meanBasis = "mean frame " + strconv.FormatUint(uint64(w.MeanFrameBytes), 10) + " B"
	} else if w.IngressMbps > 0 || w.EgressMbps > 0 {
		b.issue(SeverityWarning, "frame-size-unknown", "workload.mean_frame_bytes", "mean frame size not given; expected packet rates assume minimum-size frames")
	}
	pps := func(mbps uint64, label string) Estimate {
		if mbps == 0 {
			return unknownEst("packets/s", label+" bandwidth not given")
		}
		bps := c.mul(mbps, 1_000_000)
		return est("packets/s", "bits/s / (8 x (frame + 20)); "+meanBasis,
			c.ceilMulDiv(bps, 1, 8*maxWire), c.ceilMulDiv(bps, 1, 8*meanWire), c.ceilMulDiv(bps, 1, 8*minWire))
	}
	r.IngressPPS = pps(w.IngressMbps, "ingress")
	r.EgressPPS = pps(w.EgressMbps, "egress")
	if r.IngressPPS.Known || r.EgressPPS.Known {
		r.ProcessedPPS = est("packets/s", fmt.Sprintf("(ingress + egress) x %d legs", legs),
			c.mul(c.add(r.IngressPPS.Low, r.EgressPPS.Low), legs),
			c.mul(c.add(r.IngressPPS.Expected, r.EgressPPS.Expected), legs),
			c.mul(c.add(r.IngressPPS.High, r.EgressPPS.High), legs))
	} else {
		r.ProcessedPPS = unknownEst("packets/s", "no bandwidth given")
	}

	// Connections.
	conns := c.add(w.Clients, w.Backends)
	if legs == 1 {
		conns = w.Clients // forwarding: no local sockets per flow
	}
	reserve := uint64(defaultSocketReserve)
	b.assume("socket_reserve", "4096", "sockets for the system, listeners and management")
	if w.Clients == 0 && w.Backends == 0 {
		b.issue(SeverityError, "concurrency-unknown", "workload.clients", "concurrent clients or backends are required to size sockets, descriptors and states")
		r.Sockets = unknownEst("sockets", "concurrency not given")
		r.Descriptors = unknownEst("descriptors", "concurrency not given")
		r.DescriptorsPerWorker = unknownEst("descriptors", "concurrency not given")
	} else {
		base := c.add(conns, reserve)
		exp := c.headroom(base, bp)
		r.Sockets = est("sockets", "ceil((clients + backends + reserve) x headroom)", base, exp, exp)

		sys := uint64(defaultFDSystemReserve)
		b.assume("fd_system_reserve", "2048", "descriptors outside the proxy (daemons, logs, management)")
		r.Descriptors = est("descriptors", "sockets + system reserve", c.add(base, sys), c.add(exp, sys), c.add(exp, sys))
		workers := uint64(w.Workers)
		if workers == 0 {
			workers = 1
			b.assume("workers", "1", "workload.workers not given: one process holds every connection")
		}
		perLow := c.ceilMulDiv(conns, 1, workers)
		perExp := c.headroom(perLow, bp)
		wr := uint64(defaultFDWorkerReserve)
		b.assume("fd_worker_reserve", "256", "listeners, logs and backends' control sockets per worker")
		r.DescriptorsPerWorker = est("descriptors", "ceil(connections / workers x headroom) + worker reserve", c.add(perLow, wr), c.add(perExp, wr), c.add(perExp, wr))
	}

	msl := b.capUint("net.inet.tcp.msl", defaultMSLMillis, "maximum segment lifetime, ms")
	if w.ConnectionsPerSecond > 0 {
		tw := c.ceilMulDiv(c.mul(w.ConnectionsPerSecond, 2*msl), 1, 1000)
		r.TimeWait = est("connections", "connections/s x 2 x MSL", tw, tw, c.mul(tw, legs))
		first := b.capUint("net.inet.ip.portrange.first", 10000, "ephemeral port range start")
		last := b.capUint("net.inet.ip.portrange.last", 65535, "ephemeral port range end")
		if legs == 2 && last > first && tw > last-first {
			b.issue(SeverityWarning, "ephemeral-ports", "net.inet.ip.portrange", "%d connections in TIME_WAIT exceed the %d ephemeral ports towards a single backend address; spread backends or reuse connections", tw, last-first)
		}
	} else {
		r.TimeWait = unknownEst("connections", "connections/s not given")
	}

	// PF states: one per flow per leg, plus closing flows still held.
	if w.Clients > 0 || w.Backends > 0 {
		flows := conns
		churn := c.mul(w.ConnectionsPerSecond, legs)
		low := c.add(flows, c.mul(churn, pfFinWaitSeconds))
		r.PFStates = est("states", "(flows + new connections/s x legs x closing timeout) x headroom; tcp.finwait 45 s, tcp.closed 90 s",
			low, c.headroom(low, bp), c.headroom(c.add(flows, c.mul(churn, pfClosedSeconds)), bp))
		if w.ConnectionsPerSecond == 0 {
			b.issue(SeverityWarning, "cps-unknown", "workload.connections_per_second", "connections per second not given; PF states exclude closing connections")
		}
	} else {
		r.PFStates = unknownEst("states", "concurrency not given")
	}

	// Bandwidth-delay product of one flow.
	if w.PerFlowMbps > 0 && w.RTTMillis > 0 {
		bdp := c.ceilMulDiv(c.mul(w.PerFlowMbps, 1_000_000), uint64(w.RTTMillis), 8000)
		r.BDPPerFlow = est("bytes", "per-flow bits/s x RTT / 8", bdp, bdp, bdp)
	} else {
		r.BDPPerFlow = unknownEst("bytes", "per-flow rate or RTT not given: TCP autotuning is kept")
	}

	// Memory.
	r.PhysicalMemory = b.p.Hardware.Memory.Physical
	add := func(name, unit string, e Estimate) {
		if e.Known {
			r.Memory = append(r.Memory, MemoryItem{Name: name, Bytes: e})
		}
	}
	if r.Sockets.Known {
		per := c.add(b.zone("socket"), b.zone("tcp_inpcb"))
		add("sockets", "bytes", est("bytes", "sockets x (socket + tcp_inpcb item size)", c.mul(r.Sockets.Low, per), c.mul(r.Sockets.Expected, per), c.mul(r.Sockets.High, per)))
	}
	if r.PFStates.Known && b.p.Role != RoleNAS {
		per := c.add(b.zone("pf_states"), c.mul(2, b.zone("pf_state_keys")))
		add("pf_states", "bytes", est("bytes", "states x (pf_states + 2 x pf_state_keys item size)", c.mul(r.PFStates.Low, per), c.mul(r.PFStates.Expected, per), c.mul(r.PFStates.High, per)))
	}
	if conns > 0 && legs == 2 {
		send := b.capUint("net.inet.tcp.sendspace", defaultSendSpace, "initial send buffer")
		recv := b.capUint("net.inet.tcp.recvspace", defaultRecvSpace, "initial receive buffer")
		perConn := c.add(send, recv)
		msg := c.add(w.MeanRequestBytes, w.MeanResponseBytes)
		if msg > 0 && msg < perConn {
			perConn = msg
		} else if msg == 0 {
			b.issue(SeverityWarning, "message-size-unknown", "workload.mean_request_bytes", "request and response sizes not given; the high memory case assumes every connection fills its initial socket buffers")
		}
		inflight := uint64(0)
		if w.RTTMillis > 0 && (w.IngressMbps > 0 || w.EgressMbps > 0) {
			// Little's law: bytes in kernel buffers ~ throughput x time held (one RTT), on both legs.
			inflight = c.ceilMulDiv(c.mul(c.add(w.IngressMbps, w.EgressMbps), 1_000_000), c.mul(uint64(w.RTTMillis), legs), 8000)
		}
		high := c.mul(conns, perConn)
		add("socket_buffers", "bytes", est("bytes", "low/expected: throughput x RTT x legs; high: connections x min(message, initial buffers)", inflight, max(inflight, high/4), max(inflight, high)))
	}
	if queues := c.nicQueues(b); queues > 0 {
		per := c.add(b.zone("mbuf_cluster"), b.zone("mbuf"))
		b.assume("ring_descriptors", "1024 expected, 4096 high", "descriptors per NIC queue; drivers differ")
		add("nic_rings", "bytes", est("bytes", "queues x descriptors x (cluster + mbuf)",
			c.mul(c.mul(queues, defaultRingDescriptors), per), c.mul(c.mul(queues, defaultRingDescriptors), per), c.mul(c.mul(queues, highRingDescriptors), per)))
	}
	if w.TLSTermination && w.Clients > 0 {
		b.assume("tls_session_bytes", "16/32/64 KiB", "memory per TLS session including record buffers")
		add("tls", "bytes", est("bytes", "clients x TLS session size", c.mul(w.Clients, tlsSessionBytes[0]), c.mul(w.Clients, tlsSessionBytes[1]), c.mul(w.Clients, tlsSessionBytes[2])))
	}
	if conns > 0 && legs == 2 {
		b.assume("proxy_conn_bytes", "4/16/64 KiB", "proxy heap per connection")
		add("proxy", "bytes", est("bytes", "connections x proxy heap per connection", c.mul(conns, proxyConnBytes[0]), c.mul(conns, proxyConnBytes[1]), c.mul(conns, proxyConnBytes[2])))
	}
	// The ARC shrinks under memory pressure down to c_min, so only c_min
	// is committed; its ceiling is checked against the rest below.
	arcMax := uint64(0)
	if s, ok := b.p.Target.Sysctls["kstat.zfs.misc.arcstats.c_max"]; ok {
		arcMax, _ = s.Uint()
	}
	if s, ok := b.p.Target.Sysctls["kstat.zfs.misc.arcstats.c_min"]; ok {
		if v, ok := s.Uint(); ok && v > 0 {
			add("zfs_arc_min", "bytes", est("bytes", "kstat.zfs.misc.arcstats.c_min (the ARC does not shrink below it)", v, v, v))
		}
	} else if arcMax > 0 {
		b.issue(SeverityWarning, "arc-min-unknown", "kstat.zfs.misc.arcstats.c_min", "ZFS is present but its ARC minimum is unknown; it is not in the budget")
	}
	res := b.p.Constraints.ReservedMemoryBytes
	if res == 0 {
		res = max(2<<30, r.PhysicalMemory/16)
		b.assume("reserved_memory", strconv.FormatUint(res, 10)+" bytes", "constraints.reserved_memory_bytes not given: max(2 GiB, RAM / 16) for the kernel, OS and services")
	}
	add("reserve", "bytes", est("bytes", "kernel, OS and other services", res, res, res))
	var lo, ex, hi uint64
	for _, m := range r.Memory {
		lo, ex, hi = c.add(lo, m.Bytes.Low), c.add(ex, m.Bytes.Expected), c.add(hi, m.Bytes.High)
	}
	r.MemoryTotal = est("bytes", "sum of memory items", lo, ex, hi)
	if arcMax > 0 && r.PhysicalMemory > 0 {
		var arcMin uint64
		for _, m := range r.Memory {
			if m.Name == "zfs_arc_min" {
				arcMin = m.Bytes.High
			}
		}
		if c.add(hi-arcMin, arcMax) > r.PhysicalMemory {
			b.issue(SeverityWarning, "arc-competes", "kstat.zfs.misc.arcstats.c_max",
				"the ZFS ARC may grow to %d bytes and must shrink when the network needs memory; cap it (vfs.zfs.arc.max) to leave room for the high case", arcMax)
		}
	}
	switch {
	case r.PhysicalMemory == 0:
		b.issue(SeverityError, "memory-unknown", "hardware.memory", "physical memory is unknown; no memory budget can be justified")
	case hi > r.PhysicalMemory:
		b.issue(SeverityError, "memory-overcommit", "budget.memory_total", "high-case memory %d bytes exceeds physical memory %d bytes", hi, r.PhysicalMemory)
	case ex > r.PhysicalMemory/10*8:
		b.issue(SeverityWarning, "memory-tight", "budget.memory_total", "expected memory %d bytes is above 80%% of physical memory %d bytes", ex, r.PhysicalMemory)
	}

	// CPU: demand per usable CPU. Capacity needs a benchmark.
	if usable, ok := b.p.Hardware.CPU.Usable.Get(); ok && len(usable) > 0 {
		r.UsableCPUs = len(usable)
	} else if b.p.Hardware.CPU.Logical > 0 {
		r.UsableCPUs = b.p.Hardware.CPU.Logical
		b.issue(SeverityWarning, "usable-cpus-unknown", "hardware.cpu.usable", "usable CPU set unknown; using all logical CPUs")
	}
	if n := u64(r.UsableCPUs); n > 0 {
		perCPU := func(e Estimate) Estimate {
			if !e.Known {
				return e
			}
			return est(e.Unit, e.Unit+" / usable CPUs", c.ceilMulDiv(e.Low, 1, n), c.ceilMulDiv(e.Expected, 1, n), c.ceilMulDiv(e.High, 1, n))
		}
		r.PPSPerCPU = perCPU(r.ProcessedPPS)
		r.RequestsPerCPU = perCPU(rateEst("requests/s", w.RequestsPerSecond, bp, &c))
		r.HandshakesPerCPU = perCPU(rateEst("handshakes/s", w.TLSHandshakesPerSecond, bp, &c))
		b.issue(SeverityInfo, "cpu-needs-benchmark", "budget.pps_per_cpu", "per-CPU demand is reported; whether the CPUs can carry it needs a benchmark on this hardware")
	} else {
		b.issue(SeverityError, "cpus-unknown", "hardware.cpu", "CPU inventory missing")
	}
	return r, c.err
}

func rateEst(unit string, v uint64, bp uint32, c *calc) Estimate {
	if v == 0 {
		return unknownEst(unit, "not given")
	}
	return est(unit, "rate x headroom", v, c.headroom(v, bp), c.headroom(v, bp))
}

// nicQueues sums the RX and TX queues of the data-path NICs (or of all
// device NICs when no roles are given), assuming one pair per usable CPU
// when a driver does not report them.
func (c *calc) nicQueues(b *budgetInput) uint64 {
	roles := map[string]InterfaceRole{}
	for _, i := range b.p.Interfaces {
		roles[i.Name] = i.Role
	}
	var total uint64
	for _, n := range b.p.Hardware.Network {
		if n.Kind != "device" {
			continue
		}
		if len(roles) > 0 && roles[n.Name] != IfWAN && roles[n.Name] != IfLAN {
			continue
		}
		rx, okR := n.Queues.RX.Get()
		tx, okT := n.Queues.TX.Get()
		if !okR || !okT {
			cpus := 1
			if u, ok := b.p.Hardware.CPU.Usable.Get(); ok && len(u) > 0 {
				cpus = len(u)
			}
			rx, tx = cpus, cpus
			b.assume("queues."+n.Name, strconv.Itoa(cpus)+" RX + "+strconv.Itoa(cpus)+" TX", "driver does not report queues; one pair per usable CPU")
		}
		total = c.add(total, u64(rx), u64(tx))
	}
	return total
}
