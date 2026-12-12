package tuning

import (
	"fmt"
	"math/bits"
	"strings"
)

// CatalogVersion is the version of the built-in rule set.
const CatalogVersion = "2026.12.0"

// auditedReleases are the releases whose kernel source the verified rules
// were checked against; see docs/rule-audit.md.
var auditedReleases = []string{"14.5", "15.1"}

// DefaultCatalog returns the built-in rules. A rule is Verified only for
// the releases whose kernel handler, range and phase were checked (see
// docs/rule-audit.md); elsewhere, and for the advisory rules, it only
// recommends.
func DefaultCatalog() *Catalog {
	c, err := NewCatalog(CatalogVersion,
		raiseRule{
			meta: RuleMeta{ID: "fd.maxfiles", Domain: "fd", Keys: []string{"kern.maxfiles"}, Verification: Verified, VerifiedReleases: auditedReleases, Risk: RiskLow,
				Description: "system-wide descriptor limit covers every socket plus a system reserve",
				// SYSCTL_INT CTLFLAG_RWTUN: any value at runtime; at boot clamped to 64 files per MB of RAM.
				References: []string{"sys/kern/kern_descrip.c:SYSCTL_INT(kern.maxfiles)", "sys/kern/subr_param.c:init_param2"}},
			key: "kern.maxfiles",
			need: func(e EvaluationContext) (uint64, string, bool) {
				return e.Budget.Descriptors.High, "descriptors (high case): " + e.Budget.Descriptors.Basis, e.Budget.Descriptors.Known
			},
			limit: func(e EvaluationContext) uint64 { return e.Profile.Constraints.MaxDescriptors },
		},
		raiseRule{
			meta: RuleMeta{ID: "fd.maxfilesperproc", Domain: "fd", Keys: []string{"kern.maxfilesperproc"}, DependsOn: []string{"fd.maxfiles"}, Verification: Verified, VerifiedReleases: auditedReleases, Risk: RiskLow,
				Description: "per-process descriptor limit covers the busiest worker, never the aggregate",
				// SYSCTL_INT CTLFLAG_RWTUN; boot default is 9/10 of kern.maxfiles.
				References: []string{"sys/kern/kern_descrip.c:SYSCTL_INT(kern.maxfilesperproc)", "sys/kern/subr_param.c:init_param2"}},
			key: "kern.maxfilesperproc",
			need: func(e EvaluationContext) (uint64, string, bool) {
				d := e.Budget.DescriptorsPerWorker
				return d.High, "descriptors per worker (high case): " + d.Basis, d.Known
			},
			below: "kern.maxfiles",
			process: func(e EvaluationContext, need uint64) *ProcessLimit {
				return &ProcessLimit{Resource: "nofile", Soft: need, Hard: need, Status: StatusRecommend,
					Reason: "each proxy worker needs this many descriptors; set it in the service's login class or rc script"}
			},
		},
		raiseRule{
			meta: RuleMeta{ID: "sockets.maxsockets", Domain: "sockets", Keys: []string{"kern.ipc.maxsockets"}, DependsOn: []string{"fd.maxfiles"}, Verification: Verified, VerifiedReleases: auditedReleases, Risk: RiskLow,
				Description: "socket zone limit covers the socket budget",
				// sysctl_maxsockets accepts only increases, and only up to kern.maxfiles.
				References: []string{"sys/kern/uipc_socket.c:sysctl_maxsockets", "sys/kern/uipc_socket.c:init_maxsockets"}},
			key:       "kern.ipc.maxsockets",
			raiseOnly: true,
			below:     "kern.maxfiles",
			need: func(e EvaluationContext) (uint64, string, bool) {
				return e.Budget.Sockets.High, "sockets (high case): " + e.Budget.Sockets.Basis, e.Budget.Sockets.Known
			},
		},
		raiseRule{
			meta: RuleMeta{ID: "sockets.soacceptqueue", Domain: "sockets", Keys: []string{"kern.ipc.soacceptqueue"}, Verification: Verified, VerifiedReleases: auditedReleases, Risk: RiskLow,
				Description: "listen queue ceiling absorbs one second of new connections",
				// sysctl_somaxconn: u_int in 1..UINT_MAX/3, per VNET, runtime only (not a tunable).
				References: []string{"sys/kern/uipc_socket.c:sysctl_somaxconn", "listen(2)"}},
			key:     "kern.ipc.soacceptqueue",
			ceiling: 0xffffffff / 3,
			need: func(e EvaluationContext) (uint64, string, bool) {
				w := e.Profile.Workload
				if w.ConnectionsPerSecond == 0 {
					return 0, "", false
				}
				var c calc
				n := c.headroom(c.ceilMulDiv(w.ConnectionsPerSecond, listenBurstMillis, 1000), headroomOf(w))
				return n, "connections/s x 1 s x headroom; the proxy must also pass a matching backlog to listen(2)", c.err == nil
			},
		},
		mbufRule{},
		raiseRule{
			meta: RuleMeta{ID: "tcp.tcbhashsize", Domain: "tcp", Keys: []string{"net.inet.tcp.tcbhashsize"}, Verification: Verified, VerifiedReleases: auditedReleases, Risk: RiskLow,
				Description: "TCP connection hash has at most four connections per bucket",
				// CTLFLAG_RDTUN: loader only; tcp_init clips a non-power of two down and floors at 16.
				References: []string{"sys/netinet/tcp_subr.c:tcp_init", "sys/netinet/tcp_subr.c:SYSCTL_INT(tcbhashsize)"}},
			key:   "net.inet.tcp.tcbhashsize",
			floor: 16,
			need: func(e EvaluationContext) (uint64, string, bool) {
				s := e.Budget.Sockets
				var c calc
				return nextPow2(c.ceilMulDiv(s.High, 1, tcbHashLoadFactor)), "next power of two of sockets (high case) / 4", s.Known && c.err == nil
			},
		},
		sockbufRule{},
		adviceRule{meta: RuleMeta{ID: "netisr.defaults", Domain: "netisr", Keys: []string{"net.isr.maxthreads", "net.isr.bindthreads", "net.isr.dispatch"}, Verification: Unverified, Risk: RiskMedium,
			Description: "keep netisr defaults unless a measurement shows a dispatch bottleneck",
			References:  []string{"sys/net/netisr.c"}},
			advise: adviseNetisr},
		adviceRule{meta: RuleMeta{ID: "nic.queues", Domain: "nic", Verification: Unverified, Risk: RiskMedium,
			Description: "report queue layout; iflib overrides are pre-driver and only for proven adapters",
			References:  []string{"sys/net/iflib.c", "iflib(4)"}},
			advise: adviseQueues},
		adviceRule{meta: RuleMeta{ID: "pf.state_limit", Domain: "pf", Verification: Unverified, Risk: RiskMedium,
			Description: "PF state limit covers the state budget; applied by the PF configuration owner",
			References:  []string{"pf.conf(5)", "sys/netpfil/pf/pf_ioctl.c"}},
			advise: advisePF},
		adviceRule{meta: RuleMeta{ID: "tls.capability", Domain: "tls", Keys: []string{"kern.ipc.tls.enable"}, Verification: Unverified, Risk: RiskLow,
			Description: "report crypto capability; nothing is enabled because a CPU has AES",
			References:  []string{"ktls(4)", "aesni(4)"}},
			advise: adviseTLS},
		adviceRule{meta: RuleMeta{ID: "ha.sizing", Domain: "ha", Verification: Unverified, Risk: RiskLow,
			Description: "each node carries the whole cluster load; keep pfsync and CARP defaults",
			References:  []string{"carp(4)", "pfsync(4)"}},
			advise: adviseHA},
		adviceRule{meta: RuleMeta{ID: "mgmt.access", Domain: "ha", Verification: Unverified, Risk: RiskLow,
			Description: "management access is protected from tuning changes"},
			advise: adviseMgmt},
	)
	if err != nil {
		panic(err) // the built-in catalog is checked by tests
	}
	return c
}

func headroomOf(w Workload) uint32 {
	if w.HeadroomBasisPoints == 0 {
		return defaultHeadroomBP
	}
	return w.HeadroomBasisPoints
}

func nextPow2(v uint64) uint64 {
	if v <= 1 {
		return 1
	}
	if v > 1<<63 {
		return 1 << 63
	}
	return 1 << (64 - bits.LeadingZeros64(v-1))
}

// raiseRule raises one integer parameter to cover a need. It never
// lowers a value: if the current value covers the need it reports
// StatusSatisfied.
type raiseRule struct {
	meta      RuleMeta
	key       string
	need      func(EvaluationContext) (uint64, string, bool)
	raiseOnly bool                           // the kernel accepts only increases at runtime
	below     string                         // must not exceed this parameter (planned or current)
	limit     func(EvaluationContext) uint64 // operator ceiling, 0 = none
	ceiling   uint64                         // kernel's accepted maximum, 0 = the type's
	floor     uint64                         // kernel's accepted minimum
	process   func(EvaluationContext, uint64) *ProcessLimit
}

func (r raiseRule) ID() string     { return r.meta.ID }
func (r raiseRule) Meta() RuleMeta { return r.meta }

func (r raiseRule) Evaluate(e EvaluationContext) (RuleResult, error) {
	var res RuleResult
	need, why, ok := r.need(e)
	need = max(need, r.floor)
	if !ok {
		res.Issues = append(res.Issues, Issue{Severity: SeverityInfo, Code: "need-unknown", Path: r.key, Message: "not evaluated: the budget it depends on is unknown"})
		return res, nil
	}
	cp, ok := e.Profile.Target.Sysctls[r.key]
	if !ok {
		res.Issues = append(res.Issues, Issue{Severity: SeverityWarning, Code: "key-absent", Path: r.key, Message: r.key + " is not present on the target kernel"})
		return res, nil
	}
	cur, ok := cp.Uint()
	if !ok {
		res.Issues = append(res.Issues, Issue{Severity: SeverityWarning, Code: "key-kind", Path: r.key, Message: fmt.Sprintf("%s is a %s, not a non-negative integer", r.key, cp.Kind)})
		return res, nil
	}
	if lim := r.limitOf(e); lim > 0 && need > lim {
		res.Issues = append(res.Issues, Issue{Severity: SeverityError, Code: "constraint-exceeded", Path: r.key,
			Message: fmt.Sprintf("%s needs %d, above the operator limit %d", r.key, need, lim)})
		return res, nil
	}
	if r.below != "" {
		ceiling, have := uint64(0), false
		if s, ok := e.Planned(r.below); ok {
			ceiling, have = afterUint(s)
		} else if bc, ok := e.Profile.Target.Sysctls[r.below]; ok {
			ceiling, have = bc.Uint()
		}
		if have && need > ceiling {
			res.Issues = append(res.Issues, Issue{Severity: SeverityError, Code: "exceeds-dependency", Path: r.key,
				Message: fmt.Sprintf("%s needs %d, above %s %d", r.key, need, r.below, ceiling)})
			return res, nil
		}
	}
	if r.ceiling > 0 && need > r.ceiling {
		res.Issues = append(res.Issues, Issue{Severity: SeverityError, Code: "out-of-range", Path: r.key,
			Message: fmt.Sprintf("%s needs %d, more than the kernel accepts (%d)", r.key, need, r.ceiling)})
		return res, nil
	}
	if max := cp.maxValue(); need > max {
		res.Issues = append(res.Issues, Issue{Severity: SeverityError, Code: "out-of-range", Path: r.key,
			Message: fmt.Sprintf("%s needs %d, more than its %s type holds (%d)", r.key, need, cp.Kind, max)})
		return res, nil
	}
	s := Setting{Key: r.key, Reason: r.meta.Description, Evidence: fmt.Sprintf("need %d: %s; current %d", need, why, cur), Before: cp.Value, Risk: r.meta.Risk}
	switch {
	case cur >= need:
		// Nothing to do; the phase still says how the key would be changed.
		s.Status, s.After, s.Phase, s.Reversibility = StatusSatisfied, cp.Value, PhaseRuntime, Reversible
		if !cp.Writable {
			s.Phase, s.Reversibility = PhaseLoader, RebootToUndo
		}
	case cp.Writable:
		s.Status, s.After, s.Phase, s.Reversibility = StatusChange, cp.valueOf(need), PhaseRuntime, Reversible
		if r.raiseOnly {
			s.Reversibility = RebootToUndo
		}
	case cp.Tunable:
		s.Status, s.After, s.Phase, s.Reversibility, s.RebootRequired = StatusChange, cp.valueOf(need), PhaseLoader, RebootToUndo, true
	default:
		res.Issues = append(res.Issues, Issue{Severity: SeverityError, Code: "read-only", Path: r.key,
			Message: fmt.Sprintf("%s is %d and needs %d but is neither writable nor a loader tunable", r.key, cur, need)})
		return res, nil
	}
	res.Settings = append(res.Settings, s)
	if r.process != nil {
		if pl := r.process(e, need); pl != nil {
			res.ProcessLimits = append(res.ProcessLimits, *pl)
		}
	}
	return res, nil
}

func (r raiseRule) limitOf(e EvaluationContext) uint64 {
	if r.limit == nil {
		return 0
	}
	return r.limit(e)
}

func afterUint(s Setting) (uint64, bool) {
	if s.After.Kind.IsSigned() {
		return uint64(max(s.After.Int, 0)), s.After.Int >= 0
	}
	return s.After.Uint, s.After.Kind.IsInteger()
}

// sockbufRule raises the TCP buffer ceilings only when one flow's
// bandwidth-delay product needs more than autotuning may grow to.
type sockbufRule struct{}

func (sockbufRule) ID() string { return "tcp.sockbuf_max" }
func (sockbufRule) Meta() RuleMeta {
	return RuleMeta{ID: "tcp.sockbuf_max", Domain: "tcp", Keys: []string{"net.inet.tcp.sendbuf_max", "net.inet.tcp.recvbuf_max", "kern.ipc.maxsockbuf", "net.inet.tcp.sendbuf_auto", "net.inet.tcp.recvbuf_auto"},
		Verification: Verified, VerifiedReleases: auditedReleases, Risk: RiskMedium,
		Description: "TCP buffer ceilings fit twice the per-flow bandwidth-delay product; autotuning stays on",
		// sendbuf_max/recvbuf_max: SYSCTL_INT RW per VNET; maxsockbuf: u_long RW, at least MSIZE + MCLBYTES.
		References: []string{"sys/netinet/tcp_output.c:SYSCTL_INT(sendbuf_max)", "sys/netinet/tcp_input.c:SYSCTL_INT(recvbuf_max)", "sys/kern/uipc_sockbuf.c:sysctl_handle_sb_max"}}
}

func (r sockbufRule) Evaluate(e EvaluationContext) (RuleResult, error) {
	var res RuleResult
	bdp := e.Budget.BDPPerFlow
	if !bdp.Known {
		res.Issues = append(res.Issues, Issue{Severity: SeverityInfo, Code: "autotuning-kept", Path: "net.inet.tcp", Message: "per-flow rate or RTT not given: TCP buffer autotuning and its limits are kept"})
		return res, nil
	}
	for _, k := range []string{"net.inet.tcp.sendbuf_auto", "net.inet.tcp.recvbuf_auto"} {
		if cp, ok := e.Profile.Target.Sysctls[k]; ok {
			if v, ok := cp.Uint(); ok && v == 0 {
				res.Issues = append(res.Issues, Issue{Severity: SeverityWarning, Code: "autotuning-off", Path: k, Message: k + " is 0: buffers will not grow to the ceilings"})
			}
		}
	}
	var c calc
	want := nextPow2(c.mul(bdp.High, 2))
	sockbuf := c.ceilMulDiv(want, sockbufClusterOverheadN, sockbufClusterOverheadD)
	if c.err != nil {
		return res, c.err
	}
	meta := r.Meta()
	for _, k := range []struct {
		key  string
		need uint64
	}{{"net.inet.tcp.sendbuf_max", want}, {"net.inet.tcp.recvbuf_max", want}, {"kern.ipc.maxsockbuf", sockbuf}} {
		sub := raiseRule{meta: meta, key: k.key, floor: sockbufClusterOverheadN, need: func(EvaluationContext) (uint64, string, bool) {
			return k.need, fmt.Sprintf("2 x per-flow BDP %d bytes, rounded to a power of two (maxsockbuf adds mbuf overhead)", bdp.High), true
		}}
		out, err := sub.Evaluate(e)
		if err != nil {
			return res, err
		}
		res.Settings = append(res.Settings, out.Settings...)
		res.Issues = append(res.Issues, out.Issues...)
	}
	return res, nil
}

// adviceRule only reports; it never proposes a kernel change.
type adviceRule struct {
	meta   RuleMeta
	advise func(EvaluationContext, *RuleResult)
}

func (r adviceRule) ID() string     { return r.meta.ID }
func (r adviceRule) Meta() RuleMeta { return r.meta }
func (r adviceRule) Evaluate(e EvaluationContext) (RuleResult, error) {
	var res RuleResult
	r.advise(e, &res)
	return res, nil
}

func info(res *RuleResult, sev Severity, code, path, format string, args ...any) {
	res.Issues = append(res.Issues, Issue{Severity: sev, Code: code, Path: path, Message: fmt.Sprintf(format, args...)})
}

func adviseNetisr(e EvaluationContext, res *RuleResult) {
	info(res, SeverityInfo, "netisr-defaults", "net.isr", "netisr threads and dispatch policy are kept at their defaults; change them only with a measured dispatch bottleneck")
}

func adviseQueues(e EvaluationContext, res *RuleResult) {
	roles := map[string]InterfaceRole{}
	for _, i := range e.Profile.Interfaces {
		roles[i.Name] = i.Role
	}
	found := map[string]bool{}
	for _, n := range e.Profile.Hardware.Network {
		found[n.Name] = true
		if n.Kind != "device" || (len(roles) > 0 && roles[n.Name] != IfWAN && roles[n.Name] != IfLAN) {
			continue
		}
		rx, ok := n.Queues.RX.Get()
		if !ok {
			info(res, SeverityWarning, "queues-unknown", "hardware.network."+n.Name, "%s (%s): queue count unknown (%s); no queue adapter for this driver", n.Name, n.Driver, n.Queues.RX.State)
			continue
		}
		info(res, SeverityInfo, "queues", "hardware.network."+n.Name, "%s (%s): %d RX queues for %d usable CPUs; driver defaults kept (overrides are pre-driver and adapter-specific)", n.Name, n.Driver, rx, e.Budget.UsableCPUs)
	}
	for _, i := range e.Profile.Interfaces {
		if !found[i.Name] {
			info(res, SeverityError, "interface-missing", "interfaces."+i.Name, "interface %s (role %s) is not in the hardware inventory", i.Name, i.Role)
		}
	}
}

func advisePF(e EvaluationContext, res *RuleResult) {
	st := e.Budget.PFStates
	if !st.Known || e.Profile.Workload.ProxyMode == "" && e.Profile.Role == RoleNAS {
		return
	}
	if lim := e.Profile.Constraints.MaxPFStates; lim > 0 && st.High > lim {
		info(res, SeverityError, "constraint-exceeded", "pf.states", "PF needs %d states (high case), above the operator limit %d", st.High, lim)
	}
	res.Firewall = &FirewallPlan{StateLimit: st.High, Status: StatusRecommend,
		Reason: "set limit states to cover the state budget (high case); applied by the PF configuration owner"}
}

func adviseTLS(e EvaluationContext, res *RuleResult) {
	if !e.Profile.Workload.TLSTermination {
		return
	}
	cr := e.Profile.Hardware.Crypto
	has := map[string]bool{}
	for _, i := range cr.Instructions {
		has[i] = true
	}
	if !has["aes"] {
		info(res, SeverityWarning, "no-aes", "hardware.crypto", "the CPU reports no AES instructions; TLS bulk encryption runs in software")
	}
	info(res, SeverityInfo, "ktls-not-enabled", "kern.ipc.tls.enable", "kernel TLS is not enabled by this plan; it needs proxy support and a benchmark (drivers: %s)", strings.Join(cr.KernelDrivers, ", "))
}

func adviseHA(e EvaluationContext, res *RuleResult) {
	switch e.Profile.Workload.HAMode {
	case HAActivePassive:
		info(res, SeverityInfo, "ha-full-load", "workload.ha_mode", "active-passive: this node is sized for the whole cluster load; size and tune the peer from its own inventory")
	case HAActiveActive:
		info(res, SeverityWarning, "ha-n-minus-1", "workload.ha_mode", "active-active: the budget is for the whole workload on this node; with less, a failure leaves the cluster degraded")
	default:
		return
	}
	sync := false
	for _, i := range e.Profile.Interfaces {
		sync = sync || i.Role == IfSync
	}
	if !sync {
		info(res, SeverityWarning, "no-sync-interface", "interfaces", "no sync interface: pfsync traffic shares a data interface and is not in the budget")
	}
	info(res, SeverityInfo, "pfsync-defaults", "pfsync", "pfsync and CARP settings are kept: bulk updates can demote CARP and pfsync buckets are a loader tunable; change only with measurements")
}

func adviseMgmt(e EvaluationContext, res *RuleResult) {
	prot := map[string]bool{}
	for _, n := range e.Profile.Constraints.ProtectedInterfaces {
		prot[n] = true
	}
	mgmt := false
	for _, i := range e.Profile.Interfaces {
		if i.Role == IfMgmt {
			mgmt = true
			if !prot[i.Name] {
				info(res, SeverityWarning, "mgmt-unprotected", "constraints.protected_interfaces", "management interface %s is not in protected_interfaces", i.Name)
			}
		}
	}
	if !mgmt && len(e.Profile.Interfaces) > 0 {
		info(res, SeverityWarning, "no-mgmt-interface", "interfaces", "no management interface is assigned; keep a way in before applying changes")
	}
}

// mbufRule raises the cluster limit to cover socket buffers and NIC
// rings. Every cluster is attached to an mbuf, so kern.ipc.nmbufs must
// cover all cluster pools (tunable_mbinit enforces this at boot, the
// runtime handlers do not); sysctl_nmbclusters refuses any increase while
// nmbufs is short of the current pools, and nmbufs only grows. When the
// cluster limit is raised, nmbufs is therefore raised first, to the new
// clusters plus the jumbo pools.
type mbufRule struct{}

// mbufKeys are the parameters the cluster rule reads.
var mbufKeys = []string{"kern.ipc.nmbclusters", "kern.ipc.nmbufs", "kern.ipc.nmbjumbop", "kern.ipc.nmbjumbo9", "kern.ipc.nmbjumbo16"}

func (mbufRule) ID() string { return "mbuf.nmbclusters" }
func (mbufRule) Meta() RuleMeta {
	return RuleMeta{ID: "mbuf.nmbclusters", Domain: "mbuf", Keys: mbufKeys, Verification: Verified, VerifiedReleases: auditedReleases, Risk: RiskMedium,
		Description: "cluster limit covers socket buffers and NIC rings in the high case",
		References:  []string{"sys/kern/kern_mbuf.c:sysctl_nmbclusters", "sys/kern/kern_mbuf.c:sysctl_nmbufs", "sys/kern/kern_mbuf.c:tunable_mbinit"}}
}

func (r mbufRule) Evaluate(e EvaluationContext) (RuleResult, error) {
	var res RuleResult
	var bytes uint64
	var c calc
	found := false
	for _, m := range e.Budget.Memory {
		if m.Name == "socket_buffers" || m.Name == "nic_rings" {
			bytes = c.add(bytes, m.Bytes.High)
			found = true
		}
	}
	cl := e.Profile.Target.ZoneSizes["mbuf_cluster"]
	if cl == 0 {
		cl = 2048
	}
	need := c.ceilMulDiv(bytes, 1, cl)
	if c.err != nil {
		return res, c.err
	}
	why := "(socket buffers + NIC rings, high case) / cluster size"
	clusters := raiseRule{meta: r.Meta(), key: "kern.ipc.nmbclusters", raiseOnly: true, need: func(EvaluationContext) (uint64, string, bool) { return need, why, found }}
	caps := e.Profile.Target.Sysctls
	cur, haveCur := caps["kern.ipc.nmbclusters"].Uint()
	if found && haveCur && cur < need {
		var jumbo uint64
		for _, k := range mbufKeys[2:] {
			v, ok := caps[k].Uint()
			if !ok {
				res.Issues = append(res.Issues, Issue{Severity: SeverityWarning, Code: "key-absent", Path: k, Message: k + " unknown; kern.ipc.nmbufs cannot be sized"})
			}
			jumbo = c.add(jumbo, v)
		}
		mbufs := c.add(need, jumbo)
		sub := raiseRule{meta: r.Meta(), key: "kern.ipc.nmbufs", raiseOnly: true, need: func(EvaluationContext) (uint64, string, bool) {
			return mbufs, "new clusters + jumbo pools: every cluster needs an mbuf, and nmbclusters cannot grow while nmbufs is short", true
		}}
		out, err := sub.Evaluate(e)
		if err != nil {
			return res, err
		}
		res.Settings = append(res.Settings, out.Settings...)
		res.Issues = append(res.Issues, out.Issues...)
	}
	out, err := clusters.Evaluate(e)
	if err != nil {
		return res, err
	}
	res.Settings = append(res.Settings, out.Settings...)
	res.Issues = append(res.Issues, out.Issues...)
	return res, c.err
}
