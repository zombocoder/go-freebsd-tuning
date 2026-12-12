package tuning

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/zombocoder/go-freebsd-hw"
)

// Engine calculates plans from profiles with a rule catalog. It never
// touches the system; it is safe for concurrent use.
type Engine struct {
	catalog *Catalog
}

// Option configures an Engine.
type Option func(*Engine)

// WithCatalog replaces the built-in rules.
func WithCatalog(c *Catalog) Option { return func(e *Engine) { e.catalog = c } }

// NewEngine returns an engine with the built-in catalog unless
// WithCatalog is given.
func NewEngine(opts ...Option) *Engine {
	e := &Engine{}
	for _, o := range opts {
		o(e)
	}
	if e.catalog == nil {
		e.catalog = DefaultCatalog()
	}
	return e
}

// Catalog returns the engine's rule catalog.
func (e *Engine) Catalog() *Catalog { return e.catalog }

// Input bounds. Larger values are not plausible for one appliance and
// would only serve to overflow arithmetic.
const (
	maxMbps       = 10_000_000 // 10 Tb/s per direction
	maxCount      = 100_000_000_000
	maxBytes      = 1 << 40
	maxHeadroomBP = 50000 // 500%
	maxRTTMillis  = 60000
	maxWorkers    = 65536
)

// Validate checks a profile without calculating. Every problem is
// reported, joined, each wrapping ErrInvalid or ErrUnsupported.
func Validate(p Profile) error {
	var errs []error
	bad := func(path, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%w: %s: %s", ErrInvalid, path, fmt.Sprintf(format, args...)))
	}
	if p.SchemaVersion != SchemaVersion {
		bad("schema_version", "%q, want %q", p.SchemaVersion, SchemaVersion)
	}
	switch {
	case !p.Role.valid():
		bad("role", "unknown role %q", p.Role)
	case p.Role.Experimental() && !p.Constraints.AllowExperimental:
		errs = append(errs, fmt.Errorf("%w: role %q is experimental; set constraints.allow_experimental", ErrUnsupported, p.Role))
	}
	w := p.Workload
	for _, f := range []struct {
		path string
		v    uint64
		max  uint64
	}{
		{"workload.ingress_mbps", w.IngressMbps, maxMbps}, {"workload.egress_mbps", w.EgressMbps, maxMbps}, {"workload.per_flow_mbps", w.PerFlowMbps, maxMbps},
		{"workload.clients", w.Clients, maxCount}, {"workload.backends", w.Backends, maxCount},
		{"workload.connections_per_second", w.ConnectionsPerSecond, maxCount}, {"workload.requests_per_second", w.RequestsPerSecond, maxCount},
		{"workload.tls_handshakes_per_second", w.TLSHandshakesPerSecond, maxCount},
		{"workload.mean_request_bytes", w.MeanRequestBytes, maxBytes}, {"workload.mean_response_bytes", w.MeanResponseBytes, maxBytes},
		{"workload.headroom_basis_points", uint64(w.HeadroomBasisPoints), maxHeadroomBP}, {"workload.rtt_ms", uint64(w.RTTMillis), maxRTTMillis},
		{"workload.workers", uint64(w.Workers), maxWorkers},
	} {
		if f.v > f.max {
			bad(f.path, "%d is above the supported maximum %d", f.v, f.max)
		}
	}
	if w.MTU != 0 && (w.MTU < 576 || w.MTU > 65535) {
		bad("workload.mtu", "%d is outside 576..65535", w.MTU)
	}
	if w.MeanFrameBytes != 0 {
		mtu := w.MTU
		if mtu == 0 {
			mtu = defaultMTU
		}
		if w.MeanFrameBytes < minFrame || w.MeanFrameBytes > mtu+ethernetOverhead+vlanTag {
			bad("workload.mean_frame_bytes", "%d is outside %d..MTU+%d", w.MeanFrameBytes, minFrame, ethernetOverhead+vlanTag)
		}
	}
	if w.PerFlowMbps > max(w.IngressMbps, w.EgressMbps) && (w.IngressMbps > 0 || w.EgressMbps > 0) {
		bad("workload.per_flow_mbps", "%d exceeds the link bandwidth", w.PerFlowMbps)
	}
	if w.TLSHandshakesPerSecond > 0 && !w.TLSTermination {
		bad("workload.tls_handshakes_per_second", "set without tls_termination")
	}
	switch w.ProxyMode {
	case "", ProxyHTTP, ProxyTCP, ProxyForward:
	default:
		bad("workload.proxy_mode", "unknown mode %q", w.ProxyMode)
	}
	switch w.HAMode {
	case "", HAStandalone, HAActivePassive, HAActiveActive:
	default:
		bad("workload.ha_mode", "unknown mode %q", w.HAMode)
	}
	switch p.Constraints.MaxRisk {
	case "", RiskLow, RiskMedium, RiskHigh:
	default:
		bad("constraints.max_risk", "unknown risk %q", p.Constraints.MaxRisk)
	}
	seen := map[string]bool{}
	for i, f := range p.Interfaces {
		path := fmt.Sprintf("interfaces[%d]", i)
		if f.Name == "" || len(f.Name) > 15 {
			bad(path+".name", "%q is not an interface name", f.Name)
		}
		if seen[f.Name] {
			bad(path+".name", "%s assigned twice", f.Name)
		}
		seen[f.Name] = true
		switch f.Role {
		case IfWAN, IfLAN, IfSync, IfMgmt:
		default:
			bad(path+".role", "unknown role %q", f.Role)
		}
		for _, v := range f.VLANs {
			if v == 0 || v > 4094 {
				bad(path+".vlans", "VLAN %d outside 1..4094", v)
			}
		}
	}
	return errors.Join(errs...)
}

// Calculate builds a plan. It fails only for an invalid profile, a rule
// error or arithmetic overflow; a plan that does not fit the machine has
// Feasible false and says why in Issues.
func (e *Engine) Calculate(ctx context.Context, p Profile) (Plan, error) {
	if err := Validate(p); err != nil {
		return Plan{}, err
	}
	if err := ctx.Err(); err != nil {
		return Plan{}, err
	}
	b := &budgetInput{p: p}
	budget, err := computeBudget(b)
	if err != nil {
		return Plan{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	plan := Plan{
		SchemaVersion:      SchemaVersion,
		RuleSetVersion:     e.catalog.version,
		TargetFingerprint:  Fingerprint(p.Hardware),
		TargetHostID:       p.Target.HostID,
		TargetRelease:      p.Target.OSRelease,
		TargetOSRelDate:    p.Target.OSRelDate,
		Role:               p.Role,
		Workload:           p.Workload,
		Constraints:        normConstraints(p.Constraints),
		Settings:           []Setting{},
		KernelRequirements: []KernelRequirement{},
		InterfaceChanges:   []InterfaceChange{},
		ProcessLimits:      []ProcessLimit{},
		Budget:             budget,
		Issues:             b.issues,
	}
	for _, a := range b.assumptions {
		plan.Assumptions = append(plan.Assumptions, a)
	}
	sort.Slice(plan.Assumptions, func(i, j int) bool { return plan.Assumptions[i].ID < plan.Assumptions[j].ID })
	if plan.Assumptions == nil {
		plan.Assumptions = []Assumption{}
	}

	ec := EvaluationContext{Profile: p, Budget: budget, Assumptions: plan.Assumptions, planned: map[string]Setting{}}
	protected := map[string]bool{}
	for _, n := range p.Constraints.ProtectedInterfaces {
		protected[n] = true
	}
	owner := map[string]int{} // key -> index in plan.Settings
	for _, r := range e.catalog.rules {
		if err := ctx.Err(); err != nil {
			return Plan{}, err
		}
		m := r.Meta()
		if reason, ok := releaseOK(m, p.Target.OSRelDate); !ok {
			plan.Issues = append(plan.Issues, Issue{Severity: SeverityInfo, Code: "rule-not-for-release", RuleID: m.ID, Message: reason})
			continue
		}
		res, err := r.Evaluate(ec)
		if err != nil {
			return Plan{}, fmt.Errorf("tuning: rule %s: %w", m.ID, err)
		}
		for _, is := range res.Issues {
			is.RuleID = m.ID
			plan.Issues = append(plan.Issues, is)
		}
		verified := verifiedFor(m, p.Target.OSRelDate)
		if m.Verification == Verified && !verified && len(res.Settings) > 0 {
			plan.Issues = append(plan.Issues, Issue{Severity: SeverityInfo, Code: "not-verified-for-release", RuleID: m.ID,
				Message: fmt.Sprintf("rule verified for FreeBSD %s, target is %q: recommended only", strings.Join(m.VerifiedReleases, ", "), releaseOf(p.Target.OSRelDate))})
		}
		for _, s := range res.Settings {
			s.RuleID = m.ID
			e.gate(&s, m, verified, p, &plan)
			if i, dup := owner[s.Key]; dup {
				prev := &plan.Settings[i]
				if prev.After.Equal(s.After) {
					continue
				}
				plan.Issues = append(plan.Issues, Issue{Severity: SeverityWarning, Code: "conflict", Path: s.Key, RuleID: m.ID,
					Message: fmt.Sprintf("rules %s and %s want %s = %s and %s; neither is applied", prev.RuleID, m.ID, s.Key, prev.After, s.After)})
				prev.Status = StatusRecommend
				s.Status = StatusRecommend
			} else {
				owner[s.Key] = len(plan.Settings)
			}
			plan.Settings = append(plan.Settings, s)
			ec.planned[s.Key] = s
		}
		for _, k := range res.KernelRequirements {
			k.RuleID, k.Status = m.ID, StatusRecommend
			plan.KernelRequirements = append(plan.KernelRequirements, k)
		}
		for _, ic := range res.InterfaceChanges {
			ic.RuleID = m.ID
			if protected[ic.Interface] {
				plan.Issues = append(plan.Issues, Issue{Severity: SeverityInfo, Code: "protected-interface", Path: ic.Interface, RuleID: m.ID, Message: "change to a protected interface dropped: " + ic.Change})
				continue
			}
			if ic.Status == StatusChange && !verified {
				ic.Status = StatusRecommend
			}
			plan.InterfaceChanges = append(plan.InterfaceChanges, ic)
		}
		if res.Firewall != nil {
			fw := *res.Firewall
			fw.RuleID, fw.Status = m.ID, StatusRecommend
			plan.Firewall = fw
		}
		for _, pl := range res.ProcessLimits {
			pl.RuleID, pl.Status = m.ID, StatusRecommend
			plan.ProcessLimits = append(plan.ProcessLimits, pl)
		}
	}

	// By phase; within a phase in rule dependency order, which is the
	// order the kernel needs (kern.maxfiles before kern.ipc.maxsockets,
	// kern.ipc.nmbufs before kern.ipc.nmbclusters).
	sort.SliceStable(plan.Settings, func(i, j int) bool {
		return phaseOrder[plan.Settings[i].Phase] < phaseOrder[plan.Settings[j].Phase]
	})
	sort.SliceStable(plan.Issues, func(i, j int) bool {
		a, b := plan.Issues[i], plan.Issues[j]
		if severityOrder[a.Severity] != severityOrder[b.Severity] {
			return severityOrder[a.Severity] < severityOrder[b.Severity]
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		return a.Path < b.Path
	})
	plan.Feasible = true
	for _, is := range plan.Issues {
		if is.Severity == SeverityError {
			plan.Feasible = false
		}
	}
	for _, s := range plan.Settings {
		if s.Status == StatusChange && s.RebootRequired {
			plan.RebootRequired = true
		}
	}
	id, err := planID(p, e.catalog.version)
	if err != nil {
		return Plan{}, err
	}
	plan.ID = id
	if plan.Digest, err = PlanDigest(plan); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

// PlanDigest returns the sha256 of the plan's canonical JSON, computed
// with Digest empty. It is what an approver approves.
func PlanDigest(p Plan) (string, error) {
	p.Digest = ""
	return digest(p)
}

// gate turns a proposed change into a recommendation when the rule is
// unverified, too risky for the constraints, or needs a reboot the
// operator does not allow.
func (e *Engine) gate(s *Setting, m RuleMeta, verified bool, p Profile, plan *Plan) {
	if s.Status != StatusChange {
		return
	}
	switch {
	case !verified:
		s.Status = StatusRecommend
	case s.Risk.rank() > p.Constraints.MaxRisk.rank():
		s.Status = StatusRecommend
		plan.Issues = append(plan.Issues, Issue{Severity: SeverityInfo, Code: "risk-above-limit", Path: s.Key, RuleID: m.ID,
			Message: fmt.Sprintf("%s risk is %s, above constraints.max_risk; recommended only", s.Key, s.Risk)})
	case s.RebootRequired && !p.Constraints.AllowReboot:
		s.Status = StatusRecommend
		plan.Issues = append(plan.Issues, Issue{Severity: SeverityWarning, Code: "reboot-not-allowed", Path: s.Key, RuleID: m.ID,
			Message: s.Key + " takes effect only after a reboot, which constraints do not allow; recommended only"})
	}
}

func releaseOK(m RuleMeta, reldate int64) (string, bool) {
	if m.MinOSRelDate == 0 && m.MaxOSRelDate == 0 {
		return "", true
	}
	if reldate == 0 {
		return "target release unknown; rule is release-specific", false
	}
	if m.MinOSRelDate != 0 && reldate < m.MinOSRelDate || m.MaxOSRelDate != 0 && reldate > m.MaxOSRelDate {
		return fmt.Sprintf("rule supports os_reldate %d..%d, target is %d", m.MinOSRelDate, m.MaxOSRelDate, reldate), false
	}
	return "", true
}

// hardwareFacts is the part of an inventory a plan depends on. Counters,
// free memory, link state and timestamps are left out, so rediscovering
// an unchanged machine yields the same plan ID.
type hardwareFacts struct {
	Release     string      `json:"release"`
	Arch        string      `json:"arch"`
	CPUModel    string      `json:"cpu_model"`
	Logical     int         `json:"logical"`
	Usable      []int       `json:"usable"`
	Features    []string    `json:"features"`
	Physical    uint64      `json:"physical"`
	NICs        []nicFacts  `json:"nics"`
	Disks       []string    `json:"disks"`
	Crypto      []string    `json:"crypto"`
	Collected   []hw.Domain `json:"collected"`
	Unavailable []hw.Domain `json:"unavailable"`
}

type nicFacts struct {
	Name, StableID, Kind, Driver string
	RX, TX                       int
	Caps                         []string
}

func facts(inv hw.Inventory) hardwareFacts {
	f := hardwareFacts{
		Release: inv.System.KernelRelease, Arch: inv.System.MachineArch,
		CPUModel: inv.CPU.Model, Logical: inv.CPU.Logical, Physical: inv.Memory.Physical,
		Features: sortedCopy(inv.CPU.Features),
	}
	if u, ok := inv.CPU.Usable.Get(); ok {
		f.Usable = append([]int(nil), u...)
	}
	for _, n := range inv.Network {
		rx, _ := n.Queues.RX.Get()
		tx, _ := n.Queues.TX.Get()
		f.NICs = append(f.NICs, nicFacts{Name: n.Name, StableID: n.StableID, Kind: string(n.Kind), Driver: n.Driver, RX: rx, TX: tx, Caps: sortedCopy(n.Capabilities.Supported)})
	}
	sort.Slice(f.NICs, func(i, j int) bool { return f.NICs[i].Name < f.NICs[j].Name })
	for _, d := range inv.Storage {
		f.Disks = append(f.Disks, fmt.Sprintf("%s:%d", d.Name, d.MediaSize))
	}
	sort.Strings(f.Disks)
	f.Crypto = sortedCopy(append(append([]string(nil), inv.Crypto.Instructions...), inv.Crypto.KernelDrivers...))
	for _, d := range inv.Domains {
		if d.Collected {
			f.Collected = append(f.Collected, d.Domain)
		} else {
			f.Unavailable = append(f.Unavailable, d.Domain)
		}
	}
	sort.Slice(f.Collected, func(i, j int) bool { return f.Collected[i] < f.Collected[j] })
	sort.Slice(f.Unavailable, func(i, j int) bool { return f.Unavailable[i] < f.Unavailable[j] })
	return f
}

func sortedCopy(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	return out
}

func digest(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Fingerprint identifies the target hardware: release, architecture,
// CPU, memory, NIC identities and disks. A plan is bound to it.
func Fingerprint(inv hw.Inventory) string {
	f := facts(inv)
	ids := make([]string, 0, len(f.NICs))
	for _, n := range f.NICs {
		if n.Kind == string(hw.KindDevice) {
			ids = append(ids, n.StableID)
		}
	}
	s, _ := digest(struct {
		Release, Arch, CPU string
		Logical            int
		Physical           uint64
		NICs, Disks        []string
	}{f.Release, f.Arch, f.CPUModel, f.Logical, f.Physical, ids, f.Disks})
	return s
}

func normConstraints(c Constraints) Constraints {
	c.ProtectedInterfaces = sortedCopy(c.ProtectedInterfaces)
	if c.MaxRisk == "" {
		c.MaxRisk = RiskLow
	}
	return c
}

// planID hashes the normalized profile and the catalog version.
func planID(p Profile, catalog string) (string, error) {
	ifs := append([]InterfaceProfile(nil), p.Interfaces...)
	sort.Slice(ifs, func(i, j int) bool { return ifs[i].Name < ifs[j].Name })
	for i := range ifs {
		v := append([]uint16(nil), ifs[i].VLANs...)
		sort.Slice(v, func(a, b int) bool { return v[a] < v[b] })
		ifs[i].VLANs = v
	}
	cons := normConstraints(p.Constraints)
	return digest(struct {
		Schema     string             `json:"schema"`
		Catalog    string             `json:"catalog"`
		Role       Role               `json:"role"`
		Hardware   hardwareFacts      `json:"hardware"`
		Target     Capabilities       `json:"target"`
		Workload   Workload           `json:"workload"`
		Interfaces []InterfaceProfile `json:"interfaces"`
		Cons       Constraints        `json:"constraints"`
	}{SchemaVersion, catalog, p.Role, facts(p.Hardware), p.Target, p.Workload, ifs, cons})
}

// ExplanationItem explains one plan entry.
type ExplanationItem struct {
	Subject string `json:"subject"`
	Text    string `json:"text"`
}

// Explanation is a human-readable account of a plan.
type Explanation struct {
	Summary string            `json:"summary"`
	Items   []ExplanationItem `json:"items"`
}

// Explain describes a plan: what it changes or recommends, why, from
// which evidence, and what it had to assume.
func (e *Engine) Explain(p Plan) Explanation {
	var change, rec, ok int
	var items []ExplanationItem
	for _, s := range p.Settings {
		switch s.Status {
		case StatusChange:
			change++
		case StatusRecommend:
			rec++
		default:
			ok++
		}
		verb := map[Status]string{StatusChange: "set", StatusRecommend: "recommend", StatusSatisfied: "keep"}[s.Status]
		text := fmt.Sprintf("%s %s %s -> %s (%s, %s risk, %s). %s. Evidence: %s.", verb, s.Key, s.Before, s.After, s.Phase, s.Risk, s.Reversibility, s.Reason, s.Evidence)
		items = append(items, ExplanationItem{Subject: s.Key, Text: text})
	}
	if p.Firewall.StateLimit > 0 {
		items = append(items, ExplanationItem{Subject: "pf", Text: fmt.Sprintf("recommend PF state limit %d. %s.", p.Firewall.StateLimit, p.Firewall.Reason)})
	}
	for _, l := range p.ProcessLimits {
		items = append(items, ExplanationItem{Subject: "rlimit." + l.Resource, Text: fmt.Sprintf("recommend %s %d. %s.", l.Resource, l.Soft, l.Reason)})
	}
	for _, a := range p.Assumptions {
		items = append(items, ExplanationItem{Subject: "assumption." + a.ID, Text: fmt.Sprintf("assumed %s: %s.", a.Value, a.Reason)})
	}
	for _, is := range p.Issues {
		items = append(items, ExplanationItem{Subject: string(is.Severity) + "." + is.Code, Text: is.Message})
	}
	feas := "feasible"
	if !p.Feasible {
		feas = "NOT feasible"
	}
	var parts []string
	parts = append(parts, fmt.Sprintf("plan %s is %s", shortID(p.ID), feas),
		fmt.Sprintf("%d changes, %d recommendations, %d already sufficient", change, rec, ok))
	if p.RebootRequired {
		parts = append(parts, "a reboot is required")
	}
	return Explanation{Summary: strings.Join(parts, "; "), Items: items}
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
