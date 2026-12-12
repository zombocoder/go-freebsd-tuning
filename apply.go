package tuning

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/zombocoder/go-freebsd-hw"
	"github.com/zombocoder/go-freebsd-sysctl"
)

// SystemState is the part of a running system a plan is checked against.
type SystemState struct {
	HostID      string                  `json:"host_id"`
	OSRelDate   int64                   `json:"os_reldate"`
	Fingerprint string                  `json:"fingerprint"`
	Values      map[string]sysctl.Value `json:"values"` // absent: no such parameter
}

// ReadState reads what Diff, Apply and Verify need: the host identity,
// the release, the hardware fingerprint of inv (discovered by the caller
// with go-freebsd-hw) and the current value of every key in the plan. It
// only reads.
func ReadState(ctx context.Context, s *sysctl.Client, inv hw.Inventory, p Plan) (SystemState, error) {
	st := SystemState{Fingerprint: Fingerprint(inv), Values: map[string]sysctl.Value{}}
	var err error
	if st.HostID, err = hostID(ctx, s); err != nil {
		return st, fmt.Errorf("tuning: read state: %w", err)
	}
	if st.OSRelDate, err = s.GetInt(ctx, "kern.osreldate"); err != nil {
		return st, fmt.Errorf("tuning: read state: %w", err)
	}
	for _, set := range p.Settings {
		if _, ok := st.Values[set.Key]; ok {
			continue
		}
		v, err := s.Get(ctx, set.Key)
		if errors.Is(err, sysctl.ErrNotFound) {
			continue
		}
		if err != nil {
			return st, fmt.Errorf("tuning: read state %s: %w", set.Key, err)
		}
		st.Values[set.Key] = v
	}
	return st, nil
}

// DiffState is where one planned setting stands on the system.
type DiffState string

// Diff states.
const (
	DiffPending DiffState = "pending" // holds the plan's before value
	DiffDone    DiffState = "done"    // holds the plan's after value
	DiffDrifted DiffState = "drifted" // holds neither: changed since planning
	DiffMissing DiffState = "missing" // the parameter does not exist
)

// DiffItem compares one setting with the system.
type DiffItem struct {
	Key     string        `json:"key"`
	RuleID  string        `json:"rule_id"`
	Status  Status        `json:"status"`
	Phase   Phase         `json:"phase"`
	State   DiffState     `json:"state"`
	Before  sysctl.Value  `json:"before"`
	After   sysctl.Value  `json:"after"`
	Current *sysctl.Value `json:"current,omitempty"`
}

// Diff compares a plan with a system: whether the plan was made for it
// (Mismatches lists host, release or hardware differences) and where each
// change and recommendation stands.
type Diff struct {
	PlanID     string     `json:"plan_id"`
	Mismatches []string   `json:"mismatches"`
	Items      []DiffItem `json:"items"`
}

// Stale reports whether the plan no longer describes the system: it was
// made for another host, release or hardware, or a value it would change
// is neither the planned before nor after value.
func (d Diff) Stale() bool {
	if len(d.Mismatches) > 0 {
		return true
	}
	for _, it := range d.Items {
		if it.Status == StatusChange && (it.State == DiffDrifted || it.State == DiffMissing) {
			return true
		}
	}
	return false
}

// Diff compares a plan with a system state. Satisfied settings are left
// out.
func (e *Engine) Diff(st SystemState, p Plan) Diff {
	d := Diff{PlanID: p.ID, Mismatches: []string{}, Items: []DiffItem{}}
	if p.TargetHostID == "" || p.TargetHostID != st.HostID {
		d.Mismatches = append(d.Mismatches, "host: the plan was made for another host (or without a host identity)")
	}
	if p.TargetOSRelDate != st.OSRelDate {
		d.Mismatches = append(d.Mismatches, fmt.Sprintf("release: plan %d, system %d", p.TargetOSRelDate, st.OSRelDate))
	}
	if p.TargetFingerprint != st.Fingerprint {
		d.Mismatches = append(d.Mismatches, "hardware: the fingerprint differs from the plan's")
	}
	for _, s := range p.Settings {
		if s.Status == StatusSatisfied {
			continue
		}
		it := DiffItem{Key: s.Key, RuleID: s.RuleID, Status: s.Status, Phase: s.Phase, Before: s.Before, After: s.After}
		cur, ok := st.Values[s.Key]
		switch {
		case !ok:
			it.State = DiffMissing
		case sameValue(cur, s.After):
			it.State = DiffDone
		case sameValue(cur, s.Before):
			it.State = DiffPending
		default:
			it.State = DiffDrifted
		}
		if ok {
			c := cur
			it.Current = &c
		}
		d.Items = append(d.Items, it)
	}
	return d
}

// sameValue compares two values of one parameter by their content.
func sameValue(a, b sysctl.Value) bool {
	if a.Kind.IsInteger() && b.Kind.IsInteger() {
		ai, aok := intOf(a)
		bi, bok := intOf(b)
		return aok && bok && ai == bi
	}
	return a.Kind == b.Kind && a.String() == b.String()
}

// intOf returns an integer value as a non-negative uint64.
func intOf(v sysctl.Value) (uint64, bool) {
	if v.Kind.IsSigned() {
		if v.Int < 0 {
			return 0, false
		}
		return uint64(v.Int), true
	}
	return v.Uint, true
}

// ValidationReport is the result of CheckPlan.
type ValidationReport struct {
	PlanID string  `json:"plan_id"`
	Valid  bool    `json:"valid"`
	Issues []Issue `json:"issues"`
}

// CheckPlan checks a plan read from outside before anything acts on it:
// its digest matches its content, it was made with this engine's rule
// set, and every change comes from a rule of the catalog verified for the
// plan's release, touches only that rule's parameters, is an integer
// raise, and passes the gates again under the plan's Constraints (risk
// limit; loader changes only with AllowReboot). It does not read the
// system.
func (e *Engine) CheckPlan(p Plan) ValidationReport {
	r := ValidationReport{PlanID: p.ID, Issues: []Issue{}}
	bad := func(code, path, msg string) {
		r.Issues = append(r.Issues, Issue{Severity: SeverityError, Code: code, Path: path, Message: msg})
	}
	if d, err := PlanDigest(p); err != nil || d != p.Digest {
		bad("digest", "digest", "the digest does not match the plan's content: it was edited or truncated")
	}
	if p.SchemaVersion != SchemaVersion {
		bad("schema", "schema_version", fmt.Sprintf("schema %q, this engine reads %q", p.SchemaVersion, SchemaVersion))
	}
	if p.RuleSetVersion != e.catalog.version {
		bad("rule-set", "rule_set_version", fmt.Sprintf("made with rule set %q, this engine has %q: recalculate", p.RuleSetVersion, e.catalog.version))
	}
	if !p.Feasible {
		bad("infeasible", "feasible", "the plan is not feasible")
	}
	rules := map[string]RuleMeta{}
	for _, m := range e.catalog.Rules() {
		rules[m.ID] = m
	}
	seen := map[string]bool{}
	for _, s := range p.Settings {
		path := "settings." + s.Key
		if seen[s.Key] {
			bad("duplicate", path, "the key appears twice")
		}
		seen[s.Key] = true
		if s.Status != StatusChange {
			continue
		}
		m, ok := rules[s.RuleID]
		switch {
		case !ok:
			bad("unknown-rule", path, fmt.Sprintf("rule %q is not in the catalog", s.RuleID))
			continue
		case !slices.Contains(m.Keys, s.Key):
			bad("foreign-key", path, fmt.Sprintf("rule %q does not own %s", m.ID, s.Key))
		case !verifiedFor(m, p.TargetOSRelDate):
			bad("unverified", path, fmt.Sprintf("rule %q is not verified for %q", m.ID, releaseOf(p.TargetOSRelDate)))
		case s.Risk != m.Risk:
			bad("risk", path, fmt.Sprintf("risk %q, the rule's is %q", s.Risk, m.Risk))
		case s.Risk.rank() > p.Constraints.MaxRisk.rank():
			bad("risk", path, fmt.Sprintf("risk %q above the plan's limit %q", s.Risk, p.Constraints.MaxRisk))
		}
		switch s.Phase {
		case PhaseRuntime:
		case PhaseLoader:
			if !s.RebootRequired || !p.Constraints.AllowReboot {
				bad("phase", path, "a loader change needs a reboot the constraints allow")
			}
		default:
			bad("phase", path, fmt.Sprintf("phase %q is never applied", s.Phase))
		}
		b, bok := intOf(s.Before)
		a, aok := intOf(s.After)
		if !s.After.Kind.IsInteger() || !bok || !aok || a <= b {
			bad("not-a-raise", path, "only integer raises are applied")
		}
	}
	r.Valid = len(r.Issues) == 0
	return r
}

// ApplyOptions control Apply.
type ApplyOptions struct {
	// Inventory is the target's current hardware, from go-freebsd-hw; its
	// fingerprint must match the plan's.
	Inventory hw.Inventory
	// ApprovedDigest must equal the plan's Digest for anything to be
	// written: the approver names the exact plan they reviewed.
	ApprovedDigest string
	// DryRun checks everything and reads current values but writes
	// nothing; it needs no approval.
	DryRun bool
}

// ApplyStatus is the outcome of one setting.
type ApplyStatus string

// Apply outcomes. Those shared with go-freebsd-sysctl keep its meaning.
const (
	ApplyPlanned        ApplyStatus = "planned"         // dry run: would be written
	ApplyApplied        ApplyStatus = "applied"         // written and read back
	ApplyAlreadyApplied ApplyStatus = "already-applied" // held the after value; not written
	ApplyFailed         ApplyStatus = "failed"          // the write failed; the old value is in place
	ApplySkipped        ApplyStatus = "skipped"         // not attempted after an earlier failure
	ApplyIndeterminate  ApplyStatus = "indeterminate"   // the outcome is unknown: read the value
	ApplyRolledBack     ApplyStatus = "rolled-back"     // written, then restored after a later failure
	ApplyRollbackFailed ApplyStatus = "rollback-failed" // written; restoring failed
	ApplyNotRolledBack  ApplyStatus = "not-rolled-back" // written; not restored (changed since, or reboot-only)
	ApplyNeedsReboot    ApplyStatus = "needs-reboot"    // loader tunable: install the boot file and restart
	ApplyRecommendation ApplyStatus = "recommendation"  // not applied by policy
)

// ApplyItem reports one setting.
type ApplyItem struct {
	Key      string       `json:"key"`
	RuleID   string       `json:"rule_id"`
	Status   ApplyStatus  `json:"status"`
	Before   sysctl.Value `json:"before"`
	After    sysctl.Value `json:"after"`
	Error    string       `json:"error,omitempty"`
	Recovery string       `json:"recovery,omitempty"` // how to undo or finish it by hand
}

// ApplyReport is the outcome of Apply.
type ApplyReport struct {
	PlanID  string      `json:"plan_id"`
	Digest  string      `json:"digest"`
	DryRun  bool        `json:"dry_run"`
	Changed bool        `json:"changed"` // something was written
	Items   []ApplyItem `json:"items"`
	Diff    Diff        `json:"diff"`
}

// Apply writes a plan's runtime changes to the running system, in plan
// order, and nothing else: loader tunables are reported as needing a
// reboot (see Install), recommendations as such, and PF and process
// limits are left to their owners.
//
// Before writing it checks the plan (CheckPlan), its approval, the host,
// release and hardware it was made for, and that every value still holds
// the plan's before value; any failure writes nothing. A value already at
// its after value is not written again, so Apply can be repeated. Each
// write is guarded against concurrent change and read back; when one
// fails, the values this call wrote are restored where possible and the
// error wraps ErrPartialApply. The report lists every setting's outcome
// and how to recover. Apply never reboots.
func (e *Engine) Apply(ctx context.Context, s *sysctl.Client, p Plan, opts ApplyOptions) (ApplyReport, error) {
	rep := ApplyReport{PlanID: p.ID, Digest: p.Digest, DryRun: opts.DryRun, Items: []ApplyItem{}}
	if v := e.CheckPlan(p); !v.Valid {
		return rep, fmt.Errorf("%w: %s: %s", ErrInvalid, v.Issues[0].Path, v.Issues[0].Message)
	}
	if !opts.DryRun && (opts.ApprovedDigest == "" || opts.ApprovedDigest != p.Digest) {
		return rep, fmt.Errorf("%w: apply needs the plan's digest %s as approval", ErrPermission, p.Digest)
	}
	st, err := ReadState(ctx, s, opts.Inventory, p)
	if err != nil {
		return rep, err
	}
	rep.Diff = e.Diff(st, p)
	if rep.Diff.Stale() {
		return rep, fmt.Errorf("%w: the plan is stale (%s); recalculate", ErrConflict, staleReason(rep.Diff))
	}
	var changes []sysctl.Change
	var pending []int // report index of each change
	for _, it := range rep.Diff.Items {
		item := ApplyItem{Key: it.Key, RuleID: it.RuleID, Before: it.Before, After: it.After}
		set := settingOf(p, it.Key)
		switch {
		case it.Status != StatusChange:
			item.Status = ApplyRecommendation
		case it.Phase == PhaseLoader:
			item.Status = ApplyNeedsReboot
			if it.State == DiffDone {
				item.Status = ApplyAlreadyApplied
			}
			item.Recovery = "install the loader.conf entry (Install) and restart; remove it and restart to undo"
		case it.State == DiffDone:
			item.Status = ApplyAlreadyApplied
			item.Recovery = recovery(set)
		default:
			before := it.Before
			changes = append(changes, sysctl.Change{Name: it.Key, Value: it.After, Expected: &before})
			pending = append(pending, len(rep.Items))
		}
		rep.Items = append(rep.Items, item)
	}
	if len(changes) == 0 {
		return rep, nil
	}
	res, applyErr := s.Apply(ctx, changes, sysctl.ApplyOptions{DryRun: opts.DryRun, Verify: true, RollbackOnError: true})
	for i, idx := range pending {
		it := &rep.Items[idx]
		if i >= len(res.Items) {
			it.Status = ApplySkipped
			continue
		}
		r := res.Items[i]
		it.Status = applyStatus(r.Status)
		it.Error = r.Error
		switch it.Status {
		case ApplyApplied, ApplyNotRolledBack, ApplyRollbackFailed:
			rep.Changed = true
			it.Recovery = recovery(settingOf(p, it.Key))
		case ApplyIndeterminate:
			rep.Changed = true
			it.Recovery = fmt.Sprintf("read %s; if it holds neither %s nor %s, set it back to %s", it.Key, it.Before, it.After, it.Before)
		case ApplyFailed, ApplySkipped, ApplyRolledBack:
			it.Recovery = fmt.Sprintf("%s holds %s as before; nothing to undo", it.Key, it.Before)
		}
	}
	if applyErr != nil {
		return rep, fmt.Errorf("tuning: apply: %w", applyErr)
	}
	return rep, nil
}

func staleReason(d Diff) string {
	if len(d.Mismatches) > 0 {
		return d.Mismatches[0]
	}
	for _, it := range d.Items {
		if it.Status == StatusChange && (it.State == DiffDrifted || it.State == DiffMissing) {
			return fmt.Sprintf("%s is %s", it.Key, it.State)
		}
	}
	return "unknown"
}

func settingOf(p Plan, key string) Setting {
	for _, s := range p.Settings {
		if s.Key == key {
			return s
		}
	}
	return Setting{Key: key}
}

// recovery says how to undo an applied runtime change.
func recovery(s Setting) string {
	if s.Reversibility == Reversible {
		return fmt.Sprintf("sysctl %s=%s restores it", s.Key, s.Before)
	}
	return fmt.Sprintf("the kernel only raises %s: it returns to %s at the next boot unless a boot file sets it", s.Key, s.Before)
}

func applyStatus(s sysctl.Status) ApplyStatus {
	switch s {
	case sysctl.StatusPlanned:
		return ApplyPlanned
	case sysctl.StatusApplied:
		return ApplyApplied
	case sysctl.StatusUnchanged:
		return ApplyAlreadyApplied
	case sysctl.StatusFailed:
		return ApplyFailed
	case sysctl.StatusRolledBack:
		return ApplyRolledBack
	case sysctl.StatusRollbackFailed:
		return ApplyRollbackFailed
	case sysctl.StatusRollbackSkipped:
		return ApplyNotRolledBack
	case sysctl.StatusSkipped:
		return ApplySkipped
	}
	return ApplyIndeterminate
}

// VerifyState is the result for one change.
type VerifyState string

// Verification states.
const (
	VerifyOK            VerifyState = "ok"             // holds the planned value
	VerifyNotApplied    VerifyState = "not-applied"    // still the before value
	VerifyPendingReboot VerifyState = "pending-reboot" // loader tunable not active yet
	VerifyDrifted       VerifyState = "drifted"        // holds another value
	VerifyMissing       VerifyState = "missing"        // the parameter does not exist
)

// VerifyItem reports one change.
type VerifyItem struct {
	Key     string        `json:"key"`
	Phase   Phase         `json:"phase"`
	State   VerifyState   `json:"state"`
	Want    sysctl.Value  `json:"want"`
	Current *sysctl.Value `json:"current,omitempty"`
}

// VerificationReport is the result of Verify.
type VerificationReport struct {
	PlanID     string       `json:"plan_id"`
	OK         bool         `json:"ok"` // every change holds its value and the plan matches the host
	Mismatches []string     `json:"mismatches"`
	Items      []VerifyItem `json:"items"`
}

// Verify checks that the system holds every change of the plan, after
// Apply for runtime settings and after a restart for loader tunables.
// It only reads.
func (e *Engine) Verify(ctx context.Context, s *sysctl.Client, inv hw.Inventory, p Plan) (VerificationReport, error) {
	st, err := ReadState(ctx, s, inv, p)
	if err != nil {
		return VerificationReport{}, err
	}
	d := e.Diff(st, p)
	r := VerificationReport{PlanID: p.ID, Mismatches: d.Mismatches, Items: []VerifyItem{}}
	r.OK = len(d.Mismatches) == 0
	for _, it := range d.Items {
		if it.Status != StatusChange {
			continue
		}
		v := VerifyItem{Key: it.Key, Phase: it.Phase, Want: it.After, Current: it.Current}
		switch it.State {
		case DiffDone:
			v.State = VerifyOK
		case DiffPending:
			v.State = VerifyNotApplied
			if it.Phase == PhaseLoader {
				v.State = VerifyPendingReboot
			}
		case DiffMissing:
			v.State = VerifyMissing
		default:
			v.State = VerifyDrifted
		}
		r.OK = r.OK && v.State == VerifyOK
		r.Items = append(r.Items, v)
	}
	return r, nil
}
