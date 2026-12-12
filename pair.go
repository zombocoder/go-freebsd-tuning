package tuning

import "fmt"

// CheckPair checks the plans of the two nodes of an HA pair. Each node
// must carry the whole cluster load on its own (active-passive failover,
// or N-1 for active-active), so both plans must be feasible for the same
// workload; their hardware may differ, since each is planned from its own
// inventory. It also says how to roll the change out: never on both nodes
// at once. Errors mean the pair cannot be approved as is.
func CheckPair(a, b Plan) []Issue {
	var out []Issue
	add := func(sev Severity, code, msg string) {
		out = append(out, Issue{Severity: sev, Code: code, Path: "pair", RuleID: "ha.sizing", Message: msg})
	}
	mode := a.Workload.HAMode
	switch {
	case mode == "" || mode == HAStandalone:
		add(SeverityError, "not-ha", "the plans are not for an HA pair (ha_mode standalone)")
	case b.Workload.HAMode != mode:
		add(SeverityError, "ha-mode", fmt.Sprintf("ha_mode differs: %q and %q", mode, b.Workload.HAMode))
	}
	if a.Role != b.Role {
		add(SeverityError, "role", fmt.Sprintf("roles differ: %q and %q", a.Role, b.Role))
	}
	if a.Workload != b.Workload {
		add(SeverityError, "workload", "the nodes are sized for different loads; each must be sized for the whole cluster")
	}
	if a.TargetHostID != "" && a.TargetHostID == b.TargetHostID {
		add(SeverityError, "same-host", "both plans were made for the same host")
	}
	for i, p := range []Plan{a, b} {
		if !p.Feasible {
			add(SeverityError, "failover", fmt.Sprintf("node %d (plan %s) cannot carry the full cluster load alone", i+1, shortID(p.ID)))
		}
	}
	if a.TargetFingerprint != b.TargetFingerprint {
		add(SeverityInfo, "heterogeneous", "the nodes' hardware differs: each plan was sized from its own inventory; do not copy settings between them")
	}
	if mode == HAActiveActive {
		add(SeverityInfo, "n-minus-1", "active-active: each node is sized for the whole load, so one node can fail without degrading capacity")
	}
	disruptive := a.RebootRequired || b.RebootRequired
	add(SeverityInfo, "rolling-update", rollout(disruptive))
	return out
}

func rollout(reboot bool) string {
	if reboot {
		return "update one node at a time: the backup first, restart it, verify, fail over to it, then the other; never restart both"
	}
	return "apply to one node at a time: the backup first, verify, then the other"
}
