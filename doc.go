// Package tuning is a deterministic, explainable capacity and tuning
// planner for FreeBSD network appliances.
//
// A Profile combines the target's hardware inventory (go-freebsd-hw),
// the capabilities of the target kernel (Capture, from go-freebsd-sysctl,
// or loaded from JSON to plan offline) and the expected Workload.
// Engine.Calculate turns it into a Plan:
//
//   - a ResourceBudget of sockets, descriptors, PF states, packet rates,
//     bandwidth-delay product, memory and per-CPU demand, each as a
//     low/expected/high Estimate with its formula;
//   - Settings proposed by a versioned rule Catalog, each with reason,
//     evidence, phase (loader, runtime, ...), risk and reversibility;
//   - every Assumption the planner made where the profile was silent,
//     and Issues, any error making the plan infeasible.
//
// The planner never lowers a value, never writes anything, and never
// treats link speed as service capacity. Rules not yet verified against
// the kernel source of the target release only recommend; so do changes
// above Constraints.MaxRisk or needing a reboot the operator did not
// allow. The same profile always yields the same Plan.ID.
//
// Export renders a plan for sysctl.conf or loader.conf; ParseProfile reads
// a profile from strict JSON or YAML.
//
// Applying is separate and explicit: CheckPlan, Diff and a dry run of
// Apply only read; Apply writes a plan's runtime settings only when given
// the plan's Digest as approval and the plan still matches the host,
// release, hardware and current values; Verify confirms them; Install
// stages boot files under a target root. Nothing here restarts a system.
//
//	e := tuning.NewEngine()
//	plan, err := e.Calculate(ctx, profile)
//	fmt.Println(e.Explain(plan).Summary)
package tuning
