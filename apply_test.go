package tuning

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/zombocoder/go-freebsd-sysctl"
	"github.com/zombocoder/go-freebsd-sysctl/sysctltest"
)

const testHostUUID = "00000000-0000-0000-0000-000000000000"

var testHostID = func() string {
	s := sha256.Sum256([]byte(testHostUUID))
	return "sha256:" + hex.EncodeToString(s[:])
}()

// liveSystem builds an in-memory kernel holding the profile's
// capabilities, as the host the plan was made for.
func liveSystem(t *testing.T, p Profile) (*sysctl.Client, *sysctltest.Tree) {
	t.Helper()
	tr := sysctltest.New()
	tr.AddString("kern.hostuuid", testHostUUID, sysctl.FlagRead)
	tr.AddInt("kern.osreldate", sysctl.KindInt, p.Target.OSRelDate, sysctl.FlagRead)
	for k, c := range p.Target.Sysctls {
		f := sysctl.FlagRead
		if c.Writable {
			f |= sysctl.FlagWrite
		}
		if c.Kind.IsSigned() {
			tr.AddInt(k, c.Kind, c.Value.Int, f)
		} else {
			tr.AddUint(k, c.Kind, c.Value.Uint, f)
		}
	}
	s, err := sysctl.New(sysctl.WithBackend(tr))
	if err != nil {
		t.Fatal(err)
	}
	return s, tr
}

func get(t *testing.T, s *sysctl.Client, k string) int64 {
	t.Helper()
	v, err := s.Get(context.Background(), k)
	if err != nil {
		t.Fatal(err)
	}
	if v.Kind.IsSigned() {
		return v.Int
	}
	return int64(v.Uint)
}

func TestApplyLifecycle(t *testing.T) {
	ctx := context.Background()
	p := specExample()
	plan := mustPlan(t, p)
	s, tr := liveSystem(t, p)
	e := NewEngine()

	if v := e.CheckPlan(plan); !v.Valid {
		t.Fatalf("%+v", v.Issues)
	}
	// Dry run: no approval needed, zero writes.
	rep, err := e.Apply(ctx, s, plan, ApplyOptions{Inventory: p.Hardware, DryRun: true})
	if err != nil || rep.Changed || len(tr.Writes()) != 0 {
		t.Fatalf("dry run: %v %+v writes=%d", err, rep, len(tr.Writes()))
	}
	planned := 0
	for _, it := range rep.Items {
		if it.Status == ApplyPlanned {
			planned++
		}
	}
	if planned != 3 {
		t.Errorf("dry run planned %d: %+v", planned, rep.Items)
	}
	// No or wrong approval: refused before reading anything.
	for _, a := range []string{"", "sha256:0"} {
		if _, err := e.Apply(ctx, s, plan, ApplyOptions{Inventory: p.Hardware, ApprovedDigest: a}); !errors.Is(err, ErrPermission) {
			t.Errorf("approval %q: %v", a, err)
		}
	}
	if len(tr.Writes()) != 0 {
		t.Fatal("wrote without approval")
	}
	// Verify before: not applied.
	vr, _ := e.Verify(ctx, s, p.Hardware, plan)
	if vr.OK {
		t.Error("verified before apply")
	}
	// Apply.
	rep, err = e.Apply(ctx, s, plan, ApplyOptions{Inventory: p.Hardware, ApprovedDigest: plan.Digest})
	if err != nil || !rep.Changed {
		t.Fatalf("%v %+v", err, rep)
	}
	if get(t, s, "kern.maxfiles") != 494873 || get(t, s, "kern.ipc.maxsockets") != 492825 || get(t, s, "kern.ipc.soacceptqueue") != 19500 {
		t.Error("values not written")
	}
	// Recommendations and loader tunables untouched.
	if get(t, s, "kern.ipc.nmbclusters") != 1000000 || get(t, s, "net.inet.tcp.tcbhashsize") != 65536 {
		t.Error("recommendation written")
	}
	for _, it := range rep.Items {
		switch it.Key {
		case "kern.maxfiles":
			if it.Status != ApplyApplied || !strings.Contains(it.Recovery, "sysctl kern.maxfiles=100000") {
				t.Errorf("%+v", it)
			}
		case "kern.ipc.maxsockets":
			if !strings.Contains(it.Recovery, "next boot") {
				t.Errorf("%+v", it)
			}
		case "net.inet.tcp.tcbhashsize", "kern.ipc.nmbclusters":
			if it.Status != ApplyRecommendation {
				t.Errorf("%+v", it)
			}
		}
	}
	// Verify: runtime changes hold; nothing loader-phase was a change.
	vr, err = e.Verify(ctx, s, p.Hardware, plan)
	if err != nil || !vr.OK {
		t.Errorf("verify %v %+v", err, vr)
	}
	// Repeat: idempotent, nothing written.
	n := len(tr.Writes())
	rep, err = e.Apply(ctx, s, plan, ApplyOptions{Inventory: p.Hardware, ApprovedDigest: plan.Digest})
	if err != nil || rep.Changed || len(tr.Writes()) != n {
		t.Errorf("repeat: %v %+v", err, rep)
	}
}

func TestApplyRejectsStale(t *testing.T) {
	ctx := context.Background()
	p := specExample()
	plan := mustPlan(t, p)
	e := NewEngine()
	opts := ApplyOptions{Inventory: p.Hardware, ApprovedDigest: plan.Digest}

	// A value changed since planning.
	s, tr := liveSystem(t, p)
	if err := s.SetInt(ctx, "kern.ipc.soacceptqueue", 4096); err != nil {
		t.Fatal(err)
	}
	n := len(tr.Writes())
	if _, err := e.Apply(ctx, s, plan, opts); !errors.Is(err, ErrConflict) || len(tr.Writes()) != n {
		t.Errorf("drift: %v", err)
	}
	// Another host.
	s, tr = liveSystem(t, p)
	tr.AddString("kern.hostuuid", "11111111-0000-0000-0000-000000000000", sysctl.FlagRead)
	if _, err := e.Apply(ctx, s, plan, opts); !errors.Is(err, ErrConflict) || len(tr.Writes()) != 0 {
		t.Errorf("host: %v", err)
	}
	// Another release.
	s, tr = liveSystem(t, p)
	tr.AddInt("kern.osreldate", sysctl.KindInt, 1501500, sysctl.FlagRead)
	if _, err := e.Apply(ctx, s, plan, opts); !errors.Is(err, ErrConflict) {
		t.Errorf("release: %v", err)
	}
	// Other hardware.
	s, _ = liveSystem(t, p)
	inv := p.Hardware
	inv.Memory.Physical /= 2
	if _, err := e.Apply(ctx, s, plan, ApplyOptions{Inventory: inv, ApprovedDigest: plan.Digest}); !errors.Is(err, ErrConflict) {
		t.Errorf("hardware: %v", err)
	}
}

func TestApplyPartialFailureReport(t *testing.T) {
	ctx := context.Background()
	p := specExample()
	plan := mustPlan(t, p)
	s, tr := liveSystem(t, p)
	// The third write (soacceptqueue, after maxfiles and maxsockets) fails.
	tr.SetHook(func(op sysctltest.Op, name string) error {
		if op == sysctltest.OpWrite && name == "kern.ipc.soacceptqueue" {
			return errors.New("injected")
		}
		return nil
	})
	rep, err := NewEngine().Apply(ctx, s, plan, ApplyOptions{Inventory: p.Hardware, ApprovedDigest: plan.Digest})
	// Everything written was restored, so the batch is not partial.
	if err == nil || errors.Is(err, ErrPartialApply) || rep.Changed {
		t.Fatalf("%v changed=%v", err, rep.Changed)
	}
	got := map[string]ApplyStatus{}
	for _, it := range rep.Items {
		got[it.Key] = it.Status
		if it.Status != ApplyRecommendation && it.Recovery == "" {
			t.Errorf("no recovery for %+v", it)
		}
	}
	if got["kern.ipc.soacceptqueue"] != ApplyFailed || got["kern.maxfiles"] != ApplyRolledBack || got["kern.ipc.maxsockets"] != ApplyRolledBack {
		t.Errorf("%+v", got)
	}
	if get(t, s, "kern.maxfiles") != 100000 || get(t, s, "kern.ipc.soacceptqueue") != 128 {
		t.Error("rollback did not restore")
	}
}

func TestCheckPlanRejectsTampering(t *testing.T) {
	e := NewEngine()
	plan := mustPlan(t, specExample())
	redigest := func(p Plan) Plan {
		p.Digest, _ = PlanDigest(p)
		return p
	}
	edit := func(f func(p *Plan)) Plan {
		p := plan
		p.Settings = append([]Setting(nil), plan.Settings...)
		f(&p)
		return p
	}
	cases := map[string]Plan{
		"edited, old digest": edit(func(p *Plan) { p.Settings[1].After.Int++ }),
		"foreign key":        redigest(edit(func(p *Plan) { p.Settings[1].Key = "kern.securelevel" })),
		"recommend promoted": redigest(edit(func(p *Plan) {
			for i := range p.Settings {
				if p.Settings[i].Key == "kern.ipc.nmbclusters" {
					p.Settings[i].Status = StatusChange
				}
			}
		})),
		"lowering": redigest(edit(func(p *Plan) {
			for i := range p.Settings {
				if p.Settings[i].Key == "kern.maxfiles" {
					p.Settings[i].After.Int = 10
				}
			}
		})),
		"unaudited release": redigest(edit(func(p *Plan) { p.TargetOSRelDate = 1500000 })),
		"other rule set":    redigest(edit(func(p *Plan) { p.RuleSetVersion = "0" })),
		"infeasible":        redigest(edit(func(p *Plan) { p.Feasible = false })),
	}
	for name, p := range cases {
		if v := e.CheckPlan(p); v.Valid {
			t.Errorf("%s accepted", name)
		}
		s, tr := liveSystem(t, specExample())
		if _, err := e.Apply(context.Background(), s, p, ApplyOptions{Inventory: specExample().Hardware, ApprovedDigest: p.Digest}); !errors.Is(err, ErrInvalid) || len(tr.Writes()) != 0 {
			t.Errorf("%s: apply %v", name, err)
		}
	}
}

func TestDiffStates(t *testing.T) {
	plan := mustPlan(t, specExample())
	st := SystemState{HostID: testHostID, OSRelDate: 1501000, Fingerprint: plan.TargetFingerprint, Values: map[string]sysctl.Value{
		"kern.maxfiles":       {Kind: sysctl.KindInt, Int: 494873},
		"kern.ipc.maxsockets": {Kind: sysctl.KindInt, Int: 7},
	}}
	d := NewEngine().Diff(st, plan)
	got := map[string]DiffState{}
	for _, it := range d.Items {
		got[it.Key] = it.State
	}
	if got["kern.maxfiles"] != DiffDone || got["kern.ipc.maxsockets"] != DiffDrifted || got["kern.ipc.soacceptqueue"] != DiffMissing || !d.Stale() {
		t.Errorf("%+v", got)
	}
	if _, ok := got["kern.maxfilesperproc"]; ok {
		t.Error("satisfied setting in diff")
	}
}

func TestApplyRollbackFailureIsPartial(t *testing.T) {
	ctx := context.Background()
	p := specExample()
	plan := mustPlan(t, p)
	s, tr := liveSystem(t, p)
	// The kernel refuses to lower maxsockets, as sysctl_maxsockets does.
	writes := map[string]int{}
	tr.SetHook(func(op sysctltest.Op, name string) error {
		if op != sysctltest.OpWrite {
			return nil
		}
		writes[name]++
		if name == "kern.ipc.soacceptqueue" || name == "kern.ipc.maxsockets" && writes[name] > 1 {
			return errors.New("EINVAL")
		}
		return nil
	})
	rep, err := NewEngine().Apply(ctx, s, plan, ApplyOptions{Inventory: p.Hardware, ApprovedDigest: plan.Digest})
	if !errors.Is(err, ErrPartialApply) || !rep.Changed {
		t.Fatalf("%v", err)
	}
	for _, it := range rep.Items {
		if it.Key == "kern.ipc.maxsockets" && (it.Status != ApplyRollbackFailed || !strings.Contains(it.Recovery, "next boot")) {
			t.Errorf("%+v", it)
		}
	}
}
