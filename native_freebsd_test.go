//go:build freebsd

package tuning

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/zombocoder/go-freebsd-hw"
	"github.com/zombocoder/go-freebsd-sysctl"
)

// TestNativeCaptureMatchesSysctl captures this machine's capabilities and
// compares every integer value with sysctl(8), the test oracle.
func TestNativeCaptureMatchesSysctl(t *testing.T) {
	s, err := sysctl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := Capture(ctx, s, CaptureNames(DefaultCatalog()))
	if err != nil {
		t.Fatal(err)
	}
	if c.OSRelDate == 0 || c.OSRelease == "" || len(c.Sysctls) < 10 || c.ZoneSizes["socket"] == 0 || c.ZoneSizes["tcp_inpcb"] == 0 {
		t.Fatalf("capture %+v", c)
	}
	for name, cp := range c.Sysctls {
		out, err := exec.Command("/sbin/sysctl", "-n", name).Output()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got, want := cp.Value.String(), strings.TrimSpace(string(out)); got != want {
			t.Errorf("%s: captured %s, sysctl says %s", name, got, want)
		}
	}
	// Plan the example workload for this machine's kernel.
	p := hostProfile(t)
	p.Target = c
	if _, err := NewEngine().Calculate(ctx, p); err != nil {
		t.Fatal(err)
	}
}

// liveHost captures this machine as a profile target.
func liveHost(t *testing.T, s *sysctl.Client) Profile {
	t.Helper()
	h, err := hw.New()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	inv, err := h.Discover(ctx, hw.DiscoverOptions{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := Capture(ctx, s, CaptureNames(DefaultCatalog()))
	if err != nil {
		t.Fatal(err)
	}
	p := hostProfile(t)
	p.Hardware, p.Target = inv, c
	p.Interfaces = nil
	// A load any machine, including a small CI VM, can carry.
	w := &p.Workload
	w.IngressMbps, w.EgressMbps, w.PerFlowMbps = 100, 100, 10
	w.Clients, w.Backends, w.ConnectionsPerSecond, w.RequestsPerSecond, w.TLSHandshakesPerSecond = 1000, 500, 100, 1000, 50
	w.Workers = 2
	p.Constraints.ReservedMemoryBytes = 256 << 20
	return p
}

// TestNativeDiffAndDryRun plans for this machine and checks the plan is
// bound to it: the diff has no mismatch, a dry run writes nothing, and a
// rediscovered inventory has the same fingerprint. Read-only.
func TestNativeDiffAndDryRun(t *testing.T) {
	s, err := sysctl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := liveHost(t, s)
	e := NewEngine()
	plan, err := e.Calculate(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Feasible {
		t.Fatalf("infeasible on this machine: %+v", plan.Issues)
	}
	again := liveHost(t, s)
	if Fingerprint(again.Hardware) != plan.TargetFingerprint || again.Target.HostID != plan.TargetHostID {
		t.Fatal("rediscovery changed the host binding")
	}
	st, err := ReadState(ctx, s, again.Hardware, plan)
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Diff(st, plan); len(d.Mismatches) != 0 {
		t.Fatalf("%+v", d.Mismatches)
	}
	if _, err := e.Apply(ctx, s, plan, ApplyOptions{Inventory: again.Hardware, DryRun: true}); err != nil {
		t.Fatal(err)
	}
}

// TestNativeApply raises kern.ipc.soacceptqueue through a real plan,
// verifies it and restores the old value. It writes to the running
// kernel, so it runs only as root with TUNING_LIVE_APPLY=1, on a test
// host.
func TestNativeApply(t *testing.T) {
	if os.Getenv("TUNING_LIVE_APPLY") != "1" || os.Geteuid() != 0 {
		t.Skip("set TUNING_LIVE_APPLY=1 and run as root on a test host")
	}
	s, err := sysctl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	old, err := s.GetUint(ctx, "kern.ipc.soacceptqueue")
	if err != nil {
		t.Fatal(err)
	}
	// Deferred after Close, so it runs first, on an open client.
	defer func() {
		if err := s.SetUint(ctx, "kern.ipc.soacceptqueue", old); err != nil {
			t.Errorf("RESTORE FAILED: sysctl kern.ipc.soacceptqueue=%d: %v", old, err)
		}
	}()
	p := liveHost(t, s)
	p.Workload.ConnectionsPerSecond = old + 1000 // need > current
	e := NewEngine()
	plan, err := e.Calculate(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	set := settingOf(plan, "kern.ipc.soacceptqueue")
	if set.Status != StatusChange {
		t.Fatalf("%+v", set)
	}
	rep, err := e.Apply(ctx, s, plan, ApplyOptions{Inventory: p.Hardware, ApprovedDigest: plan.Digest})
	if err != nil {
		t.Fatalf("%v %+v", err, rep)
	}
	out, _ := exec.Command("/sbin/sysctl", "-n", "kern.ipc.soacceptqueue").Output()
	if strings.TrimSpace(string(out)) != set.After.String() {
		t.Errorf("sysctl(8) says %s, plan %s", out, set.After)
	}
	v, err := e.Verify(ctx, s, p.Hardware, plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range v.Items {
		if it.Key == "kern.ipc.soacceptqueue" && it.State != VerifyOK {
			t.Errorf("%+v", it)
		}
	}
	// A second apply is a no-op; after an external change the plan is stale.
	if rep, err := e.Apply(ctx, s, plan, ApplyOptions{Inventory: p.Hardware, ApprovedDigest: plan.Digest}); err != nil || rep.Changed {
		t.Errorf("repeat %v %+v", err, rep)
	}
	if err := s.SetUint(ctx, "kern.ipc.soacceptqueue", old+1); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, s, plan, ApplyOptions{Inventory: p.Hardware, ApprovedDigest: plan.Digest}); !errors.Is(err, ErrConflict) {
		t.Errorf("stale plan applied: %v", err)
	}
}
