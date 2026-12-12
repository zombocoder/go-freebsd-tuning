package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zombocoder/go-freebsd-hw"
	"github.com/zombocoder/go-freebsd-sysctl"
	"github.com/zombocoder/go-freebsd-sysctl/sysctltest"
	"github.com/zombocoder/go-freebsd-tuning"
)

func profile(t *testing.T) string {
	t.Helper()
	var p map[string]json.RawMessage
	b, _ := os.ReadFile("../../testdata/profile-api-gateway.json")
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	p["hardware"], _ = os.ReadFile("../../testdata/hw-i7-6700.json")
	p["target"], _ = os.ReadFile("../../testdata/capabilities-15.1-amd64.json")
	out, _ := json.Marshal(p)
	path := filepath.Join(t.TempDir(), "profile.json")
	os.WriteFile(path, out, 0o600)
	return path
}

func TestCalculateAndExplain(t *testing.T) {
	ctx := context.Background()
	planPath := filepath.Join(t.TempDir(), "plan.json")
	if err := run(ctx, []string{"calculate", "--profile", profile(t), "--output", planPath}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(ctx, []string{"explain", "--plan", planPath}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "is feasible") || !strings.Contains(out.String(), "kern.ipc.soacceptqueue") {
		t.Errorf("%s", out.String())
	}
}

func TestInfeasibleExitCode(t *testing.T) {
	dir := t.TempDir()
	b, _ := os.ReadFile(profile(t))
	var p tuning.Profile
	json.Unmarshal(b, &p)
	p.Hardware.Memory.Physical = 1 << 30
	b, _ = json.Marshal(p)
	path := filepath.Join(dir, "small.json")
	os.WriteFile(path, b, 0o600)
	var code exitCode
	if err := run(context.Background(), []string{"calculate", "--profile", path}, &bytes.Buffer{}); !errors.As(err, &code) || code != 1 {
		t.Errorf("%v", err)
	}
}

func TestStrictInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	os.WriteFile(path, []byte(`{"schema_version":"1","role":"api-gateway","bogus":1}`), 0o600)
	if err := run(context.Background(), []string{"calculate", "--profile", path}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("unknown field accepted: %v", err)
	}
	if err := run(context.Background(), []string{"calculate"}, &bytes.Buffer{}); !errors.Is(err, errUsage) {
		t.Error(err)
	}
}

func TestCapture(t *testing.T) {
	capture = func(context.Context) (tuning.Capabilities, error) {
		return tuning.Capabilities{OSRelease: "15.1-RELEASE", OSRelDate: 1501000}, nil
	}
	var out bytes.Buffer
	if err := run(context.Background(), []string{"capture"}, &out); err != nil || !strings.Contains(out.String(), "1501000") {
		t.Errorf("%v %s", err, out.String())
	}
}

func TestYAMLWorkloadWithOverridesAndExport(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.json")
	err := run(ctx, []string{"calculate", "--profile", "../../testdata/workload-api-gateway.yaml",
		"--hardware", "../../testdata/hw-i7-6700.json", "--capabilities", "../../testdata/capabilities-15.1-amd64.json",
		"--output", planPath}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(ctx, []string{"export", "--plan", planPath, "--format", "sysctl.conf"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\nkern.ipc.soacceptqueue=2600\n") {
		t.Errorf("%s", out.String())
	}
	out.Reset()
	if err := run(ctx, []string{"export", "--plan", planPath, "--format", "loader.conf", "--recommended"}, &out); err != nil || !strings.Contains(out.String(), "nothing to set") {
		t.Errorf("%v %s", err, out.String())
	}
	if err := run(ctx, []string{"export", "--plan", planPath, "--format", "rc.conf"}, &out); !errors.Is(err, tuning.ErrInvalid) {
		t.Errorf("bad format: %v", err)
	}
	if err := run(ctx, []string{"export", "--plan", planPath}, &out); !errors.Is(err, errUsage) {
		t.Errorf("missing format: %v", err)
	}
	bad := filepath.Join(dir, "hw.json")
	os.WriteFile(bad, []byte(`{"cpu":{},"bogus":1}`), 0o600)
	if err := run(ctx, []string{"calculate", "--profile", "../../testdata/workload-api-gateway.yaml", "--hardware", bad}, &out); err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("unknown hardware field: %v", err)
	}
}

// fakeHost serves the recorded capabilities as this machine's kernel.
func fakeHost(t *testing.T) *sysctltest.Tree {
	t.Helper()
	b, _ := os.ReadFile("../../testdata/capabilities-15.1-amd64.json")
	c, err := tuning.ParseCapabilities(b)
	if err != nil {
		t.Fatal(err)
	}
	tr := sysctltest.New()
	tr.AddString("kern.hostuuid", "00000000-0000-0000-0000-000000000000", sysctl.FlagRead)
	tr.AddInt("kern.osreldate", sysctl.KindInt, c.OSRelDate, sysctl.FlagRead)
	for k, v := range c.Sysctls {
		f := sysctl.FlagRead
		if v.Writable {
			f |= sysctl.FlagWrite
		}
		switch {
		case !v.Kind.IsInteger():
			tr.AddString(k, v.Value.Text, f)
		case v.Kind.IsSigned():
			tr.AddInt(k, v.Kind, v.Value.Int, f)
		default:
			tr.AddUint(k, v.Kind, v.Value.Uint, f)
		}
	}
	openSystem = func() (*sysctl.Client, error) { return sysctl.New(sysctl.WithBackend(tr)) }
	discover = func(context.Context) (hw.Inventory, error) {
		t.Error("discovered although --hardware was given")
		return hw.Inventory{}, nil
	}
	return tr
}

func TestApplyCommands(t *testing.T) {
	ctx := context.Background()
	tr := fakeHost(t)
	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.json")
	hwFile := "../../testdata/hw-i7-6700.json"
	if err := run(ctx, []string{"calculate", "--profile", profile(t), "--output", planPath}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(planPath)
	plan, _ := tuning.ParsePlan(b)
	var out bytes.Buffer
	mustRun := func(args ...string) string {
		t.Helper()
		out.Reset()
		if err := run(ctx, args, &out); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out.String())
		}
		return out.String()
	}
	mustRun("validate", "--plan", planPath)
	if s := mustRun("diff", "--plan", planPath, "--hardware", hwFile); !strings.Contains(s, `"state": "pending"`) || strings.Contains(s, "mismatch\"") {
		t.Errorf("%s", s)
	}
	if s := mustRun("apply", "--plan", planPath, "--dry-run", "--hardware", hwFile); !strings.Contains(s, `"status": "planned"`) || len(tr.Writes()) != 0 {
		t.Errorf("%s", s)
	}
	for _, args := range [][]string{
		{"apply", "--plan", planPath, "--hardware", hwFile},
		{"apply", "--plan", planPath, "--dry-run", "--approve", plan.Digest, "--hardware", hwFile},
	} {
		if err := run(ctx, args, &out); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := run(ctx, []string{"apply", "--plan", planPath, "--approve", "sha256:0", "--hardware", hwFile}, &out); !errors.Is(err, tuning.ErrPermission) {
		t.Errorf("wrong approval: %v", err)
	}
	var code exitCode
	if err := run(ctx, []string{"verify", "--plan", planPath, "--hardware", hwFile}, &out); !errors.As(err, &code) {
		t.Errorf("verify before apply: %v", err)
	}
	if s := mustRun("apply", "--plan", planPath, "--approve", plan.Digest, "--hardware", hwFile); !strings.Contains(s, `"status": "applied"`) || len(tr.Writes()) != 1 {
		t.Errorf("%s", s)
	}
	mustRun("verify", "--plan", planPath, "--hardware", hwFile)

	root := t.TempDir()
	if err := run(ctx, []string{"install", "--plan", planPath, "--root", root}, &out); !errors.Is(err, errUsage) {
		t.Errorf("install without approval: %v", err)
	}
	mustRun("install", "--plan", planPath, "--root", root, "--approve", plan.Digest)
	if b, _ := os.ReadFile(filepath.Join(root, tuning.SysctlLocal)); !strings.Contains(string(b), "\nkern.ipc.soacceptqueue=2600\n") {
		t.Errorf("%s", b)
	}
	if err := run(ctx, []string{"install", "--plan", planPath, "--root", "/", "--approve", plan.Digest}, &out); !errors.Is(err, tuning.ErrPermission) {
		t.Errorf("live root: %v", err)
	}

	if err := run(ctx, []string{"pair", "--plan", planPath, "--peer", planPath}, &out); !errors.As(err, &code) || !strings.Contains(out.String(), "same-host") {
		t.Errorf("pair: %v %s", err, out.String())
	}
	bench := "../../testdata/benchmark-http.yaml"
	if s := mustRun("compare", "--baseline", bench, "--result", bench, "--plan", planPath); !strings.Contains(s, `"measured"`) || !strings.Contains(s, "requests_per_second") {
		t.Errorf("%s", s)
	}
}
