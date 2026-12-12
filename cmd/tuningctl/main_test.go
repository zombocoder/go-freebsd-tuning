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
