package tuning

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rebootPlan(t *testing.T) Plan {
	p := specExample()
	p.Constraints.AllowReboot = true
	return mustPlan(t, p)
}

func TestInstallFreshRoot(t *testing.T) {
	root := t.TempDir()
	plan := rebootPlan(t)
	rep, err := NewEngine().Install(root, plan, InstallOptions{ApprovedDigest: plan.Digest})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.RebootRequired || len(rep.Files) != 2 || !rep.Files[0].Changed || rep.Files[0].Before != "" {
		t.Errorf("%+v", rep)
	}
	loader, _ := os.ReadFile(filepath.Join(root, LoaderDropIn))
	if !strings.HasPrefix(string(loader), ownHeader+"\n") || !strings.Contains(string(loader), "\nnet.inet.tcp.tcbhashsize=\"131072\"\n") {
		t.Errorf("%s", loader)
	}
	local, _ := os.ReadFile(filepath.Join(root, SysctlLocal))
	if !strings.HasPrefix(string(local), blockBegin+"\n") || !strings.Contains(string(local), "\nkern.maxfiles=494873\n") || !strings.HasSuffix(string(local), blockEnd+"\n") {
		t.Errorf("%s", local)
	}
	// No temporary files left.
	for _, d := range []string{"boot/loader.conf.d", "etc"} {
		ents, _ := os.ReadDir(filepath.Join(root, d))
		if len(ents) != 1 {
			t.Errorf("%s: %v", d, ents)
		}
	}
	// Second install: nothing changes.
	rep, err = NewEngine().Install(root, plan, InstallOptions{ApprovedDigest: plan.Digest})
	if err != nil || rep.Files[0].Changed || rep.Files[1].Changed {
		t.Errorf("%v %+v", err, rep)
	}
}

func TestInstallKeepsForeignLines(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	own := "# local\nnet.inet.ip.forwarding=1\n"
	path := filepath.Join(root, SysctlLocal)
	os.WriteFile(path, []byte(own+blockBegin+"\nold=1\n"+blockEnd+"\nvfs.zfs.foo=2"), 0o600)
	plan := rebootPlan(t)
	if _, err := NewEngine().Install(root, plan, InstallOptions{ApprovedDigest: plan.Digest}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	s := string(b)
	if !strings.HasPrefix(s, own+blockBegin) || strings.Contains(s, "old=1") || !strings.HasSuffix(s, blockEnd+"\nvfs.zfs.foo=2") {
		t.Errorf("%q", s)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
}

func TestInstallRefuses(t *testing.T) {
	e := NewEngine()
	plan := rebootPlan(t)
	if _, err := e.Install("", plan, InstallOptions{ApprovedDigest: plan.Digest}); !errors.Is(err, ErrInvalid) {
		t.Error("empty root", err)
	}
	if _, err := e.Install("relative", plan, InstallOptions{ApprovedDigest: plan.Digest}); !errors.Is(err, ErrInvalid) {
		t.Error("relative root", err)
	}
	if _, err := e.Install("/", plan, InstallOptions{ApprovedDigest: plan.Digest}); !errors.Is(err, ErrPermission) {
		t.Error("live root", err)
	}
	if _, err := e.Install(t.TempDir(), plan, InstallOptions{}); !errors.Is(err, ErrPermission) {
		t.Error("no approval", err)
	}
	if _, err := e.Install("/", plan, InstallOptions{ApprovedDigest: plan.Digest, LiveRoot: true}); !errors.Is(err, ErrInvalid) {
		t.Error("live root without state", err)
	}
	other := SystemState{HostID: "sha256:other", OSRelDate: plan.TargetOSRelDate, Fingerprint: plan.TargetFingerprint}
	if _, err := e.Install("/", plan, InstallOptions{ApprovedDigest: plan.Digest, LiveRoot: true, Target: &other}); !errors.Is(err, ErrConflict) {
		t.Error("live root of another host", err)
	}
	bad := plan
	bad.Settings = append([]Setting(nil), plan.Settings...)
	bad.Settings[0].After.Int++
	if _, err := e.Install(t.TempDir(), bad, InstallOptions{ApprovedDigest: bad.Digest}); !errors.Is(err, ErrInvalid) {
		t.Error("tampered plan", err)
	}

	// Foreign drop-in.
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "boot/loader.conf.d"), 0o755)
	os.WriteFile(filepath.Join(root, LoaderDropIn), []byte("hand written\n"), 0o644)
	if _, err := e.Install(root, plan, InstallOptions{ApprovedDigest: plan.Digest}); !errors.Is(err, ErrConflict) {
		t.Error("foreign drop-in", err)
	}
	if _, err := os.Stat(filepath.Join(root, SysctlLocal)); err == nil {
		t.Error("wrote one file although the other was refused")
	}

	// Symbolic link on the way, even inside the root.
	root = t.TempDir()
	os.MkdirAll(filepath.Join(root, "real"), 0o755)
	os.Symlink("real", filepath.Join(root, "etc"))
	if _, err := e.Install(root, plan, InstallOptions{ApprovedDigest: plan.Digest}); !errors.Is(err, ErrConflict) {
		t.Error("symlinked dir", err)
	}
	root = t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	outside := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(outside, []byte("x"), 0o644)
	os.Symlink(outside, filepath.Join(root, SysctlLocal))
	if _, err := e.Install(root, plan, InstallOptions{ApprovedDigest: plan.Digest}); !errors.Is(err, ErrConflict) {
		t.Error("symlinked file", err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "x" {
		t.Error("wrote through a link")
	}

	// Malformed blocks.
	for _, content := range []string{blockBegin + "\n", blockEnd + "\n", blockBegin + "\n" + blockEnd + "\n" + blockBegin + "\n" + blockEnd + "\n"} {
		root = t.TempDir()
		os.MkdirAll(filepath.Join(root, "etc"), 0o755)
		os.WriteFile(filepath.Join(root, SysctlLocal), []byte(content), 0o644)
		if _, err := e.Install(root, plan, InstallOptions{ApprovedDigest: plan.Digest}); !errors.Is(err, ErrConflict) {
			t.Errorf("%q: %v", content, err)
		}
	}

	// Changed since review.
	root = t.TempDir()
	if _, err := e.Install(root, plan, InstallOptions{ApprovedDigest: plan.Digest, Expected: map[string]string{SysctlLocal: "sha256:00"}}); !errors.Is(err, ErrConflict) {
		t.Error("expected hash", err)
	}
	if _, err := e.Install(root, plan, InstallOptions{ApprovedDigest: plan.Digest, Expected: map[string]string{SysctlLocal: ""}}); err != nil {
		t.Error("absent as expected", err)
	}
}
