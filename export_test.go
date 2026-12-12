package tuning

import (
	"strings"
	"testing"

	"github.com/zombocoder/go-freebsd-sysctl"
)

func TestExportSysctlConf(t *testing.T) {
	plan := mustPlan(t, specExample())
	out, skips, err := Export(plan, FormatSysctlConf, ExportOptions{})
	if err != nil || len(skips) != 0 {
		t.Fatal(err, skips)
	}
	s := string(out)
	for _, want := range []string{"kern.maxfiles=494873\n", "kern.ipc.maxsockets=492825\n", "kern.ipc.soacceptqueue=19500\n", "# plan sha256:"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Index(s, "kern.maxfiles=") > strings.Index(s, "kern.ipc.maxsockets=") {
		t.Error("maxsockets before maxfiles")
	}
	// Recommendations and loader tunables stay out.
	if strings.Contains(s, "nmbclusters") || strings.Contains(s, "tcbhashsize") {
		t.Errorf("unexpected lines:\n%s", s)
	}
	out, _, _ = Export(plan, FormatSysctlConf, ExportOptions{IncludeRecommended: true})
	if !strings.Contains(string(out), "\n#kern.ipc.nmbufs=") || !strings.Contains(string(out), "\n#kern.ipc.nmbclusters=") {
		t.Errorf("recommendations not commented in:\n%s", out)
	}
	if strings.Index(string(out), "#kern.ipc.nmbufs=") > strings.Index(string(out), "#kern.ipc.nmbclusters=") {
		t.Error("nmbclusters before nmbufs")
	}
	again, _, _ := Export(plan, FormatSysctlConf, ExportOptions{IncludeRecommended: true})
	if string(again) != string(out) {
		t.Error("export not deterministic")
	}
}

func TestExportLoaderConf(t *testing.T) {
	p := specExample()
	p.Constraints.AllowReboot = true
	plan := mustPlan(t, p)
	out, _, err := Export(plan, FormatLoaderConf, ExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "\nnet.inet.tcp.tcbhashsize=\"131072\"\n") || strings.Contains(string(out), "kern.maxfiles") {
		t.Errorf("%s", out)
	}
	if _, _, err := Export(plan, "rc.conf", ExportOptions{}); err == nil {
		t.Error("unknown format accepted")
	}
}

func TestExportRejectsInjection(t *testing.T) {
	v := sysctl.Value{Kind: sysctl.KindInt, Int: 1}
	plan := Plan{ID: "sha256:x\nkern.securelevel=-1", Feasible: true, Settings: []Setting{
		{Key: "kern.maxfiles\nkern.securelevel", RuleID: "evil", Status: StatusChange, Phase: PhaseRuntime, After: v, Reason: "x\nkern.securelevel=-1"},
		{Key: "kern.maxfiles", RuleID: "r\n", Status: StatusChange, Phase: PhaseRuntime, After: v, Reason: "line one\r\nkern.securelevel=-1", Evidence: "\x00",
			Risk: "low\nkern.securelevel=-1", Before: sysctl.Value{Kind: sysctl.KindString, Text: "\nkern.securelevel=-1"}},
		{Key: "kern.ostype", Status: StatusChange, Phase: PhaseRuntime, After: sysctl.Value{Kind: sysctl.KindString, Text: "x\nkern.securelevel=-1"}},
		{Key: "kern.x;y", Status: StatusChange, Phase: PhaseLoader, After: v},
	}}
	for _, f := range []ExportFormat{FormatSysctlConf, FormatLoaderConf} {
		out, skips, err := Export(plan, f, ExportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "securelevel") && !strings.HasPrefix(line, "#") {
				t.Errorf("%s: injected line %q", f, line)
			}
		}
		if f == FormatSysctlConf && (len(skips) != 2 || !strings.Contains(string(out), "\nkern.maxfiles=1\n")) {
			t.Errorf("sysctl.conf skips %+v\n%s", skips, out)
		}
		if f == FormatLoaderConf && len(skips) != 1 {
			t.Errorf("loader.conf skips %+v", skips)
		}
	}
}
