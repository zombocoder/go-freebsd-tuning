//go:build freebsd

package tuning

import (
	"os/exec"
	"strings"
	"testing"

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
