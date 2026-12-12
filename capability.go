package tuning

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/zombocoder/go-freebsd-sysctl"
)

// Capabilities describe what the target kernel offers: which parameters
// exist, how they may be changed, their current values, and the sizes of
// the kernel objects the memory budget is made of. Capture them from a
// running system, or load them from JSON to plan for a machine offline.
type Capabilities struct {
	OSRelease   string `json:"os_release,omitempty"`
	OSRelDate   int64  `json:"os_reldate,omitempty"`
	MachineArch string `json:"machine_arch,omitempty"`
	// HostID is the sha256 of kern.hostuuid: it binds a plan to one host
	// without publishing the UUID.
	HostID    string               `json:"host_id,omitempty"`
	Sysctls   map[string]SysctlCap `json:"sysctls,omitempty"`
	ZoneSizes map[string]uint64    `json:"zone_sizes,omitempty"` // vm.uma.<zone>.size, bytes per item
}

// SysctlCap is one parameter of the target kernel.
type SysctlCap struct {
	Kind     sysctl.Kind  `json:"kind"`
	Writable bool         `json:"writable"` // CTLFLAG_WR: changeable at runtime
	Tunable  bool         `json:"tunable"`  // CTLFLAG_TUN: settable from loader.conf
	Value    sysctl.Value `json:"value"`
}

// Uint returns the value as an unsigned integer, if it is a non-negative
// integer.
func (s SysctlCap) Uint() (uint64, bool) {
	if !s.Kind.IsInteger() {
		return 0, false
	}
	if s.Kind.IsSigned() {
		if s.Value.Int < 0 {
			return 0, false
		}
		return uint64(s.Value.Int), true
	}
	return s.Value.Uint, true
}

// maxValue is the largest value the parameter's kind can hold.
func (s SysctlCap) maxValue() uint64 {
	w := s.Kind.Width() * 8
	if w <= 0 || w > 64 {
		return 0
	}
	if s.Kind.IsSigned() {
		return 1<<(w-1) - 1
	}
	if w == 64 {
		return ^uint64(0)
	}
	return 1<<w - 1
}

// valueOf builds a value of the parameter's kind.
func (s SysctlCap) valueOf(v uint64) sysctl.Value {
	if s.Kind.IsSigned() {
		return sysctl.Value{Kind: s.Kind, Int: int64(v)}
	}
	return sysctl.Value{Kind: s.Kind, Uint: v}
}

// zones whose item sizes the memory budget uses.
var budgetZones = []string{"socket", "tcp_inpcb", "pf_states", "pf_state_keys", "mbuf", "mbuf_cluster", "Files"}

// CaptureNames returns the sysctl names a catalog's rules and the budget
// need, sorted.
func CaptureNames(c *Catalog) []string {
	set := map[string]bool{}
	for _, n := range budgetSysctls {
		set[n] = true
	}
	if c != nil {
		for _, r := range c.rules {
			for _, k := range r.Meta().Keys {
				set[k] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Capture reads the capabilities of the system behind s: release, the
// given parameters (absent ones are left out) and the budget's zone
// sizes. It only reads.
func Capture(ctx context.Context, s *sysctl.Client, names []string) (Capabilities, error) {
	var c Capabilities
	var err error
	if c.OSRelease, err = s.GetString(ctx, "kern.osrelease"); err != nil {
		return c, fmt.Errorf("tuning: capture: %w", err)
	}
	if c.OSRelDate, err = s.GetInt(ctx, "kern.osreldate"); err != nil {
		return c, fmt.Errorf("tuning: capture: %w", err)
	}
	c.MachineArch, _ = s.GetString(ctx, "hw.machine_arch")
	if c.HostID, err = hostID(ctx, s); err != nil {
		return c, fmt.Errorf("tuning: capture: %w", err)
	}
	c.Sysctls = map[string]SysctlCap{}
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return c, err
		}
		md, err := s.Describe(ctx, n)
		if errors.Is(err, sysctl.ErrNotFound) {
			continue
		}
		if err != nil {
			return c, fmt.Errorf("tuning: capture %s: %w", n, err)
		}
		v, err := s.Get(ctx, n)
		if err != nil {
			return c, fmt.Errorf("tuning: capture %s: %w", n, err)
		}
		c.Sysctls[n] = SysctlCap{Kind: md.Kind, Writable: md.Writable(), Tunable: md.Tunable(), Value: v}
	}
	c.ZoneSizes = map[string]uint64{}
	for _, z := range budgetZones {
		if v, err := s.GetUint(ctx, "vm.uma."+z+".size"); err == nil {
			c.ZoneSizes[z] = v
		}
	}
	return c, nil
}

// hostID hashes kern.hostuuid.
func hostID(ctx context.Context, s *sysctl.Client) (string, error) {
	u, err := s.GetString(ctx, "kern.hostuuid")
	if err != nil {
		return "", err
	}
	if u == "" {
		return "", fmt.Errorf("%w: kern.hostuuid is empty", ErrUnsupported)
	}
	sum := sha256.Sum256([]byte(u))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
