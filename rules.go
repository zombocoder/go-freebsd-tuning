package tuning

import (
	"fmt"
	"sort"
	"strings"
)

// Verification says whether a rule was checked against the kernel
// source of the releases it claims. Only verified rules may produce
// StatusChange; the rest only recommend.
type Verification string

// Verification states.
const (
	Verified   Verification = "verified"
	Unverified Verification = "unverified"
)

// RuleMeta describes a rule for review and for the engine.
type RuleMeta struct {
	ID           string       `json:"id"`
	Domain       string       `json:"domain"` // fd, sockets, mbuf, tcp, netisr, nic, pf, tls, ha
	Description  string       `json:"description"`
	Keys         []string     `json:"keys,omitempty"`       // sysctls the rule reads or proposes
	DependsOn    []string     `json:"depends_on,omitempty"` // rules whose settings it reads
	Verification Verification `json:"verification"`
	// VerifiedReleases lists the releases ("15.1") whose kernel source the
	// rule was checked against. On any other release a Verified rule only
	// recommends.
	VerifiedReleases []string `json:"verified_releases,omitempty"`
	MinOSRelDate     int64    `json:"min_os_reldate,omitempty"` // inclusive; 0 = any
	MaxOSRelDate     int64    `json:"max_os_reldate,omitempty"` // inclusive; 0 = any
	Risk             Risk     `json:"risk"`
	References       []string `json:"references,omitempty"` // source files and manual pages
}

// Rule turns a budget into proposals. Evaluate must be deterministic and
// must not touch the system: everything it may look at is in the
// EvaluationContext.
type Rule interface {
	ID() string
	Meta() RuleMeta
	Evaluate(EvaluationContext) (RuleResult, error)
}

// EvaluationContext is what a rule sees.
type EvaluationContext struct {
	Profile     Profile
	Budget      ResourceBudget
	Assumptions []Assumption
	planned     map[string]Setting
}

// Planned returns the setting an earlier rule (one this rule depends on)
// proposed for key.
func (e EvaluationContext) Planned(key string) (Setting, bool) {
	s, ok := e.planned[key]
	return s, ok
}

// RuleResult is what a rule proposes. The engine fills RuleID, enforces
// verification, risk and constraints, and detects conflicts.
type RuleResult struct {
	Settings           []Setting
	KernelRequirements []KernelRequirement
	InterfaceChanges   []InterfaceChange
	Firewall           *FirewallPlan
	ProcessLimits      []ProcessLimit
	Issues             []Issue
}

// Catalog is a versioned, ordered set of rules.
type Catalog struct {
	version string
	rules   []Rule // dependency order
}

// NewCatalog checks a rule set (unique IDs, known dependencies, no
// cycles) and orders it so every rule follows the rules it depends on;
// ties are broken by ID so the order is deterministic.
func NewCatalog(version string, rules ...Rule) (*Catalog, error) {
	if version == "" {
		return nil, fmt.Errorf("%w: catalog version is empty", ErrInvalid)
	}
	byID := map[string]Rule{}
	for _, r := range rules {
		m := r.Meta()
		if m.ID == "" || m.ID != r.ID() {
			return nil, fmt.Errorf("%w: rule %q: ID and Meta().ID differ or are empty", ErrInvalid, r.ID())
		}
		if _, dup := byID[m.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate rule %q", ErrInvalid, m.ID)
		}
		if m.Verification != Verified && m.Verification != Unverified {
			return nil, fmt.Errorf("%w: rule %q: verification %q", ErrInvalid, m.ID, m.Verification)
		}
		if m.Verification == Verified && len(m.VerifiedReleases) == 0 {
			return nil, fmt.Errorf("%w: rule %q is verified for no release", ErrInvalid, m.ID)
		}
		byID[m.ID] = r
	}
	indeg := map[string]int{}
	users := map[string][]string{}
	for id, r := range byID {
		indeg[id] += 0
		for _, d := range r.Meta().DependsOn {
			if _, ok := byID[d]; !ok {
				return nil, fmt.Errorf("%w: rule %q depends on unknown rule %q", ErrInvalid, id, d)
			}
			indeg[id]++
			users[d] = append(users[d], id)
		}
	}
	var ready []string
	for id, n := range indeg {
		if n == 0 {
			ready = append(ready, id)
		}
	}
	c := &Catalog{version: version}
	for len(ready) > 0 {
		sort.Strings(ready)
		id := ready[0]
		ready = ready[1:]
		c.rules = append(c.rules, byID[id])
		for _, u := range users[id] {
			if indeg[u]--; indeg[u] == 0 {
				ready = append(ready, u)
			}
		}
	}
	if len(c.rules) != len(byID) {
		var stuck []string
		for id, n := range indeg {
			if n > 0 {
				stuck = append(stuck, id)
			}
		}
		sort.Strings(stuck)
		return nil, fmt.Errorf("%w: dependency cycle among rules %s", ErrInvalid, strings.Join(stuck, ", "))
	}
	return c, nil
}

// releaseOf returns "major.minor" for an os_reldate such as 1501000.
func releaseOf(reldate int64) string {
	if reldate <= 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d", reldate/100000, reldate%100000/1000)
}

// verifiedFor reports whether a rule was verified for the target release.
func verifiedFor(m RuleMeta, reldate int64) bool {
	if m.Verification != Verified {
		return false
	}
	rel := releaseOf(reldate)
	for _, r := range m.VerifiedReleases {
		if r == rel {
			return true
		}
	}
	return false
}

// Version returns the catalog version that plans record.
func (c *Catalog) Version() string { return c.version }

// Rules returns the rules' metadata in evaluation order.
func (c *Catalog) Rules() []RuleMeta {
	out := make([]RuleMeta, len(c.rules))
	for i, r := range c.rules {
		out[i] = r.Meta()
	}
	return out
}
