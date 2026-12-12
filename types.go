package tuning

import (
	"github.com/zombocoder/go-freebsd-hw"
	"github.com/zombocoder/go-freebsd-sysctl"
)

// SchemaVersion is the version of the Profile and Plan JSON schema.
const SchemaVersion = "1"

// Role is the job the appliance does. Only RoleAPIGateway is qualified;
// the others need Constraints.AllowExperimental.
type Role string

// Roles.
const (
	RoleAPIGateway Role = "api-gateway"
	RoleFirewall   Role = "firewall"
	RoleRouter     Role = "router"
	RoleVPN        Role = "vpn"
	RoleNAS        Role = "nas"
	RoleL4Balancer Role = "l4-balancer"
)

// Experimental reports whether the role is not yet qualified.
func (r Role) Experimental() bool { return r != RoleAPIGateway }

func (r Role) valid() bool {
	switch r {
	case RoleAPIGateway, RoleFirewall, RoleRouter, RoleVPN, RoleNAS, RoleL4Balancer:
		return true
	}
	return false
}

// ProxyMode is how traffic crosses the appliance.
type ProxyMode string

// Proxy modes. A proxy terminates the client connection and opens its own
// to the backend, so every byte crosses the stack twice.
const (
	ProxyHTTP    ProxyMode = "http"    // L7 proxy
	ProxyTCP     ProxyMode = "tcp"     // L4 proxy (still two sockets)
	ProxyForward ProxyMode = "forward" // routed or NATed, no local sockets
)

// HAMode is the redundancy model.
type HAMode string

// HA modes.
const (
	HAStandalone    HAMode = "standalone"
	HAActivePassive HAMode = "active-passive"
	HAActiveActive  HAMode = "active-active"
)

// Workload is what the operator expects the appliance to carry. Zero
// means "not known": the budgets that need the field become unknown or
// conservative, and the plan says so. Rates are per second; sizes are
// bytes; bandwidth is megabits per second per direction.
type Workload struct {
	IngressMbps            uint64    `json:"ingress_mbps,omitempty"`
	EgressMbps             uint64    `json:"egress_mbps,omitempty"`
	MeanFrameBytes         uint32    `json:"mean_frame_bytes,omitempty"` // Ethernet header to FCS
	MTU                    uint32    `json:"mtu,omitempty"`
	Clients                uint64    `json:"clients,omitempty"`  // concurrent client connections
	Backends               uint64    `json:"backends,omitempty"` // concurrent backend connections
	ConnectionsPerSecond   uint64    `json:"connections_per_second,omitempty"`
	RequestsPerSecond      uint64    `json:"requests_per_second,omitempty"`
	MeanRequestBytes       uint64    `json:"mean_request_bytes,omitempty"`
	MeanResponseBytes      uint64    `json:"mean_response_bytes,omitempty"`
	RTTMillis              uint32    `json:"rtt_ms,omitempty"`
	PerFlowMbps            uint64    `json:"per_flow_mbps,omitempty"` // fastest single flow that matters
	TLSTermination         bool      `json:"tls_termination,omitempty"`
	TLSHandshakesPerSecond uint64    `json:"tls_handshakes_per_second,omitempty"`
	ProxyMode              ProxyMode `json:"proxy_mode,omitempty"`
	HAMode                 HAMode    `json:"ha_mode,omitempty"`
	Workers                uint32    `json:"workers,omitempty"`               // proxy worker processes
	HeadroomBasisPoints    uint32    `json:"headroom_basis_points,omitempty"` // 3000 = 30%
}

// InterfaceRole is what an interface is used for.
type InterfaceRole string

// Interface roles.
const (
	IfWAN  InterfaceRole = "wan"
	IfLAN  InterfaceRole = "lan"
	IfSync InterfaceRole = "sync"
	IfMgmt InterfaceRole = "mgmt"
)

// InterfaceProfile assigns a role to an interface of the inventory.
type InterfaceProfile struct {
	Name  string        `json:"name"`
	Role  InterfaceRole `json:"role"`
	VLANs []uint16      `json:"vlans,omitempty"`
}

// Constraints bound what a plan may ask for.
type Constraints struct {
	ReservedMemoryBytes uint64   `json:"reserved_memory_bytes,omitempty"` // for the OS and everything else
	MaxDescriptors      uint64   `json:"max_descriptors,omitempty"`
	MaxPFStates         uint64   `json:"max_pf_states,omitempty"`
	MaxRisk             Risk     `json:"max_risk,omitempty"` // default RiskLow
	AllowExperimental   bool     `json:"allow_experimental,omitempty"`
	ProtectedInterfaces []string `json:"protected_interfaces,omitempty"` // never changed
	AllowReboot         bool     `json:"allow_reboot,omitempty"`         // planning only: may the plan need one
}

// Profile is the complete input of Calculate: the target machine, what it
// can do, and what it must carry.
type Profile struct {
	SchemaVersion string             `json:"schema_version"`
	Role          Role               `json:"role"`
	Hardware      hw.Inventory       `json:"hardware"`
	Target        Capabilities       `json:"target"`
	Workload      Workload           `json:"workload"`
	Interfaces    []InterfaceProfile `json:"interfaces,omitempty"`
	Constraints   Constraints        `json:"constraints"`
}

// Phase is when a change takes effect.
type Phase string

// Phases, in the order an appliance applies them.
const (
	PhaseCompile   Phase = "compile"    // kernel configuration
	PhaseLoader    Phase = "loader"     // loader.conf tunable, next boot
	PhasePreDriver Phase = "pre-driver" // before the driver attaches (loader.conf device hints)
	PhaseRuntime   Phase = "runtime"    // sysctl write on the running kernel
	PhaseNIC       Phase = "nic"        // interface configuration
	PhasePF        Phase = "pf"         // firewall configuration
	PhaseService   Phase = "service"    // process limits of a service
)

var phaseOrder = map[Phase]int{PhaseCompile: 0, PhaseLoader: 1, PhasePreDriver: 2, PhaseRuntime: 3, PhaseNIC: 4, PhasePF: 5, PhaseService: 6}

// Risk is how much can go wrong if a change misbehaves.
type Risk string

// Risk levels.
const (
	RiskLow    Risk = "low"
	RiskMedium Risk = "medium"
	RiskHigh   Risk = "high"
)

func (r Risk) rank() int {
	switch r {
	case RiskLow, "":
		return 0
	case RiskMedium:
		return 1
	}
	return 2
}

// Reversibility says how a change is undone.
type Reversibility string

// Reversibility classes.
const (
	Reversible   Reversibility = "reversible"   // write the old value back at runtime
	RebootToUndo Reversibility = "reboot"       // edit the boot file and restart
	Irreversible Reversibility = "irreversible" // e.g. a limit the kernel only raises
)

// Status says what the plan intends for an item.
type Status string

// Statuses. Only StatusChange items are ever applied; a recommendation
// needs a human (unverified rule, risk above the limit, or a domain this
// library does not apply).
const (
	StatusChange    Status = "change"
	StatusRecommend Status = "recommend"
	StatusSatisfied Status = "satisfied" // the current value already covers the need
)

// Setting is one kernel parameter in a plan.
type Setting struct {
	Key            string        `json:"key"`
	RuleID         string        `json:"rule_id"`
	Status         Status        `json:"status"`
	Reason         string        `json:"reason"`
	Evidence       string        `json:"evidence"`
	Before         sysctl.Value  `json:"before"`
	After          sysctl.Value  `json:"after"`
	Phase          Phase         `json:"phase"`
	Risk           Risk          `json:"risk"`
	Reversibility  Reversibility `json:"reversibility"`
	RebootRequired bool          `json:"reboot_required"`
}

// KernelRequirement is something only a kernel build provides.
type KernelRequirement struct {
	Option string `json:"option"`
	RuleID string `json:"rule_id"`
	Status Status `json:"status"`
	Reason string `json:"reason"`
}

// InterfaceChange is a proposed interface or driver change.
type InterfaceChange struct {
	Interface string `json:"interface"`
	Change    string `json:"change"`
	Before    string `json:"before,omitempty"`
	After     string `json:"after,omitempty"`
	Phase     Phase  `json:"phase"`
	RuleID    string `json:"rule_id"`
	Status    Status `json:"status"`
	Reason    string `json:"reason"`
}

// FirewallPlan is the PF sizing. It is always a recommendation: the PF
// configuration belongs to its owner.
type FirewallPlan struct {
	StateLimit uint64 `json:"state_limit,omitempty"`
	RuleID     string `json:"rule_id,omitempty"`
	Status     Status `json:"status,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// ProcessLimit is a resource limit for a service.
type ProcessLimit struct {
	Resource string `json:"resource"` // e.g. "nofile"
	Soft     uint64 `json:"soft"`
	Hard     uint64 `json:"hard"`
	RuleID   string `json:"rule_id"`
	Status   Status `json:"status"`
	Reason   string `json:"reason"`
}

// Severity grades an Issue.
type Severity string

// Severities. Any SeverityError makes the plan infeasible.
const (
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

var severityOrder = map[Severity]int{SeverityError: 0, SeverityWarning: 1, SeverityInfo: 2}

// Issue is a finding about the profile or the plan.
type Issue struct {
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`
	Path     string   `json:"path,omitempty"` // e.g. "workload.mtu" or a sysctl name
	RuleID   string   `json:"rule_id,omitempty"`
	Message  string   `json:"message"`
}

// Assumption is a value the planner used because the profile did not
// give it. Every one is listed in the plan.
type Assumption struct {
	ID     string `json:"id"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// Plan is the result of Calculate.
type Plan struct {
	ID                 string              `json:"id"` // sha256 of the normalized input and rule set
	SchemaVersion      string              `json:"schema_version"`
	RuleSetVersion     string              `json:"rule_set_version"`
	TargetFingerprint  string              `json:"target_fingerprint"`
	TargetHostID       string              `json:"target_host_id,omitempty"` // Capabilities.HostID
	TargetRelease      string              `json:"target_release,omitempty"`
	TargetOSRelDate    int64               `json:"target_os_reldate,omitempty"`
	Role               Role                `json:"role"`
	Workload           Workload            `json:"workload"`    // the cluster load the node is sized for
	Constraints        Constraints         `json:"constraints"` // the operator's limits the gates applied
	Feasible           bool                `json:"feasible"`
	Settings           []Setting           `json:"settings"`
	KernelRequirements []KernelRequirement `json:"kernel_requirements"`
	InterfaceChanges   []InterfaceChange   `json:"interface_changes"`
	Firewall           FirewallPlan        `json:"firewall"`
	ProcessLimits      []ProcessLimit      `json:"process_limits"`
	Budget             ResourceBudget      `json:"budget"`
	Assumptions        []Assumption        `json:"assumptions"`
	Issues             []Issue             `json:"issues"`
	RebootRequired     bool                `json:"reboot_required"`
	// Digest is the sha256 of the plan's canonical JSON with Digest
	// empty. Apply requires the approver to name it, so a plan edited
	// after approval is refused.
	Digest string `json:"digest"`
}
