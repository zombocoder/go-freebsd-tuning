package tuning

import (
	"errors"

	"github.com/zombocoder/go-freebsd-sysctl"
)

// Sentinel errors. Calculate fails only for input it cannot plan from;
// a plan that does not fit the machine is returned with Feasible false
// and the reasons in Issues.
var (
	ErrInvalid     = errors.New("tuning: invalid input")
	ErrUnsupported = errors.New("tuning: unsupported")
	// ErrPermission: Apply was not given the approval the plan needs.
	ErrPermission = errors.New("tuning: not approved")
	// ErrConflict: the system no longer matches the plan (another host,
	// release or hardware, or a value changed since planning). It is the
	// sysctl sentinel, so a conflict found while writing matches too.
	ErrConflict = sysctl.ErrConflict
	// ErrPartialApply: Apply stopped after changing some values; the
	// report says which. It is the sysctl sentinel.
	ErrPartialApply = sysctl.ErrPartialApply
)
