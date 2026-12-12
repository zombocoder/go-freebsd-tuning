package tuning

import "errors"

// Sentinel errors. Calculate fails only for input it cannot plan from;
// a plan that does not fit the machine is returned with Feasible false
// and the reasons in Issues.
var (
	ErrInvalid     = errors.New("tuning: invalid input")
	ErrUnsupported = errors.New("tuning: unsupported")
)
