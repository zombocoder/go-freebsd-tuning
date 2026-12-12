// Command tuningctl is a diagnostic client of go-freebsd-tuning.
//
//	tuningctl capture [--output FILE]          target capabilities of this machine (read-only)
//	tuningctl calculate --profile FILE [--hardware FILE] [--capabilities FILE] [--output FILE]
//	tuningctl explain --plan FILE
//	tuningctl export --plan FILE --format loader.conf|sysctl.conf [--recommended] [--output FILE]
//	tuningctl validate --plan FILE
//	tuningctl diff --plan FILE [--hardware FILE]                 (read-only)
//	tuningctl apply --plan FILE --dry-run [--hardware FILE]
//	tuningctl apply --plan FILE --approve DIGEST [--hardware FILE]
//	tuningctl verify --plan FILE [--hardware FILE]               (read-only)
//	tuningctl install --plan FILE --root DIR --approve DIGEST [--live-root [--hardware FILE]] [--recommended]
//	tuningctl compare --baseline FILE --result FILE [--plan FILE]
//	tuningctl pair --plan FILE --peer FILE
//
// diff, apply and verify act on this machine: they read kern.hostuuid,
// the release and the hardware (discovered unless --hardware is given)
// and refuse a plan made elsewhere. apply writes only runtime settings,
// and only with the plan's digest as --approve; install writes boot
// files under --root and never restarts anything. validate, verify and
// pair exit 1 when their check fails.
//
// Profiles may be JSON or YAML. --hardware (a go-freebsd-hw inventory) and
// --capabilities (tuningctl capture output) replace the profile's
// sections, so a workload file can stay separate from the machine facts.
// calculate exits 0 for a feasible plan and 1 for an infeasible one;
// the plan is written either way.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/zombocoder/go-freebsd-hw"
	"github.com/zombocoder/go-freebsd-sysctl"
	"github.com/zombocoder/go-freebsd-tuning"
)

const usage = `usage:
  tuningctl capture [--output FILE]
  tuningctl calculate --profile FILE [--hardware FILE] [--capabilities FILE] [--output FILE]
  tuningctl explain --plan FILE
  tuningctl export --plan FILE --format loader.conf|sysctl.conf [--recommended] [--output FILE]
  tuningctl validate --plan FILE
  tuningctl diff --plan FILE [--hardware FILE]
  tuningctl apply --plan FILE (--dry-run | --approve DIGEST) [--hardware FILE]
  tuningctl verify --plan FILE [--hardware FILE]
  tuningctl install --plan FILE --root DIR --approve DIGEST [--live-root [--hardware FILE]] [--recommended]
  tuningctl compare --baseline FILE --result FILE [--plan FILE]
  tuningctl pair --plan FILE --peer FILE
`

var errUsage = errors.New("bad usage")

type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit %d", int(e)) }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := run(ctx, os.Args[1:], os.Stdout)
	var code exitCode
	switch {
	case err == nil:
	case errors.As(err, &code):
		os.Exit(int(code))
	case errors.Is(err, errUsage):
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "tuningctl:", err)
		os.Exit(1)
	}
}

// capture is replaced in tests.
var capture = func(ctx context.Context) (tuning.Capabilities, error) {
	s, err := sysctl.New()
	if err != nil {
		return tuning.Capabilities{}, err
	}
	defer s.Close()
	return tuning.Capture(ctx, s, tuning.CaptureNames(tuning.DefaultCatalog()))
}

// openSystem and discover are replaced in tests.
var openSystem = func() (*sysctl.Client, error) { return sysctl.New() }

var discover = func(ctx context.Context) (hw.Inventory, error) {
	h, err := hw.New()
	if err != nil {
		return hw.Inventory{}, err
	}
	defer h.Close()
	return h.Discover(ctx, hw.DiscoverOptions{})
}

func run(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	output := fs.String("output", "", "write to FILE instead of standard output")
	profile := fs.String("profile", "", "profile JSON or YAML")
	hardware := fs.String("hardware", "", "hardware inventory JSON (replaces the profile's)")
	capsFile := fs.String("capabilities", "", "capabilities JSON or YAML (replaces the profile's)")
	planFile := fs.String("plan", "", "plan JSON")
	format := fs.String("format", "", "export format: loader.conf or sysctl.conf")
	recommended := fs.Bool("recommended", false, "also export recommendations, commented out")
	dryRun := fs.Bool("dry-run", false, "check and report, write nothing")
	approve := fs.String("approve", "", "the plan digest the approver reviewed")
	root := fs.String("root", "", "target root for boot files")
	liveRoot := fs.Bool("live-root", false, "allow --root / (the running system)")
	baseline := fs.String("baseline", "", "baseline benchmark")
	result := fs.String("result", "", "result benchmark")
	peer := fs.String("peer", "", "the HA peer's plan")
	if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	writeBytes := func(b []byte) error {
		if *output == "" {
			_, err := stdout.Write(b)
			return err
		}
		return os.WriteFile(*output, b, 0o644)
	}
	write := func(v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return writeBytes(append(b, '\n'))
	}
	e := tuning.NewEngine()
	readPlan := func() (tuning.Plan, error) {
		if *planFile == "" {
			return tuning.Plan{}, errUsage
		}
		return readDoc(*planFile, tuning.ParsePlan)
	}
	// live opens this machine for diff, apply and verify.
	live := func() (*sysctl.Client, hw.Inventory, tuning.Plan, error) {
		p, err := readPlan()
		if err != nil {
			return nil, hw.Inventory{}, p, err
		}
		var inv hw.Inventory
		if *hardware != "" {
			inv, err = readDoc(*hardware, parseInventory)
		} else {
			inv, err = discover(ctx)
		}
		if err != nil {
			return nil, inv, p, err
		}
		s, err := openSystem()
		return s, inv, p, err
	}
	switch cmd {
	case "validate":
		p, err := readPlan()
		if err != nil {
			return err
		}
		v := e.CheckPlan(p)
		if err := write(v); err != nil {
			return err
		}
		if !v.Valid {
			return exitCode(1)
		}
		return nil
	case "diff":
		s, inv, p, err := live()
		if err != nil {
			return err
		}
		defer s.Close()
		st, err := tuning.ReadState(ctx, s, inv, p)
		if err != nil {
			return err
		}
		return write(e.Diff(st, p))
	case "apply":
		if *dryRun == (*approve != "") {
			return errUsage // exactly one of --dry-run and --approve
		}
		s, inv, p, err := live()
		if err != nil {
			return err
		}
		defer s.Close()
		rep, err := e.Apply(ctx, s, p, tuning.ApplyOptions{Inventory: inv, ApprovedDigest: *approve, DryRun: *dryRun})
		if werr := write(rep); werr != nil && err == nil {
			err = werr
		}
		return err
	case "verify":
		s, inv, p, err := live()
		if err != nil {
			return err
		}
		defer s.Close()
		v, err := e.Verify(ctx, s, inv, p)
		if err != nil {
			return err
		}
		if err := write(v); err != nil {
			return err
		}
		if !v.OK {
			return exitCode(1)
		}
		return nil
	case "install":
		if *root == "" || *approve == "" {
			return errUsage
		}
		p, err := readPlan()
		if err != nil {
			return err
		}
		opts := tuning.InstallOptions{IncludeRecommended: *recommended, LiveRoot: *liveRoot, ApprovedDigest: *approve}
		if *liveRoot {
			s, inv, _, err := live()
			if err != nil {
				return err
			}
			st, err := tuning.ReadState(ctx, s, inv, p)
			s.Close()
			if err != nil {
				return err
			}
			opts.Target = &st
		}
		rep, err := e.Install(*root, p, opts)
		if err != nil {
			return err
		}
		if rep.RebootRequired {
			fmt.Fprintln(os.Stderr, "tuningctl: loader tunables take effect after a restart; tuningctl never restarts")
		}
		return write(rep)
	case "compare":
		if *baseline == "" || *result == "" {
			return errUsage
		}
		b, err := readDoc(*baseline, tuning.ParseBenchmark)
		if err != nil {
			return err
		}
		r, err := readDoc(*result, tuning.ParseBenchmark)
		if err != nil {
			return err
		}
		c, err := tuning.Compare(b, r)
		if err != nil {
			return err
		}
		out := struct {
			tuning.Comparison
			Plan []tuning.Issue `json:"plan,omitempty"`
		}{Comparison: c}
		if *planFile != "" {
			p, err := readPlan()
			if err != nil {
				return err
			}
			if out.Plan, err = tuning.CompareToPlan(p, r); err != nil {
				return err
			}
		}
		return write(out)
	case "pair":
		if *peer == "" {
			return errUsage
		}
		a, err := readPlan()
		if err != nil {
			return err
		}
		b, err := readDoc(*peer, tuning.ParsePlan)
		if err != nil {
			return err
		}
		issues := tuning.CheckPair(a, b)
		if err := write(issues); err != nil {
			return err
		}
		for _, i := range issues {
			if i.Severity == tuning.SeverityError {
				return exitCode(1)
			}
		}
		return nil
	case "capture":
		c, err := capture(ctx)
		if err != nil {
			return err
		}
		return write(c)
	case "calculate":
		if *profile == "" {
			return errUsage
		}
		p, err := readDoc(*profile, tuning.ParseProfile)
		if err != nil {
			return err
		}
		if *hardware != "" {
			if p.Hardware, err = readDoc(*hardware, parseInventory); err != nil {
				return err
			}
		}
		if *capsFile != "" {
			if p.Target, err = readDoc(*capsFile, tuning.ParseCapabilities); err != nil {
				return err
			}
		}
		plan, err := e.Calculate(ctx, p)
		if err != nil {
			return err
		}
		if err := write(plan); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, e.Explain(plan).Summary)
		if !plan.Feasible {
			return exitCode(1)
		}
		return nil
	case "explain":
		if *planFile == "" {
			return errUsage
		}
		p, err := readDoc(*planFile, tuning.ParsePlan)
		if err != nil {
			return err
		}
		x := e.Explain(p)
		fmt.Fprintln(stdout, x.Summary)
		for _, it := range x.Items {
			fmt.Fprintf(stdout, "- %s: %s\n", it.Subject, it.Text)
		}
		return nil
	case "export":
		if *planFile == "" || *format == "" {
			return errUsage
		}
		p, err := readDoc(*planFile, tuning.ParsePlan)
		if err != nil {
			return err
		}
		b, skips, err := e.Export(p, tuning.ExportFormat(*format), tuning.ExportOptions{IncludeRecommended: *recommended})
		if err != nil {
			return err
		}
		for _, s := range skips {
			fmt.Fprintf(os.Stderr, "tuningctl: skipped %q: %s\n", s.Key, s.Reason)
		}
		return writeBytes(b)
	}
	return errUsage
}

func readDoc[T any](path string, parse func([]byte) (T, error)) (T, error) {
	var zero T
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, tuning.MaxDocumentBytes+1))
	if err != nil {
		return zero, err
	}
	v, err := parse(b)
	if err != nil {
		return zero, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

func parseInventory(b []byte) (hw.Inventory, error) {
	var inv hw.Inventory
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&inv); err != nil {
		return inv, err
	}
	if dec.More() {
		return inv, errors.New("trailing data after the inventory")
	}
	return inv, nil
}
