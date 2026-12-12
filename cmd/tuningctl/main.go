// Command tuningctl is a diagnostic client of go-freebsd-tuning.
//
//	tuningctl capture [--output FILE]          target capabilities of this machine (read-only)
//	tuningctl calculate --profile FILE [--output FILE]
//	tuningctl explain --plan FILE
//
// calculate exits 0 for a feasible plan and 1 for an infeasible one;
// the plan is written either way.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/zombocoder/go-freebsd-sysctl"
	"github.com/zombocoder/go-freebsd-tuning"
)

const usage = `usage:
  tuningctl capture [--output FILE]
  tuningctl calculate --profile FILE [--output FILE]
  tuningctl explain --plan FILE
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

func run(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	output := fs.String("output", "", "write to FILE instead of standard output")
	profile := fs.String("profile", "", "profile JSON")
	planFile := fs.String("plan", "", "plan JSON")
	if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	write := func(v any) error {
		out := stdout
		if *output != "" {
			f, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			defer f.Close()
			out = f
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	e := tuning.NewEngine()
	switch cmd {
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
		var p tuning.Profile
		if err := readJSON(*profile, &p); err != nil {
			return err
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
		var p tuning.Plan
		if err := readJSON(*planFile, &p); err != nil {
			return err
		}
		x := e.Explain(p)
		fmt.Fprintln(stdout, x.Summary)
		for _, it := range x.Items {
			fmt.Fprintf(stdout, "- %s: %s\n", it.Subject, it.Text)
		}
		return nil
	}
	return errUsage
}

func readJSON(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 64<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
