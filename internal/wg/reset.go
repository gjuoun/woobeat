package wg

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"woobeat/internal/wg/routes"
)

type outputRunner func(name string, args ...string) (string, error)

type ResetOptions struct {
	DryRun  bool
	Service string
}

type ResetDeps struct {
	Runner    *routes.Runner
	Output    outputRunner
	StatePath string
	Audit     io.Writer
}

func defaultOutputRunner(name string, args ...string) (string, error) {
	b, err := exec.Command(name, args...).Output()
	if err != nil {
		return string(b), fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return string(b), nil
}

func Reset(state State, hasState bool, opts ResetOptions, deps ResetDeps) error {
	deps = normalizeResetDeps(opts, deps)
	err := resetPlatform(state, hasState, opts, deps)
	if !opts.DryRun {
		if rmErr := removeResetState(deps.StatePath); rmErr != nil {
			err = errors.Join(err, rmErr)
		}
	}
	return err
}

func normalizeResetDeps(opts ResetOptions, deps ResetDeps) ResetDeps {
	if deps.StatePath == "" {
		deps.StatePath = StatePath
	}
	if opts.DryRun {
		deps.Runner = &routes.Runner{Out: deps.Audit}
		deps.Output = func(string, ...string) (string, error) { return "", nil }
		return deps
	}
	if deps.Runner == nil {
		deps.Runner = routes.NewRunner(deps.Audit)
	}
	if deps.Output == nil {
		deps.Output = defaultOutputRunner
	}
	return deps
}

func removeResetState(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove state %s: %w", path, err)
	}
	return nil
}
