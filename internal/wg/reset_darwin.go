//go:build darwin

package wg

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
)

func resetPlatform(state State, hasState bool, opts ResetOptions, deps ResetDeps) error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	service, detectErr := resolveResetDarwinService(state, hasState, opts, deps)
	if detectErr != nil {
		keep(detectErr)
	} else {
		keep(resetDarwinDNS(service, state, hasState, deps))
	}
	if hasState {
		keep(resetDarwinRoutes(state, deps))
	}
	keep(resetDarwinDefaultRouteWarning(deps))
	return firstErr
}

func resolveResetDarwinService(state State, hasState bool, opts ResetOptions, deps ResetDeps) (string, error) {
	if strings.TrimSpace(opts.Service) != "" {
		return strings.TrimSpace(opts.Service), nil
	}
	if hasState && state.DarwinDNSService != "" {
		return state.DarwinDNSService, nil
	}
	service, err := detectDarwinService(deps.Output, "")
	if err != nil {
		warnReset(deps.Audit, "wooctl reset: warning: could not detect darwin dns service: %v; skipping dns restore\n", err)
		if opts.DryRun {
			warnReset(deps.Audit, "wooctl reset: warning: using placeholder service <detected-service> for dry-run\n")
			return "<detected-service>", nil
		}
		warnReset(deps.Audit, "wooctl reset: warning: skipping dns restore\n")
		return "", err
	}
	return service, nil
}

func resetDarwinDNS(service string, state State, hasState bool, deps ResetDeps) error {
	orig := []string(nil)
	if hasState && state.DarwinDNSManaged && len(state.DarwinOrigDNS) > 0 {
		orig = state.DarwinOrigDNS
	}
	return restoreDarwinDNS(service, orig, true, deps.Runner)
}

func resetDarwinRoutes(state State, deps ResetDeps) error {
	var firstErr error
	for _, raw := range state.Routes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("state has a bad route %q: %w", raw, err)
			}
			continue
		}
		if err := deps.Runner.DeleteRoute(state.Interface, prefix); err != nil && !isAlreadyGoneErr(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func resetDarwinDefaultRouteWarning(deps ResetDeps) error {
	out, err := deps.Output("route", "-n", "get", "default")
	if err != nil {
		warnReset(deps.Audit, "wooctl reset: warning: no default route found (route -n get default failed: %v); check gateway manually\n", err)
		return nil
	}
	if parseDarwinDefaultInterface(out) == "" {
		warnReset(deps.Audit, "wooctl reset: warning: no default route found; check gateway manually\n")
	}
	return nil
}

func warnReset(audit io.Writer, format string, args ...any) {
	if audit != nil {
		fmt.Fprintf(audit, format, args...)
	}
}
