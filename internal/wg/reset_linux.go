//go:build linux

package wg

import (
	"fmt"
	"net/netip"
	"strings"

	"woobeat/internal/rules"
	"woobeat/internal/wg/routes"
)

const policyNFTTableName = "woobeat_policy"

var resetRestoreRouteLocalnet = func(value int) error {
	return writeRouteLocalnet(value)
}

func resetPlatform(state State, hasState bool, _ ResetOptions, deps ResetDeps) error {
	runner := deps.Runner
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	resetLinuxNFT(runner)
	resetLinuxIPRules(runner)
	resetLinuxRouteTable(runner, state, hasState)
	if hasState {
		keep(resetLinuxRoutes(runner, state))
		keep(resetLinuxRouteLocalnet(state))
	}
	resetLinuxLink(runner)
	return firstErr
}

func warnResetExec(runner *routes.Runner, what string, err error) {
	if err != nil && runner != nil && runner.Out != nil {
		fmt.Fprintf(runner.Out, "warning: %s: %v\n", what, err)
	}
}

func resetLinuxNFT(runner *routes.Runner) {
	delArgs := NFTDeleteTableArgs()
	warnResetExec(runner, "delete nft table", runner.Exec(delArgs[0], delArgs[1:]...))
	warnResetExec(runner, "delete nft table "+policyNFTTableName, runner.Exec("nft", "delete", "table", "inet", policyNFTTableName))
}

func resetLinuxIPRules(runner *routes.Runner) {
	specs := BuildIPRuleSpecs(rules.CompiledPlan{FullTunnel: true}, true)
	for i := len(specs) - 1; i >= 0; i-- {
		warnResetExec(runner, "delete ip rule", runner.Exec("ip", ipRuleArgs(specs[i], "del")...))
	}
}

func resetLinuxRouteTable(runner *routes.Runner, state State, hasState bool) {
	table := PolicyRouteTable
	if hasState && state.RouteTable > 0 {
		table = state.RouteTable
	}
	warnResetExec(runner, "flush route table", runner.FlushIPRouteTable(table))
}

func resetLinuxRoutes(runner *routes.Runner, state State) error {
	iface := state.Interface
	if iface == "" {
		iface = clientInterfaceName
	}
	var firstErr error
	for _, r := range state.Routes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("state has a bad route %q: %w", r, err)
			}
			continue
		}
		warnResetExec(runner, "delete route "+prefix.String(), runner.DeleteIPRoute(iface, prefix))
	}
	return firstErr
}

func resetLinuxRouteLocalnet(state State) error {
	if state.RouteLocalnetOrig == nil {
		return nil
	}
	return resetRestoreRouteLocalnet(*state.RouteLocalnetOrig)
}

func resetLinuxLink(runner *routes.Runner) {
	warnResetExec(runner, "delete link "+clientInterfaceName, runner.DeleteLink(clientInterfaceName))
}
