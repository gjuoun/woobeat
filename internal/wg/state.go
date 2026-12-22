package wg

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"woobeat/internal/wg/routes"
)

const StatePath = "/tmp/woobeat-state.json"

const ServerStatePath = "/tmp/woobeat-server-state.json"

type State struct {
	Interface         string    `json:"interface"`
	Address           string    `json:"address"`
	Carrier           string    `json:"carrier,omitempty"`
	RouteTable        int       `json:"route_table,omitempty"`
	Routes            []string  `json:"routes"`
	Config            string    `json:"config"`
	PID               int       `json:"pid"`
	StartedAt         time.Time `json:"started_at"`
	Kind              string    `json:"kind,omitempty"`
	Egress            string    `json:"egress,omitempty"`
	IPForwardOrig     *int      `json:"ip_forward_orig,omitempty"`
	IPv6ForwardOrig   *int      `json:"ipv6_forward_orig,omitempty"`
	RouteLocalnetOrig *int      `json:"route_localnet_orig,omitempty"`
	NATTable          string    `json:"nat_table,omitempty"`
	ListenPort        int       `json:"listen_port,omitempty"`
	DarwinDNSService  string    `json:"darwin_dns_service,omitempty"`
	DarwinOrigDNS     []string  `json:"darwin_dns_orig_dns,omitempty"`
	DarwinDNSManaged  bool      `json:"darwin_dns_managed,omitempty"`
}

func SaveState(s State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.WriteFile(StatePath, b, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", StatePath, err)
	}
	return nil
}

func LoadState() (State, error) {
	b, err := os.ReadFile(StatePath)
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, fmt.Errorf("parse %s: %w", StatePath, err)
	}
	return s, nil
}

func RemoveState() error {
	if err := os.Remove(StatePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func saveStateTo(path string, s State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func loadStateFrom(path string) (State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return s, nil
}

func SaveServerState(s State) error { return saveStateTo(ServerStatePath, s) }

func LoadServerState() (State, error) { return loadStateFrom(ServerStatePath) }

const clientInterfaceName = "woobeat"

const defaultServerNATTable = "woobeat_srv"

func cleanupServerLeftovers(runner *routes.Runner, state State, restoreIPForward func(int) error, restoreIPv6Forward func(int) error, deleteLink func(string) error) error {
	table := state.NATTable
	if table == "" {
		table = defaultServerNATTable
	}
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if table == ServerNFTTableName {
		if err := runner.Exec("nft", "delete", "table", "inet", table); err != nil && !isMissingNFTTable(err) {
			keep(err)
		}
	}
	if state.IPForwardOrig != nil && *state.IPForwardOrig == 0 && restoreIPForward != nil {
		if err := restoreIPForward(*state.IPForwardOrig); err != nil {
			keep(fmt.Errorf("restore ip_forward to %d: %w", *state.IPForwardOrig, err))
		}
	}
	if state.IPv6ForwardOrig != nil && *state.IPv6ForwardOrig == 0 && restoreIPv6Forward != nil {
		if err := restoreIPv6Forward(*state.IPv6ForwardOrig); err != nil {
			keep(fmt.Errorf("restore ipv6_forward to %d: %w", *state.IPv6ForwardOrig, err))
		}
	}
	if state.Interface == serverInterfaceName && deleteLink != nil {
		if err := deleteLink(state.Interface); err != nil && !isAlreadyGoneErr(err) {
			keep(fmt.Errorf("delete interface %q: %w", state.Interface, err))
		}
	}
	return firstErr
}

func isAlreadyGoneErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such process") ||
		strings.Contains(msg, "no such device") ||
		strings.Contains(msg, "no such file or directory") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "not found") ||
		strings.Contains(msg, "cannot find device")
}

func cleanupClientLeftovers(runner *routes.Runner, state State, restoreRouteLocalnet func(int) error, deleteLink func(string) error) error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, route := range state.Routes {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(route))
		if err != nil {
			keep(fmt.Errorf("state has a bad route %q: %w", route, err))
			continue
		}
		if err := runner.DeleteIPRoute(state.Interface, prefix); err != nil && !isAlreadyGoneErr(err) {
			keep(err)
		}
	}
	if state.RouteLocalnetOrig != nil && restoreRouteLocalnet != nil {
		if err := restoreRouteLocalnet(*state.RouteLocalnetOrig); err != nil {
			keep(fmt.Errorf("restore route_localnet to %d: %w", *state.RouteLocalnetOrig, err))
		}
	}
	if state.Interface == clientInterfaceName && deleteLink != nil {
		if err := deleteLink(state.Interface); err != nil && !isAlreadyGoneErr(err) {
			keep(fmt.Errorf("delete interface %q: %w", state.Interface, err))
		}
	}
	return firstErr
}

func isMissingNFTTable(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such file or directory") ||
		strings.Contains(msg, "no such process") ||
		strings.Contains(msg, "no such table") ||
		strings.Contains(msg, "does not exist")
}

func RemoveServerState() error {
	if err := os.Remove(ServerStatePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
