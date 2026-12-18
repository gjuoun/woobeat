package wg

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"
)

// StatePath is where `labctl up` records what it created, so `labctl down` can
// clean up without the config in hand.
const StatePath = "/tmp/woobeat-state.json"

// ServerStatePath is where labctl srv records its tunnel, separate from
// the client state file so both can coexist on one host.
const ServerStatePath = "/tmp/woobeat-server-state.json"

// State is the on-disk record of a live tunnel.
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
}

// SaveState writes s to StatePath with 0600 permissions.
func SaveState(s State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.WriteFile(StatePath, b, 0o600); err != nil { //nolint:gosec // G303: StatePath is the fixed, documented 0600 state file
		return fmt.Errorf("write %s: %w", StatePath, err)
	}
	return nil
}

// LoadState reads StatePath.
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

// RemoveState deletes the state file; a missing file is not an error.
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

// SaveServerState writes s to ServerStatePath with 0600 permissions.
func SaveServerState(s State) error { return saveStateTo(ServerStatePath, s) }

// LoadServerState reads ServerStatePath.
func LoadServerState() (State, error) { return loadStateFrom(ServerStatePath) }

// clientInterfaceName is the client WireGuard interface name recorded in
// a client state file (tunName on Linux). Leftover cleanup deletes the
// link only when the recorded name matches it exactly.
const clientInterfaceName = "woobeat"

// defaultServerNATTable is the server NAT table used when a server state
// file does not record one.
const defaultServerNATTable = "woobeat_srv"

// cleanupServerLeftovers removes the nft table, restores ip_forward and
// IPv6 forwarding, and deletes the interface recorded in a server state.
// Routes are ignored: a server tunnel installs no client routes to undo.
// restoreIPForward, restoreIPv6Forward, and deleteLink are injected so tests
// can record the sequence without root; the Linux CleanupLeftovers passes the
// real writeIPForward/writeIPv6Forward and a netlink deleter. A missing nft
// table is not an error.
//
// Only woobeat-owned artifacts are touched, matched exactly: the server
// nft table must be ServerNFTTableName (an empty record falls back to it,
// a foreign name is left alone), ip_forward and IPv6 forwarding are restored
// only when the recorded original was 0 (decideIPForward/decideIPv6Forward
// record a value only in that case), and the link is deleted only for
// serverInterfaceName. A failed forwarding restore is reported but does not
// block the remaining cleanup.
func cleanupServerLeftovers(runner *Runner, state State, restoreIPForward func(int) error, restoreIPv6Forward func(int) error, deleteLink func(string) error) error {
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
		if err := runner.exec("nft", "delete", "table", "inet", table); err != nil && !isMissingNFTTable(err) {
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

// isAlreadyGoneErr reports the already-removed failures leftover cleanup
// treats as clean, so a repeated teardown stays idempotent: a missing
// route/link/rule, an RTNETLINK No such process answer, or a missing nft
// table. Other errors are real failures.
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

// cleanupClientLeftovers is the Linux client leftover sequence apart from
// the policy artifacts, which the caller handles: delete each connected
// route recorded in state through the recorded interface, restore the
// recorded route_localnet original, then delete the interface itself.
// Route/link deletes for artifacts that are already gone are not errors
// (idempotent re-down). Only woobeat own interface (tunName) is deleted; a
// foreign interface name in a state file is left alone. A malformed
// recorded route is a real error: it means the state file is corrupt, and
// silently dropping it would hide a leftover. restoreRouteLocalnet and
// deleteLink are injected so tests can record the sequence without root.
func cleanupClientLeftovers(runner *Runner, state State, restoreRouteLocalnet func(int) error, deleteLink func(string) error) error {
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

// isMissingNFTTable reports the nft failure for deleting a table that does
// not exist, which leftover cleanup treats as already clean.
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

// RemoveServerState deletes the server state file; missing is not an error.
func RemoveServerState() error {
	if err := os.Remove(ServerStatePath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
