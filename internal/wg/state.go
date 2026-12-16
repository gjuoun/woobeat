package wg

import (
	"encoding/json"
	"fmt"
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
	Interface     string    `json:"interface"`
	Address       string    `json:"address"`
	Carrier       string    `json:"carrier,omitempty"`
	RouteTable    int       `json:"route_table,omitempty"`
	Routes        []string  `json:"routes"`
	Config        string    `json:"config"`
	PID           int       `json:"pid"`
	StartedAt     time.Time `json:"started_at"`
	Kind          string    `json:"kind,omitempty"`
	Egress        string    `json:"egress,omitempty"`
	IPForwardOrig *int      `json:"ip_forward_orig,omitempty"`
	NATTable      string    `json:"nat_table,omitempty"`
	ListenPort    int       `json:"listen_port,omitempty"`
}

// SaveState writes s to StatePath with 0600 permissions.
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

// defaultServerNATTable is the server NAT table used when a server state
// file does not record one.
const defaultServerNATTable = "woobeat_srv"

// cleanupServerLeftovers removes the nft table, restores ip_forward, and
// deletes the interface recorded in a server state. Routes are ignored:
// a server tunnel installs no client routes to undo. restoreIPForward and
// deleteLink are injected so tests can record the sequence without root;
// the Linux CleanupLeftovers passes the real writeIPForward and a netlink
// deleter. A missing nft table is not an error.
func cleanupServerLeftovers(runner *Runner, state State, restoreIPForward func(int) error, deleteLink func(string) error) error {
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
	if err := runner.exec("nft", "delete", "table", "inet", table); err != nil && !isMissingNFTTable(err) {
		keep(err)
	}
	if state.IPForwardOrig != nil && restoreIPForward != nil {
		if err := restoreIPForward(*state.IPForwardOrig); err != nil {
			keep(fmt.Errorf("restore ip_forward to %d: %w", *state.IPForwardOrig, err))
		}
	}
	if state.Interface != "" && deleteLink != nil {
		if err := deleteLink(state.Interface); err != nil {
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
