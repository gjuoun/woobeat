package wg

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// StatePath is where `labctl up` records what it created, so `labctl down` can
// clean up without the config in hand.
const StatePath = "/tmp/woobeat-state.json"

// State is the on-disk record of a live tunnel.
type State struct {
	Interface  string    `json:"interface"`
	Address    string    `json:"address"`
	Carrier    string    `json:"carrier,omitempty"`
	RouteTable int       `json:"route_table,omitempty"`
	Routes     []string  `json:"routes"`
	Config     string    `json:"config"`
	PID        int       `json:"pid"`
	StartedAt  time.Time `json:"started_at"`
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
