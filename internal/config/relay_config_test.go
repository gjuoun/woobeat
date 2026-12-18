package config

import (
	"errors"
	"strings"
	"testing"
)

func serverRelayPairsYAML(extra string) string {
	return serverCoordYAML("192.168.1.10:8443", extra)
}

func TestParseYAMLServerCoordRelayPairsDefaultEmpty(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra string
	}{
		{name: "absent", extra: ""},
		{name: "empty list", extra: "    relay-pairs: []\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mustParseYAML(t, serverRelayPairsYAML(tc.extra))
			if cfg.Server == nil || cfg.Server.Coord == nil {
				t.Fatal("Server.Coord = nil, want a coord config")
			}
			if len(cfg.Server.Coord.RelayPairs) != 0 {
				t.Errorf("RelayPairs = %v, want empty (hub relay off)", cfg.Server.Coord.RelayPairs)
			}
		})
	}
}

func TestParseYAMLServerCoordRelayPairsHappyAndNormalized(t *testing.T) {
	src := serverRelayPairsYAML("    relay-pairs:\n" +
		"      - [bob, alice]\n" +
		"      - [Carol, alice]\n")
	cfg := mustParseYAML(t, src)
	if cfg.Server == nil || cfg.Server.Coord == nil {
		t.Fatal("Server.Coord = nil, want a coord config")
	}
	want := []RelayPair{{A: "alice", B: "bob"}, {A: "alice", B: "carol"}}
	got := cfg.Server.Coord.RelayPairs
	if len(got) != len(want) {
		t.Fatalf("RelayPairs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("RelayPairs[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestParseYAMLServerCoordRelayPairsDedup(t *testing.T) {
	src := serverRelayPairsYAML("    relay-pairs:\n" +
		"      - [alice, bob]\n" +
		"      - [bob, Alice]\n" +
		"      - [alice, bob]\n" +
		"      - [alice, carol]\n")
	cfg := mustParseYAML(t, src)
	if cfg.Server == nil || cfg.Server.Coord == nil {
		t.Fatal("Server.Coord = nil, want a coord config")
	}
	want := []RelayPair{{A: "alice", B: "bob"}, {A: "alice", B: "carol"}}
	got := cfg.Server.Coord.RelayPairs
	if len(got) != len(want) {
		t.Fatalf("RelayPairs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("RelayPairs[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestParseYAMLServerCoordRelayPairsRejects(t *testing.T) {
	cases := []struct {
		name     string
		extra    string
		wantText string
		wantErr  error
	}{
		{
			name:     "self pair",
			extra:    "    relay-pairs: [[alice, Alice]]\n",
			wantText: "itself",
			wantErr:  ErrInvalidCoord,
		},
		{
			name:     "tuple too short",
			extra:    "    relay-pairs: [[alice]]\n",
			wantText: "exactly 2",
			wantErr:  ErrInvalidCoord,
		},
		{
			name:     "tuple too long",
			extra:    "    relay-pairs: [[alice, bob, carol]]\n",
			wantText: "exactly 2",
			wantErr:  ErrInvalidCoord,
		},
		{
			name:     "empty tuple",
			extra:    "    relay-pairs: [[]]\n",
			wantText: "exactly 2",
			wantErr:  ErrInvalidCoord,
		},
		{
			name:     "not a sequence",
			extra:    "    relay-pairs: alice\n",
			wantText: "want a list of node name pairs",
			wantErr:  ErrInvalidCoord,
		},
		{
			name:     "scalar element",
			extra:    "    relay-pairs: [alice:bob]\n",
			wantText: "want a pair of node names",
			wantErr:  ErrInvalidCoord,
		},
		{
			name:     "joined string form",
			extra:    "    relay-pairs: [[\"alice:bob\"]]\n",
			wantText: "exactly 2",
			wantErr:  ErrInvalidCoord,
		},
		{
			name:     "joined string member",
			extra:    "    relay-pairs: [[alice, \"bob:carol\"]]\n",
			wantText: "invalid peer name",
			wantErr:  ErrInvalidName,
		},
		{
			name:     "invalid name",
			extra:    "    relay-pairs: [[alice, \"bad_name\"]]\n",
			wantText: "invalid peer name",
			wantErr:  ErrInvalidName,
		},
		{
			name:     "non-string member",
			extra:    "    relay-pairs: [[alice, 123]]\n",
			wantText: "want a node name string",
			wantErr:  ErrInvalidCoord,
		},
		{
			name:     "mapping element",
			extra:    "    relay-pairs:\n      - {a: alice, b: bob}\n",
			wantText: "want a pair of node names",
			wantErr:  ErrInvalidCoord,
		},
		{
			name:     "command pair value",
			extra:    "    relay-pairs: !command \"echo x\"\n",
			wantText: "!command is only allowed",
		},
		{
			name:     "command element",
			extra:    "    relay-pairs: [!command \"echo x\"]\n",
			wantText: "!command is only allowed",
		},
		{
			name:     "command name",
			extra:    "    relay-pairs: [[alice, !command \"echo bob\"]]\n",
			wantText: "!command is only allowed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseYAML(strings.NewReader(serverRelayPairsYAML(tc.extra)))
			if err == nil {
				t.Fatalf("ParseYAML succeeded, want error containing %q", tc.wantText)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("err = %q, want it to contain %q", err.Error(), tc.wantText)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want errors.Is %v", err, tc.wantErr)
			}
		})
	}
}

func TestParseYAMLClientCoordinatorRelayPairsUnknownKey(t *testing.T) {
	src := clientCoordYAML("  relay-pairs: [[alice, bob]]\n")
	_, err := ParseYAML(strings.NewReader(src))
	if err == nil {
		t.Fatal("ParseYAML succeeded, want unknown-key error for relay-pairs in client coordinator")
	}
	if !strings.Contains(err.Error(), "unknown key \"relay-pairs\"") {
		t.Errorf("err = %q, want unknown key relay-pairs", err.Error())
	}
}
