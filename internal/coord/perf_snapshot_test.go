package coord

import (
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestRegistrySnapshotCacheAndDefensiveClone(t *testing.T) {
	reg := w3bNewRegistry(t, w3bRegistryConfig(t, "10.42.0.0/24", "10.42.0.1"))
	w3bAddBootstrap(t, reg, "boot-a")
	resp, err := reg.Register("alice", "pub-a", w3bHash("boot-a"))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	first := reg.Snapshot()
	second := reg.Snapshot()
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("Snapshot changed between calls: %+v vs %+v", first, second)
	}
	// Mutating a caller's copy must not poison the cached snapshot.
	first.Peers[0].Name = "mutated"
	first.DNS["alice"] = "192.0.2.99"
	third := reg.Snapshot()
	if third.Peers[0].Name != "alice" || third.DNS["alice"] != "10.42.0.2" {
		t.Fatalf("cached snapshot was mutated through caller copy: %+v", third)
	}

	etag1, body1, err := reg.SnapshotJSON()
	if err != nil {
		t.Fatalf("SnapshotJSON: %v", err)
	}
	etag2, body2, err := reg.SnapshotJSON()
	if err != nil {
		t.Fatalf("SnapshotJSON second: %v", err)
	}
	if etag1 != `"v1"` || etag1 != etag2 {
		t.Fatalf("ETags = %q/%q, want quoted v1", etag1, etag2)
	}
	if len(body1) == 0 || len(body2) == 0 || &body1[0] != &body2[0] {
		t.Fatalf("SnapshotJSON did not reuse cached bytes")
	}
	if !strings.HasSuffix(string(body1), "\n") {
		t.Fatalf("cached snapshot JSON missing trailing newline")
	}

	if err := reg.ImportNode("bob", "pub-b", netip.MustParseAddr("10.42.0.3")); err != nil {
		t.Fatalf("ImportNode: %v", err)
	}
	if reg.snapValid || reg.snapJSON != nil {
		t.Fatalf("mutation did not invalidate snapshot cache")
	}
	if got := reg.ETag(); got != `"v2"` {
		t.Fatalf("ETag after mutation = %q, want quoted v2", got)
	}
	etag3, body3, err := reg.SnapshotJSON()
	if err != nil {
		t.Fatalf("SnapshotJSON after mutation: %v", err)
	}
	if etag3 == etag1 || string(body3) == string(body1) {
		t.Fatalf("snapshot JSON did not refresh after mutation")
	}
	var snap Snapshot
	w3bDecodeJSON(t, body3, &snap)
	if snap.Version != 2 || len(snap.Peers) != 2 {
		t.Fatalf("decoded snapshot = %+v", snap)
	}
	if resp.NodeToken == "" {
		t.Fatal("missing node token")
	}
}

func TestHandlerSnapshot304SkipsSnapshotBuild(t *testing.T) {
	reg := w3bNewRegistry(t, w3bRegistryConfig(t, "10.42.0.0/24", "10.42.0.1"))
	w3bAddBootstrap(t, reg, "boot-a")
	h := NewHandler(reg, HandlerOptions{})

	rec := w3bRequest(t, h, http.MethodPost, "/v1/register", "boot-a", []byte(`{"name":"alice","public_key":"pub-a"}`), nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", rec.Code, rec.Body.String())
	}
	var rr RegisterResponse
	w3bDecodeJSON(t, rec.Body.Bytes(), &rr)

	// A mutation invalidates the cached snapshot; a conditional request with
	// the new ETag must answer 304 without building or encoding it.
	if err := reg.ImportNode("bob", "pub-b", netip.MustParseAddr("10.42.0.3")); err != nil {
		t.Fatalf("ImportNode: %v", err)
	}
	etag := reg.ETag()
	rec = w3bRequest(t, h, http.MethodGet, "/v1/snapshot", rr.NodeToken, nil, map[string]string{"If-None-Match": etag})
	if rec.Code != http.StatusNotModified {
		t.Fatalf("304 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("304 body=%q", rec.Body.String())
	}
	if got := rec.Header().Get("ETag"); got != etag {
		t.Fatalf("304 ETag=%q want %q", got, etag)
	}
	if reg.snapValid || reg.snapJSON != nil {
		t.Fatal("304 built or encoded a snapshot")
	}

	rec = w3bRequest(t, h, http.MethodGet, "/v1/snapshot", rr.NodeToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("200 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !reg.snapValid || reg.snapJSON == nil {
		t.Fatal("200 did not populate cached snapshot JSON")
	}
	ptr := &reg.snapJSON[0]
	wantBody := string(reg.snapJSON)
	rec = w3bRequest(t, h, http.MethodGet, "/v1/snapshot", rr.NodeToken, nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != wantBody {
		t.Fatalf("second 200 status=%d body=%q want %q", rec.Code, rec.Body.String(), wantBody)
	}
	if &reg.snapJSON[0] != ptr {
		t.Fatal("second 200 re-encoded snapshot JSON")
	}
}
