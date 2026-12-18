package coord

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func w3bRegistryConfig(t *testing.T, pool, server string) RegistryConfig {
	t.Helper()
	return RegistryConfig{
		Pool:            netip.MustParsePrefix(pool),
		ServerAddr:      netip.MustParseAddr(server),
		ServerPublicKey: "server-public-key",
		ServerEndpoint:  "203.0.113.10:51820",
		DNSSuffix:       "woobeat.test",
		StatePath:       filepath.Join(t.TempDir(), "coord-state.json"),
	}
}

func w3bNewRegistry(t *testing.T, cfg RegistryConfig) *Registry {
	t.Helper()
	reg, err := NewRegistry(cfg)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg
}

func w3bHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return append([]byte(nil), sum[:]...)
}

func w3bAddBootstrap(t *testing.T, reg *Registry, tokens ...string) {
	t.Helper()
	hashes := make([][]byte, 0, len(tokens))
	for _, tok := range tokens {
		hashes = append(hashes, w3bHash(tok))
	}
	if err := reg.AddBootstrapHashes(hashes); err != nil {
		t.Fatalf("AddBootstrapHashes: %v", err)
	}
}

func w3bRequest(t *testing.T, h http.Handler, method, path, token string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func w3bDecodeJSON(t *testing.T, body []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(body, v); err != nil {
		t.Fatalf("decode JSON %q: %v", string(body), err)
	}
}

func TestHandlerRegisterSnapshotAndAuth(t *testing.T) {
	reg := w3bNewRegistry(t, w3bRegistryConfig(t, "10.42.0.0/24", "10.42.0.1"))
	w3bAddBootstrap(t, reg, "boot-token-1", "boot-token-2")

	changes := make(chan Snapshot, 4)
	h := NewHandler(reg, HandlerOptions{OnChange: func(s Snapshot) { changes <- s }})

	// Health endpoint.
	rec := w3bRequest(t, h, http.MethodGet, "/healthz", "", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("healthz: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Register creates node with 201 and returns token + snapshot.
	body := []byte(`{"name":"node-a","public_key":"pubkey-a"}`)
	rec = w3bRequest(t, h, http.MethodPost, "/v1/register", "boot-token-1", body, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", rec.Code, rec.Body.String())
	}
	var rr RegisterResponse
	w3bDecodeJSON(t, rec.Body.Bytes(), &rr)
	if !rr.Created || rr.NodeToken == "" {
		t.Fatalf("register response: %+v", rr)
	}
	if rr.Snapshot.Version != reg.Version() {
		t.Fatalf("snapshot version=%d registry=%d", rr.Snapshot.Version, reg.Version())
	}
	if !w3bSnapshotHasNode(rr.Snapshot, "node-a", "pubkey-a") {
		t.Fatalf("register snapshot missing node-a: %+v", rr.Snapshot)
	}

	// OnChange callback fired with snapshot containing the node.
	select {
	case snap := <-changes:
		if !w3bSnapshotHasNode(snap, "node-a", "pubkey-a") {
			t.Fatalf("OnChange snapshot missing node-a: %+v", snap)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnChange callback not called")
	}

	// Snapshot with node token succeeds and includes node.
	rec = w3bRequest(t, h, http.MethodGet, "/v1/snapshot", rr.NodeToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot status=%d body=%s", rec.Code, rec.Body.String())
	}
	etag := rec.Header().Get("ETag")
	if etag != fmt.Sprintf(`"v%d"`, rr.Snapshot.Version) {
		t.Fatalf("ETag=%q want quoted version", etag)
	}
	var snap Snapshot
	w3bDecodeJSON(t, rec.Body.Bytes(), &snap)
	if !w3bSnapshotHasNode(snap, "node-a", "pubkey-a") {
		t.Fatalf("snapshot missing node-a: %+v", snap)
	}

	// If-None-Match returns 304 with no body.
	rec = w3bRequest(t, h, http.MethodGet, "/v1/snapshot", rr.NodeToken, nil, map[string]string{"If-None-Match": etag})
	if rec.Code != http.StatusNotModified {
		t.Fatalf("conditional snapshot status=%d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("304 response has body %q", rec.Body.String())
	}

	// Wrong and missing tokens are 401 with the exact JSON error and no token echo.
	for name, token := range map[string]string{"wrong": "super-secret-wrong-token", "missing": ""} {
		rec = w3bRequest(t, h, http.MethodGet, "/v1/snapshot", token, nil, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s token status=%d", name, rec.Code)
		}
		var e map[string]string
		w3bDecodeJSON(t, rec.Body.Bytes(), &e)
		if e["error"] != "unauthorized" {
			t.Fatalf("%s token error body=%s", name, rec.Body.String())
		}
		if token != "" && strings.Contains(rec.Body.String(), token) {
			t.Fatalf("401 body leaked token: %s", rec.Body.String())
		}
	}

	// Duplicate registration returns 200 without issuing a new token or callback.
	rec = w3bRequest(t, h, http.MethodPost, "/v1/register", "boot-token-2", body, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate register status=%d body=%s", rec.Code, rec.Body.String())
	}
	var dup RegisterResponse
	w3bDecodeJSON(t, rec.Body.Bytes(), &dup)
	if dup.Created || dup.NodeToken != "" {
		t.Fatalf("duplicate register response=%+v", dup)
	}
	select {
	case unexpected := <-changes:
		t.Fatalf("duplicate register fired OnChange: %+v", unexpected)
	case <-time.After(100 * time.Millisecond):
	}

	// Invalid authorization on register is 401 and does not echo token.
	rec = w3bRequest(t, h, http.MethodPost, "/v1/register", "not-a-bootstrap-token", []byte(`{"name":"node-b","public_key":"pubkey-b"}`), nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad bootstrap status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "not-a-bootstrap-token") {
		t.Fatalf("register error leaked token: %s", rec.Body.String())
	}

	// Malformed body and registry validation errors are 400.
	rec = w3bRequest(t, h, http.MethodPost, "/v1/register", "boot-token-2", []byte(`{"name":`), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON status=%d", rec.Code)
	}
	rec = w3bRequest(t, h, http.MethodPost, "/v1/register", "boot-token-2", []byte(`{"name":"bad name","public_key":"pubkey-b"}`), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid name status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Unknown paths and wrong methods return JSON status codes.
	rec = w3bRequest(t, h, http.MethodGet, "/v1/nope", "", nil, nil)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("unknown path status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/register"},
		{http.MethodPost, "/v1/snapshot"},
		{http.MethodPost, "/healthz"},
	} {
		rec = w3bRequest(t, h, tc.method, tc.path, "", nil, nil)
		if rec.Code != http.StatusMethodNotAllowed || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Fatalf("%s %s status=%d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestHandlerPoolExhausted(t *testing.T) {
	// /30 leaves only one client address after network, server and broadcast.
	reg := w3bNewRegistry(t, w3bRegistryConfig(t, "10.43.0.0/30", "10.43.0.1"))
	w3bAddBootstrap(t, reg, "boot-1", "boot-2")
	h := NewHandler(reg, HandlerOptions{})

	rec := w3bRequest(t, h, http.MethodPost, "/v1/register", "boot-1", []byte(`{"name":"one","public_key":"pub-one"}`), nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("first register status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = w3bRequest(t, h, http.MethodPost, "/v1/register", "boot-2", []byte(`{"name":"two","public_key":"pub-two"}`), nil)
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("exhausted register status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "boot-2") {
		t.Fatalf("507 body leaked token: %s", rec.Body.String())
	}
}

func w3bSnapshotHasNode(snap Snapshot, name, pubkey string) bool {
	for _, peer := range snap.Peers {
		if peer.Name == name && peer.PublicKey == pubkey {
			return true
		}
	}
	return false
}

func TestEnsureTLSFilesGenerateReuseAndFingerprint(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "coord-state.json")
	ip := netip.MustParseAddr("10.0.0.5")

	certFile, keyFile, fp, err := EnsureTLSFiles(statePath, ip)
	if err != nil {
		t.Fatalf("EnsureTLSFiles: %v", err)
	}
	if certFile != statePath+".tls.crt" || keyFile != statePath+".tls.key" {
		t.Fatalf("paths cert=%q key=%q", certFile, keyFile)
	}
	if len(fp) != 64 || fp != strings.ToLower(fp) {
		t.Fatalf("fingerprint=%q", fp)
	}
	if _, err := hex.DecodeString(fp); err != nil {
		t.Fatalf("fingerprint not hex: %v", err)
	}
	if got, err := FingerprintForCertFile(certFile); err != nil || got != fp {
		t.Fatalf("FingerprintForCertFile=%q err=%v want %q", got, err, fp)
	}
	certInfo, err := os.Stat(certFile)
	if err != nil {
		t.Fatal(err)
	}
	keyInfo, err := os.Stat(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if certInfo.Mode().Perm() != 0o644 {
		t.Fatalf("cert mode=%o want 644", certInfo.Mode().Perm())
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key mode=%o want 600", keyInfo.Mode().Perm())
	}

	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("cert not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.IsCA {
		t.Fatal("certificate IsCA is false")
	}
	if cert.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment) != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Fatalf("KeyUsage=%v", cert.KeyUsage)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("ExtKeyUsage=%v", cert.ExtKeyUsage)
	}
	if !strings.EqualFold(cert.Subject.CommonName, "woobeat-coord") && cert.Subject.CommonName == "" {
		t.Fatal("missing subject")
	}
	if len(cert.IPAddresses) != 1 || !cert.IPAddresses[0].Equal(ip.AsSlice()) {
		t.Fatalf("SAN IPs=%v want %s", cert.IPAddresses, ip)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "localhost" {
		t.Fatalf("SAN DNS=%v want localhost", cert.DNSNames)
	}
	if d := cert.NotAfter.Sub(cert.NotBefore); d < 9*365*24*time.Hour {
		t.Fatalf("cert validity too short: %v", d)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("cert public key type=%T", cert.PublicKey)
	}
	if fp != spkiFingerprint(cert) {
		t.Fatalf("fingerprint mismatch with parsed cert")
	}

	// Reuse existing files and keep fingerprint stable.
	certFile2, keyFile2, fp2, err := EnsureTLSFiles(statePath, ip)
	if err != nil {
		t.Fatalf("EnsureTLSFiles reuse: %v", err)
	}
	if certFile2 != certFile || keyFile2 != keyFile || fp2 != fp {
		t.Fatalf("reuse mismatch cert=%q key=%q fp=%q", certFile2, keyFile2, fp2)
	}
	certPEM2, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(certPEM, certPEM2) {
		t.Fatal("cert file changed on reuse")
	}
}

func TestEnsureTLSFilesPartialStateErrors(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "partial.json")
	if err := os.WriteFile(statePath+".tls.crt", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := EnsureTLSFiles(statePath, netip.MustParseAddr("10.0.0.5")); err == nil {
		t.Fatal("expected error when only cert exists")
	}

	statePath2 := filepath.Join(dir, "partial2.json")
	if err := os.WriteFile(statePath2+".tls.key", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := EnsureTLSFiles(statePath2, netip.MustParseAddr("10.0.0.5")); err == nil {
		t.Fatal("expected error when only key exists")
	}
}

func TestNewCoordServerTLSConfig(t *testing.T) {
	h := http.NotFoundHandler()
	srv := NewCoordServer("10.0.0.5:9128", h)
	if srv.Addr != "10.0.0.5:9128" {
		t.Fatalf("Addr=%q", srv.Addr)
	}
	if srv.Handler == nil {
		t.Fatal("Handler is nil")
	}
	if srv.TLSConfig == nil || srv.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLSConfig=%+v", srv.TLSConfig)
	}
}

func TestHandlerEndpoints(t *testing.T) {
	cfg := w3bRegistryConfig(t, "10.42.0.0/24", "10.42.0.1")
	cfg.ExposeEndpoints = true
	reg := w3bNewRegistry(t, cfg)
	w3bAddBootstrap(t, reg, "boot-1", "boot-2")
	onChanges := 0
	h := NewHandler(reg, HandlerOptions{OnChange: func(Snapshot) { onChanges++ }})

	register := func(name, pub, boot string) RegisterResponse {
		body := []byte(`{"name":"` + name + `","public_key":"` + pub + `"}`)
		rec := w3bRequest(t, h, http.MethodPost, "/v1/register", boot, body, nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register %s = %d %s", name, rec.Code, rec.Body.String())
		}
		var resp RegisterResponse
		w3bDecodeJSON(t, rec.Body.Bytes(), &resp)
		return resp
	}
	alice := register("alice", "pub-a", "boot-1")
	bob := register("bob", "pub-b", "boot-2")
	onChanges = 0

	put := func(token string, body string) *httptest.ResponseRecorder {
		return w3bRequest(t, h, http.MethodPut, "/v1/endpoints", token, []byte(body), nil)
	}
	type putResp struct {
		Updated bool  `json:"updated"`
		Version int64 `json:"version"`
	}
	peerEndpoints := func(name string) []string {
		for _, p := range reg.Snapshot().Peers {
			if p.Name == name {
				return p.Endpoints
			}
		}
		t.Fatalf("peer %q not found", name)
		return nil
	}

	// Positive path: authenticated node updates only itself; dedupe + sort.
	rec := put(alice.NodeToken, `{"endpoints":["192.168.1.20:51820","10.1.2.3:51820","10.1.2.3:51820"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT endpoints = %d %s", rec.Code, rec.Body.String())
	}
	var pr putResp
	w3bDecodeJSON(t, rec.Body.Bytes(), &pr)
	if !pr.Updated || pr.Version != reg.Version() {
		t.Fatalf("PUT response = %+v, registry version %d", pr, reg.Version())
	}
	if got := peerEndpoints("alice"); len(got) != 2 || got[0] != "10.1.2.3:51820" || got[1] != "192.168.1.20:51820" {
		t.Fatalf("alice endpoints = %v", got)
	}
	if got := peerEndpoints("bob"); len(got) != 0 {
		t.Fatalf("bob endpoints = %v, want none", got)
	}
	if onChanges != 0 {
		t.Fatalf("OnChange called %d times on PUT, want 0", onChanges)
	}

	// Identical report: updated=false, version unchanged.
	ver := reg.Version()
	rec = put(alice.NodeToken, `{"endpoints":["10.1.2.3:51820","192.168.1.20:51820"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("repeat PUT = %d %s", rec.Code, rec.Body.String())
	}
	pr = putResp{}
	w3bDecodeJSON(t, rec.Body.Bytes(), &pr)
	if pr.Updated || pr.Version != ver || reg.Version() != ver {
		t.Fatalf("repeat PUT response = %+v, version = %d", pr, reg.Version())
	}

	// Bob's token updates Bob only; Alice is untouched.
	rec = put(bob.NodeToken, `{"endpoints":["192.168.1.21:51820"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob PUT = %d %s", rec.Code, rec.Body.String())
	}
	if got := peerEndpoints("bob"); len(got) != 1 || got[0] != "192.168.1.21:51820" {
		t.Fatalf("bob endpoints = %v", got)
	}
	if got := peerEndpoints("alice"); len(got) != 2 || got[1] != "192.168.1.20:51820" {
		t.Fatalf("alice endpoints changed by bob: %v", got)
	}

	// Auth failures: missing, bogus, and bootstrap token all 401.
	for _, token := range []string{"", "bogus-node-token", "boot-1"} {
		rec = put(token, `{"endpoints":["192.168.1.30:51820"]}`)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("PUT token %q = %d %s, want 401", token, rec.Code, rec.Body.String())
		}
	}

	// Cross-node targeting via body is structurally impossible: name is an
	// unknown field and Bob's endpoints stay unchanged.
	rec = put(alice.NodeToken, `{"name":"bob","endpoints":["192.168.1.99:51820"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT with name = %d %s, want 400", rec.Code, rec.Body.String())
	}
	if got := peerEndpoints("bob"); len(got) != 1 || got[0] != "192.168.1.21:51820" {
		t.Fatalf("bob endpoints changed via alice body: %v", got)
	}

	// Validation and strict JSON errors are 400.
	tooMany := "["
	for i := 0; i < 17; i++ {
		if i > 0 {
			tooMany += ","
		}
		tooMany += fmt.Sprintf("%q", fmt.Sprintf("10.2.0.%d:51820", i+1))
	}
	tooMany += "]"
	oversize := `{"endpoints":["` + strings.Repeat("a", 9000) + `"]}`
	badBodies := []struct {
		name string
		body string
	}{
		{"malformed", `{"endpoints":`},
		{"unknown field", `{"endpoints":[],"extra":1}`},
		{"trailing json", `{"endpoints":[]} {"endpoints":[]}`},
		{"loopback", `{"endpoints":["127.0.0.1:51820"]}`},
		{"no port", `{"endpoints":["192.168.1.20"]}`},
		{"port zero", `{"endpoints":["192.168.1.20:0"]}`},
		{"too many", `{"endpoints":` + tooMany + `}`},
		{"oversize", oversize},
	}
	for _, tt := range badBodies {
		rec = put(alice.NodeToken, tt.body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: PUT = %d %s, want 400", tt.name, rec.Code, rec.Body.String())
		}
	}
	if got := peerEndpoints("alice"); len(got) != 2 {
		t.Fatalf("alice endpoints after bad requests = %v", got)
	}

	// Wrong method.
	rec = w3bRequest(t, h, http.MethodGet, "/v1/endpoints", alice.NodeToken, nil, nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET endpoints = %d, want 405", rec.Code)
	}
}

// w5bAdminFixture is a registry+handler with two registered nodes for the
// /v1/nodes management endpoint tests. node-a has a stored endpoint.
type w5bAdminFixture struct {
	reg        *Registry
	h          http.Handler
	adminToken string
	nodeTokens map[string]string
	changes    []Snapshot
}

func w5bNewAdminFixture(t *testing.T, admin bool) *w5bAdminFixture {
	t.Helper()
	reg := w3bNewRegistry(t, w3bRegistryConfig(t, "10.42.0.0/24", "10.42.0.1"))
	w3bAddBootstrap(t, reg, "boot-a", "boot-b")
	fx := &w5bAdminFixture{reg: reg, adminToken: "admin-token", nodeTokens: map[string]string{}}
	opts := HandlerOptions{OnChange: func(s Snapshot) { fx.changes = append(fx.changes, s) }}
	if admin {
		opts.AdminTokenHashes = [][]byte{w3bHash("admin-token")}
	}
	fx.h = NewHandler(reg, opts)
	for _, n := range []struct{ name, boot, pub string }{
		{"node-a", "boot-a", "pubkey-a"},
		{"node-b", "boot-b", "pubkey-b"},
	} {
		body := []byte("{\"name\":\"" + n.name + "\",\"public_key\":\"" + n.pub + "\"}")
		rec := w3bRequest(t, fx.h, http.MethodPost, "/v1/register", n.boot, body, nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register %s: status=%d body=%s", n.name, rec.Code, rec.Body.String())
		}
		var rr RegisterResponse
		w3bDecodeJSON(t, rec.Body.Bytes(), &rr)
		fx.nodeTokens[n.name] = rr.NodeToken
	}
	rec := w3bRequest(t, fx.h, http.MethodPut, "/v1/endpoints", fx.nodeTokens["node-a"], []byte("{\"endpoints\":[\"203.0.113.7:51820\"]}"), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("put endpoints: status=%d body=%s", rec.Code, rec.Body.String())
	}
	fx.changes = nil
	return fx
}

func TestAdminEndpointsUnconfigured404(t *testing.T) {
	fx := w5bNewAdminFixture(t, false)
	for _, tc := range []struct{ method, path, token string }{
		{http.MethodGet, "/v1/nodes", ""},
		{http.MethodGet, "/v1/nodes", "admin-token"},
		{http.MethodDelete, "/v1/nodes/node-a", "admin-token"},
	} {
		rec := w3bRequest(t, fx.h, tc.method, tc.path, tc.token, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s (token %q): status=%d, want 404", tc.method, tc.path, tc.token, rec.Code)
		}
	}
	if !w3bSnapshotHasNode(fx.reg.Snapshot(), "node-a", "pubkey-a") {
		t.Errorf("node-a missing after unconfigured admin calls: %+v", fx.reg.Snapshot().Peers)
	}
}

type w5bAdminNodeView struct {
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key"`
	AllowedIP string   `json:"allowed_ip"`
	Endpoints []string `json:"endpoints"`
}

func TestAdminEndpointsAuthAndList(t *testing.T) {
	fx := w5bNewAdminFixture(t, true)
	for _, tc := range []struct{ name, token string }{
		{"no token", ""},
		{"wrong token", "not-the-admin-token"},
		{"node token", fx.nodeTokens["node-a"]},
	} {
		rec := w3bRequest(t, fx.h, http.MethodGet, "/v1/nodes", tc.token, nil, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: GET /v1/nodes status=%d, want 401", tc.name, rec.Code)
		}
	}

	rec := w3bRequest(t, fx.h, http.MethodGet, "/v1/nodes", fx.adminToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET /v1/nodes: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Nodes   []w5bAdminNodeView `json:"nodes"`
		Version int64              `json:"version"`
	}
	w3bDecodeJSON(t, rec.Body.Bytes(), &resp)
	if resp.Version != fx.reg.Version() {
		t.Fatalf("GET /v1/nodes version = %d, want registry version %d", resp.Version, fx.reg.Version())
	}
	if len(resp.Nodes) != 2 {
		t.Fatalf("nodes = %+v, want 2 entries", resp.Nodes)
	}
	var a *w5bAdminNodeView
	for i := range resp.Nodes {
		if resp.Nodes[i].Name == "node-a" {
			a = &resp.Nodes[i]
		}
	}
	if a == nil {
		t.Fatalf("node-a missing from admin list: %+v", resp.Nodes)
	}
	if a.PublicKey != "pubkey-a" || a.AllowedIP == "" {
		t.Errorf("node-a = %+v, want pubkey-a and an allowed_ip", *a)
	}
	if len(a.Endpoints) != 1 || a.Endpoints[0] != "203.0.113.7:51820" {
		t.Errorf("node-a endpoints = %v, want stored [203.0.113.7:51820]", a.Endpoints)
	}
	// The body matches the documented shape {"nodes":[...],"version":N}.
	want := fmt.Sprintf(`{"nodes":[{"name":"node-a","public_key":"pubkey-a","allowed_ip":"10.42.0.2","endpoints":["203.0.113.7:51820"]},{"name":"node-b","public_key":"pubkey-b","allowed_ip":"10.42.0.3","endpoints":[]}],"version":%d}`, fx.reg.Version())
	if got := strings.TrimSpace(rec.Body.String()); got != want {
		t.Fatalf("GET /v1/nodes body = %s, want %s", got, want)
	}
}

// TestAdminEndpointsExcludeObserved pins that GET /v1/nodes reports only
// client-reported endpoints and never the server's observed endpoints.
func TestAdminEndpointsExcludeObserved(t *testing.T) {
	fx := w5bNewAdminFixture(t, true)
	changed, err := fx.reg.SetNodeObservedEndpoints("node-a", []string{"198.51.100.9:51820"})
	if err != nil || !changed {
		t.Fatalf("SetNodeObservedEndpoints = %v, %v; want changed", changed, err)
	}
	rec := w3bRequest(t, fx.h, http.MethodGet, "/v1/nodes", fx.adminToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET /v1/nodes: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "198.51.100.9:51820") {
		t.Fatalf("GET /v1/nodes leaked observed endpoint: %s", rec.Body.String())
	}
	var resp struct {
		Nodes   []w5bAdminNodeView `json:"nodes"`
		Version int64              `json:"version"`
	}
	w3bDecodeJSON(t, rec.Body.Bytes(), &resp)
	if resp.Version != fx.reg.Version() {
		t.Fatalf("GET /v1/nodes version = %d, want %d", resp.Version, fx.reg.Version())
	}
	var a *w5bAdminNodeView
	for i := range resp.Nodes {
		if resp.Nodes[i].Name == "node-a" {
			a = &resp.Nodes[i]
		}
	}
	if a == nil || len(a.Endpoints) != 1 || a.Endpoints[0] != "203.0.113.7:51820" {
		t.Fatalf("node-a admin view = %+v, want reported [203.0.113.7:51820]", a)
	}
}

// TestAdminNodesEmptyListCarriesVersion verifies GET /v1/nodes keeps
// reporting the current version once every node has been removed.
func TestAdminNodesEmptyListCarriesVersion(t *testing.T) {
	fx := w5bNewAdminFixture(t, true)
	for _, name := range []string{"node-a", "node-b"} {
		rec := w3bRequest(t, fx.h, http.MethodDelete, "/v1/nodes/"+name, fx.adminToken, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("DELETE %s: status=%d body=%s", name, rec.Code, rec.Body.String())
		}
	}
	rec := w3bRequest(t, fx.h, http.MethodGet, "/v1/nodes", fx.adminToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET /v1/nodes: status=%d body=%s", rec.Code, rec.Body.String())
	}
	want := fmt.Sprintf(`{"nodes":[],"version":%d}`, fx.reg.Version())
	if got := strings.TrimSpace(rec.Body.String()); got != want {
		t.Fatalf("GET /v1/nodes body = %s, want %s", got, want)
	}
}

func TestAdminDeleteNode(t *testing.T) {
	fx := w5bNewAdminFixture(t, true)

	rec := w3bRequest(t, fx.h, http.MethodDelete, "/v1/nodes/node-a", "", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("DELETE without token: status=%d, want 401", rec.Code)
	}

	before := fx.reg.Version()
	rec = w3bRequest(t, fx.h, http.MethodDelete, "/v1/nodes/node-a", fx.adminToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin DELETE: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var del struct {
		Removed bool  `json:"removed"`
		Version int64 `json:"version"`
	}
	w3bDecodeJSON(t, rec.Body.Bytes(), &del)
	if !del.Removed || del.Version != before+1 {
		t.Fatalf("delete response = %+v, want {removed:true version:%d}", del, before+1)
	}
	if got := fx.reg.Version(); got != before+1 {
		t.Fatalf("registry version = %d, want %d", got, before+1)
	}

	if len(fx.changes) == 0 {
		t.Fatal("OnChange not called after delete")
	}
	last := fx.changes[len(fx.changes)-1]
	if last.Version != before+1 || w3bSnapshotHasNode(last, "node-a", "pubkey-a") || !w3bSnapshotHasNode(last, "node-b", "pubkey-b") {
		t.Fatalf("OnChange snapshot = %+v, want version %d without node-a", last.Peers, before+1)
	}

	rec = w3bRequest(t, fx.h, http.MethodGet, "/v1/snapshot", fx.nodeTokens["node-b"], nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot as node-b: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var snap Snapshot
	w3bDecodeJSON(t, rec.Body.Bytes(), &snap)
	if snap.Version != before+1 || w3bSnapshotHasNode(snap, "node-a", "pubkey-a") {
		t.Fatalf("snapshot peer list = %+v (version %d), want no node-a at version %d", snap.Peers, snap.Version, before+1)
	}

	// A follow-up GET /v1/nodes reports the advanced version from the same
	// source as the snapshot, and no longer lists node-a.
	rec = w3bRequest(t, fx.h, http.MethodGet, "/v1/nodes", fx.adminToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET /v1/nodes after delete: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var list struct {
		Nodes   []w5bAdminNodeView `json:"nodes"`
		Version int64              `json:"version"`
	}
	w3bDecodeJSON(t, rec.Body.Bytes(), &list)
	if list.Version != snap.Version || list.Version != fx.reg.Version() || list.Version <= before {
		t.Fatalf("GET /v1/nodes version = %d, want advanced version %d (was %d)", list.Version, snap.Version, before)
	}
	for _, n := range list.Nodes {
		if n.Name == "node-a" {
			t.Fatalf("node-a still listed after delete: %+v", list.Nodes)
		}
	}

	for _, path := range []string{"/v1/nodes/node-a", "/v1/nodes/nope"} {
		rec = w3bRequest(t, fx.h, http.MethodDelete, path, fx.adminToken, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("DELETE %s: status=%d, want 404", path, rec.Code)
		}
	}
}

// TestSnapshotObservedEndpointsDownlinkMatrix pins the WP3 downlink gating:
// Node.ObservedEndpoints appears in authenticated snapshots only when both
// ExposeEndpoints and DirectPeers are on (with Endpoints keeping the merged
// union), and admin GET /v1/nodes never carries observed values.
func TestSnapshotObservedEndpointsDownlinkMatrix(t *testing.T) {
	reported := []string{"192.168.1.20:51820"}
	observed := []string{"203.0.113.9:51820"}
	tests := []struct {
		name      string
		expose    bool
		direct    bool
		wantObs   []string
		wantUnion []string
	}{
		{"both on", true, true, observed, []string{"192.168.1.20:51820", "203.0.113.9:51820"}},
		{"expose only", true, false, nil, reported},
		{"direct only", false, true, nil, nil},
		{"both off", false, false, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := w3bRegistryConfig(t, "10.42.0.0/24", "10.42.0.1")
			cfg.ExposeEndpoints = tt.expose
			cfg.DirectPeers = tt.direct
			reg := w3bNewRegistry(t, cfg)
			w3bAddBootstrap(t, reg, "boot-a")
			h := NewHandler(reg, HandlerOptions{AdminTokenHashes: [][]byte{w3bHash("admin-token")}})
			rec := w3bRequest(t, h, http.MethodPost, "/v1/register", "boot-a", []byte("{\"name\":\"node-a\",\"public_key\":\"pubkey-a\"}"), nil)
			if rec.Code != http.StatusCreated {
				t.Fatalf("register: status=%d body=%s", rec.Code, rec.Body.String())
			}
			var rr RegisterResponse
			w3bDecodeJSON(t, rec.Body.Bytes(), &rr)
			rec = w3bRequest(t, h, http.MethodPut, "/v1/endpoints", rr.NodeToken, []byte("{\"endpoints\":[\"192.168.1.20:51820\"]}"), nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("put endpoints: status=%d body=%s", rec.Code, rec.Body.String())
			}
			if changed, err := reg.SetNodeObservedEndpoints("node-a", observed); err != nil || !changed {
				t.Fatalf("SetNodeObservedEndpoints = %v, %v; want changed", changed, err)
			}
			rec = w3bRequest(t, h, http.MethodGet, "/v1/snapshot", rr.NodeToken, nil, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("snapshot: status=%d body=%s", rec.Code, rec.Body.String())
			}
			var snap Snapshot
			w3bDecodeJSON(t, rec.Body.Bytes(), &snap)
			if len(snap.Peers) != 1 {
				t.Fatalf("snapshot peers = %+v, want 1", snap.Peers)
			}
			node := snap.Peers[0]
			if !slices.Equal(node.ObservedEndpoints, tt.wantObs) {
				t.Errorf("observed_endpoints = %v, want %v", node.ObservedEndpoints, tt.wantObs)
			}
			if !slices.Equal(node.Endpoints, tt.wantUnion) {
				t.Errorf("endpoints union = %v, want %v", node.Endpoints, tt.wantUnion)
			}
			hasKey := strings.Contains(rec.Body.String(), "\"observed_endpoints\"")
			if hasKey != (len(tt.wantObs) > 0) {
				t.Errorf("snapshot body observed_endpoints present=%v, want %v: %s", hasKey, len(tt.wantObs) > 0, rec.Body.String())
			}
			rec = w3bRequest(t, h, http.MethodGet, "/v1/nodes", "admin-token", nil, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("admin nodes: status=%d body=%s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "203.0.113.9:51820") || strings.Contains(rec.Body.String(), "observed") {
				t.Fatalf("GET /v1/nodes leaked observed endpoint: %s", rec.Body.String())
			}
		})
	}
}
