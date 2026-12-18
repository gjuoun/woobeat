package coord

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func w3bWriteToken(t *testing.T, path, token string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
}

func w3bClientOpts(t *testing.T, baseURL, name, pubkey string) ClientOptions {
	t.Helper()
	dir := t.TempDir()
	boot := filepath.Join(dir, "bootstrap.token")
	w3bWriteToken(t, boot, "boot-"+name)
	return ClientOptions{
		BaseURL:            baseURL,
		Name:               name,
		PublicKey:          pubkey,
		BootstrapTokenFile: boot,
		NodeTokenFile:      filepath.Join(dir, "node.token"),
		CacheFile:          filepath.Join(dir, "snapshot-cache.json"),
	}
}

func TestReadTokenFileRejectsPermissiveMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows synthesizes permissive mode bits; 0600 check is unix-only")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	w3bWriteToken(t, path, "secret-token")
	tok, err := readTokenFile(path)
	if err != nil || tok != "secret-token" {
		t.Fatalf("readTokenFile(0600) = %q, %v; want secret-token, nil", tok, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod token: %v", err)
	}
	if _, err := readTokenFile(path); err == nil {
		t.Fatal("readTokenFile succeeded on a 0644 token file, want chmod 600 error")
	} else if !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("error = %v, want chmod 600 guidance", err)
	}
}

func TestClientRegisterFetchCacheAndRestart(t *testing.T) {
	reg := w3bNewRegistry(t, w3bRegistryConfig(t, "10.42.0.0/24", "10.42.0.1"))
	w3bAddBootstrap(t, reg, "boot-laptop")
	srv := httptest.NewServer(NewHandler(reg, HandlerOptions{}))
	defer srv.Close()

	opts := w3bClientOpts(t, srv.URL, "laptop", "pub-laptop")
	cli, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()
	snap, err := cli.Register(ctx)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if snap.Version != 1 || !w3bSnapshotHasNode(snap, "laptop", "pub-laptop") {
		t.Fatalf("register snapshot=%+v", snap)
	}

	tokBytes, err := os.ReadFile(opts.NodeTokenFile)
	if err != nil {
		t.Fatalf("read node token: %v", err)
	}
	if strings.TrimSpace(string(tokBytes)) == "" {
		t.Fatal("node token file is empty")
	}
	tokInfo, err := os.Stat(opts.NodeTokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if tokInfo.Mode().Perm() != 0o600 {
		t.Fatalf("node token mode=%o want 600", tokInfo.Mode().Perm())
	}

	cacheInfo, err := os.Stat(opts.CacheFile)
	if err != nil {
		t.Fatalf("stat cache: %v", err)
	}
	if cacheInfo.Mode().Perm() != 0o600 {
		t.Fatalf("cache mode=%o want 600", cacheInfo.Mode().Perm())
	}
	cached, err := LoadCachedSnapshot(opts.CacheFile)
	if err != nil {
		t.Fatalf("LoadCachedSnapshot: %v", err)
	}
	if !reflect.DeepEqual(cached, snap) {
		t.Fatalf("cached snapshot=%+v want %+v", cached, snap)
	}

	// Same version is conditional and returns notModified.
	got, notModified, err := cli.Fetch(ctx)
	if err != nil {
		t.Fatalf("Fetch 304: %v", err)
	}
	if !notModified || !reflect.DeepEqual(got, snap) {
		t.Fatalf("conditional fetch notModified=%v snap=%+v", notModified, got)
	}

	// Registry change yields a new version and updated cache.
	if err := reg.ImportNode("phone", "pub-phone", netip.MustParseAddr("10.42.0.3")); err != nil {
		t.Fatalf("ImportNode: %v", err)
	}
	got, notModified, err = cli.Fetch(ctx)
	if err != nil {
		t.Fatalf("Fetch 200: %v", err)
	}
	if notModified || got.Version <= snap.Version {
		t.Fatalf("expected new snapshot, notModified=%v version=%d", notModified, got.Version)
	}
	if !w3bSnapshotHasNode(got, "phone", "pub-phone") || !w3bSnapshotHasNode(got, "laptop", "pub-laptop") {
		t.Fatalf("updated snapshot=%+v", got)
	}
	cached, err = LoadCachedSnapshot(opts.CacheFile)
	if err != nil {
		t.Fatalf("LoadCachedSnapshot updated: %v", err)
	}
	if !reflect.DeepEqual(cached, got) {
		t.Fatalf("cache not updated: %+v want %+v", cached, got)
	}
	if _, notModified, err = cli.Fetch(ctx); err != nil || !notModified {
		t.Fatalf("second conditional fetch notModified=%v err=%v", notModified, err)
	}

	// Restart path: existing node token file skips registration and fetches snapshot.
	restartOpts := opts
	restartOpts.BootstrapTokenFile = filepath.Join(t.TempDir(), "missing-bootstrap")
	restarted, err := NewClient(restartOpts)
	if err != nil {
		t.Fatalf("NewClient restart: %v", err)
	}
	restartSnap, err := restarted.Register(ctx)
	if err != nil {
		t.Fatalf("Register restart: %v", err)
	}
	if !reflect.DeepEqual(restartSnap, got) {
		t.Fatalf("restart snapshot=%+v want %+v", restartSnap, got)
	}
}

func TestClientFetchUnauthorizedWrapsError(t *testing.T) {
	reg := w3bNewRegistry(t, w3bRegistryConfig(t, "10.42.0.0/24", "10.42.0.1"))
	srv := httptest.NewServer(NewHandler(reg, HandlerOptions{}))
	defer srv.Close()

	opts := w3bClientOpts(t, srv.URL, "intruder", "pub-intruder")
	wrong := "wrong-node-token-secret"
	w3bWriteToken(t, opts.NodeTokenFile, wrong)
	cli, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = cli.Register(context.Background())
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Register error=%v want ErrUnauthorized", err)
	}
	if strings.Contains(err.Error(), wrong) {
		t.Fatalf("error leaked token: %v", err)
	}
	_, _, err = cli.Fetch(context.Background())
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Fetch error=%v want ErrUnauthorized", err)
	}
}

func TestClientTLSFingerprintPinning(t *testing.T) {
	reg := w3bNewRegistry(t, w3bRegistryConfig(t, "10.42.0.0/24", "10.42.0.1"))
	w3bAddBootstrap(t, reg, "boot-alice")
	srv := httptest.NewTLSServer(NewHandler(reg, HandlerOptions{}))
	defer srv.Close()

	// Extract the test server certificate and compute the SPKI pin from a PEM file.
	cert := srv.Certificate()
	if cert == nil {
		t.Fatal("httptest TLS server returned nil certificate")
	}
	certPath := filepath.Join(t.TempDir(), "server.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	fp, err := FingerprintForCertFile(certPath)
	if err != nil {
		t.Fatalf("FingerprintForCertFile: %v", err)
	}

	opts := w3bClientOpts(t, srv.URL, "alice", "pub-alice")
	opts.TLSFingerprint = fp
	cli, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient TLS: %v", err)
	}
	snap, err := cli.Register(context.Background())
	if err != nil {
		t.Fatalf("Register over pinned TLS: %v", err)
	}
	if !w3bSnapshotHasNode(snap, "alice", "pub-alice") {
		t.Fatalf("TLS register snapshot=%+v", snap)
	}

	// Wrong pin fails the TLS handshake.
	badOpts := w3bClientOpts(t, srv.URL, "bob", "pub-bob")
	bad := []byte(fp)
	if bad[len(bad)-1] == '0' {
		bad[len(bad)-1] = '1'
	} else {
		bad[len(bad)-1] = '0'
	}
	badOpts.TLSFingerprint = string(bad)
	badCli, err := NewClient(badOpts)
	if err != nil {
		t.Fatalf("NewClient bad fingerprint: %v", err)
	}
	if _, err := badCli.Register(context.Background()); err == nil {
		t.Fatal("expected TLS fingerprint mismatch error")
	}
}

func TestNewClientValidationAndDefaults(t *testing.T) {
	if _, err := NewClient(ClientOptions{BaseURL: "http://192.0.2.10:9128"}); err == nil {
		t.Fatal("expected non-loopback http rejection")
	}
	if _, err := NewClient(ClientOptions{BaseURL: "https://127.0.0.1:9128"}); err == nil {
		t.Fatal("expected missing fingerprint rejection")
	}
	if _, err := NewClient(ClientOptions{BaseURL: "https://127.0.0.1:9128", TLSFingerprint: strings.Repeat("z", 64)}); err == nil {
		t.Fatal("expected non-hex fingerprint rejection")
	}
	if _, err := NewClient(ClientOptions{BaseURL: "https://127.0.0.1:9128", TLSFingerprint: "abcd"}); err == nil {
		t.Fatal("expected short fingerprint rejection")
	}
	if _, err := NewClient(ClientOptions{BaseURL: "ftp://127.0.0.1:9128"}); err == nil {
		t.Fatal("expected unsupported scheme rejection")
	}

	cli, err := NewClient(ClientOptions{BaseURL: "http://localhost:9128"})
	if err != nil {
		t.Fatalf("loopback http: %v", err)
	}
	if cli.opts.PollInterval != 10*time.Second {
		t.Fatalf("default PollInterval=%v want 10s", cli.opts.PollInterval)
	}
	if _, err := NewClient(ClientOptions{BaseURL: "http://[::1]:9128"}); err != nil {
		t.Fatalf("ipv6 loopback http: %v", err)
	}

	tr, ok := cli.httpc.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type=%T", cli.httpc.Transport)
	}
	_ = tr
}

func TestClientPollCallbackAndCancel(t *testing.T) {
	reg := w3bNewRegistry(t, w3bRegistryConfig(t, "10.42.0.0/24", "10.42.0.1"))
	w3bAddBootstrap(t, reg, "boot-watcher")
	srv := httptest.NewServer(NewHandler(reg, HandlerOptions{}))
	defer srv.Close()

	opts := w3bClientOpts(t, srv.URL, "watcher", "pub-watcher")
	opts.PollInterval = 50 * time.Millisecond
	cli, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	initial, err := cli.Register(context.Background())
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changes := make(chan Snapshot, 8)
	done := make(chan error, 1)
	go func() {
		done <- cli.Poll(ctx, func(s Snapshot) { changes <- s })
	}()

	time.Sleep(120 * time.Millisecond)
	if err := reg.ImportNode("tablet", "pub-tablet", netip.MustParseAddr("10.42.0.3")); err != nil {
		t.Fatalf("ImportNode: %v", err)
	}

	select {
	case snap := <-changes:
		if snap.Version <= initial.Version {
			t.Fatalf("callback snapshot version=%d want > %d", snap.Version, initial.Version)
		}
		if !w3bSnapshotHasNode(snap, "tablet", "pub-tablet") {
			t.Fatalf("callback snapshot missing tablet: %+v", snap)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Poll callback")
	}

	// Same version must not invoke the callback again.
	select {
	case extra := <-changes:
		t.Fatalf("unexpected extra callback: %+v", extra)
	case <-time.After(200 * time.Millisecond):
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Poll returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Poll did not return after context cancel")
	}
}

func TestClientReportEndpointsShapeAndAuth(t *testing.T) {
	var gotMethod, gotPath, gotAuth, gotContentType, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		gotBody = string(body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	opts := ClientOptions{
		BaseURL:       srv.URL,
		NodeTokenFile: filepath.Join(t.TempDir(), "node.token"),
	}
	w3bWriteToken(t, opts.NodeTokenFile, "node-secret-1")
	cli, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	eps := []string{"192.168.1.10:51820", "10.0.0.5:51820"}
	if err := cli.ReportEndpoints(context.Background(), eps); err != nil {
		t.Fatalf("ReportEndpoints: %v", err)
	}
	if gotMethod != http.MethodPut {
		t.Errorf("method = %q, want PUT", gotMethod)
	}
	if gotPath != "/v1/endpoints" {
		t.Errorf("path = %q, want /v1/endpoints", gotPath)
	}
	if gotAuth != "Bearer node-secret-1" {
		t.Errorf("Authorization = %q, want Bearer node token", gotAuth)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", gotContentType)
	}
	var decoded struct {
		Endpoints []string `json:"endpoints"`
	}
	if err := json.Unmarshal([]byte(gotBody), &decoded); err != nil {
		t.Fatalf("decode request body %q: %v", gotBody, err)
	}
	if !reflect.DeepEqual(decoded.Endpoints, eps) {
		t.Errorf("body endpoints = %v, want %v", decoded.Endpoints, eps)
	}

	// nil candidates encode as an empty JSON array, not null.
	if err := cli.ReportEndpoints(context.Background(), nil); err != nil {
		t.Fatalf("ReportEndpoints nil: %v", err)
	}
	if strings.TrimSpace(gotBody) != `{"endpoints":[]}` {
		t.Errorf("nil body = %q, want {\"endpoints\":[]}", gotBody)
	}

	// An in-memory token (set after Register) takes precedence over the file.
	cli.setStateToken("memory-node-token-2")
	if err := cli.ReportEndpoints(context.Background(), []string{"10.0.0.5:51820"}); err != nil {
		t.Fatalf("ReportEndpoints memory token: %v", err)
	}
	if gotAuth != "Bearer memory-node-token-2" {
		t.Errorf("Authorization = %q, want in-memory node token", gotAuth)
	}
}

func TestClientReportEndpointsErrors(t *testing.T) {
	var statusCode int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statusCode)
	}))
	defer srv.Close()

	opts := ClientOptions{
		BaseURL:       srv.URL,
		NodeTokenFile: filepath.Join(t.TempDir(), "node.token"),
	}
	secret := "bad-node-token-secret"
	w3bWriteToken(t, opts.NodeTokenFile, secret)
	cli, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	statusCode = http.StatusUnauthorized
	err = cli.ReportEndpoints(context.Background(), []string{"10.0.0.5:51820"})
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("ReportEndpoints 401 error = %v, want ErrUnauthorized", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked node token: %v", err)
	}

	statusCode = http.StatusInternalServerError
	err = cli.ReportEndpoints(context.Background(), []string{"10.0.0.5:51820"})
	if err == nil || errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), "500") {
		t.Fatalf("ReportEndpoints 500 error = %v, want wrapped status 500", err)
	}

	missing, err := NewClient(ClientOptions{
		BaseURL:       srv.URL,
		NodeTokenFile: filepath.Join(t.TempDir(), "missing.token"),
	})
	if err != nil {
		t.Fatalf("NewClient missing token: %v", err)
	}
	if err := missing.ReportEndpoints(context.Background(), nil); err == nil {
		t.Fatal("expected error when node token is unavailable")
	}
}

func TestCachedSnapshotRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.json")
	want := Snapshot{
		Version: 7,
		Server: ServerInfo{
			PublicKey:  "server-pub",
			Endpoint:   "203.0.113.10:51820",
			TunnelAddr: "10.42.0.1",
			Pool:       "10.42.0.0/24",
			DNSSuffix:  "woobeat.test",
		},
		Peers: []Node{{Name: "a", PublicKey: "pa", AllowedIP: "10.42.0.2"}},
		DNS:   map[string]string{"a": "10.42.0.2"},
	}
	if err := SaveCachedSnapshot(path, want); err != nil {
		t.Fatalf("SaveCachedSnapshot: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cache mode=%o want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "\n  \"version\": 7") {
		t.Fatalf("cache not indented JSON: %s", raw)
	}
	got, err := LoadCachedSnapshot(path)
	if err != nil {
		t.Fatalf("LoadCachedSnapshot: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip=%+v want %+v", got, want)
	}
}
