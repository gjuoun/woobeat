package coord

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// HandlerOptions configures the coordination HTTP handler.
type HandlerOptions struct {
	OnChange func(Snapshot)
	// AdminTokenHashes holds sha256 hashes of administrator tokens for the
	// /v1/nodes management endpoints. Empty means administration is not
	// configured and those endpoints respond 404.
	AdminTokenHashes [][]byte
}

type handler struct {
	reg  *Registry
	opts HandlerOptions
}

// NewHandler returns the HTTP handler for the coordination endpoints.
func NewHandler(reg *Registry, opts HandlerOptions) http.Handler {
	return &handler{reg: reg, opts: opts}
}

type registerRequest struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	// Endpoints is accepted for forward compatibility; the registration path
	// does not populate node endpoints. Clients report them via PUT /v1/endpoints.
	Endpoints []string `json:"endpoints,omitempty"`
}

// ServeHTTP routes the coordination API: health, register, snapshot, endpoint updates, and admin node management.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case "/v1/register":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		h.handleRegister(w, r)
	case "/v1/snapshot":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		h.handleSnapshot(w, r)
	case "/v1/endpoints":
		if r.Method != http.MethodPut {
			methodNotAllowed(w, http.MethodPut)
			return
		}
		h.handleEndpoints(w, r)
	case "/v1/nodes":
		h.handleAdminNodes(w, r)
	default:
		if strings.HasPrefix(r.URL.Path, "/v1/nodes/") {
			h.handleAdminDeleteNode(w, r)
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func (h *handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	var req registerRequest
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if err := ensureEOF(dec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}

	sum := sha256.Sum256([]byte(token))
	resp, err := h.reg.Register(req.Name, req.PublicKey, sum[:])
	if err != nil {
		switch {
		case errors.Is(err, ErrUnauthorized):
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		case errors.Is(err, ErrPoolExhausted):
			writeJSON(w, http.StatusInsufficientStorage, map[string]string{"error": "pool exhausted"})
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		}
		return
	}

	status := http.StatusOK
	if resp.Created {
		status = http.StatusCreated
	}
	writeJSON(w, status, resp)
	if resp.Created && h.opts.OnChange != nil {
		h.opts.OnChange(h.reg.Snapshot())
	}
}

func (h *handler) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	sum := sha256.Sum256([]byte(token))
	if _, ok := h.reg.Authenticate(sum[:]); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	etag := h.reg.ETag()
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	etag, body, err := h.reg.SnapshotJSON()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

type endpointsRequest struct {
	Endpoints []string `json:"endpoints"`
}

const maxEndpointsBody = 8 << 10

func (h *handler) handleEndpoints(w http.ResponseWriter, r *http.Request) {
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	sum := sha256.Sum256([]byte(token))
	node, ok := h.reg.Authenticate(sum[:])
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxEndpointsBody)
	var req endpointsRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if err := ensureEOF(dec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}

	// The handler only updates the node bound to the presented token; node
	// names in a request body are not honoured.
	updated, err := h.reg.SetNodeEndpoints(node.Name, req.Endpoints)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid endpoints"})
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Updated bool  `json:"updated"`
		Version int64 `json:"version"`
	}{Updated: updated, Version: h.reg.Version()})
}

type adminNodeView struct {
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key"`
	AllowedIP string   `json:"allowed_ip"`
	Endpoints []string `json:"endpoints"`
}

// adminNodesResponse is the GET /v1/nodes payload. Version is the current
// registry snapshot version, the same value snapshots and DELETE report.
type adminNodesResponse struct {
	Nodes   []adminNodeView `json:"nodes"`
	Version int64           `json:"version"`
}

type adminDeleteResponse struct {
	Removed bool  `json:"removed"`
	Version int64 `json:"version"`
}

// adminConfigured reports whether any administrator token hash is set.
// Without one the management endpoints answer 404 so their existence is
// not exposed.
func (h *handler) adminConfigured() bool {
	for _, ah := range h.opts.AdminTokenHashes {
		if len(ah) > 0 {
			return true
		}
	}
	return false
}

func (h *handler) authenticateAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !h.adminConfigured() {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return false
	}
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	sum := sha256.Sum256([]byte(token))
	matched := false
	for _, ah := range h.opts.AdminTokenHashes {
		if len(ah) == 0 {
			continue
		}
		if subtle.ConstantTimeCompare(ah, sum[:]) == 1 {
			matched = true
		}
	}
	if !matched {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	return true
}

func (h *handler) handleAdminNodes(w http.ResponseWriter, r *http.Request) {
	if !h.adminConfigured() {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !h.authenticateAdmin(w, r) {
		return
	}
	nodes := h.reg.Nodes()
	views := make([]adminNodeView, 0, len(nodes))
	for _, n := range nodes {
		eps := n.Endpoints
		if eps == nil {
			eps = []string{}
		}
		views = append(views, adminNodeView{Name: n.Name, PublicKey: n.PublicKey, AllowedIP: n.AllowedIP, Endpoints: eps})
	}
	writeJSON(w, http.StatusOK, adminNodesResponse{Nodes: views, Version: h.reg.Version()})
}

func (h *handler) handleAdminDeleteNode(w http.ResponseWriter, r *http.Request) {
	if !h.adminConfigured() {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if r.Method != http.MethodDelete {
		methodNotAllowed(w, http.MethodDelete)
		return
	}
	if !h.authenticateAdmin(w, r) {
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/v1/nodes/")
	if name == "" || strings.Contains(name, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if err := h.reg.Remove(name); err != nil {
		if errors.Is(err, ErrNodeNotFound) || errors.Is(err, ErrInvalidName) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	version := h.reg.Version()
	writeJSON(w, http.StatusOK, adminDeleteResponse{Removed: true, Version: version})
	if h.opts.OnChange != nil {
		h.opts.OnChange(h.reg.Snapshot())
	}
}

func bearerToken(header string) (string, bool) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON")
		}
		return err
	}
	return nil
}

func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		p := strings.TrimSpace(part)
		if strings.HasPrefix(p, "W/") {
			p = strings.TrimSpace(strings.TrimPrefix(p, "W/"))
		}
		if p == etag {
			return true
		}
	}
	return false
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// EnsureTLSFiles returns the certificate and key paths for the coordination
// TLS listener. Missing files are generated as an ECDSA P-256 self-signed
// certificate valid for ip and localhost. A fingerprint is the lowercase hex
// SHA-256 of the certificate's SubjectPublicKeyInfo DER.
func EnsureTLSFiles(statePath string, ip netip.Addr) (certFile, keyFile, fingerprint string, err error) {
	certFile = statePath + ".tls.crt"
	keyFile = statePath + ".tls.key"

	certExists, err := fileExists(certFile)
	if err != nil {
		return "", "", "", err
	}
	keyExists, err := fileExists(keyFile)
	if err != nil {
		return "", "", "", err
	}
	switch {
	case certExists && keyExists:
		fp, err := FingerprintForCertFile(certFile)
		if err != nil {
			return "", "", "", err
		}
		return certFile, keyFile, fp, nil
	case certExists != keyExists:
		return "", "", "", fmt.Errorf("incomplete TLS state: cert exists=%t key exists=%t", certExists, keyExists)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "woobeat-coord",
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}
	if ip.IsValid() {
		tmpl.IPAddresses = []net.IP{ip.AsSlice()}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return "", "", "", err
	}
	if err := writeFileAtomic(keyFile, keyPEM, 0o600); err != nil {
		return "", "", "", err
	}
	if err := writeFileAtomic(certFile, certPEM, 0o644); err != nil {
		return "", "", "", err
	}
	fp, err := FingerprintForCertFile(certFile)
	if err != nil {
		return "", "", "", err
	}
	return certFile, keyFile, fp, nil
}

// FingerprintForCertFile parses a PEM certificate file and returns the
// lowercase hex SHA-256 of its SubjectPublicKeyInfo DER.
func FingerprintForCertFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	cert, err := parsePEMCertificate(data)
	if err != nil {
		return "", err
	}
	return spkiFingerprint(cert), nil
}

func parsePEMCertificate(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM certificate found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return cert, nil
}

func spkiFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// NewCoordServer builds the coordination HTTP server. TLS is required and
// configured with a minimum version of TLS 1.2.
func NewCoordServer(listen string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              listen,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
