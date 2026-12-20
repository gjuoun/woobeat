package coord

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ClientOptions configures the coordination HTTP client.
type ClientOptions struct {
	BaseURL            string
	Name               string
	PublicKey          string
	BootstrapTokenFile string
	NodeTokenFile      string
	CacheFile          string
	TLSFingerprint     string
	PollInterval       time.Duration
}

// Client talks to the coordination HTTP endpoint and caches the last snapshot.
type Client struct {
	baseURL  string
	opts     ClientOptions
	httpc    *http.Client
	mu       sync.Mutex
	token    string
	etag     string
	version  int64
	lastSnap Snapshot
	hasSnap  bool
}

// NewClient validates options and builds a coordination client.
func NewClient(opts ClientOptions) (*Client, error) {
	u, err := url.Parse(opts.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("coord: invalid base URL: %w", err)
	}
	if u.Host == "" {
		return nil, errors.New("coord: base URL missing host")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("coord: base URL missing host")
	}

	var transport *http.Transport
	switch u.Scheme {
	case "https":
		pin := strings.ToLower(strings.TrimSpace(opts.TLSFingerprint))
		if len(pin) != 64 {
			return nil, errors.New("coord: https requires a 64-character hex TLS fingerprint")
		}
		if _, err := hex.DecodeString(pin); err != nil {
			return nil, errors.New("coord: TLS fingerprint is not valid hex")
		}
		opts.TLSFingerprint = pin
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
			// Pinning replaces CA verification: InsecureSkipVerify disables the
			// system trust store, and VerifyConnection performs the sole check
			// against the pinned SHA-256 of the server certificate SPKI.
			InsecureSkipVerify: true, //nolint:gosec // G402: SPKI pinning in VerifyConnection replaces CA/hostname verification
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("coord: server presented no TLS certificate")
				}
				fp := spkiFingerprint(cs.PeerCertificates[0])
				if subtle.ConstantTimeCompare([]byte(fp), []byte(pin)) != 1 {
					return errors.New("coord: server certificate fingerprint mismatch")
				}
				return nil
			},
		}
		dt, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, errors.New("coord: default transport is not *http.Transport")
		}
		transport = dt.Clone()
		transport.TLSClientConfig = tlsCfg
	case "http":
		if !isLoopbackHost(host) {
			return nil, errors.New("coord: plain http is only allowed for loopback hosts")
		}
		dt, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, errors.New("coord: default transport is not *http.Transport")
		}
		transport = dt.Clone()
	default:
		return nil, fmt.Errorf("coord: unsupported base URL scheme %q", u.Scheme)
	}

	if opts.PollInterval <= 0 {
		opts.PollInterval = 10 * time.Second
	}
	base := strings.TrimRight(opts.BaseURL, "/")
	return &Client{
		baseURL: base,
		opts:    opts,
		httpc:   &http.Client{Transport: transport},
	}, nil
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// Register registers this node with the coordinator, or fetches the snapshot
// when a node token is already present (restart path).
func (c *Client) Register(ctx context.Context) (Snapshot, error) {
	if tok, err := readTokenFile(c.opts.NodeTokenFile); err == nil && tok != "" {
		c.setStateToken(tok)
		snap, _, err := c.Fetch(ctx)
		return snap, err
	} else if err != nil && c.opts.NodeTokenFile != "" && !errors.Is(err, fs.ErrNotExist) {
		return Snapshot{}, fmt.Errorf("coord: read node token: %w", err)
	}

	bootstrap, err := readTokenFile(c.opts.BootstrapTokenFile)
	if err != nil {
		return Snapshot{}, fmt.Errorf("coord: read bootstrap token: %w", err)
	}
	if bootstrap == "" {
		return Snapshot{}, errors.New("coord: bootstrap token is empty")
	}

	body, err := json.Marshal(registerRequest{Name: c.opts.Name, PublicKey: c.opts.PublicKey})
	if err != nil {
		return Snapshot{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/register", bytes.NewReader(body))
	if err != nil {
		return Snapshot{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bootstrap)

	resp, err := c.httpc.Do(req)
	if err != nil {
		return Snapshot{}, fmt.Errorf("coord: register request failed: %w", err)
	}
	defer resp.Body.Close()

	if err := statusError(resp.StatusCode, "register"); err != nil {
		return Snapshot{}, err
	}
	var regResp RegisterResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&regResp); err != nil {
		return Snapshot{}, fmt.Errorf("coord: decode register response: %w", err)
	}
	if regResp.NodeToken != "" {
		if c.opts.NodeTokenFile != "" {
			if err := writeFileAtomic(c.opts.NodeTokenFile, []byte(regResp.NodeToken+"\n"), 0o600); err != nil {
				return Snapshot{}, fmt.Errorf("coord: write node token: %w", err)
			}
		}
		c.setStateToken(regResp.NodeToken)
	}
	c.setSnapshotFromRegister(regResp.Snapshot)
	if c.opts.CacheFile != "" {
		if err := SaveCachedSnapshot(c.opts.CacheFile, regResp.Snapshot); err != nil {
			return Snapshot{}, fmt.Errorf("coord: save cached snapshot: %w", err)
		}
	}
	return regResp.Snapshot, nil
}

// Fetch pulls the current snapshot. It returns notModified=true on HTTP 304
// and returns the previously cached snapshot.
func (c *Client) Fetch(ctx context.Context) (Snapshot, bool, error) {
	snap, notModified, _, err := c.fetch(ctx, true)
	return snap, notModified, err
}

// fetch is the shared snapshot request path. On HTTP 304 it avoids copying the
// cached snapshot when the caller only needs the version (Poll). It always
// returns the current cached version alongside the response.
func (c *Client) fetch(ctx context.Context, includeCachedSnap bool) (Snapshot, bool, int64, error) {
	token := c.currentToken()
	if token == "" {
		tok, err := readTokenFile(c.opts.NodeTokenFile)
		if err != nil {
			return Snapshot{}, false, 0, fmt.Errorf("coord: read node token: %w", err)
		}
		if tok == "" {
			return Snapshot{}, false, 0, errors.New("coord: node token is empty")
		}
		token = tok
		c.setStateToken(tok)
	}

	etag, lastSnap, hasSnap, cachedVer := c.snapshotState()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/snapshot", nil)
	if err != nil {
		return Snapshot{}, false, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := c.httpc.Do(req)
	if err != nil {
		return Snapshot{}, false, 0, fmt.Errorf("coord: snapshot request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		if !hasSnap {
			return Snapshot{}, true, cachedVer, errors.New("coord: received 304 without cached snapshot")
		}
		if !includeCachedSnap {
			lastSnap = Snapshot{}
		}
		return lastSnap, true, cachedVer, nil
	}
	if err := statusError(resp.StatusCode, "snapshot"); err != nil {
		return Snapshot{}, false, cachedVer, err
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return Snapshot{}, false, cachedVer, fmt.Errorf("coord: read snapshot: %w", err)
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return Snapshot{}, false, cachedVer, fmt.Errorf("coord: decode snapshot: %w", err)
	}
	newETag := strings.TrimSpace(resp.Header.Get("ETag"))
	ver := versionFromETag(newETag)
	if ver == 0 {
		ver = versionFromSnapshotBytes(raw)
	}
	if newETag == "" && ver > 0 {
		newETag = fmt.Sprintf("\"v%d\"", ver)
	}
	c.setSnapshot(snap, newETag, ver)
	if c.opts.CacheFile != "" {
		if err := SaveCachedSnapshot(c.opts.CacheFile, snap); err != nil {
			return Snapshot{}, false, ver, fmt.Errorf("coord: save cached snapshot: %w", err)
		}
	}
	return snap, false, ver, nil
}

// ReportEndpoints publishes this node's candidate endpoints to the coordinator.
// It authenticates with the node token loaded the same way Fetch loads it.
func (c *Client) ReportEndpoints(ctx context.Context, eps []string) error {
	token, err := c.nodeToken()
	if err != nil {
		return err
	}
	if eps == nil {
		eps = []string{}
	}
	payload := struct {
		Endpoints []string `json:"endpoints"`
	}{Endpoints: eps}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.baseURL+"/v1/endpoints", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.httpc.Do(req)
	if err != nil {
		return fmt.Errorf("coord: report endpoints request failed: %w", err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20)); err != nil {
		return fmt.Errorf("coord: drain response body: %w", err)
	}
	return statusError(resp.StatusCode, "report endpoints")
}

// Poll fetches immediately and then every PollInterval until ctx is canceled.
// onChange is invoked when the snapshot version changes. Failures back off
// from 1s doubling up to 30s.
func (c *Client) Poll(ctx context.Context, onChange func(Snapshot)) error {
	interval := c.opts.PollInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	backoff := time.Second
	applied := c.snapshotVersion()

	for {
		snap, notModified, ver, err := c.fetch(ctx, false)
		if err == nil {
			backoff = time.Second
			if !notModified {
				if ver == 0 || applied == 0 || ver != applied {
					applied = ver
					if onChange != nil {
						onChange(snap)
					}
				}
			} else {
				applied = ver
			}
			if !sleepContext(ctx, interval) {
				return nil
			}
			continue
		}
		if ctx.Err() != nil {
			return nil //nolint:nilerr // Poll treats context cancellation as a clean stop
		}
		if !sleepContext(ctx, backoff) {
			return nil
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func statusError(code int, op string) error {
	switch {
	case code >= 200 && code < 300:
		return nil
	case code == http.StatusUnauthorized:
		return fmt.Errorf("coord: %s unauthorized: %w", op, ErrUnauthorized)
	case code == http.StatusInsufficientStorage:
		return fmt.Errorf("coord: %s failed: %w", op, ErrPoolExhausted)
	default:
		return fmt.Errorf("coord: %s failed: status %d", op, code)
	}
}

func (c *Client) nodeToken() (string, error) {
	if token := c.currentToken(); token != "" {
		return token, nil
	}
	tok, err := readTokenFile(c.opts.NodeTokenFile)
	if err != nil {
		return "", fmt.Errorf("coord: read node token: %w", err)
	}
	if tok == "" {
		return "", errors.New("coord: node token is empty")
	}
	c.setStateToken(tok)
	return tok, nil
}

func readTokenFile(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := checkTokenFilePerm(path, f); err != nil {
		return "", err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// checkTokenFilePerm refuses token files readable by group/other: token
// files must be mode 0600 (chmod 600). Windows synthesizes permissive
// mode bits in Go, so the check is skipped there.
func checkTokenFilePerm(path string, f *os.File) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s: token file mode %04o is too permissive: chmod 600 %s", path, info.Mode().Perm(), path)
	}
	return nil
}

func versionFromETag(etag string) int64 {
	s := strings.TrimSpace(etag)
	s = strings.TrimPrefix(s, "W/")
	s = strings.Trim(s, "\"")
	if !strings.HasPrefix(s, "v") {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimPrefix(s, "v"), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func versionFromSnapshotBytes(raw []byte) int64 {
	var v struct {
		Version int64 `json:"version"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0
	}
	return v.Version
}

func (c *Client) versionFromSnapshot(snap Snapshot) int64 {
	raw, err := json.Marshal(snap)
	if err != nil {
		return 0
	}
	return versionFromSnapshotBytes(raw)
}

func (c *Client) setStateToken(tok string) {
	c.mu.Lock()
	c.token = tok
	c.mu.Unlock()
}

func (c *Client) setSnapshotFromRegister(snap Snapshot) {
	ver := c.versionFromSnapshot(snap)
	c.mu.Lock()
	c.lastSnap = snap
	c.hasSnap = true
	c.version = ver
	if ver > 0 {
		c.etag = fmt.Sprintf("\"v%d\"", ver)
	} else {
		c.etag = ""
	}
	c.mu.Unlock()
}

func (c *Client) currentToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

func (c *Client) snapshotState() (etag string, snap Snapshot, has bool, ver int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.etag, c.lastSnap, c.hasSnap, c.version
}

func (c *Client) snapshotVersion() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.version
}

func (c *Client) setSnapshot(snap Snapshot, etag string, ver int64) {
	c.mu.Lock()
	c.lastSnap = snap
	c.hasSnap = true
	c.etag = etag
	c.version = ver
	c.mu.Unlock()
}

// SaveCachedSnapshot writes snap as indented JSON with 0600 permissions using
// a temporary file and rename.
func SaveCachedSnapshot(path string, snap Snapshot) error {
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, 0o600)
}

// LoadCachedSnapshot reads a snapshot written by SaveCachedSnapshot.
func LoadCachedSnapshot(path string) (Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Snapshot{}, err
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}
