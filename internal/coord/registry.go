package coord

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

type nodeRecord struct {
	Name              string   `json:"name"`
	PublicKey         string   `json:"public_key"`
	AllowedIP         string   `json:"allowed_ip"`
	Endpoints         []string `json:"endpoints,omitempty"`
	ObservedEndpoints []string `json:"observed_endpoints,omitempty"`
}

type credRecord struct {
	Name string `json:"name"`
	Hash []byte `json:"hash"`
}

type registryState struct {
	Version            int64        `json:"version"`
	NextIP             string       `json:"next_ip"`
	Nodes              []nodeRecord `json:"nodes"`
	BootstrapHashes    [][]byte     `json:"bootstrap_hashes"`
	CredHashes         []credRecord `json:"cred_hashes"`
	SnapshotConfigHash string       `json:"snapshot_config_hash,omitempty"`
}

type Registry struct {
	mu              sync.RWMutex
	writeMu         sync.Mutex
	cfg             RegistryConfig
	serverInfo      ServerInfo
	version         int64
	nextIP          netip.Addr
	reserved        []netip.Addr
	nodes           []nodeRecord
	bootstrapHashes [][]byte
	creds           map[string][]byte
	credIndex       map[string]string
	nodeIndex       map[string]int

	snapValid bool
	snap      Snapshot
	snapJSON  []byte
	snapETag  string
}

func NewRegistry(cfg RegistryConfig) (*Registry, error) {
	if !cfg.Pool.IsValid() {
		return nil, fmt.Errorf("coord: pool %q must be a valid IP prefix", cfg.Pool)
	}
	if cfg.Pool.Addr().Is4In6() {
		return nil, fmt.Errorf("coord: pool %q must be an IPv4 or IPv6 prefix, not IPv4-mapped IPv6", cfg.Pool)
	}
	if cfg.Pool != cfg.Pool.Masked() {
		return nil, fmt.Errorf("coord: pool %q must be masked", cfg.Pool)
	}
	if !cfg.ServerAddr.IsValid() || cfg.ServerAddr.Is4In6() {
		return nil, fmt.Errorf("coord: server address %q must be an IPv4 or IPv6 address", cfg.ServerAddr)
	}
	if !sameFamily(cfg.ServerAddr, cfg.Pool.Addr()) {
		return nil, fmt.Errorf("coord: server address %s is IPv%d but pool %s is IPv%d: mixed-family pools are not supported",
			cfg.ServerAddr, familyBits(cfg.ServerAddr), cfg.Pool, familyBits(cfg.Pool.Addr()))
	}
	if !cfg.Pool.Contains(cfg.ServerAddr) {
		return nil, fmt.Errorf("coord: server address %s is outside pool %s", cfg.ServerAddr, cfg.Pool)
	}
	if cfg.ServerAddr == cfg.Pool.Addr() {
		return nil, fmt.Errorf("coord: server address %s must not be the pool network address %s", cfg.ServerAddr, cfg.Pool)
	}
	if cfg.Pool.Addr().Is4() && cfg.ServerAddr == broadcastAddr(cfg.Pool) {
		return nil, fmt.Errorf("coord: server address %s must not be the pool broadcast address %s", cfg.ServerAddr, cfg.Pool)
	}
	reserved := reservedAddrs(cfg.Pool, cfg.ServerAddr)
	if cfg.StatePath == "" {
		return nil, errors.New("coord: state path is required")
	}

	if err := os.MkdirAll(filepath.Dir(cfg.StatePath), 0o700); err != nil {
		return nil, fmt.Errorf("coord: create state dir: %w", err)
	}

	r := &Registry{
		cfg: cfg,
		serverInfo: ServerInfo{
			PublicKey:  cfg.ServerPublicKey,
			Endpoint:   cfg.ServerEndpoint,
			TunnelAddr: cfg.ServerAddr.String(),
			Pool:       cfg.Pool.String(),
			DNSSuffix:  cfg.DNSSuffix,
		},
		reserved:  reserved,
		version:   0,
		nextIP:    cfg.Pool.Addr().Next(),
		nodes:     []nodeRecord{},
		creds:     map[string][]byte{},
		credIndex: map[string]string{},
		nodeIndex: map[string]int{},
	}

	data, err := os.ReadFile(cfg.StatePath)
	switch {
	case err == nil:
		if err := r.loadState(data); err != nil {
			return nil, err
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, fmt.Errorf("coord: read state %s: %w", cfg.StatePath, err)
	}
	if r.snapETag == "" {
		r.invalidateSnapshotLocked()
	}
	return r, nil
}

func (r *Registry) loadState(data []byte) error {
	corrupt := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s: %s", ErrCorruptState, r.cfg.StatePath, fmt.Sprintf(format, args...))
	}

	var st registryState
	if err := json.Unmarshal(data, &st); err != nil {
		return corrupt("invalid JSON: %v", err)
	}
	if st.Version < 0 {
		return corrupt("negative version %d", st.Version)
	}
	if st.NextIP == "" {
		return corrupt("missing next_ip")
	}
	nextIP, err := netip.ParseAddr(st.NextIP)
	if err != nil || !nextIP.IsValid() || nextIP.Is4In6() || !sameFamily(nextIP, r.cfg.Pool.Addr()) || !r.cfg.Pool.Contains(nextIP) {
		return corrupt("invalid next_ip %q", st.NextIP)
	}

	names := make(map[string]bool, len(st.Nodes))
	pubkeys := make(map[string]bool, len(st.Nodes))
	ips := make(map[netip.Addr]bool, len(st.Nodes))
	nodes := make([]nodeRecord, 0, len(st.Nodes))
	for _, n := range st.Nodes {
		norm, err := NormalizeName(n.Name)
		if err != nil || norm != n.Name {
			return corrupt("invalid node name %q", n.Name)
		}
		if n.PublicKey == "" {
			return corrupt("node %q has empty public key", n.Name)
		}
		if names[n.Name] {
			return corrupt("duplicate node name %q", n.Name)
		}
		if pubkeys[n.PublicKey] {
			return corrupt("duplicate public key for node %q", n.Name)
		}
		addr, err := netip.ParseAddr(n.AllowedIP)
		if err != nil || !addr.IsValid() || addr.Is4In6() || !sameFamily(addr, r.cfg.Pool.Addr()) || !r.cfg.Pool.Contains(addr) {
			return corrupt("node %q has invalid allowed_ip %q", n.Name, n.AllowedIP)
		}
		if isReservedAddr(r.reserved, addr) {
			return corrupt("node %q has reserved allowed_ip %q", n.Name, n.AllowedIP)
		}
		if ips[addr] {
			return corrupt("duplicate allowed_ip %q", n.AllowedIP)
		}
		if !addr.Less(nextIP) {
			return corrupt("next_ip %s is not past node %q address %s", nextIP, n.Name, addr)
		}
		eps, err := normalizeEndpoints(n.Endpoints)
		if err != nil {
			return corrupt("node %q has invalid endpoints: %v", n.Name, err)
		}
		n.Endpoints = eps
		obs, err := normalizeEndpoints(n.ObservedEndpoints)
		if err != nil {
			return corrupt("node %q has invalid observed endpoints: %v", n.Name, err)
		}
		n.ObservedEndpoints = obs
		names[n.Name] = true
		pubkeys[n.PublicKey] = true
		ips[addr] = true
		nodes = append(nodes, n)
	}

	for _, h := range st.BootstrapHashes {
		if len(h) == 0 {
			return corrupt("empty bootstrap hash")
		}
	}
	creds := make(map[string][]byte, len(st.CredHashes))
	for _, c := range st.CredHashes {
		if !names[c.Name] {
			return corrupt("credential for unknown node %q", c.Name)
		}
		if len(c.Hash) == 0 {
			return corrupt("empty credential hash for node %q", c.Name)
		}
		if _, dup := creds[c.Name]; dup {
			return corrupt("duplicate credential for node %q", c.Name)
		}
		creds[c.Name] = append([]byte(nil), c.Hash...)
	}

	r.version = st.Version
	r.nextIP = nextIP
	r.nodes = nodes
	r.bootstrapHashes = cloneHashes(st.BootstrapHashes)
	r.creds = creds
	r.nodeIndex = buildNodeIndex(nodes)
	r.credIndex = buildCredIndex(creds)
	if st.SnapshotConfigHash != "" && st.SnapshotConfigHash != r.snapshotConfigHash() {
		r.version = st.Version + 1
		if err := r.persistState(r.stateLocked(r.version, r.nextIP, r.nodes, r.bootstrapHashes, r.creds)); err != nil {
			return err
		}
	}
	r.invalidateSnapshotLocked()
	return nil
}

func (r *Registry) snapshotConfigHash() string {
	h := sha256.New()
	fmt.Fprintf(h, "direct=%t;expose=%t;endpoint=%s;public_key=%s;tunnel_addr=%s;pool=%s;dns_suffix=%s",
		r.cfg.DirectPeers,
		r.cfg.ExposeEndpoints,
		r.serverInfo.Endpoint,
		r.serverInfo.PublicKey,
		r.serverInfo.TunnelAddr,
		r.serverInfo.Pool,
		r.serverInfo.DNSSuffix,
	)
	return fmt.Sprintf("%x", h.Sum(nil))
}

func (r *Registry) stateLocked(version int64, nextIP netip.Addr, nodes []nodeRecord, bootstrap [][]byte, creds map[string][]byte) registryState {
	credRecords := make([]credRecord, 0, len(creds))
	names := make([]string, 0, len(creds))
	for name := range creds {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		credRecords = append(credRecords, credRecord{Name: name, Hash: creds[name]})
	}
	if nodes == nil {
		nodes = []nodeRecord{}
	}
	if bootstrap == nil {
		bootstrap = [][]byte{}
	}
	return registryState{
		Version:            version,
		NextIP:             nextIP.String(),
		Nodes:              nodes,
		BootstrapHashes:    bootstrap,
		CredHashes:         credRecords,
		SnapshotConfigHash: r.snapshotConfigHash(),
	}
}

func (r *Registry) persistState(st registryState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("coord: marshal state: %w", err)
	}
	data = append(data, 10)

	dir := filepath.Dir(r.cfg.StatePath)
	f, err := os.CreateTemp(dir, ".coord-state-*.tmp")
	if err != nil {
		return fmt.Errorf("coord: create temp state: %w", err)
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("coord: chmod temp state: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("coord: write temp state: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("coord: sync temp state: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("coord: close temp state: %w", err)
	}
	if err := os.Rename(tmpPath, r.cfg.StatePath); err != nil {
		return fmt.Errorf("coord: rename state: %w", err)
	}
	cleanup = false

	dirFile, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("coord: open state dir: %w", err)
	}
	syncErr := dirFile.Sync()
	closeErr := dirFile.Close()
	if syncErr != nil && !errors.Is(syncErr, syscall.EINVAL) && !errors.Is(syncErr, syscall.ENOTSUP) {
		return fmt.Errorf("coord: sync state dir: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("coord: close state dir: %w", closeErr)
	}
	return nil
}

func (r *Registry) AddBootstrapHashes(hashes [][]byte) error {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()

	r.mu.RLock()
	next := cloneHashes(r.bootstrapHashes)
	r.mu.RUnlock()
	changed := false
	for _, h := range hashes {
		if len(h) == 0 {
			continue
		}
		dup := false
		for _, existing := range next {
			if subtle.ConstantTimeCompare(existing, h) == 1 {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		next = append(next, append([]byte(nil), h...))
		changed = true
	}
	if !changed {
		return nil
	}

	r.mu.RLock()
	st := r.stateLocked(r.version, r.nextIP, r.nodes, next, r.creds)
	r.mu.RUnlock()
	if err := r.persistState(st); err != nil {
		return err
	}

	r.mu.Lock()
	r.bootstrapHashes = next
	r.mu.Unlock()
	return nil
}

func (r *Registry) ImportNode(name, pubkey string, addr netip.Addr) error {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()

	norm, err := NormalizeName(name)
	if err != nil {
		return err
	}
	if pubkey == "" {
		return errors.New("coord: empty public key")
	}
	if !addr.IsValid() || addr.Is4In6() || !sameFamily(addr, r.cfg.Pool.Addr()) || !r.cfg.Pool.Contains(addr) {
		return fmt.Errorf("coord: address %s is outside pool %s", addr, r.cfg.Pool)
	}
	if isReservedAddr(r.reserved, addr) {
		return fmt.Errorf("coord: address %s is reserved", addr)
	}

	r.mu.RLock()
	for _, n := range r.nodes {
		if n.Name == norm {
			r.mu.RUnlock()
			return fmt.Errorf("coord: node name %q already exists", norm)
		}
		if n.PublicKey == pubkey {
			r.mu.RUnlock()
			return fmt.Errorf("coord: public key already registered")
		}
		existing, perr := netip.ParseAddr(n.AllowedIP)
		if perr == nil && existing == addr {
			r.mu.RUnlock()
			return fmt.Errorf("coord: address %s already allocated", addr)
		}
	}
	nextIP := r.nextIP
	if !addr.Less(nextIP) {
		nextIP = addr.Next()
	}
	nodes := append(cloneNodes(r.nodes), nodeRecord{Name: norm, PublicKey: pubkey, AllowedIP: addr.String()})
	st := r.stateLocked(r.version+1, nextIP, nodes, r.bootstrapHashes, r.creds)
	r.mu.RUnlock()

	if err := r.persistState(st); err != nil {
		return err
	}

	r.mu.Lock()
	r.version++
	r.nextIP = nextIP
	r.nodes = nodes
	r.nodeIndex[norm] = len(nodes) - 1
	r.invalidateSnapshotLocked()
	r.mu.Unlock()
	return nil
}

func (r *Registry) Register(proposedName, pubkey string, bootstrapHash []byte) (RegisterResponse, error) {
	if pubkey == "" {
		return RegisterResponse{}, errors.New("coord: empty public key")
	}

	r.writeMu.Lock()
	defer r.writeMu.Unlock()

	r.mu.RLock()
	for _, n := range r.nodes {
		if n.PublicKey == pubkey {
			r.mu.RUnlock()
			return RegisterResponse{
				Name:      n.Name,
				AllowedIP: n.AllowedIP,
				NodeToken: "",
				Created:   false,
				Snapshot:  r.Snapshot(),
			}, nil
		}
	}
	if len(bootstrapHash) == 0 {
		r.mu.RUnlock()
		return RegisterResponse{}, ErrUnauthorized
	}

	match := -1
	for i, h := range r.bootstrapHashes {
		if subtle.ConstantTimeCompare(h, bootstrapHash) == 1 {
			match = i
		}
	}
	if match < 0 {
		r.mu.RUnlock()
		return RegisterResponse{}, ErrUnauthorized
	}

	norm, err := NormalizeName(proposedName)
	if err != nil {
		r.mu.RUnlock()
		return RegisterResponse{}, err
	}
	name, err := r.availableNameLocked(norm)
	if err != nil {
		r.mu.RUnlock()
		return RegisterResponse{}, err
	}
	ip, nextIP, err := r.allocateIPLocked()
	if err != nil {
		r.mu.RUnlock()
		return RegisterResponse{}, err
	}

	rawToken := make([]byte, 32)
	if _, err := rand.Read(rawToken); err != nil {
		r.mu.RUnlock()
		return RegisterResponse{}, fmt.Errorf("coord: generate node token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(rawToken)
	credHash := sha256.Sum256([]byte(token))

	nextBootstrap := cloneHashes(r.bootstrapHashes)
	nextBootstrap = append(nextBootstrap[:match], nextBootstrap[match+1:]...)
	nextNodes := append(cloneNodes(r.nodes), nodeRecord{Name: name, PublicKey: pubkey, AllowedIP: ip.String()})
	nextCreds := cloneCreds(r.creds)
	nextCreds[name] = append([]byte(nil), credHash[:]...)

	st := r.stateLocked(r.version+1, nextIP, nextNodes, nextBootstrap, nextCreds)
	r.mu.RUnlock()

	if err := r.persistState(st); err != nil {
		return RegisterResponse{}, err
	}

	r.mu.Lock()
	r.version++
	r.nextIP = nextIP
	r.nodes = nextNodes
	r.bootstrapHashes = nextBootstrap
	r.creds = nextCreds
	r.nodeIndex[name] = len(nextNodes) - 1
	r.credIndex[string(credHash[:])] = name
	r.invalidateSnapshotLocked()
	r.mu.Unlock()

	return RegisterResponse{
		Name:      name,
		AllowedIP: ip.String(),
		NodeToken: token,
		Created:   true,
		Snapshot:  r.Snapshot(),
	}, nil
}

func (r *Registry) availableNameLocked(base string) (string, error) {
	used := make(map[string]bool, len(r.nodes))
	for _, n := range r.nodes {
		used[n.Name] = true
	}
	if !used[base] {
		return base, nil
	}
	for i := 1; i <= 99; i++ {
		suffix := "-" + strconv.Itoa(i)
		candidate := base
		if len(candidate)+len(suffix) > 63 {
			candidate = strings.TrimRight(candidate[:63-len(suffix)], "-")
		}
		candidate += suffix
		if !used[candidate] {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("coord: no available name for %q", base)
}

func (r *Registry) allocateIPLocked() (netip.Addr, netip.Addr, error) {
	used := make(map[netip.Addr]bool, len(r.nodes))
	for _, n := range r.nodes {
		if a, err := netip.ParseAddr(n.AllowedIP); err == nil {
			used[a] = true
		}
	}
	candidate := r.nextIP
	for candidate.IsValid() && r.cfg.Pool.Contains(candidate) {
		if !isReservedAddr(r.reserved, candidate) && !used[candidate] {
			return candidate, candidate.Next(), nil
		}
		candidate = candidate.Next()
	}
	return netip.Addr{}, netip.Addr{}, ErrPoolExhausted
}

const maxNodeEndpoints = 16

func normalizeEndpoints(eps []string) ([]string, error) {
	if len(eps) == 0 {
		return nil, nil
	}
	if len(eps) > maxNodeEndpoints {
		return nil, fmt.Errorf("coord: too many endpoints (%d, max %d)", len(eps), maxNodeEndpoints)
	}
	seen := make(map[string]bool, len(eps))
	out := make([]string, 0, len(eps))
	for _, raw := range eps {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, errors.New("coord: empty endpoint")
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return nil, fmt.Errorf("coord: invalid endpoint %q: %w", raw, err)
		}
		addr := ap.Addr()
		if ap.Port() == 0 {
			return nil, fmt.Errorf("coord: endpoint %q has port 0", raw)
		}
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
			return nil, fmt.Errorf("coord: endpoint %q is not a unicast routable address", raw)
		}
		if addr.Is4() && addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return nil, fmt.Errorf("coord: endpoint %q is a broadcast address", raw)
		}
		canon := ap.String()
		if seen[canon] {
			continue
		}
		seen[canon] = true
		out = append(out, canon)
	}
	sort.Strings(out)
	return out, nil
}

func mergeEndpointSets(a, b []string) []string {
	if len(a) == 0 {
		return append([]string(nil), b...)
	}
	if len(b) == 0 {
		return append([]string(nil), a...)
	}
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, eps := range [][]string{a, b} {
		for _, ep := range eps {
			if _, dup := seen[ep]; dup {
				continue
			}
			seen[ep] = struct{}{}
			out = append(out, ep)
		}
	}
	sort.Strings(out)
	return out
}

func endpointsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (r *Registry) SetNodeEndpoints(name string, eps []string) (bool, error) {
	norm, err := NormalizeName(name)
	if err != nil {
		return false, err
	}
	normalized, err := normalizeEndpoints(eps)
	if err != nil {
		return false, err
	}

	r.writeMu.Lock()
	defer r.writeMu.Unlock()

	r.mu.RLock()
	idx, ok := r.nodeIndex[norm]
	if !ok || idx < 0 || idx >= len(r.nodes) || r.nodes[idx].Name != norm {
		r.mu.RUnlock()
		return false, fmt.Errorf("coord: node %q not found", norm)
	}
	if endpointsEqual(r.nodes[idx].Endpoints, normalized) {
		r.mu.RUnlock()
		return false, nil
	}

	nextNodes := cloneNodes(r.nodes)
	nextNodes[idx].Endpoints = normalized
	st := r.stateLocked(r.version+1, r.nextIP, nextNodes, r.bootstrapHashes, r.creds)
	r.mu.RUnlock()

	if err := r.persistState(st); err != nil {
		return false, err
	}

	r.mu.Lock()
	r.version++
	r.nodes = nextNodes
	r.invalidateSnapshotLocked()
	r.mu.Unlock()
	return true, nil
}

func (r *Registry) SetNodeObservedEndpoints(name string, eps []string) (bool, error) {
	norm, err := NormalizeName(name)
	if err != nil {
		return false, err
	}
	normalized, err := normalizeEndpoints(eps)
	if err != nil {
		return false, err
	}

	r.writeMu.Lock()
	defer r.writeMu.Unlock()

	r.mu.RLock()
	idx, ok := r.nodeIndex[norm]
	if !ok || idx < 0 || idx >= len(r.nodes) || r.nodes[idx].Name != norm {
		r.mu.RUnlock()
		return false, fmt.Errorf("coord: node %q not found", norm)
	}
	if endpointsEqual(r.nodes[idx].ObservedEndpoints, normalized) {
		r.mu.RUnlock()
		return false, nil
	}

	nextNodes := cloneNodes(r.nodes)
	nextNodes[idx].ObservedEndpoints = normalized
	st := r.stateLocked(r.version+1, r.nextIP, nextNodes, r.bootstrapHashes, r.creds)
	r.mu.RUnlock()

	if err := r.persistState(st); err != nil {
		return false, err
	}

	r.mu.Lock()
	r.version++
	r.nodes = nextNodes
	r.invalidateSnapshotLocked()
	r.mu.Unlock()
	return true, nil
}

func (r *Registry) SetObservedEndpointsBatch(updates map[string][]string) (bool, map[string]error, error) {
	if len(updates) == 0 {
		return false, nil, nil
	}

	r.writeMu.Lock()
	defer r.writeMu.Unlock()

	r.mu.RLock()
	var errs map[string]error
	var nextNodes []nodeRecord
	for rawName, eps := range updates {
		norm, err := NormalizeName(rawName)
		if err != nil {
			if errs == nil {
				errs = make(map[string]error)
			}
			errs[rawName] = err
			continue
		}
		normalized, err := normalizeEndpoints(eps)
		if err != nil {
			if errs == nil {
				errs = make(map[string]error)
			}
			errs[rawName] = err
			continue
		}
		idx, ok := r.nodeIndex[norm]
		if !ok || idx < 0 || idx >= len(r.nodes) || r.nodes[idx].Name != norm {
			if errs == nil {
				errs = make(map[string]error)
			}
			errs[rawName] = fmt.Errorf("coord: node %q not found", norm)
			continue
		}
		if endpointsEqual(r.nodes[idx].ObservedEndpoints, normalized) {
			continue
		}
		if nextNodes == nil {
			nextNodes = cloneNodes(r.nodes)
		}
		nextNodes[idx].ObservedEndpoints = normalized
	}
	var st registryState
	changed := nextNodes != nil
	if changed {
		st = r.stateLocked(r.version+1, r.nextIP, nextNodes, r.bootstrapHashes, r.creds)
	}
	r.mu.RUnlock()

	if !changed {
		return false, errs, nil
	}
	if err := r.persistState(st); err != nil {
		return false, errs, err
	}

	r.mu.Lock()
	r.version++
	r.nodes = nextNodes
	r.invalidateSnapshotLocked()
	r.mu.Unlock()
	return true, errs, nil
}

func (r *Registry) Authenticate(credHash []byte) (Node, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.authenticateRLocked(credHash)
}

func (r *Registry) authenticateRLocked(credHash []byte) (Node, bool) {
	if len(credHash) == 0 {
		return Node{}, false
	}
	matched, ok := r.credIndex[string(credHash)]
	if !ok {
		return Node{}, false
	}
	h, ok := r.creds[matched]
	if !ok || subtle.ConstantTimeCompare(h, credHash) != 1 {
		return Node{}, false
	}
	idx, ok := r.nodeIndex[matched]
	if !ok || idx < 0 || idx >= len(r.nodes) || r.nodes[idx].Name != matched {
		return Node{}, false
	}
	n := r.nodes[idx]
	return Node{Name: n.Name, PublicKey: n.PublicKey, AllowedIP: n.AllowedIP}, true
}

func (r *Registry) Snapshot() Snapshot {
	r.mu.RLock()
	if r.snapValid {
		snap := r.snap
		r.mu.RUnlock()
		return cloneSnapshot(snap)
	}
	r.mu.RUnlock()

	r.mu.Lock()
	snap := *r.ensureSnapshotLocked()
	r.mu.Unlock()
	return cloneSnapshot(snap)
}

func (r *Registry) ETag() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.etagLocked()
}

func (r *Registry) SnapshotJSON() (string, []byte, error) {
	r.mu.RLock()
	if r.snapValid && r.snapJSON != nil {
		etag := r.etagLocked()
		body := r.snapJSON
		r.mu.RUnlock()
		return etag, body, nil
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	body, err := r.snapshotJSONLocked()
	if err != nil {
		return "", nil, err
	}
	return r.etagLocked(), body, nil
}

func (r *Registry) snapshotJSONLocked() ([]byte, error) {
	snap := r.ensureSnapshotLocked()
	if r.snapJSON == nil {
		data, err := json.Marshal(snap)
		if err != nil {
			return nil, fmt.Errorf("coord: marshal snapshot: %w", err)
		}
		data = append(data, '\n')
		r.snapJSON = data
	}
	return r.snapJSON, nil
}

type snapshotReply struct {
	etag        string
	body        []byte
	notModified bool
}

func (r *Registry) snapshotAuthenticated(credHash []byte, ifNoneMatch string) (snapshotReply, bool, error) {
	r.mu.RLock()
	if _, ok := r.authenticateRLocked(credHash); !ok {
		r.mu.RUnlock()
		return snapshotReply{}, false, nil
	}
	etag := r.etagLocked()
	if etagMatches(ifNoneMatch, etag) {
		r.mu.RUnlock()
		return snapshotReply{etag: etag, notModified: true}, true, nil
	}
	if r.snapValid && r.snapJSON != nil {
		body := r.snapJSON
		r.mu.RUnlock()
		return snapshotReply{etag: etag, body: body}, true, nil
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.authenticateRLocked(credHash); !ok {
		return snapshotReply{}, false, nil
	}
	etag = r.etagLocked()
	if etagMatches(ifNoneMatch, etag) {
		return snapshotReply{etag: etag, notModified: true}, true, nil
	}
	body, err := r.snapshotJSONLocked()
	if err != nil {
		return snapshotReply{}, true, err
	}
	return snapshotReply{etag: r.etagLocked(), body: body}, true, nil
}

func (r *Registry) invalidateSnapshotLocked() {
	r.snapValid = false
	r.snap = Snapshot{}
	r.snapJSON = nil
	r.snapETag = fmt.Sprintf("\"v%d\"", r.version)
}

func (r *Registry) etagLocked() string {
	if r.snapETag != "" {
		return r.snapETag
	}
	return fmt.Sprintf("\"v%d\"", r.version)
}

func (r *Registry) ensureSnapshotLocked() *Snapshot {
	if !r.snapValid {
		r.snap = r.buildSnapshotLocked()
		r.snapValid = true
		r.snapJSON = nil
	}
	return &r.snap
}

func (r *Registry) buildSnapshotLocked() Snapshot {
	type sortableNode struct {
		node Node
		addr netip.Addr
		ok   bool
	}
	entries := make([]sortableNode, len(r.nodes))
	for i, n := range r.nodes {
		nd := Node{Name: n.Name, PublicKey: n.PublicKey, AllowedIP: n.AllowedIP}
		if r.cfg.ExposeEndpoints {
			if r.cfg.DirectPeers && len(n.ObservedEndpoints) > 0 {
				nd.Endpoints = mergeEndpointSets(n.Endpoints, n.ObservedEndpoints)
				nd.ObservedEndpoints = n.ObservedEndpoints
			} else if len(n.Endpoints) > 0 {
				nd.Endpoints = n.Endpoints
			}
		}
		addr, err := netip.ParseAddr(n.AllowedIP)
		entries[i] = sortableNode{node: nd, addr: addr, ok: err == nil}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ok && entries[j].ok {
			return entries[i].addr.Less(entries[j].addr)
		}
		return entries[i].node.AllowedIP < entries[j].node.AllowedIP
	})
	peers := make([]Node, len(entries))
	for i := range entries {
		peers[i] = entries[i].node
	}
	dns := make(map[string]string, len(peers))
	for _, n := range peers {
		dns[n.Name] = n.AllowedIP
	}
	return Snapshot{
		Version:     r.version,
		Server:      r.serverInfo,
		Peers:       peers,
		DNS:         dns,
		DirectPeers: r.cfg.DirectPeers,
	}
}

func cloneSnapshot(s Snapshot) Snapshot {
	out := s
	out.Peers = make([]Node, len(s.Peers))
	for i := range s.Peers {
		out.Peers[i] = s.Peers[i]
		if s.Peers[i].Endpoints != nil {
			out.Peers[i].Endpoints = append([]string(nil), s.Peers[i].Endpoints...)
		}
		if s.Peers[i].ObservedEndpoints != nil {
			out.Peers[i].ObservedEndpoints = append([]string(nil), s.Peers[i].ObservedEndpoints...)
		}
	}
	if s.DNS != nil {
		out.DNS = make(map[string]string, len(s.DNS))
		for k, v := range s.DNS {
			out.DNS[k] = v
		}
	} else {
		out.DNS = nil
	}
	return out
}

func (r *Registry) Version() int64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.version
}

func (r *Registry) Nodes() []Node {
	r.mu.RLock()
	defer r.mu.RUnlock()

	type sortableNode struct {
		node Node
		addr netip.Addr
		ok   bool
	}
	entries := make([]sortableNode, len(r.nodes))
	for i, n := range r.nodes {
		nd := Node{Name: n.Name, PublicKey: n.PublicKey, AllowedIP: n.AllowedIP}
		if len(n.Endpoints) > 0 {
			nd.Endpoints = append([]string(nil), n.Endpoints...)
		}
		addr, err := netip.ParseAddr(n.AllowedIP)
		entries[i] = sortableNode{node: nd, addr: addr, ok: err == nil}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ok && entries[j].ok {
			return entries[i].addr.Less(entries[j].addr)
		}
		return entries[i].node.AllowedIP < entries[j].node.AllowedIP
	})
	out := make([]Node, len(entries))
	for i := range entries {
		out[i] = entries[i].node
	}
	return out
}

func (r *Registry) Remove(name string) error {
	norm, err := NormalizeName(name)
	if err != nil {
		return err
	}

	r.writeMu.Lock()
	defer r.writeMu.Unlock()

	r.mu.RLock()
	idx, ok := r.nodeIndex[norm]
	if !ok || idx < 0 || idx >= len(r.nodes) || r.nodes[idx].Name != norm {
		r.mu.RUnlock()
		return fmt.Errorf("%w: node %q not found", ErrNodeNotFound, norm)
	}
	nextNodes := make([]nodeRecord, 0, len(r.nodes)-1)
	nextNodes = append(nextNodes, cloneNodes(r.nodes[:idx])...)
	nextNodes = append(nextNodes, cloneNodes(r.nodes[idx+1:])...)
	nextCreds := cloneCreds(r.creds)
	oldHash, hadCred := r.creds[norm]
	delete(nextCreds, norm)

	st := r.stateLocked(r.version+1, r.nextIP, nextNodes, r.bootstrapHashes, nextCreds)
	r.mu.RUnlock()

	if err := r.persistState(st); err != nil {
		return err
	}

	r.mu.Lock()
	r.version++
	r.nodes = nextNodes
	r.creds = nextCreds
	r.nodeIndex = buildNodeIndex(nextNodes)
	if hadCred {
		delete(r.credIndex, string(oldHash))
	}
	r.invalidateSnapshotLocked()
	r.mu.Unlock()
	return nil
}

func buildNodeIndex(nodes []nodeRecord) map[string]int {
	out := make(map[string]int, len(nodes))
	for i, n := range nodes {
		out[n.Name] = i
	}
	return out
}

func buildCredIndex(creds map[string][]byte) map[string]string {
	out := make(map[string]string, len(creds))
	for name, h := range creds {
		out[string(h)] = name
	}
	return out
}

func cloneNodes(nodes []nodeRecord) []nodeRecord {
	out := make([]nodeRecord, len(nodes))
	copy(out, nodes)
	for i := range out {
		if len(out[i].Endpoints) > 0 {
			out[i].Endpoints = append([]string(nil), out[i].Endpoints...)
		}
		if len(out[i].ObservedEndpoints) > 0 {
			out[i].ObservedEndpoints = append([]string(nil), out[i].ObservedEndpoints...)
		}
	}
	return out
}

func cloneHashes(hashes [][]byte) [][]byte {
	out := make([][]byte, len(hashes))
	for i, h := range hashes {
		out[i] = append([]byte(nil), h...)
	}
	return out
}

func cloneCreds(creds map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(creds))
	for k, v := range creds {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

func familyBits(a netip.Addr) int {
	if a.Is4() {
		return 32
	}
	return 128
}

func sameFamily(a, b netip.Addr) bool {
	return a.IsValid() && b.IsValid() && !a.Is4In6() && !b.Is4In6() && a.Is4() == b.Is4()
}

func reservedAddrs(pool netip.Prefix, server netip.Addr) []netip.Addr {
	out := []netip.Addr{pool.Addr()}
	if server != pool.Addr() {
		out = append(out, server)
	}
	if pool.Addr().Is4() {
		out = append(out, broadcastAddr(pool))
	}
	return out
}

func isReservedAddr(reserved []netip.Addr, a netip.Addr) bool {
	for _, r := range reserved {
		if r == a {
			return true
		}
	}
	return false
}

func broadcastAddr(pool netip.Prefix) netip.Addr {
	if !pool.Addr().Is4() {
		return netip.Addr{}
	}
	addr := pool.Addr().As4()
	bits := pool.Bits()
	ip := binary.BigEndian.Uint32(addr[:])
	var mask uint32
	if bits == 0 {
		mask = 0
	} else {
		mask = ^uint32(0) << (32 - bits)
	}
	bcast := ip | ^mask
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], bcast)
	return netip.AddrFrom4(out)
}
