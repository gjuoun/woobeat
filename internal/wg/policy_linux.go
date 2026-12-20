//go:build linux

package wg

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/dns"
	"woobeat/internal/rules"
)

// cgroupRoot is the cgroupv2 mount. It is a var (not a const) so tests can
// point leftover cgroup cleanup at a fixture tree, like procRoot below.
var cgroupRoot = "/sys/fs/cgroup"

// procRoot is the procfs mount the cgroup watcher scans. It is a var (not a
// const) so tests can point the watcher at a fixture tree without new deps.
var procRoot = "/proc"

// routeLocalnetPath is the global route_localnet sysctl (conf/all). It is a
// package var so tests can point it at a temp file without root.
var routeLocalnetPath = "/proc/sys/net/ipv4/conf/all/route_localnet"

// readRouteLocalnet and writeRouteLocalnet are package vars so tests can
// substitute fakes without root, following the writeIPForward seam in
// tun_linux.go.
var readRouteLocalnet = func() (int, error) {
	b, err := os.ReadFile(routeLocalnetPath)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(b))
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("parse %s %q: %w", routeLocalnetPath, s, err)
	}
	return v, nil
}

var writeRouteLocalnet = func(value int) error {
	return os.WriteFile(routeLocalnetPath, []byte(strconv.Itoa(value)+"\n"), 0o644) //nolint:gosec // G306: procfs sysctl; the mode is ignored by the kernel
}

// procWatcherPollInterval is how often the watcher checks for new processes.
// Each poll is one small /proc/loadavg read; the full /proc scan only runs
// when the kernel's last_pid counter moved (or the force-rescan cap fired).
const procWatcherPollInterval = 250 * time.Millisecond

// procWatcherMaxIdlePolls bounds how many consecutive polls may be skipped
// before a full scan is forced anyway — a safety net for hosts where
// loadavg's last_pid field is missing or frozen (8 polls = 2s worst-case
// drift, versus the old unconditional 250ms scan).
const procWatcherMaxIdlePolls = 8

// domainSetKey identifies one rule's dynamic domain sets by (rule index,
// action); the nft set names derive from it via DomainSetName[/6].
type domainSetKey struct {
	ruleIdx int
	action  config.RuleAction
}

// domainSetFamilies records which families of domain sets renderNFTPolicy
// actually emitted for a (ruleIdx, action) pair.
type domainSetFamilies struct {
	v4 bool
	v6 bool
}

// buildDomainSetExistence mirrors the set-emission loop in
// renderNFTPolicy (policy_nft.go): every plan rule with domains gets BOTH
// an IPv4 set and its IPv6 "6" twin, for either action; rules without
// domains get neither. It is built once at startLinuxPolicy because the
// plan is static thereafter, so the observer never rescans rules per
// resolve. The batch must be gated on this map: one "nft -f -" stdin
// script is a single transaction, so an add-element against a set that
// was never rendered would fail the whole batch (both families lost).
func buildDomainSetExistence(plan rules.CompiledPlan) map[domainSetKey]domainSetFamilies {
	m := make(map[domainSetKey]domainSetFamilies, len(plan.Rules))
	for _, r := range plan.Rules {
		if len(r.Domains) == 0 {
			continue
		}
		m[domainSetKey{ruleIdx: r.Index, action: r.Action}] = domainSetFamilies{v4: true, v6: true}
	}
	return m
}

type linuxPolicy struct {
	iface             string
	engine            *rules.Engine
	plan              rules.CompiledPlan
	domainSets        map[domainSetKey]domainSetFamilies
	dnsCfg            *config.DNSConfig
	dnsSrv            *dns.Server
	runner            *Runner
	audit             io.Writer
	ipRules           []IPRuleSpec
	appCgroups        map[string]string // lower(appName) -> cgroup dir path
	nftLoaded         bool
	routeLocalnetOrig *int
	routeLocalnetSet  bool
	stopCh            chan struct{}
	wg                sync.WaitGroup
}

func needsLinuxPolicy(conf *config.Config, plan rules.CompiledPlan) bool {
	return len(conf.Rules) > 0 || conf.DNS != nil || plan.FullTunnel
}

// policyNeedsIPv6 reports whether the config carries any IPv6 target: a
// tunnel interface address or an AllowedIPs prefix. Pure-v4 configs keep the
// historical v4-only policy chain.
func policyNeedsIPv6(conf *config.Config) bool {
	if conf == nil {
		return false
	}
	for _, p := range conf.Addresses.Prefixes() {
		if p.IsValid() && p.Addr().Unmap().Is6() {
			return true
		}
	}
	for _, p := range AllowedIPs(conf) {
		if p.IsValid() && p.Addr().Unmap().Is6() {
			return true
		}
	}
	return false
}

// installPolicyRouteTables installs the table 51820 default route for IPv4 and,
// only when the config has IPv6 targets, the symmetric IPv6 default route.
func installPolicyRouteTables(runner *Runner, iface string, enableIPv6 bool) error {
	table := strconv.Itoa(PolicyRouteTable)
	if err := runner.exec("ip", "route", "replace", "default", "dev", iface, "table", table); err != nil {
		return fmt.Errorf("policy route table %d: %w", PolicyRouteTable, err)
	}
	if !enableIPv6 {
		return nil
	}
	if err := runner.exec("ip", "-6", "route", "replace", "default", "dev", iface, "table", table); err != nil {
		_ = runner.FlushIPRouteTable(PolicyRouteTable)
		return fmt.Errorf("policy ipv6 route table %d: %w", PolicyRouteTable, err)
	}
	return nil
}

// installPolicyIPRules adds specs in order and returns the subset installed so
// far so the caller can tear them down on a later failure.
func installPolicyIPRules(runner *Runner, specs []IPRuleSpec) ([]IPRuleSpec, error) {
	installed := make([]IPRuleSpec, 0, len(specs))
	for _, sp := range specs {
		if err := runner.exec("ip", ipRuleArgs(sp, "add")...); err != nil {
			return installed, fmt.Errorf("policy ip rule pref %d: %w", sp.Pref, err)
		}
		installed = append(installed, sp)
	}
	return installed, nil
}

// deletePolicyIPRule removes one previously installed rule with its full
// creation spec (pref + family + fwmark/lookup args), mirroring the install
// argv so a foreign rule sharing a pref is never matched.
func deletePolicyIPRule(runner *Runner, sp IPRuleSpec) {
	if runner == nil {
		return
	}
	_ = runner.exec("ip", ipRuleArgs(sp, "del")...)
}

func startLinuxPolicy(iface string, tunIP netip.Addr, conf *config.Config, engine *rules.Engine, runner *Runner, audit io.Writer) (*linuxPolicy, error) {
	plan := engine.Plan()
	lp := &linuxPolicy{
		iface:      iface,
		engine:     engine,
		plan:       plan,
		domainSets: buildDomainSetExistence(plan),
		dnsCfg:     conf.DNS,
		runner:     runner,
		audit:      audit,
		appCgroups: make(map[string]string),
		stopCh:     make(chan struct{}),
	}

	enableIPv6 := policyNeedsIPv6(conf)

	// 1. Install dedicated tunnel route table (table 51820), both families
	//    when the config has IPv6 targets.
	if err := installPolicyRouteTables(runner, iface, enableIPv6); err != nil {
		return nil, err
	}

	// 2. Install ordered ip rules (v4, plus the mirrored v6 chain when enabled).
	specs := BuildIPRuleSpecs(plan, enableIPv6)
	installed, err := installPolicyIPRules(runner, specs)
	lp.ipRules = installed
	if err != nil {
		_ = lp.Close()
		return nil, err
	}

	// 3. Prepare cgroupv2 directories for app rules (step 1 confirmed cgroupv2).
	if plan.HasAppRules {
		if err := lp.setupAppCgroups(); err != nil {
			_ = lp.Close()
			return nil, err
		}
	}

	// 4. Enable route_localnet when DNS redirect uses a non-127.0.0.1 IPv4 loopback
	//    (e.g. 127.0.0.53). IPv6 listeners never touch the v4 sysctl.
	// Record the original value first so Close can restore it.
	if dnsListenNeedsRouteLocalnet(conf.DNS) {
		lp.enableRouteLocalnet()
	}

	// 5. Load atomic nftables policy table.
	script := renderNFTPolicy(iface, tunIP, conf, plan, conf.DNS)
	if err := lp.applyNFT(script); err != nil {
		_ = lp.Close()
		return nil, err
	}
	lp.nftLoaded = true

	// 6. Start local split-DNS forwarder if configured.
	if conf.DNS != nil {
		srv, err := dns.NewServer(dns.Options{
			Config:       conf.DNS,
			Engine:       engine,
			Observer:     dns.IPObserverFunc(lp.onDNSResolve),
			DirectMark:   FirewallMarkDNSDirect,
			TunnelMark:   FirewallMarkDNSTunnel,
			LocalSuffix:  conf.DNS.LocalSuffix,
			LocalRecords: conf.DNS.LocalRecords,
		})
		if err != nil {
			_ = lp.Close()
			return nil, fmt.Errorf("start split dns: %w", err)
		}
		lp.dnsSrv = srv
		if audit != nil {
			fmt.Fprintf(audit, "dns: listening on %s (redirect=%v)\n", srv.ListenAddr(), conf.DNS.Redirect)
		}
	}

	// 7. Start lightweight /proc comm watcher for long-running processes matching app rules.
	if len(lp.appCgroups) > 0 {
		lp.scanProcCgroups()
		lp.wg.Add(1)
		go lp.watchProcCgroups()
	}

	return lp, nil
}

// enableRouteLocalnet records the global route_localnet value before
// switching it to 1, so Close can restore it. An already-enabled sysctl is
// left untouched (nothing to change or restore). If the original cannot be
// read, fall back to the old best-effort enable without a restore record.
func (lp *linuxPolicy) enableRouteLocalnet() {
	orig, err := readRouteLocalnet()
	if err != nil {
		_ = writeRouteLocalnet(1)
		return
	}
	if orig == 1 {
		return
	}
	if err := writeRouteLocalnet(1); err != nil {
		return
	}
	lp.routeLocalnetOrig = &orig
	lp.routeLocalnetSet = true
}

// restoreRouteLocalnet writes the recorded original back when
// enableRouteLocalnet changed the sysctl. It is a no-op otherwise.
func (lp *linuxPolicy) restoreRouteLocalnet() error {
	if !lp.routeLocalnetSet || lp.routeLocalnetOrig == nil {
		return nil
	}
	orig := *lp.routeLocalnetOrig
	if err := writeRouteLocalnet(orig); err != nil {
		return fmt.Errorf("restore route_localnet to %d: %w", orig, err)
	}
	lp.routeLocalnetOrig = nil
	lp.routeLocalnetSet = false
	return nil
}

func (lp *linuxPolicy) setupAppCgroups() error {
	// Ensure /sys/fs/cgroup is writable (containers often mount it ro by default).
	testDir := filepath.Join(cgroupRoot, "woobeat-probe-rw")
	if err := os.Mkdir(testDir, 0o755); err != nil {
		if !os.IsExist(err) {
			_ = exec.Command("mount", "-o", "remount,rw", cgroupRoot).Run()
		}
	} else {
		_ = os.Remove(testDir)
	}
	for _, app := range lp.plan.AppNames {
		cgName := AppCgroupName(app)
		dir := filepath.Join(cgroupRoot, cgName)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create app cgroup %s: %w", dir, err)
		}
		lp.appCgroups[strings.ToLower(app.String())] = dir
		if lp.audit != nil {
			fmt.Fprintf(lp.audit, "cgroupv2: ready %s (app=%s)\n", dir, app)
		}
	}
	return nil
}

// procLastPID returns the kernel's last allocated PID from
// procRoot/loadavg ("a/b/c d d last_pid"). A change means at least one
// process was created since the previous poll — the only case where a full
// /proc rescan can find new app-rule members. -1 means "unreadable": the
// caller must fall back to scanning.
func procLastPID() int64 {
	data, err := os.ReadFile(filepath.Join(procRoot, "loadavg"))
	if err != nil {
		return -1
	}
	fields := strings.Fields(string(data))
	if len(fields) < 5 {
		return -1
	}
	v, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		return -1
	}
	return v
}

// procWatchState carries the change-detection state for watchProcCgroups.
type procWatchState struct {
	lastPID int64
	idle    int
}

// tick runs one watcher poll and reports whether a full /proc scan was
// performed. It returns true when last_pid moved, loadavg is unreadable, or
// the forced-rescan cap fired; it returns false (skipping the scan) while the
// PID counter is stable within the cap.
func (st *procWatchState) tick() bool {
	cur := procLastPID()
	if cur >= 0 && cur == st.lastPID && st.idle < procWatcherMaxIdlePolls {
		st.idle++
		return false
	}
	st.lastPID = cur
	st.idle = 0
	return true
}

func (lp *linuxPolicy) watchProcCgroups() {
	defer lp.wg.Done()
	ticker := time.NewTicker(procWatcherPollInterval)
	defer ticker.Stop()
	st := procWatchState{
		lastPID: procLastPID(),
		// Start at the cap so the first tick always runs a full scan: the
		// initial scanProcCgroups in startLinuxPolicy and this goroutine's
		// first procLastPID read are not atomic, so a process spawned in that
		// window would otherwise wait for the idle cap.
		idle: procWatcherMaxIdlePolls,
	}
	for {
		select {
		case <-lp.stopCh:
			return
		case <-ticker.C:
			if st.tick() {
				lp.scanProcCgroups()
			}
		}
	}
}

func (lp *linuxPolicy) scanProcCgroups() {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid := e.Name()
		if pid == "" || pid[0] < '0' || pid[0] > '9' {
			continue
		}
		commBytes, err := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
		if err != nil {
			continue
		}
		comm := strings.ToLower(strings.TrimSpace(string(commBytes)))
		if dir, ok := lp.appCgroups[comm]; ok {
			_ = os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(pid+"\n"), 0o644) //nolint:gosec // G306: cgroupfs pseudo-file; the mode is ignored by the kernel
		}
	}
}

// applyNFTPolicy is the nft execution seam; tests replace it to capture the
// rendered script without invoking the nft binary.
var applyNFTPolicy = func(script string) error {
	// Delete any stale table first so BringUp is idempotent.
	_ = exec.Command("nft", "delete", "table", "inet", NFTTableName).Run()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft apply failed: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// deleteNFTPolicyTable removes the loaded table through the test seam.
var deleteNFTPolicyTable = func() error {
	delArgs := NFTDeleteTableArgs()
	return exec.Command(delArgs[0], delArgs[1:]...).Run() //nolint:gosec // G204: fixed nft binary and constant args
}

func (lp *linuxPolicy) applyNFT(script string) error {
	if err := applyNFTPolicy(script); err != nil {
		return err
	}
	if lp.audit != nil {
		fmt.Fprintf(lp.audit, "nft: loaded table inet %s (%d rules)\n", NFTTableName, len(lp.plan.Rules))
	}
	return nil
}

// nftAddElementsScript renders elems for one dynamic set as a single
// add-element statement line, reusing nftAddElementArgs formatting.
func nftAddElementsScript(setName string, elems []string) string {
	return strings.Join(nftAddElementArgs(setName, elems), " ")
}

// onDNSResolve is the DNS observer (registered in startLinuxPolicy, not in
// tun_linux.go): v4 answers fill the rule's IPv4 domain set, v6 answers
// fill its "6" counterpart. Classification is Unmap()-first per
// domainSetElems, so a 4in6 answer lands in the IPv4 set unmapped.
//
// ruleIdx/dec come from decideRoute's single MatchDomainRule pass, so no
// re-match happens here: ruleIdx < 0 (unmatched, fallback decision) is a
// no-op, exactly the old MatchDomainRule !ok return. The action derives
// from dec (Route -> tunnel, else direct), which for a matched rule is
// the decision of that same first-match rule.
//
// Both families go into ONE "nft -f -" stdin script (one transaction, one
// process) instead of two per-family execs. A family statement is only
// emitted when that set exists for (ruleIdx, action) per the cached
// domainSets map; with no applicable existing set or no elements there is
// no exec at all, matching the old per-family early returns. Errors stay
// ignored-and-continue, but granularity changed: the batch now applies
// both families or neither.
func (lp *linuxPolicy) onDNSResolve(_ string, ruleIdx int, dec rules.Decision, ips []netip.Addr, ttl time.Duration) {
	if ruleIdx < 0 {
		return
	}
	action := config.ActionDirect
	if dec == rules.Route {
		action = config.ActionTunnel
	}
	families, ok := lp.domainSets[domainSetKey{ruleIdx: ruleIdx, action: action}]
	if !ok {
		return
	}
	secs := int(ttl.Seconds())
	if secs < 5 {
		secs = 5
	}
	v4Elems, v6Elems := domainSetElems(ips, secs)
	var b strings.Builder
	if families.v4 && len(v4Elems) > 0 {
		b.WriteString(nftAddElementsScript(DomainSetName(ruleIdx, action), v4Elems))
		b.WriteByte('\n')
	}
	if families.v6 && len(v6Elems) > 0 {
		b.WriteString(nftAddElementsScript(DomainSetName6(ruleIdx, action), v6Elems))
		b.WriteByte('\n')
	}
	if b.Len() == 0 {
		return
	}
	script := b.String()
	if lp.runner != nil {
		_ = lp.runner.execStdin("nft", script, "-f", "-")
		return
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	_ = cmd.Run()
}

// Close tears down the DNS watcher/server, nft table, ip rules, routes, and app cgroups, then restores route_localnet.
func (lp *linuxPolicy) Close() error {
	select {
	case <-lp.stopCh:
	default:
		close(lp.stopCh)
	}
	lp.wg.Wait()

	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if lp.dnsSrv != nil {
		keep(lp.dnsSrv.Close())
		lp.dnsSrv = nil
	}
	if lp.nftLoaded {
		if err := deleteNFTPolicyTable(); err != nil {
			keep(fmt.Errorf("nft delete table: %w", err))
		}
		lp.nftLoaded = false
	}
	for i := len(lp.ipRules) - 1; i >= 0; i-- {
		deletePolicyIPRule(lp.runner, lp.ipRules[i])
	}
	lp.ipRules = nil
	_ = lp.runner.FlushIPRouteTable(PolicyRouteTable)

	for _, dir := range lp.appCgroups {
		moveCgroupProcsToRoot(dir)
		_ = os.Remove(dir)
	}
	lp.appCgroups = nil
	keep(lp.restoreRouteLocalnet())
	return firstErr
}

// moveCgroupProcsToRoot moves any processes still in dir back to the root
// cgroup so the directory can be removed. Best effort: a vanished dir or
// proc is not an error.
func moveCgroupProcsToRoot(dir string) {
	data, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if err != nil {
		return
	}
	for _, pid := range strings.Fields(string(data)) {
		_ = os.WriteFile(filepath.Join(cgroupRoot, "cgroup.procs"), []byte(pid+"\n"), 0o644) //nolint:gosec // G306: cgroupfs pseudo-file; the mode is ignored by the kernel
	}
}

// cleanupAppCgroupLeftovers removes leftover woobeat-app-* cgroup dirs
// under cgroupRoot (the dirs setupAppCgroups creates), moving any remaining
// processes back to the root cgroup first. Only the woobeat-app- prefix is
// touched; a non-empty dir that cannot be removed is left for the next down.
func cleanupAppCgroupLeftovers() {
	entries, err := os.ReadDir(cgroupRoot)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "woobeat-app-") {
			continue
		}
		dir := filepath.Join(cgroupRoot, e.Name())
		moveCgroupProcsToRoot(dir)
		_ = os.Remove(dir)
	}
}

// cleanupPolicyLeftovers removes the Linux client policy artifacts left by
// a dead labctl up process, using only state-independent constants because
// the policy artifacts are fixed by construction: the inet woobeat nft
// table, the fwmark ip rules at prefs 5180-5185 (BuildIPRuleSpecs), and the
// routes in table 51820. Each ip rule is deleted with its full creation
// spec (pref plus fwmark/lookup args), so a foreign rule sharing a pref or
// a mark but pointing elsewhere is not matched. The table is flushed only
// when state recorded exactly PolicyRouteTable; routes recorded in state
// are deleted by the caller. Missing artifacts are not errors, so a
// repeated down is idempotent. The woobeat-app-* cgroup dirs are removed
// last, after the nft rules that reference cgroup paths are gone.
func cleanupPolicyLeftovers(runner *Runner, table int) {
	delArgs := NFTDeleteTableArgs()
	// Best effort: a failed nft delete must not stop the rule/table cleanup.
	_ = runner.exec(delArgs[0], delArgs[1:]...)
	specs := BuildIPRuleSpecs(rules.CompiledPlan{FullTunnel: true}, true)
	for i := len(specs) - 1; i >= 0; i-- {
		sp := specs[i]
		// Best effort per rule; keep deleting the remaining woobeat rules.
		_ = runner.exec("ip", ipRuleArgs(sp, "del")...)
	}
	if table == PolicyRouteTable {
		_ = runner.FlushIPRouteTable(table)
	}
	cleanupAppCgroupLeftovers()
}
