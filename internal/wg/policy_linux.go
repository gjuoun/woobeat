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
	"woobeat/internal/wg/routes"
)

var cgroupRoot = "/sys/fs/cgroup"

var procRoot = "/proc"

var routeLocalnetPath = "/proc/sys/net/ipv4/conf/all/route_localnet"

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
	return os.WriteFile(routeLocalnetPath, []byte(strconv.Itoa(value)+"\n"), 0o600)
}

const procWatcherPollInterval = 250 * time.Millisecond

const procWatcherMaxIdlePolls = 8

type domainSetKey struct {
	ruleIdx int
	action  config.RuleAction
}

type domainSetFamilies struct {
	v4 bool
	v6 bool
}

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
	runner            *routes.Runner
	audit             io.Writer
	ipRules           []IPRuleSpec
	appCgroups        map[string]string
	nftLoaded         bool
	routeLocalnetOrig *int
	routeLocalnetSet  bool
	stopCh            chan struct{}
	wg                sync.WaitGroup
}

func needsLinuxPolicy(conf *config.Config, plan rules.CompiledPlan) bool {
	return len(conf.Rules) > 0 || conf.DNS != nil || plan.FullTunnel
}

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

func installPolicyRouteTables(runner *routes.Runner, iface string, enableIPv6 bool) error {
	table := strconv.Itoa(PolicyRouteTable)
	if err := runner.Exec("ip", "route", "replace", "default", "dev", iface, "table", table); err != nil {
		return fmt.Errorf("policy route table %d: %w", PolicyRouteTable, err)
	}
	if !enableIPv6 {
		return nil
	}
	if err := runner.Exec("ip", "-6", "route", "replace", "default", "dev", iface, "table", table); err != nil {
		_ = runner.FlushIPRouteTable(PolicyRouteTable)
		return fmt.Errorf("policy ipv6 route table %d: %w", PolicyRouteTable, err)
	}
	return nil
}

func installPolicyIPRules(runner *routes.Runner, specs []IPRuleSpec) ([]IPRuleSpec, error) {
	installed := make([]IPRuleSpec, 0, len(specs))
	for _, sp := range specs {
		if err := runner.Exec("ip", ipRuleArgs(sp, "add")...); err != nil {
			return installed, fmt.Errorf("policy ip rule pref %d: %w", sp.Pref, err)
		}
		installed = append(installed, sp)
	}
	return installed, nil
}

func deletePolicyIPRule(runner *routes.Runner, sp IPRuleSpec) {
	if runner == nil {
		return
	}
	_ = runner.Exec("ip", ipRuleArgs(sp, "del")...)
}

func startLinuxPolicy(iface string, tunIP netip.Addr, conf *config.Config, engine *rules.Engine, runner *routes.Runner, audit io.Writer) (*linuxPolicy, error) {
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

	if err := installPolicyRouteTables(runner, iface, enableIPv6); err != nil {
		return nil, err
	}

	specs := BuildIPRuleSpecs(plan, enableIPv6)
	installed, err := installPolicyIPRules(runner, specs)
	lp.ipRules = installed
	if err != nil {
		_ = lp.Close()
		return nil, err
	}

	if plan.HasAppRules {
		if err := lp.setupAppCgroups(); err != nil {
			_ = lp.Close()
			return nil, err
		}
	}

	if dnsListenNeedsRouteLocalnet(conf.DNS) {
		lp.enableRouteLocalnet()
	}

	script := renderNFTPolicy(iface, tunIP, conf, plan, conf.DNS)
	if err := lp.applyNFT(script); err != nil {
		_ = lp.Close()
		return nil, err
	}
	lp.nftLoaded = true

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

	if len(lp.appCgroups) > 0 {
		lp.scanProcCgroups()
		lp.wg.Add(1)
		go lp.watchProcCgroups()
	}

	return lp, nil
}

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

type procWatchState struct {
	lastPID int64
	idle    int
}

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
		idle:    procWatcherMaxIdlePolls,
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
			_ = os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(pid+"\n"), 0o600)
		}
	}
}

var applyNFTPolicy = func(script string) error {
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

var deleteNFTPolicyTable = func() error {
	delArgs := NFTDeleteTableArgs()
	return exec.Command(delArgs[0], delArgs[1:]...).Run()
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

func nftAddElementsScript(setName string, elems []string) string {
	return strings.Join(nftAddElementArgs(setName, elems), " ")
}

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
		_ = lp.runner.ExecStdin("nft", script, "-f", "-")
		return
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	_ = cmd.Run()
}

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

func moveCgroupProcsToRoot(dir string) {
	data, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if err != nil {
		return
	}
	for _, pid := range strings.Fields(string(data)) {
		_ = os.WriteFile(filepath.Join(cgroupRoot, "cgroup.procs"), []byte(pid+"\n"), 0o600)
	}
}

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

func cleanupPolicyLeftovers(runner *routes.Runner, table int) {
	delArgs := NFTDeleteTableArgs()
	_ = runner.Exec(delArgs[0], delArgs[1:]...)
	specs := BuildIPRuleSpecs(rules.CompiledPlan{FullTunnel: true}, true)
	for i := len(specs) - 1; i >= 0; i-- {
		sp := specs[i]
		_ = runner.Exec("ip", ipRuleArgs(sp, "del")...)
	}
	if table == PolicyRouteTable {
		_ = runner.FlushIPRouteTable(table)
	}
	cleanupAppCgroupLeftovers()
}
