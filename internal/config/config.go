// Package config parses YAML client configuration files.
//
// The supported schema is deliberately small:
//
//	interface: addresses, private-key, mtu, listen-port, carrier, dns (accepted but ignored)
//	dns:       listen, tunnel-upstream, direct-upstream, redirect
//	peers[]:   public-key, preshared-key, endpoint, allowed-ips (CIDRs or
//	           host aliases), keepalive
//	rules[]:   match (domain, destination-cidr, app, port, protocol), action
//
// Every rejected value comes back as an error naming the field it came from,
// so a bad key is never mistaken for a bad endpoint.
package config

// Peer is one entry of the peers list.
type Peer struct {
	PublicKey           Key
	PresharedKey        *Key
	Endpoint            Endpoint
	AllowedIPs          PrefixList
	PersistentKeepalive Keepalive
	// Aliases are allowed-ips entries that were host names, resolved at
	// parse time into prefixes that are also part of AllowedIPs. The raw
	// text is kept verbatim for future re-resolution.
	Aliases []HostAlias
}

// Config is a parsed client configuration.
type Config struct {
	Addresses  PrefixList
	PrivateKey Key
	MTU        MTU
	// ListenPort is the UDP port the device binds; 0 lets the kernel choose.
	ListenPort Port
	// Carrier selects the WireGuard data-plane implementation (auto/kernel/userspace).
	Carrier Carrier
	// DNS is the optional split-DNS forwarder configuration.
	DNS   *DNSConfig
	Peers []Peer
	// Rules is the optional ordered first-match-wins routing rule list.
	Rules []Rule
	// Warnings are non-fatal remarks (today: accepted-but-ignored interface.dns
	// entries).
	Warnings []string
}
