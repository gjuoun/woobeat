// Package config parses YAML client configuration files.
//
// The supported schema is deliberately small:
//
//	interface: addresses, private-key, mtu, listen-port, dns (accepted but ignored)
//	peers[]:   public-key, preshared-key, endpoint, allowed-ips (CIDRs or
//	           host aliases), keepalive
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
	Peers      []Peer
	// Warnings are non-fatal remarks (today: accepted-but-ignored dns
	// entries).
	Warnings []string
}
