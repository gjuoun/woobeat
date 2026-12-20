package config

type Peer struct {
	Name                string
	PublicKey           Key
	PresharedKey        *Key
	Endpoint            Endpoint
	AllowedIPs          PrefixList
	PersistentKeepalive Keepalive
	Aliases             []HostAlias
}

type Config struct {
	Addresses   PrefixList
	PrivateKey  Key
	MTU         MTU
	ListenPort  Port
	Carrier     Carrier
	Mode        Mode
	Server      *ServerConfig
	Coordinator *CoordinatorConfig
	DNS         *DNSConfig
	Peers       []Peer
	Rules       []Rule
	Warnings    []string
}

func (c *Config) IsServer() bool { return c != nil && c.Mode == ModeServer }
