package wg

// nftGoldenScript is the byte-exact expected output of RenderNFTPolicy for
// goldenFixturePlan. Regenerate with:
//
//	PRINT_GOLDEN=1 go test -run TestRenderNFTPolicyPrintGolden -v ./internal/wg/
//
// and review the diff before pasting — the invariant is that rendering
// refactors must not change nft text semantics.
const nftGoldenScript = `table inet woobeat {
    set domain_r0_tunnel {
        type ipv4_addr
        flags timeout
    }
    set domain_r0_tunnel6 {
        type ipv6_addr
        flags timeout
    }
    set domain_r1_direct {
        type ipv4_addr
        flags timeout
    }
    set domain_r1_direct6 {
        type ipv6_addr
        flags timeout
    }
    set domain_r5_tunnel {
        type ipv4_addr
        flags timeout
    }
    set domain_r5_tunnel6 {
        type ipv6_addr
        flags timeout
    }
    chain raw_output {
        type filter hook output priority raw; policy accept;
        meta mark 0x51820 notrack
    }
    chain raw_prerouting {
        type filter hook prerouting priority raw; policy accept;
        ip saddr 192.168.99.2 udp sport 51820 notrack
        ip6 saddr fd00::5 udp sport 51821 notrack
    }
    chain output {
        type route hook output priority mangle; policy accept;
        meta mark { 0x51820, 0x51821, 0x51822, 0x51823 } accept
        ct state established,related meta mark set ct mark accept
        oifname "lo" accept
        udp dport 53 accept
        tcp dport 53 accept
        ip daddr @domain_r0_tunnel meta mark set 0x51821 ct mark set 0x51821 counter accept
        ip6 daddr @domain_r0_tunnel6 meta mark set 0x51821 ct mark set 0x51821 counter accept
        ip daddr @domain_r1_direct meta mark set 0x51820 ct mark set 0x51820 counter accept
        ip6 daddr @domain_r1_direct6 meta mark set 0x51820 ct mark set 0x51820 counter accept
        socket cgroupv2 level 1 "woobeat-app-chrome" meta mark set 0x51820 ct mark set 0x51820 counter accept
        ip daddr { 198.18.77.0/24 } tcp dport { 80, 8000-8080 } meta mark set 0x51820 ct mark set 0x51820 counter accept
        ip6 daddr { fd00::/8 } tcp dport { 80, 8000-8080 } meta mark set 0x51820 ct mark set 0x51820 counter accept
        udp dport { 53 } meta mark set 0x51821 ct mark set 0x51821 counter accept
        socket cgroupv2 level 1 "woobeat-app-zoom" ip daddr @domain_r5_tunnel meta mark set 0x51821 ct mark set 0x51821 counter accept
        socket cgroupv2 level 1 "woobeat-app-zoom" ip6 daddr @domain_r5_tunnel6 meta mark set 0x51821 ct mark set 0x51821 counter accept
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "woobeat" ip saddr != 10.191.0.2 masquerade
        oifname != "woobeat" oifname != "lo" ip saddr 10.191.0.2 masquerade
    }
    chain dns_redirect {
        type nat hook output priority dstnat; policy accept;
        meta mark { 0x51822, 0x51823 } accept
        ip daddr 127.0.0.0/8 accept
        udp dport 53 dnat ip to 127.0.0.53:5353
        tcp dport 53 dnat ip to 127.0.0.53:5353
    }
}
`
