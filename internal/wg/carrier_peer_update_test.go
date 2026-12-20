package wg

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"woobeat/internal/config"
)

func mustWgKey(t *testing.T, k config.Key) wgtypes.Key {
	t.Helper()
	w, err := wgtypes.NewKey(k.Bytes())
	if err != nil {
		t.Fatalf("wgtypes.NewKey: %v", err)
	}
	return w
}

func TestKernelPeerConfigsDiff(t *testing.T) {
	_, keepPub := genKey(t)
	_, removePub := genKey(t)
	_, newPub := genKey(t)
	psk, _ := genKey(t)

	keepPeer := config.Peer{
		PublicKey:           keepPub,
		PresharedKey:        &psk,
		Endpoint:            config.Endpoint{Host: "192.168.99.2", Port: 51820},
		AllowedIPs:          mustPrefixListMulti(t, "10.191.0.0/24", "fd00::/64"),
		PersistentKeepalive: 25,
	}
	newPeer := config.Peer{
		PublicKey:  newPub,
		AllowedIPs: mustPrefixList(t, "10.20.0.0/24"),
	}

	existing := []wgtypes.Key{
		mustWgKey(t, removePub),
		mustWgKey(t, keepPub),
	}
	got := kernelPeerConfigs(existing, []config.Peer{keepPeer, newPeer})
	if len(got) != 3 {
		t.Fatalf("kernelPeerConfigs returned %d entries, want 3: %+v", len(got), got)
	}

	byKey := make(map[wgtypes.Key]wgtypes.PeerConfig, len(got))
	for _, pc := range got {
		byKey[pc.PublicKey] = pc
	}

	removed, ok := byKey[mustWgKey(t, removePub)]
	if !ok {
		t.Fatalf("missing removal entry for key %s", removePub)
	}
	if !removed.Remove || removed.UpdateOnly {
		t.Errorf("removed peer = %+v, want Remove=true UpdateOnly=false", removed)
	}

	updated, ok := byKey[mustWgKey(t, keepPub)]
	if !ok {
		t.Fatalf("missing update entry for key %s", keepPub)
	}
	if updated.Remove || !updated.UpdateOnly || !updated.ReplaceAllowedIPs {
		t.Errorf("updated peer flags = %+v, want UpdateOnly/ReplaceAllowedIPs true", updated)
	}
	if len(updated.AllowedIPs) != 2 || updated.AllowedIPs[0].String() != "10.191.0.0/24" || updated.AllowedIPs[1].String() != "fd00::/64" {
		t.Errorf("updated allowed IPs = %v", updated.AllowedIPs)
	}
	if updated.Endpoint == nil || updated.Endpoint.String() != "192.168.99.2:51820" {
		t.Errorf("updated endpoint = %v, want 192.168.99.2:51820", updated.Endpoint)
	}
	if updated.PersistentKeepaliveInterval == nil || *updated.PersistentKeepaliveInterval != 25*time.Second {
		t.Errorf("updated keepalive = %v, want 25s", updated.PersistentKeepaliveInterval)
	}
	if updated.PresharedKey == nil || updated.PresharedKey.String() != psk.String() {
		t.Errorf("updated preshared key = %v, want %s", updated.PresharedKey, psk)
	}

	added, ok := byKey[mustWgKey(t, newPub)]
	if !ok {
		t.Fatalf("missing creation entry for key %s", newPub)
	}
	if added.Remove || added.UpdateOnly {
		t.Errorf("new peer = %+v, want UpdateOnly=false Remove=false", added)
	}
	if !added.ReplaceAllowedIPs || len(added.AllowedIPs) != 1 || added.AllowedIPs[0].String() != "10.20.0.0/24" {
		t.Errorf("new peer allowed IPs = %v", added.AllowedIPs)
	}
	if added.Endpoint != nil || added.PersistentKeepaliveInterval != nil {
		t.Errorf("new peer unexpected optional fields: endpoint=%v keepalive=%v", added.Endpoint, added.PersistentKeepaliveInterval)
	}
}

func TestUAPIPeerUpdatesText(t *testing.T) {
	_, keepPub := genKey(t)
	_, removePub := genKey(t)
	_, newPub := genKey(t)

	keepPeer := config.Peer{
		PublicKey:  keepPub,
		Endpoint:   config.Endpoint{Host: "192.168.99.2", Port: 51820},
		AllowedIPs: mustPrefixListMulti(t, "10.191.0.0/24", "fd00::/64"),
	}
	newPeer := config.Peer{
		PublicKey:  newPub,
		AllowedIPs: mustPrefixList(t, "10.20.0.0/24"),
	}
	keepHex := hex.EncodeToString(keepPub.Bytes())
	removeHex := hex.EncodeToString(removePub.Bytes())
	newHex := hex.EncodeToString(newPub.Bytes())

	got := uapiPeerUpdates([]string{removeHex, keepHex}, []config.Peer{keepPeer, newPeer})
	if !strings.Contains(got, "public_key="+removeHex+"\nremove=true\n") {
		t.Errorf("missing remove section for old key:\n%s", got)
	}
	if strings.Contains(got, "public_key="+keepHex+"\nremove=true") {
		t.Errorf("kept key %s incorrectly removed:\n%s", keepHex, got)
	}
	for _, want := range []string{
		"public_key=" + keepHex + "\nendpoint=192.168.99.2:51820\nreplace_allowed_ips=true\n",
		"allowed_ip=10.191.0.0/24\n",
		"allowed_ip=fd00::/64\n",
		"public_key=" + newHex + "\nreplace_allowed_ips=true\n",
		"allowed_ip=10.20.0.0/24\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("uapiPeerUpdates missing %q:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"private_key=", "listen_port="} {
		if strings.Contains(got, unwanted) {
			t.Errorf("uapiPeerUpdates unexpectedly contains %q:\n%s", unwanted, got)
		}
	}
	// Only keepPeer carries an endpoint; newPeer (zero Endpoint) must not
	// gain one. Its public_key is directly followed by replace_allowed_ips
	// (asserted in the wants above), and there is exactly one endpoint line.
	if n := strings.Count(got, "endpoint="); n != 1 {
		t.Errorf("uapiPeerUpdates endpoint lines = %d, want 1:\n%s", n, got)
	}
}

func TestNormalizeUserspacePublicKeyMatchesConfigKey(t *testing.T) {
	_, pub := genKey(t)
	hexKey := hex.EncodeToString(pub.Bytes())
	if got := normalizeUserspacePublicKey(hexKey); got != pub.String() {
		t.Fatalf("normalizeUserspacePublicKey(%q) = %q, want %q", hexKey, got, pub.String())
	}
	if got := normalizeUserspacePublicKey("not-a-key"); got != "not-a-key" {
		t.Fatalf("normalizeUserspacePublicKey(malformed) = %q, want unchanged", got)
	}
}
