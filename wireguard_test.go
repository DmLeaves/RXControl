package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func testWGClient(t *testing.T, config string) *netstack.Net {
	t.Helper()
	kv := map[string]string{}
	for _, line := range strings.Split(config, "\n") {
		if key, val, ok := strings.Cut(line, " = "); ok {
			kv[key] = val
		}
	}
	addresses := []netip.Addr{}
	for _, ip := range strings.Split(kv["Address"], ", ") {
		addresses = append(addresses, netip.MustParsePrefix(ip).Addr())
	}
	tun, network, err := netstack.CreateNetTUN(addresses, []netip.Addr{netip.MustParseAddr(kv["DNS"])}, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	private, _ := base64.StdEncoding.DecodeString(kv["PrivateKey"])
	pub, _ := base64.StdEncoding.DecodeString(kv["PublicKey"])
	if err := dev.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n", private, pub, kv["Endpoint"])); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	return network
}

type fakeDoH struct{}

func (fakeDoH) RoundTrip(req *http.Request) (*http.Response, error) {
	q, _ := io.ReadAll(req.Body)
	q[2] |= 128
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(q))}, nil
}

func TestWireGuardProfiles(t *testing.T) {
	f := startTestApp(t)
	f.call("POST", "/api/relays/1/wireguard", map[string]int{"line": 1}, 401, nil)
	f.enroll()
	f.call("POST", "/api/relays/1/wireguard", map[string]int{"line": 1}, 503, nil)
	dir := t.TempDir()
	proxy := fixtureProxy(t, "http")
	port := func() string {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	wgAddr := port()
	start := func() *relayService {
		r, err := startRelay(f.app.store, dir, port())
		if err != nil {
			t.Fatal(err)
		}
		r.resolve = func(context.Context, upstream) (string, error) { return proxy, nil }
		if err := r.startWireGuard(f.app.store, dir, wgAddr); err != nil {
			t.Fatal(err)
		}
		f.app.relay = r
		return r
	}
	r := start()
	defer func() { r.close() }()
	var result struct {
		ID    int64
		Added int
	}
	f.call("POST", "/api/relays", relayInput{Name: "wg", Text: "alpha:fixture-secret@proxy.test:1234\nproxy.test:1234:bravo:fixture-secret", Mode: "http", Minutes: 10}, 200, &result)
	if result.Added != 2 {
		t.Fatal("missing routes")
	}
	path := fmt.Sprintf("/api/relays/%d/wireguard", result.ID)
	f.call("POST", path, map[string]int{"line": 3}, 404, nil)
	get := func(n int) string {
		var profile struct{ Config, QR string }
		resp := f.call("POST", path, map[string]int{"line": n}, 200, &profile)
		if !strings.HasPrefix(profile.QR, "data:image/png;base64,") || !strings.Contains(profile.Config, "[Peer]") || strings.Contains(profile.Config, "fixture-secret") || resp.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("profile response")
		}
		return profile.Config
	}
	first, second := get(1), get(2)
	if first == second || first != get(1) {
		t.Fatal("key reuse")
	}
	r.close()
	r = start()
	if get(1) != first || get(2) != second {
		t.Fatal("profile changed across restart")
	}
	r.mu.Lock()
	for _, p := range r.wg.peers {
		p.dns.Transport = fakeDoH{}
	}
	r.mu.Unlock()
	for i, profile := range []string{first, second} {
		network := testWGClient(t, profile)
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		c, err := network.DialContext(ctx, "tcp", "1.1.1.1:443")
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(c, "hello"); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 11)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != []string{"alpha\nhello", "bravo\nhello"}[i] {
			t.Fatalf("incorrect tunnel %q %v", got, err)
		}
		c.Close()
		dns, err := network.DialContext(ctx, "udp", "10.0.0.1:53")
		if err != nil {
			t.Fatal(err)
		}
		dns.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := dns.Write(make([]byte, 12)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 32)
		if n, err := dns.Read(buf); err != nil || n != 12 || buf[2] != 128 {
			t.Fatalf("DNS: %d %v", n, err)
		}
		dns.Close()
	}
	f.call("DELETE", fmt.Sprintf("/api/subscriptions/%d", result.ID), nil, 200, nil)
	f.call("POST", path, map[string]int{"line": 1}, 404, nil)
	var count int
	if err := f.app.store.db.QueryRow("SELECT COUNT(*) FROM wireguard_peers").Scan(&count); err != nil || count != 0 {
		t.Fatal("peer persistence cleanup")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.wg.peers) != 0 || len(r.wg.byIP) != 0 {
		t.Fatal("active peer after revoke")
	}
}
