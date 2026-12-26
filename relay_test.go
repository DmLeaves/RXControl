package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
)

func TestRelayInput(t *testing.T) {
	a, ok := parseUpstream("user:p:a@ss@Proxy.test:1111")
	b, ok2 := parseUpstream("proxy.test:1111:user:p:a@ss")
	if !ok || !ok2 || a != b || a.Password != "p:a@ss" {
		t.Fatal("credential first or mixed syntax")
	}
	if v, ok := parseUpstream("user:123456@[2001:db8::1]:8080"); !ok || v.Host != "2001:db8::1" || v.Password != "123456" {
		t.Fatal("credential first IPv6")
	}
	u, ok := parseUpstream("[2001:db8::1]:1111:username:p:a:ss")
	if !ok || u.Password != "p:a:ss" || u.Host != "2001:db8::1" {
		t.Fatal("IPv6 or password parsing")
	}
	for _, line := range []string{"host:0:u:p", "host:65536:u:p", "host:123::pw", "host:12:no-pass", "http://foo:23:user:pass", "evil\rhost:12:u:p"} {
		if _, ok := parseUpstream(line); ok {
			t.Errorf("accepted %q", line)
		}
	}
	for _, host := range []string{"127.0.0.1", "::1", "169.254.169.254", "::ffff:10.0.0.1", "localhost"} {
		if _, err := upstreamAddress(context.Background(), upstream{Host: host, Port: 8080}); err == nil {
			t.Errorf("accepted %s", host)
		}
	}
}

// Two protocol fixtures on loopback. Echo the authenticated username before any tunnel data.
func fixtureProxy(t *testing.T, kind string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				r := bufio.NewReader(c)
				prefix, err := r.Peek(1)
				if err != nil {
					return
				}
				var user string
				if kind == "http" {
					if prefix[0] != 'C' {
						return
					}
					req, err := http.ReadRequest(r)
					if err != nil || req.Method != "CONNECT" {
						return
					}
					auth, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(req.Header.Get("Proxy-Authorization"), "Basic "))
					if err != nil || !strings.HasSuffix(string(auth), ":fixture-secret") {
						return
					}
					user = strings.TrimSuffix(string(auth), ":fixture-secret")
					io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"+user+"\n")
				} else {
					if prefix[0] != 5 {
						return
					}
					read := func(n int) []byte {
						buf := make([]byte, n)
						io.ReadFull(r, buf)
						return buf
					}
					version := read(2)
					read(int(version[1]))
					c.Write([]byte{5, 2})
					header := read(2)
					user = string(read(int(header[1])))
					if string(read(int(read(1)[0]))) != "fixture-secret" {
						return
					}
					c.Write([]byte{1, 0})
					req := read(5)
					if req[1] != 1 || req[3] != 3 {
						return
					}
					read(int(req[4]) + 2)
					c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
					io.WriteString(c, user+"\n")
				}
				io.Copy(c, r)
			}(conn)
		}
	}()
	return l.Addr().String()
}

func TestRelayBatchEndToEnd(t *testing.T) {
	f := startTestApp(t)
	f.call("POST", "/api/relays", relayInput{}, 401, nil)
	f.enroll()
	f.call("POST", "/api/relays", relayInput{}, 503, nil)
	httpAddr, socksAddr := fixtureProxy(t, "http"), fixtureProxy(t, "socks5")
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := udp.LocalAddr().String()
	udp.Close()
	dir := t.TempDir()
	start := func() *relayService {
		r, err := startRelay(f.app.store, dir, addr)
		if err != nil {
			t.Fatal(err)
		}
		r.mu.Lock()
		r.resolve = func(ctx context.Context, u upstream) (string, error) {
			if u.Host == "http.test" {
				return httpAddr, nil
			}
			if u.Host == "socks.test" {
				return socksAddr, nil
			}
			return "", errRelayUnavailable
		}
		r.mu.Unlock()
		f.app.relay = r
		return r
	}
	r := start()
	defer func() { r.close() }()
	f.call("POST", "/api/relays", relayInput{Name: "invalid", Minutes: 5, Mode: "auto", Text: strings.Repeat("bad\n", 501)}, 400, nil)
	f.call("POST", "/api/relays", relayInput{Name: "failed", Minutes: 5, Mode: "auto", Text: "bad\nhttp.test:1111:user:wrong"}, 200, nil)
	var empty []subscriptionView
	f.call("GET", "/api/subscriptions", nil, 200, &empty)
	if len(empty) != 0 {
		t.Fatal("created empty subscription")
	}
	var result struct {
		ID      int64
		Added   int
		Results []relayResult
	}
	in := relayInput{Name: "临时测试", Mode: "auto", Minutes: 15, Tags: []string{"福建莆田", "住宅"}, Text: "bad\nhttp.test:1111:alpha:fixture-secret\r\n\nbeta:fixture-secret@socks.test:1111\nalpha:fixture-secret@http.test:1111\nhttp.test:1111:gamma:fixture-secret\nhttp.test:1111:bad:wrong"}
	resp := f.call("POST", "/api/relays", in, 200, &result)
	if strings.Contains(resp.Body.String(), "fixture-secret") || result.ID == 0 || result.Added != 4 || len(result.Results) != 6 || result.Results[3].Duplicate || result.Results[2].Kind != "socks5" || result.Results[1].Kind != "http" || result.Results[5].Reason == "" {
		t.Fatal("batch result", resp.Body)
	}
	var subs []subscriptionView
	f.call("GET", "/api/subscriptions", nil, 200, &subs)
	if len(subs) != 1 || subs[0].Mode != "relay" || subs[0].RelayCount != 4 {
		t.Fatal("relay subscription missing")
	}
	sub := subs[0]
	path := fmt.Sprintf("/api/subscriptions/%d", sub.ID)
	f.call("PUT", path, map[string]any{"name": "override", "mode": "all"}, 404, nil)
	f.call("POST", "/api/subscriptions", map[string]any{"name": "all", "mode": "all"}, 201, nil)
	f.call("GET", "/api/subscriptions", nil, 200, &subs)
	var poolNodes []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &poolNodes)
	if len(poolNodes) != 4 {
		t.Fatalf("expected 4 relay nodes in node pool, got %d", len(poolNodes))
	}
	for _, n := range poolNodes {
		if strings.Join(n.Tags, ",") != "福建莆田,住宅" {
			t.Fatalf("unexpected relay node tags: %v", n.Tags)
		}
	}
	if f.call("GET", subs[0].V2RayNURL, nil, 200, nil).Header().Get("X-RXControl-Nodes") != "4" {
		t.Fatal("relay nodes missing from all subscription")
	}
	in.ID = sub.ID
	in.Text = "http.test:1111:alpha:fixture-secret\nhttp.test:1111:delta:fixture-secret"
	f.call("POST", "/api/relays", in, 200, &result)
	if result.Added != 2 || result.ID != sub.ID {
		t.Fatal("append failed")
	}
	pin := r.pin
	r.close()
	r = start()
	if r.pin != pin {
		t.Fatal("pin changed across restart")
	}
	var links []string
	for _, feed := range []string{sub.V2RayNURL, sub.ShadowrocketURL, sub.ClashURL} {
		resp = f.call("GET", feed, nil, 200, nil)
		if resp.Header().Get("X-RXControl-Nodes") != "6" {
			t.Fatal("bad node count", feed)
		}
		body := resp.Body.String()
		if feed != sub.ClashURL {
			raw, err := base64.StdEncoding.DecodeString(body)
			if err != nil {
				t.Fatal(err)
			}
			body = string(raw)
			links = strings.Split(body, "\n")
		}
		if strings.Contains(body, "fixture-secret") || strings.Contains(body, "http.test") || !strings.Contains(body, pin) {
			t.Fatal("feed exposed upstream or lacks pin")
		}
	}
	serverAddr, _ := net.ResolveUDPAddr("udp", addr)
	var last net.Conn
	for index, user := range []string{"alpha", "beta", "alpha", "gamma", "alpha", "delta"} {
		u, err := url.Parse(links[index])
		if err != nil || u.Host != addr || u.Fragment != fmt.Sprintf("临时测试-%02d", index+1) {
			t.Fatal("wrong link")
		}
		cl, info, err := client.NewClient(&client.Config{ServerAddr: serverAddr, Auth: u.User.Username(), TLSConfig: client.TLSConfig{ServerName: "tls", InsecureSkipVerify: true}})
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		if info.UDPEnabled {
			t.Fatal("unexpected UDP relay")
		}
		tunnel, err := cl.TCP("example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		defer tunnel.Close()
		tunnel.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(tunnel, "payload")
		expected := user + "\npayload"
		got := make([]byte, len(expected))
		if _, err := io.ReadFull(tunnel, got); err != nil || string(got) != expected {
			t.Fatalf("wrong proxy: %q %v", got, err)
		}
		last = tunnel
	}
	f.call("DELETE", path, nil, 200, nil)
	f.call("GET", sub.V2RayNURL, nil, 404, nil)
	var afterDelete []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &afterDelete)
	if len(afterDelete) != 0 {
		t.Fatalf("expected relay nodes cleaned from node pool after delete, got %d", len(afterDelete))
	}
	last.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := last.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("tunnel not closed: %v", err)
	}
	key, _ := url.Parse(links[0])
	if ok, _ := r.Authenticate(nil, key.User.Username(), 0); ok {
		t.Fatal("revoked key accepted")
	}
}

func TestRelayDeadline(t *testing.T) {
	r := &relayService{routes: make(map[string]activeRoute), batches: make(map[int64]context.CancelFunc)}
	r.mu.Lock()
	r.activate(1, time.Now().Unix()+1, []relayRoute{{Key: "test"}})
	ctx := r.routes["test"].ctx
	r.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("not expired")
	}
	if ok, _ := r.Authenticate(nil, "test", 0); ok {
		t.Fatal("expired key accepted")
	}
}

func TestRelayUnlimitedAndSelectableFormats(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	proxy := fixtureProxy(t, "http")
	port := func() string {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	dir := t.TempDir()
	relayAddr, wgAddr := port(), port()
	start := func() *relayService {
		r, err := startRelay(f.app.store, dir, relayAddr)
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

	// 1. Unlimited WireGuard-only relay subscription (Minutes = 0 -> expires = -1)
	var wgOnly struct {
		ID    int64
		Added int
	}
	f.call("POST", "/api/relays", relayInput{
		Name:    "无限期WG",
		Mode:    "http",
		Minutes: 0,
		Formats: []string{"wireguard"},
		Text:    "alpha:fixture-secret@proxy.test:1234",
	}, 200, &wgOnly)
	if wgOnly.ID == 0 || wgOnly.Added != 1 {
		t.Fatal("failed to create unlimited wireguard-only relay")
	}

	// 2. Unlimited standard-only (shadowrocket + clash, no v2rayn, no wireguard)
	var stdOnly struct {
		ID    int64
		Added int
	}
	f.call("POST", "/api/relays", relayInput{
		Name:    "仅标准两端",
		Mode:    "http",
		Minutes: 0,
		Formats: []string{"shadowrocket", "clash"},
		Text:    "bravo:fixture-secret@proxy.test:1234",
	}, 200, &stdOnly)
	if stdOnly.ID == 0 || stdOnly.Added != 1 {
		t.Fatal("failed to create standard-only relay")
	}

	// Ensure expired cleanup never removes unlimited (-1) batches
	if _, err := f.app.store.db.Exec("DELETE FROM subscriptions WHERE id IN (SELECT subscription_id FROM relay_batches WHERE expires>0 AND expires<=?)", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}

	// Verify restore across restart keeps unlimited batches active
	r.close()
	r = start()

	var subs []subscriptionView
	f.call("GET", "/api/subscriptions", nil, 200, &subs)
	if len(subs) != 2 {
		t.Fatalf("expected 2 unlimited subscriptions, got %d", len(subs))
	}
	byID := map[int64]subscriptionView{}
	for _, s := range subs {
		byID[s.ID] = s
	}

	wgSub := byID[wgOnly.ID]
	if wgSub.RelayExpires != -1 || wgSub.V2RayNURL != "" || wgSub.ClashURL != "" || wgSub.ShadowrocketURL != "" {
		t.Fatalf("unexpected wg-only subscription view: %+v", wgSub)
	}
	// WireGuard profile works on unlimited wg-only batch
	var prof struct {
		Line    int
		Expires int64
		QR      string
	}
	f.call("POST", fmt.Sprintf("/api/relays/%d/wireguard", wgOnly.ID), map[string]int{"line": 1}, 200, &prof)
	if prof.Expires != -1 || prof.Line != 1 || !strings.HasPrefix(prof.QR, "data:image/png;base64,") {
		t.Fatalf("unexpected unlimited wg profile: %+v", prof)
	}

	stdSub := byID[stdOnly.ID]
	if stdSub.RelayExpires != -1 || stdSub.ShadowrocketURL == "" || stdSub.ClashURL == "" || stdSub.V2RayNURL != "" {
		t.Fatalf("unexpected std-only subscription view: %+v", stdSub)
	}
	f.call("GET", stdSub.ShadowrocketURL, nil, 200, nil)
	f.call("GET", stdSub.ClashURL, nil, 200, nil)
	// Disabled v2rayn feed returns 404; disabled WireGuard returns 403
	v2DisabledURL := strings.TrimSuffix(stdSub.ShadowrocketURL, "shadowrocket") + "v2rayn"
	f.call("GET", v2DisabledURL, nil, 404, nil)
	f.call("POST", fmt.Sprintf("/api/relays/%d/wireguard", stdOnly.ID), map[string]int{"line": 1}, 403, nil)

	// Test editing relay subscription name, formats, and synced node pool names
	var updatedSub subscriptionView
	f.call("PUT", fmt.Sprintf("/api/relays/%d", wgOnly.ID), map[string]any{
		"name":     "改名后WG",
		"formats":  []string{"wireguard", "clash"},
		"tags":     []string{"新组"},
		"syncTags": true,
	}, 200, &updatedSub)
	if updatedSub.Name != "改名后WG" || updatedSub.ClashURL == "" {
		t.Fatalf("unexpected updated relay sub: %+v", updatedSub)
	}
	var poolAfter []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &poolAfter)
	foundRenamed := false
	for _, n := range poolAfter {
		if n.Name == "改名后WG-01" && strings.Join(n.Tags, ",") == "新组" {
			foundRenamed = true
		}
	}
	if !foundRenamed {
		t.Fatalf("expected synced node 改名后WG-01 with tag 新组, got %+v", poolAfter)
	}
}

func TestDeleteRelayNodeSyncsBatchAndWireGuard(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	proxy := fixtureProxy(t, "http")
	port := func() string {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	dir := t.TempDir()
	r, err := startRelay(f.app.store, dir, port())
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	r.resolve = func(context.Context, upstream) (string, error) { return proxy, nil }
	if err := r.startWireGuard(f.app.store, dir, port()); err != nil {
		t.Fatal(err)
	}
	f.app.relay = r

	var created struct {
		ID    int64
		Added int
	}
	f.call("POST", "/api/relays", relayInput{
		Name: "同步删测", Mode: "http", Minutes: 0,
		Text: "u1:fixture-secret@proxy.test:1234\nu2:fixture-secret@proxy.test:1234\nu3:fixture-secret@proxy.test:1234",
	}, 200, &created)
	if created.Added != 3 {
		t.Fatalf("expected 3 routes, got %d", created.Added)
	}

	getWG := func(line int, want int) string {
		var p struct{ Config string }
		f.call("POST", fmt.Sprintf("/api/relays/%d/wireguard", created.ID), map[string]int{"line": line}, want, &p)
		return p.Config
	}
	cfg1 := getWG(1, 200)
	_ = getWG(2, 200)
	cfg3 := getWG(3, 200)

	var nodes []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(nodes))
	}

	// Delete middle node (#2) from node pool
	f.call("DELETE", fmt.Sprintf("/api/nodes/%d", nodes[1].ID), nil, 200, nil)

	var subs []subscriptionView
	f.call("GET", "/api/subscriptions", nil, 200, &subs)
	if len(subs) != 1 || subs[0].RelayCount != 2 {
		t.Fatalf("expected RelayCount=2 after deleting 1 node, got %+v", subs)
	}
	// Surviving line 1 and shifted line 2 (formerly line 3) preserve exact WireGuard configs
	if getWG(1, 200) != cfg1 {
		t.Fatal("surviving line 1 WG config changed")
	}
	if getWG(2, 200) != cfg3 {
		t.Fatal("shifted line 2 (formerly line 3) WG config changed")
	}
	getWG(3, 404)

	// Delete remaining 2 nodes -> empty relay subscription auto-removes itself
	f.call("DELETE", fmt.Sprintf("/api/nodes/%d", nodes[0].ID), nil, 200, nil)
	f.call("DELETE", fmt.Sprintf("/api/nodes/%d", nodes[2].ID), nil, 200, nil)
	f.call("GET", "/api/subscriptions", nil, 200, &subs)
	if len(subs) != 0 {
		t.Fatalf("expected empty relay subscription deleted, got %+v", subs)
	}
}

func TestRelayAppendAfterRenameNoDuplicates(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	proxy := fixtureProxy(t, "http")
	port := func() string {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	dir := t.TempDir()
	r, err := startRelay(f.app.store, dir, port())
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	r.resolve = func(context.Context, upstream) (string, error) { return proxy, nil }
	if err := r.startWireGuard(f.app.store, dir, port()); err != nil {
		t.Fatal(err)
	}
	f.app.relay = r
	f.app.exitIPProbe = func(context.Context, relayRoute) (string, error) { return "198.51.100.1", nil }

	var created struct {
		ID    int64
		Added int
	}
	f.call("POST", "/api/relays", relayInput{
		Name: "11", Mode: "http", Minutes: 0, Tags: []string{"啊键"},
		Text: "u1:fixture-secret@proxy.test:1234\nu2:fixture-secret@proxy.test:1234\nu3:fixture-secret@proxy.test:1234",
	}, 200, &created)
	if created.Added != 3 {
		t.Fatalf("expected 3 routes, got %d", created.Added)
	}

	// Rename subscription ("11" -> "啊键"), delete middle node, then append 2 new routes.
	f.call("PUT", fmt.Sprintf("/api/relays/%d", created.ID), map[string]any{"name": "啊键"}, 200, nil)
	var before []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &before)
	if len(before) != 3 {
		t.Fatalf("expected 3 nodes before delete, got %d", len(before))
	}
	f.call("DELETE", fmt.Sprintf("/api/nodes/%d", before[1].ID), nil, 200, nil)

	var appended struct {
		ID    int64
		Added int
	}
	f.call("POST", "/api/relays", relayInput{
		ID: created.ID, Mode: "http",
		Text: "u4:fixture-secret@proxy.test:1234\nu5:fixture-secret@proxy.test:1234",
	}, 200, &appended)
	if appended.Added != 2 {
		t.Fatalf("expected 2 appended routes, got %d", appended.Added)
	}

	var after []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &after)
	if len(after) != 4 {
		t.Fatalf("expected exactly 4 unique nodes after rename+delete+append, got %d", len(after))
	}
	var subs []subscriptionView
	f.call("GET", "/api/subscriptions", nil, 200, &subs)
	if len(subs) != 1 || subs[0].RelayCount != 4 {
		t.Fatalf("expected RelayCount=4, got %+v", subs)
	}
}

func TestDuplicateExitIPDetection(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	proxy := fixtureProxy(t, "http")
	port := func() string {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	dir := t.TempDir()
	r, err := startRelay(f.app.store, dir, port())
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	r.resolve = func(context.Context, upstream) (string, error) { return proxy, nil }
	if err := r.startWireGuard(f.app.store, dir, port()); err != nil {
		t.Fatal(err)
	}
	f.app.relay = r
	f.app.exitIPProbe = func(_ context.Context, rt relayRoute) (string, error) {
		switch rt.Upstream.User {
		case "a1", "a2", "b1":
			return "203.0.113.10", nil
		default:
			return "203.0.113.99", nil
		}
	}

	f.call("POST", "/api/relays", relayInput{
		Name: "啊键", Mode: "http", Minutes: 0, Tags: []string{"啊键"},
		Text: "a1:fixture-secret@proxy.test:1234\na2:fixture-secret@proxy.test:1234\na3:fixture-secret@proxy.test:1234",
	}, 200, nil)
	f.call("POST", "/api/relays", relayInput{
		Name: "剑兴", Mode: "http", Minutes: 0, Tags: []string{"剑兴"},
		Text: "b1:fixture-secret@proxy.test:1234",
	}, 200, nil)

	var checkRes struct {
		Checked int `json:"checked"`
		Failed  int `json:"failed"`
	}
	f.call("POST", "/api/nodes/check-exit-ips", map[string]any{}, 200, &checkRes)
	if checkRes.Checked != 4 || checkRes.Failed != 0 {
		t.Fatalf("unexpected check-exit-ips result: %+v", checkRes)
	}

	type adminNode struct {
		ID              int64    `json:"id"`
		Name            string   `json:"name"`
		ExitIP          string   `json:"exitIp"`
		DuplicateIPWith []string `json:"duplicateIpWith"`
	}
	var adminNodes []adminNode
	f.call("GET", "/api/nodes", nil, 200, &adminNodes)
	byName := map[string]adminNode{}
	for _, n := range adminNodes {
		byName[n.Name] = n
	}
	if byName["啊键-01"].ExitIP != "203.0.113.10" || len(byName["啊键-01"].DuplicateIPWith) != 2 {
		t.Fatalf("expected 啊键-01 to collide with 2 peers, got %+v", byName["啊键-01"])
	}
	if len(byName["啊键-03"].DuplicateIPWith) != 0 {
		t.Fatalf("expected 啊键-03 to have no IP collision, got %+v", byName["啊键-03"])
	}

	// Create sub-admin portal scoped strictly to ["啊键"] and verify tag privacy in duplicateIpWith.
	var portal struct {
		ID   int64  `json:"id"`
		Slug string `json:"slug"`
	}
	f.call("POST", "/api/sub-admins", map[string]any{
		"name": "啊键子页", "tags": []string{"啊键"}, "password": "secret123",
	}, 201, &portal)
	// Login to portal
	portalLogin := f.call("POST", "/p/"+portal.Slug+"/api/login", map[string]any{"password": "secret123"}, 200, nil)
	var portalCookie string
	for _, c := range portalLogin.Result().Cookies() {
		if c.Name == portalCookieName {
			portalCookie = c.String()
		}
	}
	if portalCookie == "" {
		t.Fatal("missing portal cookie")
	}
	// Verify portal node list shows "啊键-02" + "其他分组节点" (never leaking "剑兴-01")
	req, _ := http.NewRequest("GET", "/p/"+portal.Slug+"/api/nodes", nil)
	req.Header.Set("Cookie", portalCookie)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("portal nodes status %d: %s", rec.Code, rec.Body.String())
	}
	var pNodes []adminNode
	if err := json.Unmarshal(rec.Body.Bytes(), &pNodes); err != nil {
		t.Fatal(err)
	}
	for _, n := range pNodes {
		if n.Name == "啊键-01" {
			joined := strings.Join(n.DuplicateIPWith, ",")
			if !strings.Contains(joined, "啊键-02") || !strings.Contains(joined, "其他分组节点") || strings.Contains(joined, "剑兴") {
				t.Fatalf("unexpected portal duplicateIpWith for 啊键-01: %v", n.DuplicateIPWith)
			}
		}
	}
}

func TestCustomRotateBatchDeleteAndPortalPrimaryTags(t *testing.T) {
	// 1. Test parsing host:port:user:pass:rotateURL
	u1, ok := parseUpstream("proxy.test:1234:alice:sec:ret:https://rot.example.com/change?id=1")
	if !ok || u1.Host != "proxy.test" || u1.Port != 1234 || u1.User != "alice" || u1.Password != "sec:ret" || u1.RotateURL != "https://rot.example.com/change?id=1" {
		t.Fatalf("unexpected parsed custom rotate upstream: %+v ok=%v", u1, ok)
	}
	if !strings.HasSuffix(u1.String(), ":https://rot.example.com/change?id=1") {
		t.Fatalf("upstream.String() lost rotateURL: %q", u1.String())
	}

	f := startTestApp(t)
	f.enroll()
	proxy := fixtureProxy(t, "http")
	port := func() string {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	dir := t.TempDir()
	r, err := startRelay(f.app.store, dir, port())
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	r.resolve = func(context.Context, upstream) (string, error) { return proxy, nil }
	if err := r.startWireGuard(f.app.store, dir, port()); err != nil {
		t.Fatal(err)
	}
	f.app.relay = r
	f.app.exitIPProbe = func(context.Context, relayRoute) (string, error) { return "198.51.100.22", nil }

	customHit := 0
	customSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		customHit++
		w.WriteHeader(200)
		w.Write([]byte(`{"success":true,"message":"rotated-custom"}`))
	}))
	defer customSrv.Close()
	f.app.rotateHTTP = customSrv.Client()

	// Create 2 nodes: first with custom RotateURL, second normal
	f.call("POST", "/api/relays", relayInput{
		Name: "测试组", Mode: "http", Minutes: 0, Tags: []string{"组A"},
		Text: fmt.Sprintf("proxy.test:1234:u1:fixture-secret:%s/ip1\nproxy.test:1234:u2:fixture-secret", customSrv.URL),
	}, 200, nil)

	type adminNode struct {
		ID       int64    `json:"id"`
		Name     string   `json:"name"`
		Upstream string   `json:"upstream"`
		Tags     []string `json:"tags"`
	}
	var nodes []adminNode
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
	if !strings.Contains(nodes[0].Upstream, customSrv.URL+"/ip1") {
		t.Fatalf("expected upstream exposed to admin with custom rotate URL, got %q", nodes[0].Upstream)
	}

	// Trigger single rotation on node 0 -> must hit customSrv!
	f.call("POST", fmt.Sprintf("/api/nodes/%d/rotate", nodes[0].ID), map[string]any{}, 200, nil)
	if customHit != 1 {
		t.Fatalf("expected custom rotate endpoint hit once, got %d", customHit)
	}
	// Edit existing node 1 to add a custom RotateURL -> rotating node 1 now hits customSrv too!
	f.call("PUT", fmt.Sprintf("/api/nodes/%d", nodes[1].ID), map[string]any{
		"name": nodes[1].Name, "tags": nodes[1].Tags, "rotateUrl": customSrv.URL + "/ip2",
	}, 200, nil)
	f.call("POST", fmt.Sprintf("/api/nodes/%d/rotate", nodes[1].ID), map[string]any{}, 200, nil)
	if customHit != 2 {
		t.Fatalf("expected edited node custom rotate endpoint hit, got %d", customHit)
	}

	// 2. Test sub-admin portal primary tag add / own-only delete & rename / convert to secondary
	var portal struct {
		ID   int64  `json:"id"`
		Slug string `json:"slug"`
	}
	f.call("POST", "/api/sub-admins", map[string]any{
		"name": "组A子页", "tags": []string{"组A"}, "password": "secret123",
	}, 201, &portal)
	loginResp := f.call("POST", "/p/"+portal.Slug+"/api/login", map[string]any{"password": "secret123"}, 200, nil)
	var portalCookie string
	for _, c := range loginResp.Result().Cookies() {
		if c.Name == portalCookieName {
			portalCookie = c.String()
		}
	}
	portalCall := func(method, path string, body any, want int, out any) {
		t.Helper()
		var buf io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			buf = strings.NewReader(string(b))
		}
		req, _ := http.NewRequest(method, "/p/"+portal.Slug+"/api"+path, buf)
		req.Header.Set("Cookie", portalCookie)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: status %d want %d: %s", method, path, rec.Code, want, rec.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Sub-admin portal CANNOT edit primary tags (only Admin can edit primary tags)
	portalCall("POST", "/nodes/primary-tags", map[string]any{
		"nodeIds": []int64{nodes[0].ID}, "mode": "add", "tags": []string{"越权标签"},
	}, 405, nil)
	// Sub-admin portal CAN edit secondary tags, and Admin sees them on Home Page
	portalCall("PUT", fmt.Sprintf("/nodes/%d/sub-tags", nodes[0].ID), map[string]any{
		"tags": []string{"子页备注1"},
	}, 200, nil)

	type portalNode struct {
		ID      int64    `json:"id"`
		Tags    []string `json:"tags"`
		SubTags []string `json:"subTags"`
	}
	var pNodes []portalNode
	portalCall("GET", "/nodes", nil, 200, &pNodes)
	if strings.Join(pNodes[0].Tags, ",") != "组A" || strings.Join(pNodes[0].SubTags, ",") != "子页备注1" {
		t.Fatalf("unexpected portal node tags/subTags: %+v", pNodes[0])
	}

	// 3. Test batch delete nodes
	var delRes struct {
		Deleted int `json:"deleted"`
	}
	f.call("POST", "/api/nodes/batch-delete", map[string]any{
		"nodeIds": []int64{nodes[0].ID, nodes[1].ID},
	}, 200, &delRes)
	if delRes.Deleted != 2 {
		t.Fatalf("expected deleted=2, got %d", delRes.Deleted)
	}
	var remaining []adminNode
	f.call("GET", "/api/nodes", nil, 200, &remaining)
	if len(remaining) != 0 {
		t.Fatalf("expected 0 remaining nodes after batch delete, got %d", len(remaining))
	}
	var subs []subscriptionView
	f.call("GET", "/api/subscriptions", nil, 200, &subs)
	if len(subs) != 0 {
		t.Fatalf("expected empty relay subscription auto-removed after batch delete, got %+v", subs)
	}
}

func TestExitIPv6PreferenceAndCollision(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	proxy := fixtureProxy(t, "http")
	port := func() string {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	dir := t.TempDir()
	r, err := startRelay(f.app.store, dir, port())
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	r.resolve = func(context.Context, upstream) (string, error) { return proxy, nil }
	if err := r.startWireGuard(f.app.store, dir, port()); err != nil {
		t.Fatal(err)
	}
	f.app.relay = r
	f.app.exitIPProbe = func(_ context.Context, rt relayRoute) (string, error) {
		switch rt.Upstream.User {
		case "v6a", "v6b":
			return "2607:fb90:4a29:b90e::1", nil
		default:
			return "172.58.115.48", nil
		}
	}

	f.call("POST", "/api/relays", relayInput{
		Name: "双栈测试", Mode: "http", Minutes: 0, Tags: []string{"移动"},
		Text: "v6a:fixture-secret@proxy.test:1234\nv6b:fixture-secret@proxy.test:1234\nv4only:fixture-secret@proxy.test:1234",
	}, 200, nil)
	f.call("POST", "/api/nodes/check-exit-ips", map[string]any{}, 200, nil)

	type nodeOut struct {
		Name            string   `json:"name"`
		URI             string   `json:"uri"`
		ExitIP          string   `json:"exitIp"`
		DuplicateIPWith []string `json:"duplicateIpWith"`
	}
	var nodes []nodeOut
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(nodes))
	}
	for _, n := range nodes {
		u, _ := url.Parse(n.URI)
		key := u.User.Username()
		switch n.Name {
		case "双栈测试-01":
			if n.ExitIP != "2607:fb90:4a29:b90e::1" || strings.Join(n.DuplicateIPWith, ",") != "双栈测试-02" || !r.isRouteIPv6(key) {
				t.Fatalf("unexpected v6a node: %+v ipv6=%v", n, r.isRouteIPv6(key))
			}
		case "双栈测试-03":
			if n.ExitIP != "172.58.115.48" || len(n.DuplicateIPWith) != 0 || r.isRouteIPv6(key) {
				t.Fatalf("unexpected v4only node: %+v ipv6=%v", n, r.isRouteIPv6(key))
			}
		}
	}

	// Verify active route tracking & automatic WG DNS cache flush when exit IP changes
	u0, _ := url.Parse(nodes[0].URI)
	key0 := u0.User.Username()
	r.markActive(key0)
	if active := r.activeRouteKeys(3 * time.Minute); !active[key0] {
		t.Fatalf("expected route %s to be marked active", key0)
	}
	var subs []subscriptionView
	f.call("GET", "/api/subscriptions", nil, 200, &subs)
	f.call("POST", fmt.Sprintf("/api/relays/%d/wireguard", subs[0].ID), map[string]int{"line": 1}, 200, nil)
	r.mu.Lock()
	var peer0 *wgPeer
	for _, p := range r.wg.peers {
		if p.route.Key == key0 {
			peer0 = p
			p.dnsMu.Lock()
			p.dnsCache["test-key"] = wgDNSCacheEntry{resp: []byte{1, 2, 3}, expires: time.Now().Add(time.Minute)}
			p.dnsMu.Unlock()
		}
	}
	r.mu.Unlock()
	if peer0 == nil {
		t.Fatal("expected wgPeer for key0")
	}
	// Simulate upstream auto-rotating IP on v6a -> active monitor probe must flush peer0.dnsCache!
	f.app.exitIPProbe = func(_ context.Context, rt relayRoute) (string, error) {
		if rt.Upstream.User == "v6a" {
			return "2607:fb90:4a29:b90e::9999", nil
		}
		return "172.58.115.48", nil
	}
	f.app.probeActiveRelayExitIPs(context.Background(), 3*time.Minute)
	peer0.dnsMu.Lock()
	remaining := len(peer0.dnsCache)
	peer0.dnsMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected wgPeer dnsCache flushed on IP change, still had %d entries", remaining)
	}
}
