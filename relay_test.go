package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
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
	f.call("POST", "/api/relays", relayInput{Name: "invalid", Minutes: 5, Mode: "auto", Text: strings.Repeat("bad\n", 13)}, 400, nil)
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
	in := relayInput{Name: "临时测试", Mode: "auto", Minutes: 15, Text: "bad\nhttp.test:1111:alpha:fixture-secret\r\n\nbeta:fixture-secret@socks.test:1111\nalpha:fixture-secret@http.test:1111\nhttp.test:1111:gamma:fixture-secret\nhttp.test:1111:bad:wrong"}
	resp := f.call("POST", "/api/relays", in, 200, &result)
	if strings.Contains(resp.Body.String(), "fixture-secret") || result.ID == 0 || result.Added != 3 || len(result.Results) != 6 || !result.Results[3].Duplicate || result.Results[2].Kind != "socks5" || result.Results[1].Kind != "http" || result.Results[5].Reason == "" {
		t.Fatal("batch result", resp.Body)
	}
	var subs []subscriptionView
	f.call("GET", "/api/subscriptions", nil, 200, &subs)
	if len(subs) != 1 || subs[0].Mode != "relay" || subs[0].RelayCount != 3 {
		t.Fatal("relay subscription missing")
	}
	sub := subs[0]
	path := fmt.Sprintf("/api/subscriptions/%d", sub.ID)
	f.call("PUT", path, map[string]any{"name": "override", "mode": "all"}, 404, nil)
	f.call("POST", "/api/subscriptions", map[string]any{"name": "all", "mode": "all"}, 201, nil)
	f.call("GET", "/api/subscriptions", nil, 200, &subs)
	if f.call("GET", subs[0].V2RayNURL, nil, 200, nil).Body.Len() != 0 {
		t.Fatal("relay leaked to normal subscription")
	}
	in.ID = sub.ID
	in.Text = "http.test:1111:alpha:fixture-secret\nhttp.test:1111:delta:fixture-secret"
	f.call("POST", "/api/relays", in, 200, &result)
	if result.Added != 1 || result.ID != sub.ID {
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
		if resp.Header().Get("X-RXControl-Nodes") != "4" {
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
	for index, user := range []string{"alpha", "beta", "gamma", "delta"} {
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
