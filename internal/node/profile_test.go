package node

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
)

const testUUID = "1b11653a-1d12-49c4-89ad-2b720825cc68"

func TestProfileClashConversion(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	hy2Fingerprint := strings.Repeat("ab", 32)
	vmess := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"老名字","add":"vm.example","port":443,"id":"` +
		testUUID + `","aid":"0","scy":"auto","net":"ws","type":"none","host":"edge.example","path":"/ws","tls":"tls","sni":"tls.example","fp":"firefox"}`))
	ss := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pa:ss"))
	for _, test := range []struct {
		name, uri string
		want      map[string]any
	}{
		{"VLESS REALITY", "vless://" + testUUID + "@[2001:db8::1]:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=real.example&fp=chrome&pbk=" + key + "&sid=12ab#Raw", map[string]any{
			"type": "vless", "server": "2001:db8::1", "uuid": testUUID, "flow": "xtls-rprx-vision",
			"tls": true, "servername": "real.example", "client-fingerprint": "chrome",
			"reality-opts": map[string]any{"public-key": key, "short-id": "12ab"},
		}},
		{"VLESS gRPC", "vless://" + testUUID + "@vless.example:443?type=grpc&serviceName=edge&security=tls", map[string]any{
			"network": "grpc", "grpc-opts": map[string]any{"grpc-service-name": "edge"},
		}},
		{"VLESS XHTTP", "vless://" + testUUID + "@vless.example:443?type=xhttp&path=%2Fgateway&mode=packet-up&host=host.example&security=tls", map[string]any{
			"network": "xhttp", "xhttp-opts": map[string]any{"path": "/gateway", "host": "host.example", "mode": "packet-up"},
		}},
		{"VMess WebSocket", "vmess://" + vmess, map[string]any{
			"type": "vmess", "uuid": testUUID, "alterId": 0, "cipher": "auto", "tls": true,
			"network": "ws", "ws-opts": map[string]any{"path": "/ws", "headers": map[string]string{"Host": "edge.example"}},
			"servername": "tls.example", "client-fingerprint": "firefox",
		}},
		{"Trojan", "trojan://abc:def@trojan.example?sni=tls.example#Trojan", map[string]any{
			"type": "trojan", "password": "abc:def", "port": 443, "sni": "tls.example",
		}},
		{"Shadowsocks SIP002", "ss://" + ss + "@ss.example:8388#SS", map[string]any{
			"type": "ss", "cipher": "aes-128-gcm", "password": "pa:ss", "port": 8388,
		}},
		{"Shadowsocks legacy", "ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:abc;123@[2001:db8::2]:8388")), map[string]any{
			"type": "ss", "cipher": "chacha20-ietf-poly1305", "password": "abc;123", "server": "2001:db8::2",
		}},
		{"Hysteria2 pin", "hy2://test:password@hop.example:5596,6000-6096/?insecure=1&pinSHA256=" + hy2Fingerprint + "&sni=tls.example&obfs=salamander&obfs-password=obfs#Hysteria2", map[string]any{
			"type": "hysteria2", "server": "hop.example", "port": 5596, "ports": "5596,6000-6096",
			"password": "test:password", "fingerprint": hy2Fingerprint, "skip-cert-verify": true,
			"sni": "tls.example", "obfs": "salamander", "obfs-password": "obfs",
		}},
		{"TUIC", "tuic://" + testUUID + ":pass@tuic.example:443/?congestion_control=cubic&udp_relay_mode=native&sni=tls.example&alpn=h3", map[string]any{
			"type": "tuic", "uuid": testUUID, "password": "pass", "congestion-controller": "cubic",
			"udp-relay-mode": "native", "sni": "tls.example", "alpn": []string{"h3"},
		}},
		{"AnyTLS", "anytls://test%40credential@any.example:443/?sni=tls.example", map[string]any{
			"type": "anytls", "password": "test@credential", "sni": "tls.example",
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			profile, err := Parse(test.uri)
			if err != nil {
				t.Fatal(err)
			}
			if profile.Share(profile.Name) != test.uri {
				t.Fatal("original link was rewritten")
			}
			m := "新名字 #1"
			renamed, err := Parse(profile.Share(m))
			if err != nil || renamed.Name != m {
				t.Fatal("renamed link does not carry the selected alias", err)
			}
			proxy, err := profile.Clash(m)
			if err != nil {
				t.Fatal(err)
			}
			if proxy["name"] != m {
				t.Error("Mihomo config did not use the selected alias")
			}
			for k, v := range test.want {
				if !reflect.DeepEqual(proxy[k], v) {
					t.Errorf("unexpected %s value, got %#v", k, proxy[k])
				}
			}
		})
	}
}

func TestUnsupportedClashParametersKeepShare(t *testing.T) {
	for _, raw := range []string{
		"hysteria2://secret@example.test:443?insecure=1&pinSHA256=bad",
		"hysteria2://secret@example.test:443?insecure=1&pinSHA256=",
		"vless://" + testUUID + "@example.test:443?security=tls&type=kcp",
		"trojan://secret@example.test:443?insecure=1&pcs=certificate-value",
		"ss://aes-128-gcm:secret@example.test:443?plugin=unsupported",
		"vless://" + testUUID + "@example.test:443?security=tls&type=grpc&mode=multi",
	} {
		profile, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := profile.Clash("")
		if err == nil || proxy != nil || profile.Share("") != raw {
			t.Fatal("unsupported option did not preserve v2rayN-only export")
		}
	}
}

func TestParseErrorsHideCredentials(t *testing.T) {
	for _, raw := range []string{
		"hysteria2://private-password@host.example:bogus",
		"hysteria2://private-password@host.example:443?insecure=1&insecure=0",
		"hysteria2://private-password@host.example:443/path",
		"vmess://private-password",
		"trojan://private-password@host.example:0",
		"unknown://private-password",
		"hysteria2://private-password@host.example:6000-5999",
	} {
		if _, err := Parse(raw); err == nil || strings.Contains(err.Error(), "private-password") {
			t.Fatal("expected a sanitized parse error")
		}
	}
}
