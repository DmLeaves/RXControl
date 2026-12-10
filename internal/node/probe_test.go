package node

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

func TestProbeSkipsUnsupportedEndpoints(t *testing.T) {
	for _, link := range []string{
		"trojan://fixture@127.0.0.1:443",
		"hysteria2://fixture@[::ffff:10.0.0.1]:443",
		"trojan://fixture@api.localhost.:443",
		"trojan://fixture@service.home.arpa:443",
		"hysteria2://fixture@8.8.8.8:443,5000-6000",
		"hysteria2://fixture@8.8.8.8:443?obfs=salamander&obfs-password=test",
		"tuic://" + testUUID + ":fixture@8.8.8.8:443?disable_sni=true",
		"hysteria2://fixture@8.8.8.8:443?insecure=1&pinSHA256=bad",
		"vless://" + testUUID + "@8.8.8.8:443?type=kcp",
	} {
		profile, err := Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err = profile.Probe(ctx)
		cancel()
		if !errors.Is(err, ErrProbeUnsupported) {
			t.Fatalf("expected skip for %s: %v", profile.Scheme, err)
		}
	}
}

func TestVetProbeAddresses(t *testing.T) {
	for _, literal := range []string{
		"0.0.0.1", "127.0.0.1", "10.10.10.10", "172.16.0.1", "192.168.0.1",
		"169.254.169.254", "100.64.0.1", "168.63.129.16",
		"192.0.2.99", "198.18.0.1", "198.51.100.9", "203.0.113.3", "224.0.0.1", "240.0.0.1",
		"::1", "fe80::1%lan", "fd00:ec2::254", "::ffff:192.168.0.1", "64:ff9b::7f00:1",
		"2001::1", "2001:db8::1", "2002:7f00:1::", "3fff::1",
	} {
		// A mixed DNS answer is skipped, even if it includes a public address.
		_, err := vetProbeAddresses([]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr(literal)})
		if !errors.Is(err, ErrProbeUnsupported) {
			t.Errorf("did not reject %s: %v", literal, err)
		}
	}
	if out, err := vetProbeAddresses([]netip.Addr{
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700::1111"), netip.MustParseAddr("::ffff:1.1.1.1"),
	}); err != nil || len(out) != 2 {
		t.Fatalf("public addresses weren't vetted and deduplicated: %v, %v", out, err)
	}
}

func TestProbeWithAddressRetainsOnlyPublicEndpoint(t *testing.T) {
	for _, tc := range []struct {
		link string
		ip   string
		want error
	}{
		{"hysteria2://fixture@1.1.1.1:443?obfs=salamander", "1.1.1.1", ErrProbeUnsupported},
		{"hysteria2://fixture@127.0.0.1:443?obfs=salamander", "", ErrProbeUnsupported},
		{"trojan://fixture@[::ffff:1.1.1.1]:443", "1.1.1.1", context.Canceled},
	} {
		profile, err := Parse(tc.link)
		if err != nil {
			t.Fatal(err)
		}
		// A canceled context avoids opening any sockets. The unsupported and
		// literal-address paths are still deterministic.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		latency, address, err := profile.ProbeWithAddress(ctx)
		var expected netip.Addr
		if tc.ip != "" {
			expected = netip.MustParseAddr(tc.ip)
		}
		if latency != 0 || address != expected || !errors.Is(err, tc.want) {
			t.Fatalf("address=%v latency=%v error=%v; want %v and %v", address, latency, err, expected, tc.want)
		}
	}
}

func TestProbeTCPConnect(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := probeTCP(ctx, listener.Addr().(*net.TCPAddr).AddrPort()); err != nil {
		t.Fatal(err)
	}
}

func TestProbeQUICUsesSNIAndCertificatePin(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"node.example"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(cert)
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		NextProtos: []string{"h3"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "node.example" {
				return nil, errors.New("客户端未发送所需的 SNI")
			}
			return &tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: key}, nil
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	endpoint := listener.Addr().(*net.UDPAddr).AddrPort()
	for _, item := range []struct {
		name, pin, insecure string
		ok                  bool
	}{
		{"pinned self-signed", hex.EncodeToString(fingerprint[:]), "1", true},
		{"wrong pin", strings.Repeat("0", 64), "1", false},
		{"untrusted CA", hex.EncodeToString(fingerprint[:]), "0", false},
	} {
		t.Run(item.name, func(t *testing.T) {
			profile, err := Parse("hysteria2://fixture@" + endpoint.String() +
				"?sni=node.example&alpn=h3&insecure=" + item.insecure + "&pinSHA256=" + item.pin)
			if err != nil {
				t.Fatal(err)
			}
			config, err := profile.probeTransport()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			// Exercise the transport on loopback without weakening the public-only
			// policy in Profile.Probe.
			if err := probeQUIC(ctx, endpoint, config); (err == nil) != item.ok {
				t.Fatalf("expected success %v, got %v", item.ok, err)
			}
		})
	}
}
