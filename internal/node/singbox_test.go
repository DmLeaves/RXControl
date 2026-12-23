package node

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

func generateTestCertPEM(t *testing.T, dnsName string) (string, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	privBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes}))
	sum := sha256.Sum256(der)
	return certPEM, keyPEM, hex.EncodeToString(sum[:])
}

func TestSingBoxOutboundSelfSignedHysteria2PinsCert(t *testing.T) {
	certPEM, keyPEM, pin := generateTestCertPEM(t, "tls")
	uri := fmt.Sprintf("hysteria2://my-secret@exit.example.org:34567/?sni=tls&insecure=1&pinSHA256=%s#Exit", pin)
	profile, err := Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	out, err := profile.SingBoxOutbound("chain-exit", certPEM)
	if err != nil {
		t.Fatal(err)
	}
	if out["type"] != "hysteria2" || out["tag"] != "chain-exit" || out["server"] != "exit.example.org" || out["server_port"] != 34567 || out["password"] != "my-secret" {
		t.Fatalf("unexpected outbound base fields: %#v", out)
	}
	tlsCfg := out["tls"].(map[string]any)
	if tlsCfg["insecure"] != nil {
		t.Fatalf("pinned certificate outbound must not set insecure: %#v", tlsCfg)
	}
	certLines, ok := tlsCfg["certificate"].([]string)
	if !ok || len(certLines) < 2 || certLines[0] != "-----BEGIN CERTIFICATE-----" {
		t.Fatalf("expected PEM certificate lines, got %#v", tlsCfg["certificate"])
	}

	// Reject mismatched certificate fingerprint
	otherCert, _, _ := generateTestCertPEM(t, "tls")
	if _, err := profile.SingBoxOutbound("chain-exit", otherCert); err == nil {
		t.Fatal("expected pinSHA256 mismatch error")
	}

	// Reject private key material in certPEM
	if _, _, err := ValidateCertificatePEM(certPEM + "\n" + keyPEM); err == nil {
		t.Fatal("expected private key rejection")
	}
}

func TestSingBoxOutboundProtocols(t *testing.T) {
	cases := []struct {
		name string
		uri  string
		kind string
	}{
		{
			name: "vless-reality",
			uri:  "vless://bf000d23-0752-40b4-affe-68f7707a9661@203.0.113.10:28443?encryption=none&flow=xtls-rprx-vision&security=reality&type=tcp&fp=chrome&sni=www.microsoft.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123456789abcdef#RealityExit",
			kind: "vless",
		},
		{
			name: "tuic",
			uri:  "tuic://bf000d23-0752-40b4-affe-68f7707a9661:tuic-pass@exit.example.org:29443/?sni=exit.example.org&alpn=h3&congestion_control=cubic#TuicExit",
			kind: "tuic",
		},
		{
			name: "anytls",
			uri:  "anytls://anytls-secret@exit.example.org:30443/?sni=exit.example.org#AnyTLSExit",
			kind: "anytls",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse(tc.uri)
			if err != nil {
				t.Fatal(err)
			}
			out, err := p.SingBoxOutbound("chain-exit", "")
			if err != nil {
				t.Fatal(err)
			}
			if out["type"] != tc.kind || out["tag"] != "chain-exit" {
				t.Fatalf("unexpected outbound: %#v", out)
			}
			if tc.kind == "vless" {
				tlsCfg := out["tls"].(map[string]any)
				reality := tlsCfg["reality"].(map[string]any)
				if !strings.HasPrefix(reality["public_key"].(string), "AAAA") || out["flow"] != "xtls-rprx-vision" {
					t.Fatalf("unexpected reality fields: %#v", out)
				}
			}
		})
	}
}
