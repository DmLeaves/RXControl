package node

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	quic "github.com/apernet/quic-go"
)

// ErrProbeUnsupported distinguishes an intentionally skipped node from a failed probe.
var ErrProbeUnsupported = errors.New("此节点不支持传输探测")

// Probe measures a TCP connect or a QUIC/TLS handshake to the node endpoint.
// It does not authenticate to the proxy or open an application stream.
func (p Profile) Probe(ctx context.Context) (time.Duration, error) {
	latency, _, err := p.probe(ctx, false)
	return latency, err
}

// ProbeWithAddress runs a transport probe and returns its public endpoint.
// When the transport fails or is unsupported, it returns the first vetted
// address for metadata lookup. DNS failures and skipped addresses return no IP.
func (p Profile) ProbeWithAddress(ctx context.Context) (time.Duration, netip.Addr, error) {
	return p.probe(ctx, true)
}

func (p Profile) probe(ctx context.Context, resolveUnsupported bool) (time.Duration, netip.Addr, error) {
	if p.Port < 1 || p.Port > 65535 || !ValidServer(p.Server) {
		return 0, netip.Addr{}, fmt.Errorf("%w：地址或端口无效", ErrProbeUnsupported)
	}
	config, transportErr := p.probeTransport()
	if transportErr != nil && !resolveUnsupported {
		return 0, netip.Addr{}, transportErr
	}
	addresses, err := LookupProbeAddresses(ctx, p.Server)
	if err != nil {
		return 0, netip.Addr{}, err
	}
	firstAddress := addresses[0]
	if transportErr != nil {
		return 0, firstAddress, transportErr
	}
	for i, address := range addresses {
		if ctx.Err() != nil {
			return 0, firstAddress, ctx.Err()
		}
		attempt, cancel := ctx, func() {}
		// Let other addresses use part of the caller's timeout if one route stalls.
		if deadline, ok := ctx.Deadline(); ok && i+1 < len(addresses) {
			attempt, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(addresses)-i))
		}
		endpoint := netip.AddrPortFrom(address, uint16(p.Port))
		started := time.Now()
		if config == nil {
			err = probeTCP(attempt, endpoint)
		} else {
			err = probeQUIC(attempt, endpoint, config)
		}
		cancel()
		if err == nil {
			return time.Since(started), address, nil
		}
	}
	return 0, firstAddress, err
}

func (p Profile) probeTransport() (*tls.Config, error) {
	network := firstNonEmpty(p.query.Get("type"), p.query.Get("network"), p.vmessValue("net"))
	network = strings.ToLower(network)
	switch p.Scheme {
	case "vless", "vmess", "trojan", "ss", "anytls":
		if oneOf(network, "", "tcp", "raw", "ws", "httpupgrade", "http", "h2", "grpc", "xhttp", "splithttp") &&
			!p.hasOptions("plugin", "plugin-opts") {
			return nil, nil
		}
		return nil, fmt.Errorf("%w：仅探测 TCP 传输", ErrProbeUnsupported)
	case "hysteria2", "tuic":
		if !oneOf(network, "", "udp", "quic", "h3") || p.ports != "" ||
			p.hasOptions("obfs", "obfs-password", "realm", "realm-opts", "ech", "ech-opts", "mport", "ports", "ip",
				"ca", "ca-path", "cert", "certificate", "pcs", "vcn", "verifypeercertbyname",
				"pinnedpeercertsha256", "pinnedpeercertificatechainsha256") {
			return nil, fmt.Errorf("%w：仅探测直连 QUIC", ErrProbeUnsupported)
		}
		return p.probeTLSConfig()
	default:
		return nil, ErrProbeUnsupported
	}
}

func (p Profile) probeTLSConfig() (*tls.Config, error) {
	q := p.query.Get
	disableSNI, err := optionBool(q, "disable_sni", "disable-sni")
	if err != nil || disableSNI {
		return nil, fmt.Errorf("%w：无法使用此 QUIC SNI 设置", ErrProbeUnsupported)
	}
	serverName := strings.TrimSuffix(firstNonEmpty(q("sni"), q("servername"), p.Server), ".")
	if !ValidServer(serverName) || strings.Contains(serverName, "%") {
		return nil, fmt.Errorf("%w：QUIC SNI 无效", ErrProbeUnsupported)
	}
	alpn := splitList(firstNonEmpty(q("alpn"), "h3"))
	if len(alpn) == 0 {
		return nil, fmt.Errorf("%w：QUIC ALPN 无效", ErrProbeUnsupported)
	}
	for _, protocol := range alpn {
		if len(protocol) > 255 || !validCredential(protocol) {
			return nil, fmt.Errorf("%w：QUIC ALPN 无效", ErrProbeUnsupported)
		}
	}
	insecure, err := optionBool(q, "insecure", "allowinsecure", "allow_insecure", "skip-cert-verify")
	if err != nil {
		return nil, fmt.Errorf("%w：QUIC TLS 校验设置无效", ErrProbeUnsupported)
	}
	pin, err := certificatePin(q)
	if err != nil || p.query.Has("pinsha256") && pin == "" {
		return nil, fmt.Errorf("%w：QUIC 证书指纹无效", ErrProbeUnsupported)
	}
	config := &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: serverName, NextProtos: alpn,
		// Honor the link's explicit trust policy. An Rx-ui self-signed link skips
		// public CA verification and still must match its pinned leaf certificate.
		InsecureSkipVerify: insecure,
	}
	if pin != "" {
		expected, _ := hex.DecodeString(pin)
		config.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("QUIC 服务器未发送证书")
			}
			actual := sha256.Sum256(state.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(actual[:], expected) != 1 {
				return errors.New("QUIC 证书指纹不匹配")
			}
			return nil
		}
	}
	return config, nil
}

func probeTCP(ctx context.Context, endpoint netip.AddrPort) error {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", endpoint.String())
	if err == nil {
		_ = conn.Close()
	}
	return err
}

func probeQUIC(ctx context.Context, endpoint netip.AddrPort, config *tls.Config) error {
	family := "udp6"
	if endpoint.Addr().Is4() {
		family = "udp4"
	}
	socket, err := net.ListenUDP(family, nil)
	if err != nil {
		return err
	}
	defer socket.Close()
	conn, err := quic.Dial(ctx, socket, net.UDPAddrFromAddrPort(endpoint), config, &quic.Config{
		MaxIncomingStreams: -1, MaxIncomingUniStreams: -1,
	})
	if err == nil {
		_ = conn.CloseWithError(0, "")
	}
	return err
}

// LookupProbeAddresses resolves a public endpoint and rejects non-public answers.
func LookupProbeAddresses(ctx context.Context, server string) ([]netip.Addr, error) {
	if literal, err := netip.ParseAddr(server); err == nil {
		return vetProbeAddresses([]netip.Addr{literal})
	}
	host := strings.TrimSuffix(strings.ToLower(server), ".")
	for _, suffix := range []string{"localhost", "local", "internal", "home.arpa", "invalid", "test", "example", "onion"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return nil, fmt.Errorf("%w：域名属于本地或保留用途", ErrProbeUnsupported)
		}
	}
	// An absolute DNS name avoids attaching local search suffixes. Subsequent
	// dial calls receive the vetted literal IP and cannot trigger another lookup.
	resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		return nil, err
	}
	return vetProbeAddresses(resolved)
}

func vetProbeAddresses(addresses []netip.Addr) ([]netip.Addr, error) {
	if len(addresses) == 0 {
		return nil, errors.New("节点域名未解析到地址")
	}
	unique := make([]netip.Addr, 0, len(addresses))
	seen := make(map[netip.Addr]struct{}, len(addresses))
	for _, raw := range addresses {
		address := raw.Unmap()
		if !IsPublicProbeAddress(raw) {
			return nil, fmt.Errorf("%w：地址属于私有或保留网段", ErrProbeUnsupported)
		}
		if _, ok := seen[address]; !ok {
			unique = append(unique, address)
			seen[address] = struct{}{}
		}
	}
	return unique, nil
}

var specialProbeNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"), // Azure's host virtual address.
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3ffe::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

// IsPublicProbeAddress reports whether an address may be used as a public probe endpoint.
func IsPublicProbeAddress(address netip.Addr) bool {
	if address.Zone() != "" {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() ||
		(address.Is6() && !ipv6GlobalUnicast.Contains(address)) {
		return false
	}
	for _, network := range specialProbeNetworks {
		if network.Contains(address) {
			return false
		}
	}
	return true
}
