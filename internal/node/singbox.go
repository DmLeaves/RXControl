package node

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
)

// ValidateCertificatePEM parses one or more PEM-encoded X.509 certificates,
// rejects any non-certificate blocks (such as private keys), and returns the
// normalized non-empty PEM lines together with the lowercase SHA-256 hex
// fingerprint of the leaf certificate.
func ValidateCertificatePEM(raw string) ([]string, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", errors.New("证书内容为空")
	}
	if len(trimmed) > 32*1024 {
		return nil, "", errors.New("证书内容过长")
	}
	rest := []byte(trimmed)
	var normalized []byte
	var leafHash string
	count := 0
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if len(strings.TrimSpace(string(rest))) != 0 {
				return nil, "", errors.New("证书 PEM 格式无效")
			}
			break
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, "", errors.New("仅允许上传公开的 X.509 证书 PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, "", errors.New("证书 X.509 内容无效")
		}
		if count == 0 {
			sum := sha256.Sum256(cert.Raw)
			leafHash = hex.EncodeToString(sum[:])
		}
		normalized = append(normalized, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
		count++
		if count > 8 {
			return nil, "", errors.New("证书链层级过多")
		}
	}
	if count == 0 {
		return nil, "", errors.New("未找到有效的 X.509 证书")
	}
	rawLines := strings.Split(strings.TrimSpace(string(normalized)), "\n")
	lines := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		line = strings.TrimRight(line, "\r")
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, leafHash, nil
}

// SingBoxOutbound converts the node profile into a sing-box 1.14+ outbound
// object tagged with tag. When certPEM is provided for a self-signed node,
// it pins the validated X.509 certificate directly without setting insecure.
func (p Profile) SingBoxOutbound(tag, certPEM string) (map[string]any, error) {
	if tag == "" {
		tag = "chain-exit"
	}
	out := map[string]any{
		"type":        p.Scheme,
		"tag":         tag,
		"server":      p.Server,
		"server_port": p.Port,
	}
	q := p.query.Get
	security := "tls"
	network := strings.ToLower(firstNonEmpty(q("type"), q("network")))

	switch p.Scheme {
	case "hysteria2":
		if p.hasOptions("realm", "realm-opts") {
			return nil, errors.New("暂不支持带 Hysteria2 Realm 的链式落地节点")
		}
		out["password"] = p.auth
		if p.ports != "" {
			delete(out, "server_port")
			out["server_ports"] = singBoxPortRanges(p.ports)
		}
		if obfs := q("obfs"); obfs != "" {
			pw := q("obfs-password")
			if obfs != "salamander" || !validCredential(pw) {
				return nil, errors.New("sing-box 仅支持 Hysteria2 salamander 混淆")
			}
			out["obfs"] = map[string]any{"type": "salamander", "password": pw}
		}
	case "vless":
		if !validUUID(p.auth) {
			return nil, errors.New("VLESS 链式落地节点需要有效 UUID")
		}
		out["uuid"] = p.auth
		security = strings.ToLower(q("security"))
		if flow := q("flow"); flow != "" {
			if flow != "xtls-rprx-vision" || (security != "tls" && security != "reality") {
				return nil, errors.New("sing-box 暂不支持此 VLESS flow")
			}
			out["flow"] = flow
		}
		if enc := q("encryption"); enc != "" && enc != "none" {
			return nil, errors.New("sing-box 暂不支持带扩展加密的 VLESS 节点")
		}
		if packet := strings.ToLower(q("packetencoding")); packet != "" {
			switch packet {
			case "packetaddr", "xudp":
				out["packet_encoding"] = packet
			case "packet":
				out["packet_encoding"] = "packetaddr"
			default:
				return nil, errors.New("不支持的 VLESS 封包格式")
			}
		}
	case "tuic":
		if p.secret == "" || !validUUID(p.auth) {
			return nil, errors.New("TUIC 链式落地节点需要有效 UUID 与密码")
		}
		out["uuid"] = p.auth
		out["password"] = p.secret
		cc := firstNonEmpty(q("congestion_control"), q("congestion-controller"), "cubic")
		if !oneOf(cc, "cubic", "new_reno", "bbr") {
			return nil, errors.New("TUIC 拥塞控制参数无效")
		}
		out["congestion_control"] = cc
		if mode := firstNonEmpty(q("udp_relay_mode"), q("udp-relay-mode")); mode != "" {
			if !oneOf(mode, "native", "quic") {
				return nil, errors.New("TUIC UDP 转发模式无效")
			}
			out["udp_relay_mode"] = mode
		}
		if zeroRTT, err := optionBool(q, "reduce_rtt", "reduce-rtt", "zero_rtt_handshake"); err != nil {
			return nil, err
		} else if zeroRTT {
			out["zero_rtt_handshake"] = true
		}
	case "anytls", "trojan":
		if !oneOf(strings.ToLower(q("security")), "", "tls") {
			return nil, errors.New("不支持此 TLS 安全模式")
		}
		out["password"] = p.auth
	case "ss":
		if p.hasOptions("plugin", "plugin-opts") {
			return nil, errors.New("暂不支持带插件的 Shadowsocks 链式落地节点")
		}
		out["type"] = "shadowsocks"
		out["method"] = p.auth
		out["password"] = p.secret
		return out, nil
	default:
		return nil, errors.New("不支持将此协议作为链式落地节点")
	}

	tlsCfg, err := p.singBoxTLS(security, certPEM, q)
	if err != nil {
		return nil, err
	}
	if tlsCfg != nil {
		out["tls"] = tlsCfg
	}
	transport, err := p.singBoxTransport(network, q)
	if err != nil {
		return nil, err
	}
	if transport != nil {
		out["transport"] = transport
	}
	return out, nil
}

func singBoxPortRanges(ports string) []string {
	parts := splitList(ports)
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		out = append(out, strings.ReplaceAll(part, "-", ":"))
	}
	return out
}

func (p Profile) singBoxTLS(security, certPEM string, q func(string) string) (map[string]any, error) {
	if security == "" || security == "none" || security == "false" {
		if strings.TrimSpace(certPEM) != "" {
			return nil, errors.New("未启用 TLS 的节点不能附带证书")
		}
		return nil, nil
	}
	if security != "tls" && security != "reality" {
		return nil, errors.New("不支持的 TLS 模式")
	}
	sni := firstNonEmpty(q("sni"), q("servername"), q("serverName"), p.Server)
	tlsObj := map[string]any{
		"enabled":     true,
		"server_name": sni,
	}
	if alpn := splitList(q("alpn")); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
	} else if p.Scheme == "tuic" {
		tlsObj["alpn"] = []string{"h3"}
	}

	insecure, err := optionBool(q, "insecure", "allowinsecure", "allowInsecure", "allow_insecure", "skip-cert-verify")
	if err != nil {
		return nil, err
	}
	pin, err := certificatePin(q)
	if err != nil {
		return nil, err
	}
	fp := q("fp")

	if security == "reality" {
		if p.Scheme != "vless" || insecure || pin != "" || strings.TrimSpace(certPEM) != "" {
			return nil, errors.New("VLESS REALITY 落地配置参数冲突")
		}
		key, err := decodeBase64(q("pbk"))
		if err != nil || len(key) != 32 {
			return nil, errors.New("REALITY 公钥无效")
		}
		shortID := q("sid")
		if _, err := hex.DecodeString(shortID); err != nil || len(shortID) > 16 {
			return nil, errors.New("REALITY Short ID 无效")
		}
		tlsObj["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": firstNonEmpty(fp, "chrome"),
		}
		tlsObj["reality"] = map[string]any{
			"enabled":    true,
			"public_key": base64.RawURLEncoding.EncodeToString(key),
			"short_id":   shortID,
		}
		return tlsObj, nil
	}

	if fp != "" {
		switch p.Scheme {
		case "vless", "trojan", "anytls":
			tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
	}

	if strings.TrimSpace(certPEM) != "" {
		lines, leafHash, err := ValidateCertificatePEM(certPEM)
		if err != nil {
			return nil, err
		}
		if pin != "" && leafHash != pin {
			return nil, errors.New("上报的自签证书与链接指纹 pinSHA256 不一致")
		}
		tlsObj["certificate"] = lines
		return tlsObj, nil
	}

	if insecure {
		tlsObj["insecure"] = true
	}
	return tlsObj, nil
}

func (p Profile) singBoxTransport(network string, q func(string) string) (map[string]any, error) {
	switch p.Scheme {
	case "hysteria2", "tuic":
		if oneOf(network, "", "udp", "quic", "h3") {
			return nil, nil
		}
		return nil, errors.New("QUIC 协议不支持此传输层")
	case "anytls":
		if oneOf(network, "", "tcp", "raw") {
			return nil, nil
		}
		return nil, errors.New("AnyTLS 不支持此传输层")
	}
	if oneOf(network, "", "tcp", "raw") {
		header := strings.ToLower(q("headertype"))
		if oneOf(header, "", "none") {
			return nil, nil
		}
		return nil, errors.New("暂不支持带自定义 TCP 头部的链式落地节点")
	}
	path := q("path")
	host := q("host")
	switch network {
	case "ws":
		tr := map[string]any{"type": "ws", "path": firstNonEmpty(path, "/")}
		if host != "" {
			tr["headers"] = map[string]string{"Host": host}
		}
		return tr, nil
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade", "path": firstNonEmpty(path, "/")}
		if host != "" {
			tr["host"] = host
		}
		return tr, nil
	case "grpc":
		service := strings.TrimPrefix(firstNonEmpty(q("servicename"), q("serviceName"), path), "/")
		return map[string]any{"type": "grpc", "service_name": service}, nil
	case "http", "h2":
		tr := map[string]any{"type": "http", "path": firstNonEmpty(path, "/")}
		if hosts := splitList(host); len(hosts) > 0 {
			tr["host"] = hosts
		}
		return tr, nil
	default:
		return nil, errors.New("暂不支持此传输层作为链式落地节点")
	}
}
