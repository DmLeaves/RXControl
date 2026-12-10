package node

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// Clash returns the corresponding Mihomo proxy. Configurations whose
// semantics cannot be represented remain available through Share.
func (p Profile) Clash(name string) (map[string]any, error) {
	proxy := map[string]any{
		"name": firstNonEmpty(name, p.Name), "type": p.Scheme,
		"server": p.Server, "port": p.Port, "udp": true,
	}
	q := p.query.Get
	security := "tls"
	network := firstNonEmpty(q("type"), q("network"))
	header := q("headertype")
	path, host := q("path"), q("host")
	switch p.Scheme {
	case "ss":
		if p.hasOptions("plugin", "plugin-opts", "uot") {
			return nil, errors.New("Clash 暂不转换带插件或特殊传输的 Shadowsocks 节点")
		}
		switch p.auth {
		case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
			"xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
			"2022-blake3-chacha20-poly1305", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
			"aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "chacha20-ietf", "chacha20",
			"rc4-md5", "none":
			proxy["cipher"] = p.auth
		default:
			return nil, errors.New("Clash 暂不转换此 Shadowsocks 加密方式")
		}
		proxy["password"] = p.secret
		return proxy, nil
	case "vmess":
		q = p.vmessValue
		if !validUUID(p.auth) {
			return nil, errors.New("Clash 需要有效的 VMess UUID")
		}
		aid, err := strconv.ParseUint(firstNonEmpty(q("aid"), "0"), 10, 16)
		if err != nil {
			return nil, errors.New("VMess alterId 无效")
		}
		cipher := firstNonEmpty(q("scy"), "auto")
		switch cipher {
		case "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero":
		default:
			return nil, errors.New("Clash 暂不转换此 VMess 加密方式")
		}
		proxy["uuid"], proxy["alterId"], proxy["cipher"] = p.auth, int(aid), cipher
		security = strings.ToLower(q("tls"))
		network, header, path, host = q("net"), q("type"), q("path"), q("host")
	case "vless":
		if !validUUID(p.auth) {
			return nil, errors.New("Clash 需要有效的 VLESS UUID")
		}
		proxy["uuid"] = p.auth
		security = strings.ToLower(q("security"))
		if flow := q("flow"); flow != "" {
			if flow != "xtls-rprx-vision" || (security != "tls" && security != "reality") {
				return nil, errors.New("Clash 暂不转换此 VLESS flow")
			}
			proxy["flow"] = flow
		}
		if encryption := q("encryption"); encryption != "" && encryption != "none" {
			return nil, errors.New("Clash 暂不转换带扩展加密的 VLESS 节点")
		}
		if packet := strings.ToLower(q("packetencoding")); packet != "" {
			switch packet {
			case "packetaddr", "packet", "xudp":
				proxy["packet-encoding"] = packet
			default:
				return nil, errors.New("Clash 暂不转换此 VLESS 封包格式")
			}
		}
	case "trojan", "anytls":
		if !oneOf(q("security"), "", "tls") {
			return nil, errors.New("Clash 暂不转换此 TLS 方式")
		}
		proxy["password"] = p.auth
	case "hysteria2":
		if p.hasOptions("realm", "realm-opts") {
			return nil, errors.New("Clash 暂不转换使用 Hysteria2 Realm 的节点")
		}
		proxy["password"] = p.auth
		if p.ports != "" {
			proxy["ports"] = p.ports
		}
		if obfs := q("obfs"); obfs != "" {
			password := q("obfs-password")
			if !oneOf(obfs, "salamander", "gecko") || !validCredential(password) {
				return nil, errors.New("Hysteria2 混淆方式或密码无效")
			}
			proxy["obfs"], proxy["obfs-password"] = obfs, password
		} else if q("obfs-password") != "" {
			return nil, errors.New("Hysteria2 缺少混淆方式")
		}
	case "tuic":
		if p.secret == "" {
			proxy["token"] = p.auth
		} else {
			if !validUUID(p.auth) {
				return nil, errors.New("Clash 需要有效的 TUIC UUID")
			}
			proxy["uuid"], proxy["password"] = p.auth, p.secret
		}
		if cc := firstNonEmpty(q("congestion_control"), q("congestion-controller")); cc != "" {
			if !oneOf(cc, "bbr", "cubic", "new_reno") {
				return nil, errors.New("TUIC 拥塞控制方式无效")
			}
			proxy["congestion-controller"] = cc
		}
		if mode := firstNonEmpty(q("udp_relay_mode"), q("udp-relay-mode")); mode != "" {
			if !oneOf(mode, "native", "quic") {
				return nil, errors.New("TUIC UDP 转发方式无效")
			}
			proxy["udp-relay-mode"] = mode
		}
		for key, aliases := range map[string][]string{
			"disable-sni": {"disable_sni", "disable-sni"},
			"reduce-rtt":  {"reduce_rtt", "reduce-rtt", "zero_rtt_handshake"},
		} {
			value, err := optionBool(q, aliases...)
			if err != nil {
				return nil, err
			}
			if value {
				proxy[key] = true
			}
		}
	default:
		return nil, errors.New("Clash 不支持此节点协议")
	}
	if err := p.setTLS(proxy, security, q); err != nil {
		return nil, err
	}
	if err := p.setTransport(proxy, network, header, path, host, q); err != nil {
		return nil, err
	}
	return proxy, nil
}

func (p Profile) setTLS(proxy map[string]any, security string, q func(string) string) error {
	// These options require extra trustworthy material or a client-specific parser.
	if p.hasOptions("ech", "ech-opts", "ca", "ca-path", "cert", "certificate", "pqv", "pcs", "vcn",
		"pinnedpeercertsha256", "pinnedpeercertificatechainsha256", "verifypeercertbyname") {
		return errors.New("Clash 暂不转换此节点的证书或加密扩展")
	}
	if p.query.Has("pinsha256") && q("pinsha256") == "" {
		return errors.New("证书指纹不能为空")
	}
	if security == "" || security == "none" || security == "false" {
		if p.hasOptions("pinsha256", "fingerprint") {
			return errors.New("证书指纹需要 TLS")
		}
		return nil
	}
	if security != "tls" && security != "reality" {
		return errors.New("Clash 暂不转换此 TLS 方式")
	}
	sniKey := "sni"
	if p.Scheme == "vless" || p.Scheme == "vmess" {
		proxy["tls"] = true
		sniKey = "servername"
	}
	if sni := firstNonEmpty(q("sni"), q("servername"), q("serverName")); sni != "" {
		setIf(proxy, sniKey, sni)
	}
	if alpn := splitList(q("alpn")); len(alpn) != 0 {
		proxy["alpn"] = alpn
	}
	insecure, err := optionBool(q, "insecure", "allowinsecure", "allowInsecure", "allow_insecure", "skip-cert-verify")
	if err != nil {
		return err
	}
	pin, err := certificatePin(q)
	if err != nil {
		return err
	}
	fp := q("fp")
	if security == "reality" {
		if p.Scheme != "vless" || insecure || pin != "" {
			return errors.New("Clash 暂不转换此 REALITY 配置")
		}
		key, err := decodeBase64(q("pbk"))
		if err != nil || len(key) != 32 {
			return errors.New("REALITY 公钥无效")
		}
		shortID := q("sid")
		if _, err := hex.DecodeString(shortID); err != nil || len(shortID) > 16 {
			return errors.New("REALITY short ID 无效")
		}
		// Mihomo expects the URL-safe, unpadded key form used in VLESS share links.
		proxy["reality-opts"] = map[string]any{"public-key": base64.RawURLEncoding.EncodeToString(key), "short-id": shortID}
		fp = firstNonEmpty(fp, "chrome")
	}
	if fp != "" {
		switch p.Scheme {
		case "vless", "vmess", "trojan", "anytls":
			proxy["client-fingerprint"] = fp
		}
	}
	if insecure {
		proxy["skip-cert-verify"] = true
	}
	setIf(proxy, "fingerprint", pin)
	return nil
}

func certificatePin(q func(string) string) (string, error) {
	var pin string
	for _, key := range []string{"pinsha256", "pinSHA256", "fingerprint"} {
		if value := q(key); value != "" {
			normalized := strings.ToLower(strings.ReplaceAll(value, ":", ""))
			decoded, err := hex.DecodeString(normalized)
			if err != nil || len(decoded) != 32 {
				return "", errors.New("证书指纹须为 SHA-256 十六进制值")
			}
			if pin != "" && pin != normalized {
				return "", errors.New("证书指纹参数冲突")
			}
			pin = normalized
		}
	}
	return pin, nil
}

func (p Profile) setTransport(proxy map[string]any, network, header, path, host string, q func(string) string) error {
	network = strings.ToLower(network)
	switch p.Scheme {
	case "hysteria2", "tuic":
		if oneOf(network, "", "udp", "quic", "h3") {
			return nil
		}
		return errors.New("Clash 暂不转换此 QUIC 传输方式")
	case "anytls":
		if oneOf(network, "", "tcp", "raw") {
			return nil
		}
		return errors.New("Clash 暂不转换此 AnyTLS 传输方式")
	}
	if oneOf(network, "", "tcp", "raw") {
		switch strings.ToLower(header) {
		case "", "none":
			return nil
		case "http":
			network = "http"
		default:
			return errors.New("Clash 暂不转换此 TCP 头部类型")
		}
	}
	if p.Scheme == "trojan" && !oneOf(network, "ws", "grpc", "httpupgrade") {
		return errors.New("Clash 暂不转换此 Trojan 传输方式")
	}
	switch network {
	case "ws", "httpupgrade":
		opts := map[string]any{"path": firstNonEmpty(path, "/")}
		if host != "" {
			opts["headers"] = map[string]string{"Host": host}
		}
		if network == "httpupgrade" {
			opts["v2ray-http-upgrade"] = true
		}
		if early := q("ed"); early != "" {
			maxEarly, err := strconv.ParseUint(early, 10, 16)
			if err != nil {
				return errors.New("WebSocket early data 参数无效")
			}
			opts["max-early-data"] = int(maxEarly)
			setIf(opts, "early-data-header-name", q("eh"))
		}
		proxy["network"], proxy["ws-opts"] = "ws", opts
	case "grpc":
		mode := q("mode")
		if p.Scheme == "vmess" {
			mode = firstNonEmpty(mode, header)
		}
		if !oneOf(mode, "", "none", "gun", "guna") {
			return errors.New("Clash 暂不转换此 gRPC 模式")
		}
		if q("authority") != "" {
			return errors.New("Clash 暂不转换带自定义 authority 的 gRPC 节点")
		}
		service := strings.TrimPrefix(firstNonEmpty(q("servicename"), q("serviceName"), path), "/")
		proxy["network"], proxy["grpc-opts"] = network, map[string]any{"grpc-service-name": service}
	case "http":
		opts := map[string]any{"path": splitList(firstNonEmpty(path, "/"))}
		if hosts := splitList(host); len(hosts) != 0 {
			opts["headers"] = map[string][]string{"Host": hosts}
		}
		proxy["network"], proxy["http-opts"] = network, opts
	case "h2":
		opts := map[string]any{"path": firstNonEmpty(path, "/")}
		if hosts := splitList(host); len(hosts) != 0 {
			opts["host"] = hosts
		}
		proxy["network"], proxy["h2-opts"] = network, opts
	case "xhttp", "splithttp":
		if p.Scheme != "vless" || q("extra") != "" || q("xmux") != "" {
			return errors.New("Clash 暂不转换此 XHTTP 扩展")
		}
		mode := firstNonEmpty(q("mode"), "auto")
		if !oneOf(mode, "auto", "stream-one", "stream-up", "packet-up") {
			return errors.New("Clash 暂不转换此 XHTTP 模式")
		}
		opts := map[string]any{"path": firstNonEmpty(path, "/"), "mode": mode}
		setIf(opts, "host", host)
		proxy["network"], proxy["xhttp-opts"] = "xhttp", opts
	default:
		return errors.New("Clash 暂不转换此节点传输方式")
	}
	return nil
}

func (p Profile) hasOptions(keys ...string) bool {
	for _, key := range keys {
		if p.query.Get(key) != "" || p.vmessValue(key) != "" {
			return true
		}
	}
	return false
}

func optionBool(q func(string) string, keys ...string) (bool, error) {
	var set, result bool
	for _, key := range keys {
		value := strings.ToLower(q(key))
		if value == "" {
			continue
		}
		next := oneOf(value, "true", "1")
		if !next && !oneOf(value, "false", "0") {
			return false, errors.New("节点布尔参数无效")
		}
		if set && next != result {
			return false, errors.New("节点布尔参数冲突")
		}
		set, result = true, next
	}
	return result, nil
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	key, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return err == nil && len(key) == 16
}

func setIf(target map[string]any, key, value string) {
	if value != "" {
		target[key] = value
	}
}

func splitList(text string) []string {
	var list []string
	for _, item := range strings.Split(text, ",") {
		if value := strings.TrimSpace(item); value != "" {
			list = append(list, value)
		}
	}
	return list
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if choice == value {
			return true
		}
	}
	return false
}
