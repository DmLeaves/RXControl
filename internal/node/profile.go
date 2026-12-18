package node

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// Profile describes a supported share link without rewriting its options.
type Profile struct {
	Name   string
	Scheme string
	Server string
	URI    string
	Port   int

	auth   string
	secret string
	ports  string
	query  url.Values
	vmess  map[string]json.RawMessage
}

const maxLinkBytes = 16 * 1024

// Parse validates the address and authentication data needed to store a node.
// Conversion to a Mihomo configuration is checked separately.
func Parse(raw string) (Profile, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\ufeff"))
	if len(raw) == 0 || len(raw) > maxLinkBytes || strings.ContainsAny(raw, "\r\n\x00") {
		return Profile{}, errors.New("节点链接长度或格式无效")
	}
	scheme, body, ok := strings.Cut(raw, "://")
	if !ok || body == "" {
		return Profile{}, errors.New("缺少节点协议或链接内容")
	}
	p := Profile{Scheme: strings.ToLower(scheme), URI: raw}
	if p.Scheme == "hy2" {
		p.Scheme = "hysteria2"
	}
	switch p.Scheme {
	case "vmess":
		return parseVMess(p, body)
	case "vless", "trojan", "ss", "hysteria2", "tuic", "anytls":
	default:
		return Profile{}, errors.New("不支持此节点协议")
	}
	parsedBody := body
	if p.Scheme == "ss" {
		var err error
		parsedBody, err = expandLegacySS(body)
		if err != nil {
			return Profile{}, err
		}
	}
	if p.Scheme == "hysteria2" {
		var err error
		parsedBody, p.ports, err = parsePortHops(body)
		if err != nil {
			return Profile{}, err
		}
	}
	link, err := url.Parse(p.Scheme + "://" + parsedBody)
	if err != nil || link.User == nil || link.Opaque != "" || (link.Path != "" && link.Path != "/") {
		return Profile{}, errors.New("节点链接或凭据格式无效")
	}
	p.Server = link.Hostname()
	port := link.Port()
	if port == "" && !strings.HasSuffix(link.Host, ":") {
		switch p.Scheme {
		case "trojan", "hysteria2", "tuic", "anytls":
			port = "443"
		}
	}
	p.Port, err = endpointPort(p.Server, port)
	if err != nil {
		return Profile{}, err
	}
	query, err := url.ParseQuery(link.RawQuery)
	if err != nil {
		return Profile{}, errors.New("节点链接查询参数无效")
	}
	p.query = make(url.Values, len(query))
	for key, values := range query {
		lower := strings.ToLower(key)
		if _, exists := p.query[lower]; exists || len(values) != 1 {
			return Profile{}, errors.New("节点链接含有重复参数")
		}
		p.query[lower] = values
	}
	p.auth = link.User.Username()
	password, hasPassword := link.User.Password()
	switch p.Scheme {
	case "ss":
		if !hasPassword {
			decoded, err := decodeBase64(p.auth)
			if err != nil {
				return Profile{}, errors.New("Shadowsocks 凭据编码无效")
			}
			p.auth, password, hasPassword = strings.Cut(string(decoded), ":")
		}
		if !hasPassword || !validCredential(password) {
			return Profile{}, errors.New("Shadowsocks 缺少加密方式或密码")
		}
		p.secret = password
	case "tuic":
		if hasPassword && !validCredential(password) {
			return Profile{}, errors.New("TUIC 缺少密码")
		}
		p.secret = password
	case "hysteria2", "trojan", "anytls":
		if hasPassword {
			p.auth += ":" + password
		}
	default:
		if hasPassword {
			return Profile{}, errors.New("节点认证字段格式无效")
		}
	}
	if !validCredential(p.auth) {
		return Profile{}, errors.New("节点缺少有效凭据")
	}
	p.Name = displayName(link.Fragment, p.Scheme, p.Server, p.Port)
	return p, nil
}

func parseVMess(p Profile, body string) (Profile, error) {
	body, _, _ = strings.Cut(body, "#")
	body, err := url.PathUnescape(body)
	if err != nil {
		return Profile{}, errors.New("VMess 链接编码无效")
	}
	decoded, err := decodeBase64(body)
	if err != nil || json.Unmarshal(decoded, &p.vmess) != nil || p.vmess == nil {
		return Profile{}, errors.New("VMess 配置须为 Base64 编码的 JSON")
	}
	p.Server = strings.TrimPrefix(strings.TrimSuffix(p.vmessValue("add"), "]"), "[")
	p.Port, err = endpointPort(p.Server, p.vmessValue("port"))
	if err != nil {
		return Profile{}, err
	}
	p.auth = p.vmessValue("id")
	if !validCredential(p.auth) {
		return Profile{}, errors.New("VMess 缺少有效凭据")
	}
	p.Name = displayName(p.vmessValue("ps"), p.Scheme, p.Server, p.Port)
	return p, nil
}

func (p Profile) vmessValue(key string) string {
	raw := p.vmess[key]
	var value string
	if len(raw) > 0 && raw[0] == '"' {
		_ = json.Unmarshal(raw, &value)
		return value
	}
	if len(raw) > 0 && (raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9' || string(raw) == "true" || string(raw) == "false") {
		return string(raw)
	}
	return ""
}

func expandLegacySS(body string) (string, error) {
	end := strings.IndexAny(body, "?#")
	if end < 0 {
		end = len(body)
	}
	payload := body[:end]
	if strings.Contains(payload, "@") {
		return body, nil
	}
	decoded, err := decodeBase64(strings.TrimSuffix(payload, "/"))
	if err != nil {
		return "", errors.New("Shadowsocks 链接编码无效")
	}
	auth, endpoint, ok := splitLast(string(decoded), "@")
	method, password, hasPassword := strings.Cut(auth, ":")
	if !ok || !hasPassword {
		return "", errors.New("Shadowsocks 链接格式无效")
	}
	return url.UserPassword(method, password).String() + "@" + endpoint + body[end:], nil
}

func splitLast(s, separator string) (string, string, bool) {
	if i := strings.LastIndex(s, separator); i >= 0 {
		return s[:i], s[i+len(separator):], true
	}
	return s, "", false
}

func parsePortHops(body string) (string, string, error) {
	end := strings.IndexAny(body, "/?#")
	if end < 0 {
		end = len(body)
	}
	authority := body[:end]
	head, tail, hasPort := splitLast(authority, ":")
	if !hasPort || strings.ContainsAny(tail, "@]") || !strings.ContainsAny(tail, ",-") {
		return body, "", nil
	}
	first := ""
	for _, interval := range strings.Split(tail, ",") {
		start, finish, hasRange := strings.Cut(interval, "-")
		if hasRange {
			// Hysteria uses open range ends to mean port 1 or 65535.
			start = firstNonEmpty(start, "1")
			finish = firstNonEmpty(finish, "65535")
		}
		lower, startErr := strconv.ParseUint(start, 10, 16)
		upper, finishErr := strconv.ParseUint(firstNonEmpty(finish, start), 10, 16)
		if startErr != nil || finishErr != nil || lower == 0 || upper < lower {
			return "", "", errors.New("Hysteria2 端口范围无效")
		}
		if first == "" {
			first = strconv.FormatUint(lower, 10)
		}
	}
	return head + ":" + first + body[end:], tail, nil
}

func endpointPort(server, portText string) (int, error) {
	if !ValidServer(server) {
		return 0, errors.New("节点服务器地址无效")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return 0, errors.New("节点端口须在 1–65535 之间")
	}
	return int(port), nil
}

// ValidServer checks the syntax of an IP address or host name, without resolving it.
func ValidServer(server string) bool {
	if _, err := netip.ParseAddr(server); err == nil {
		return true
	}
	if server == "" || len(server) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(server, "."), ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

func validCredential(s string) bool {
	return s != "" && strings.IndexFunc(s, unicode.IsControl) < 0
}

func displayName(name, scheme, server string, port int) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name))
	if name == "" {
		return scheme + " " + net.JoinHostPort(server, strconv.Itoa(port))
	}
	if runes := []rune(name); len(runes) > 120 {
		return string(runes[:120])
	}
	return name
}

func decodeBase64(value string) ([]byte, error) {
	for _, format := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if decoded, err := format.DecodeString(value); err == nil {
			return decoded, nil
		}
	}
	return nil, errors.New("Base64 数据无效")
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// Share preserves the imported URI and applies a new alias on request.
func (p Profile) Share(name string) string {
	if name == "" || name == p.Name {
		return p.URI
	}
	if p.Scheme == "vmess" {
		config := make(map[string]json.RawMessage, len(p.vmess))
		for key, value := range p.vmess {
			config[key] = value
		}
		config["ps"], _ = json.Marshal(name)
		encoded, _ := json.Marshal(config)
		return "vmess://" + base64.StdEncoding.EncodeToString(encoded)
	}
	head, _, _ := strings.Cut(p.URI, "#")
	return head + (&url.URL{Fragment: name}).String()
}
