package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/DmLeaves/RXControl/internal/node"
	"golang.org/x/net/proxy"
)

type upstream struct {
	Host           string
	Port           int
	User, Password string
	RotateURL      string `json:"RotateURL,omitempty"`
}

func (u upstream) String() string {
	host := u.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if u.RotateURL != "" {
		return fmt.Sprintf("%s:%d:%s:%s:%s", host, u.Port, u.User, u.Password, u.RotateURL)
	}
	return fmt.Sprintf("%s:%s@%s:%d", u.User, u.Password, host, u.Port)
}

func splitRotateSuffix(line string) (string, string, bool) {
	markers := []string{":https://", ":http://", "：https://", "：http://", "|https://", "|http://"}
	bestIdx := -1
	bestOffset := 0
	for _, m := range markers {
		if idx := strings.Index(line, m); idx > 0 {
			if bestIdx == -1 || idx < bestIdx {
				bestIdx = idx
				if strings.HasPrefix(m, "：") {
					bestOffset = len("：")
				} else {
					bestOffset = 1
				}
			}
		}
	}
	if bestIdx < 0 {
		return line, "", true
	}
	base := strings.TrimSpace(line[:bestIdx])
	rawURL := strings.TrimSpace(line[bestIdx+bestOffset:])
	if len(rawURL) == 0 || len(rawURL) > 2048 || strings.IndexFunc(rawURL, unicode.IsControl) >= 0 {
		return "", "", false
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return "", "", false
	}
	return base, rawURL, true
}

func parseUpstream(line string) (upstream, bool) {
	base, rotateURL, ok := splitRotateSuffix(line)
	if !ok {
		return upstream{}, false
	}
	// Parse the original format first so '@' inside an existing password is preserved.
	if u, ok := parseHostFirst(base); ok {
		u.RotateURL = rotateURL
		return u, true
	}
	i := strings.LastIndexByte(base, '@')
	if i < 1 {
		return upstream{}, false
	}
	user, password, ok := strings.Cut(base[:i], ":")
	if !ok {
		return upstream{}, false
	}
	host, port, err := net.SplitHostPort(base[i+1:])
	if err != nil || strings.Contains(host, "%") {
		return upstream{}, false
	}
	u, ok := checkedUpstream(host, port, user, password)
	if !ok {
		return upstream{}, false
	}
	u.RotateURL = rotateURL
	return u, true
}

func parseHostFirst(line string) (upstream, bool) {
	host, rest, ok := strings.Cut(line, ":")
	if strings.HasPrefix(line, "[") {
		host, rest, ok = strings.Cut(line[1:], "]:")
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return upstream{}, false
		}
	}
	fields := strings.SplitN(rest, ":", 3)
	if !ok || len(fields) != 3 {
		return upstream{}, false
	}
	return checkedUpstream(host, fields[0], fields[1], fields[2])
}

func checkedUpstream(host, rawPort, user, password string) (upstream, bool) {
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 || !node.ValidServer(host) || strings.Contains(host, "%") || !validLabel(user, 255) || !validLabel(password, 255) || len(user) > 255 || len(password) > 255 {
		return upstream{}, false
	}
	return upstream{Host: strings.ToLower(host), Port: int(port), User: user, Password: password}, true
}

// Resolve on each connection, then dial the vetted literal to prevent DNS rebinding.
func upstreamAddress(ctx context.Context, u upstream) (string, error) {
	ips, err := node.LookupProbeAddresses(ctx, u.Host)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		if ip.Is4() {
			return net.JoinHostPort(ip.String(), strconv.Itoa(u.Port)), nil
		}
	}
	return net.JoinHostPort(ips[0].String(), strconv.Itoa(u.Port)), nil
}

var errRelayUnavailable = errors.New("relay unavailable")

type bufferedTunnel struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedTunnel) Read(p []byte) (int, error) { return c.reader.Read(p) }

// The proxy endpoint must be a vetted literal. Never dial the requested target directly.
func openTunnel(ctx context.Context, addr string, u upstream, kind, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	number, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || number == 0 || !node.ValidServer(host) || strings.ContainsAny(host, "%/") || strings.IndexFunc(target, unicode.IsControl) >= 0 {
		return nil, errRelayUnavailable
	}
	target = net.JoinHostPort(host, strconv.Itoa(int(number)))
	d := &net.Dialer{}
	switch kind {
	case "socks5":
		dialer, err := proxy.SOCKS5("tcp", addr, &proxy.Auth{User: u.User, Password: u.Password}, d)
		if err != nil {
			return nil, errRelayUnavailable
		}
		conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, errRelayUnavailable
		}
		return conn, nil
	case "http":
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, errRelayUnavailable
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		// Keep both the time and the header size bounded, preserving any tunneled bytes.
		auth := base64.StdEncoding.EncodeToString([]byte(u.User + ":" + u.Password))
		_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, auth)
		if err == nil {
			limited := &io.LimitedReader{R: conn, N: 16384}
			reader := bufio.NewReader(limited)
			resp, readErr := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
			if readErr == nil && limited.N > 0 && resp.StatusCode == http.StatusOK && stop() {
				limited.N = 1<<63 - 1
				return &bufferedTunnel{conn, reader}, nil
			}
		}
		conn.Close()
	}
	return nil, errRelayUnavailable
}

func (r *relayService) detect(ctx context.Context, u upstream, mode string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	addr, err := r.resolve(ctx, u)
	if err != nil {
		return "", errors.New("地址无法解析或不属于公网")
	}
	kinds := []string{mode}
	if mode == "auto" {
		kinds = []string{"socks5", "http"}
	}
	for _, kind := range kinds {
		attempt, done := context.WithTimeout(ctx, 4*time.Second)
		c, err := openTunnel(attempt, addr, u, kind, "example.com:443")
		done()
		if err == nil {
			c.Close()
			return kind, nil
		}
	}
	return "", errors.New("建立代理隧道失败，请检查协议、账号或有效期")
}
