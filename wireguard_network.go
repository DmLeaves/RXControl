package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/DmLeaves/RXControl/internal/node"
	"github.com/apernet/hysteria/core/v2/server"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// WireGuard decrypts packets into a private network stack. It has no host
// interface, forwarding route or direct dialer, even if an upstream fails.
type wgLink struct {
	ep     *channel.Endpoint
	stack  *stack.Stack
	events chan tun.Event
	dns    *gonet.UDPConn
}

func (w *wgService) newLink() (*wgLink, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link := &wgLink{stack: s, ep: channel.New(16384, 1280, ""), events: make(chan tun.Event)}
	dnsAddr := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	proto := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: dnsAddr.WithPrefix()}
	if s.CreateNIC(1, link.ep) != nil || s.SetPromiscuousMode(1, true) != nil || s.SetSpoofing(1, true) != nil || s.AddProtocolAddress(1, proto, stack.AddressProperties{}) != nil {
		link.Close()
		return nil, errors.New("创建 WireGuard 内部网络失败")
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 8192, w.forwardTCP).HandlePacket)
	dns, err := gonet.DialUDP(s, &tcpip.FullAddress{NIC: 1, Addr: dnsAddr, Port: 53}, nil, ipv4.ProtocolNumber)
	if err != nil {
		link.Close()
		return nil, err
	}
	link.dns = dns
	go w.serveDNS(dns)
	return link, nil
}

func (l *wgLink) Name() (string, error)    { return "rxcontrol", nil }
func (l *wgLink) MTU() (int, error)        { return 1280, nil }
func (l *wgLink) File() *os.File           { return nil }
func (l *wgLink) BatchSize() int           { return 1 }
func (l *wgLink) Events() <-chan tun.Event { return l.events }

func (l *wgLink) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := l.ep.ReadContext(context.Background())
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	n := 0
	for _, part := range pkt.AsSlices() {
		n += copy(bufs[0][offset+n:], part)
	}
	sizes[0] = n
	return 1, nil
}
func (l *wgLink) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if len(b) <= offset {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch b[offset] >> 4 {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b[offset:])})
		l.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}
func (l *wgLink) Close() error {
	if l.dns != nil {
		l.dns.Close()
	}
	close(l.events)
	l.ep.Close()
	l.stack.Close()
	return nil
}

func (w *wgService) forwardTCP(req *tcp.ForwarderRequest) {
	id := req.ID()
	src, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	dst, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	p := w.peer(src)
	dns := id.LocalPort == 53 && dst.String() == "10.0.0.1"
	if p == nil || (!dns && !node.IsPublicProbeAddress(dst)) {
		req.Complete(true)
		return
	}
	var q waiter.Queue
	ep, err := req.CreateEndpoint(&q)
	req.Complete(err != nil)
	if err != nil {
		return
	}
	client := gonet.NewTCPConn(&q, ep)
	defer client.Close()
	stop := context.AfterFunc(p.route.ctx, func() { client.Close() })
	defer stop()
	if dns {
		p.serveDNSStream(client)
		return
	}
	host := p.lookupHost(dst)
	var peeked []byte
	if host == "" && (id.LocalPort == 443 || id.LocalPort == 80) {
		_ = client.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		buf := make([]byte, 4096)
		if n, err := client.Read(buf); n > 0 {
			peeked = buf[:n]
			if id.LocalPort == 443 {
				host = extractTLSSNI(peeked)
			} else {
				host = extractHTTPHost(peeked)
			}
		} else if err != nil {
			return
		}
		_ = client.SetReadDeadline(time.Time{})
	}
	var upstream net.Conn
	var openErr error
	if host != "" {
		upstream, openErr = w.relay.TCP(&server.RequestInfo{AuthID: p.route.Key}, net.JoinHostPort(host, strconv.Itoa(int(id.LocalPort))))
	}
	if upstream == nil {
		upstream, openErr = w.relay.TCP(&server.RequestInfo{AuthID: p.route.Key}, netip.AddrPortFrom(dst, id.LocalPort).String())
	}
	if openErr != nil {
		return
	}
	defer upstream.Close()
	if len(peeked) > 0 {
		if _, err := upstream.Write(peeked); err != nil {
			return
		}
	}
	go func() {
		_, _ = io.Copy(upstream, client)
		if c, ok := upstream.(*relayConn); ok {
			conn := c.Conn
			if b, ok := conn.(*bufferedTunnel); ok {
				conn = b.Conn
			}
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				cw.CloseWrite()
			}
		}
		upstream.SetReadDeadline(time.Now().Add(30 * time.Second))
	}()
	_, _ = io.Copy(client, upstream)
}

// Use a separate connection pool per peer so DNS strictly exits via that peer's own
// upstream proxy (zero cross-peer DNS correlation), dialing by domain name (addr) to
// remain compatible with upstream proxies that forbid literal IP targets.
// Disable HTTP/2 multiplexing so a single silently-dropped mobile proxy TCP tunnel
// cannot blackhole all concurrent DNS queries for that peer.
func (w *wgService) dnsClient(route activeRoute) *http.Client {
	tr := &http.Transport{
		MaxConnsPerHost:       32,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       20 * time.Second,
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: 3 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return w.relay.TCP(&server.RequestInfo{AuthID: route.Key}, addr)
		},
	}
	return &http.Client{Transport: tr, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func extractTLSSNI(data []byte) string {
	// TLS record header: 0x16 (Handshake), version 0x03 0x00..0x04, 2-byte length
	if len(data) < 43 || data[0] != 0x16 || data[1] != 0x03 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	end := 5 + recLen
	if end > len(data) {
		end = len(data)
	}
	pos := 5
	// Handshake header: 0x01 (ClientHello), 3-byte length
	if pos+4 > end || data[pos] != 0x01 {
		return ""
	}
	pos += 4
	// ClientVersion (2) + Random (32)
	pos += 34
	if pos+1 > end {
		return ""
	}
	// SessionID
	sidLen := int(data[pos])
	pos += 1 + sidLen
	if pos+2 > end {
		return ""
	}
	// CipherSuites
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > end {
		return ""
	}
	// CompressionMethods
	cmLen := int(data[pos])
	pos += 1 + cmLen
	if pos+2 > end {
		return ""
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > end {
		extEnd = end
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0 && extLen >= 5 { // server_name
			listLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			p := pos + 2
			listEnd := p + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for p+3 <= listEnd {
				nameType := data[p]
				nameLen := int(binary.BigEndian.Uint16(data[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0 && nameLen > 0 {
					host := strings.ToLower(strings.TrimSpace(string(data[p : p+nameLen])))
					if node.ValidServer(host) {
						return host
					}
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

func extractHTTPHost(data []byte) string {
	r := bufio.NewReader(bytes.NewReader(data))
	if _, err := r.ReadString('\n'); err != nil {
		return ""
	}
	for i := 0; i < 32; i++ {
		line, err := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Host") {
			host := strings.TrimSpace(v)
			if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
				host = h
			}
			host = strings.ToLower(host)
			if node.ValidServer(host) {
				return host
			}
			break
		}
		if err != nil {
			break
		}
	}
	return ""
}

const (
	wgDNSCacheTTL        = 60 * time.Second
	wgDNSCacheMaxEntries = 512
	wgIPHostMaxEntries   = 1024
)

var wgDoHEndpoints = []string{
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/dns-query",
}

func (p *wgPeer) lookupHost(ip netip.Addr) string {
	ip = ip.Unmap()
	p.dnsMu.Lock()
	host := p.ipToHost[ip]
	p.dnsMu.Unlock()
	return host
}

func skipDNSName(msg []byte, off int) (string, int, bool) {
	var labels []string
	jumped := false
	origOff := off
	for steps := 0; steps < 64; steps++ {
		if off >= len(msg) {
			return "", 0, false
		}
		b := msg[off]
		if b == 0 {
			if !jumped {
				origOff = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), origOff, true
		}
		if b&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(b&0x3f)<<8 | int(msg[off+1])
			if !jumped {
				origOff = off + 2
				jumped = true
			}
			off = ptr
			continue
		}
		if b&0xc0 != 0 {
			return "", 0, false
		}
		n := int(b)
		off++
		if off+n > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[off:off+n]))
		off += n
	}
	return "", 0, false
}

// Record A/AAAA DNS answers into ipToHost so forwardTCP can dial by domain name
// on upstream proxies that forbid literal IP targets.
func (p *wgPeer) recordDNSAnswers(msg []byte) {
	if len(msg) < 12 || (msg[3]&0x0f) != 0 {
		return
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if qdCount == 0 || anCount == 0 {
		return
	}
	off := 12
	var qname string
	for i := 0; i < qdCount; i++ {
		name, next, ok := skipDNSName(msg, off)
		if !ok || next+4 > len(msg) {
			return
		}
		if i == 0 {
			qname = name
		}
		off = next + 4
	}
	if qname == "" || !node.ValidServer(qname) {
		return
	}
	var addrs []netip.Addr
	for i := 0; i < anCount; i++ {
		_, next, ok := skipDNSName(msg, off)
		if !ok || next+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdlen > len(msg) {
			break
		}
		if rtype == 1 && rdlen == 4 {
			if ip, ok := netip.AddrFromSlice(msg[rdataOff : rdataOff+4]); ok {
				addrs = append(addrs, ip.Unmap())
			}
		} else if rtype == 28 && rdlen == 16 {
			if ip, ok := netip.AddrFromSlice(msg[rdataOff : rdataOff+16]); ok {
				addrs = append(addrs, ip.Unmap())
			}
		}
		off = rdataOff + rdlen
	}
	if len(addrs) == 0 {
		return
	}
	p.dnsMu.Lock()
	if p.ipToHost == nil {
		p.ipToHost = make(map[netip.Addr]string)
	}
	if len(p.ipToHost) >= wgIPHostMaxEntries {
		clear(p.ipToHost)
	}
	for _, ip := range addrs {
		p.ipToHost[ip] = qname
	}
	p.dnsMu.Unlock()
}

func (p *wgPeer) resolve(query []byte) []byte {
	if len(query) < 12 || len(query) > 4096 || query[2]&0x80 != 0 {
		return nil
	}
	cacheable := len(query) <= 512
	var cacheKey string
	if cacheable {
		cacheKey = string(query[2:])
		now := time.Now()
		p.dnsMu.Lock()
		if entry, ok := p.dnsCache[cacheKey]; ok && now.Before(entry.expires) {
			ans := bytes.Clone(entry.resp)
			p.dnsMu.Unlock()
			ans[0], ans[1] = query[0], query[1]
			return ans
		}
		p.dnsMu.Unlock()
	}

	var data []byte
	for i, endpoint := range wgDoHEndpoints {
		attemptTimeout := 3500 * time.Millisecond
		if i > 0 {
			attemptTimeout = 4500 * time.Millisecond
		}
		reqCtx, cancel := context.WithTimeout(p.route.ctx, attemptTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(query))
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := p.dns.Do(req)
		if err != nil {
			cancel()
			p.dns.CloseIdleConnections()
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			cancel()
			p.dns.CloseIdleConnections()
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		resp.Body.Close()
		cancel()
		if err != nil || len(body) < 12 || len(body) > 65535 || !bytes.Equal(query[:2], body[:2]) {
			p.dns.CloseIdleConnections()
			continue
		}
		data = body
		break
	}
	if data == nil {
		return nil
	}
	p.recordDNSAnswers(data)
	// Cache successful, non-truncated DNS answers per peer to avoid repeated 1s upstream DoH round-trips.
	if cacheable && (data[3]&0x0f) == 0 && (data[2]&0x02) == 0 && len(data) <= 2048 {
		now := time.Now()
		p.dnsMu.Lock()
		if p.dnsCache == nil {
			p.dnsCache = make(map[string]wgDNSCacheEntry)
		}
		if len(p.dnsCache) >= wgDNSCacheMaxEntries {
			for k, v := range p.dnsCache {
				if now.After(v.expires) {
					delete(p.dnsCache, k)
				}
			}
			if len(p.dnsCache) >= wgDNSCacheMaxEntries {
				clear(p.dnsCache)
			}
		}
		p.dnsCache[cacheKey] = wgDNSCacheEntry{resp: bytes.Clone(data), expires: now.Add(wgDNSCacheTTL)}
		p.dnsMu.Unlock()
	}
	return data
}

func (w *wgService) serveDNS(c *gonet.UDPConn) {
	buf := make([]byte, 4097)
	for {
		n, addr, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		peer := w.peer(addr.(*net.UDPAddr).AddrPort().Addr().Unmap())
		if peer == nil || n > 4096 {
			continue
		}
		select {
		case w.dnsSlots <- struct{}{}:
		default:
			continue
		}
		go func(data []byte) {
			defer func() { <-w.dnsSlots }()
			if ans := peer.resolve(data); ans != nil {
				if len(ans) > 1232 {
					// Truncated response asks the resolver to retry over TCP.
					ans = ans[:12]
					ans[2] |= 2
					clear(ans[4:])
				}
				c.WriteTo(ans, addr)
			}
		}(bytes.Clone(buf[:n]))
	}
}

func (p *wgPeer) serveDNSStream(c net.Conn) {
	for {
		c.SetDeadline(time.Now().Add(20 * time.Second))
		var size uint16
		if binary.Read(c, binary.BigEndian, &size) != nil || size > 4096 {
			return
		}
		q := make([]byte, size)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		ans := p.resolve(q)
		if ans == nil {
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(ans))), ans...)); err != nil {
			return
		}
	}
}
