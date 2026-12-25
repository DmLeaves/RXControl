package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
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
	upstream, openErr := w.relay.TCP(&server.RequestInfo{AuthID: p.route.Key}, netip.AddrPortFrom(dst, id.LocalPort).String())
	if openErr != nil {
		return
	}
	defer upstream.Close()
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

// Use a separate connection pool per peer so DNS cannot exit via another route.
func (w *wgService) dnsClient(route activeRoute) *http.Client {
	tr := &http.Transport{MaxConnsPerHost: 32, MaxIdleConns: 32, MaxIdleConnsPerHost: 32, IdleConnTimeout: 90 * time.Second,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return w.relay.TCP(&server.RequestInfo{AuthID: route.Key}, "1.1.1.1:443")
		},
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

const (
	wgDNSCacheTTL        = 60 * time.Second
	wgDNSCacheMaxEntries = 512
)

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

	req, err := http.NewRequestWithContext(p.route.ctx, http.MethodPost, "https://cloudflare-dns.com/dns-query", bytes.NewReader(query))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := p.dns.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(data) < 12 || len(data) > 65535 || !bytes.Equal(query[:2], data[:2]) {
		return nil
	}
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
