package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DmLeaves/RXControl/internal/node"
	"github.com/skip2/go-qrcode"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// The relay lock serializes route activation, peer changes and revocation.
// WireGuard checks each source address against that peer's /32 and /128.
type wgService struct {
	relay               *relayService
	endpoint, publicKey string
	device              *device.Device
	byIP                map[netip.Addr]*wgPeer
	peers               map[int64]*wgPeer
	dnsSlots            chan struct{}
}

type wgDNSCacheEntry struct {
	resp    []byte
	expires time.Time
}

type wgPeer struct {
	route      activeRoute
	publicKey  []byte
	ipv4, ipv6 netip.Addr
	dns        *http.Client
	dnsMu      sync.Mutex
	dnsCache   map[string]wgDNSCacheEntry
	ipToHost   map[netip.Addr]string
}

func newWGKey() ([]byte, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	raw := key.Bytes()
	// Canonical WireGuard private key representation.
	raw[0] &= 248
	raw[31] = (raw[31] & 127) | 64
	return raw, nil
}

func wgPublic(raw []byte) ([]byte, error) {
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("WireGuard 密钥错误")
	}
	return key.PublicKey().Bytes(), nil
}

func (r *relayService) startWireGuard(s *store, dir, addr string) error {
	host, port, e := net.SplitHostPort(addr)
	n, err := strconv.ParseUint(port, 10, 16)
	if e != nil || err != nil || n == 0 || !node.ValidServer(host) || strings.Contains(host, "%") {
		return errors.New("RXCONTROL_WG_ADDR 需要填写公网地址和 UDP 端口")
	}
	path := filepath.Join(dir, "wireguard.key")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		raw, err = newWGKey()
		if err == nil {
			err = os.WriteFile(path, raw, 0600)
		}
	}
	if err != nil {
		return err
	}
	pub, err := wgPublic(raw)
	if err != nil {
		return err
	}
	w := &wgService{relay: r, endpoint: addr, publicKey: base64.StdEncoding.EncodeToString(pub), byIP: make(map[netip.Addr]*wgPeer), peers: make(map[int64]*wgPeer), dnsSlots: make(chan struct{}, 2048)}
	link, err := w.newLink()
	if err != nil {
		return err
	}
	w.device = device.NewDevice(link, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := w.device.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=%d\n", raw, n)); err != nil {
		w.close()
		return errors.New("无法配置 WireGuard")
	}
	if err := w.device.Up(); err != nil {
		w.close()
		return err
	}
	if err := w.restore(s); err != nil {
		w.close()
		return err
	}
	return nil
}

func (w *wgService) restore(s *store) error {
	w.relay.mu.Lock()
	defer w.relay.mu.Unlock()
	rows, err := s.db.Query(`SELECT p.id,p.private_key,json_extract(b.routes,'$['||p.position||'].Key')
 FROM wireguard_peers p JOIN relay_batches b ON b.subscription_id=p.subscription_id WHERE (b.expires<0 OR b.expires>unixepoch())`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var raw []byte
		var key string
		if err := rows.Scan(&id, &raw, &key); err != nil {
			return err
		}
		route, ok := w.relay.routes[key]
		if !ok || route.ctx.Err() != nil {
			continue
		}
		if _, err := w.add(id, raw, route); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	w.relay.wg = w
	return nil
}

func (w *wgService) add(id int64, raw []byte, route activeRoute) (*wgPeer, error) {
	if existing := w.peers[id]; existing != nil {
		return existing, nil
	}
	if id <= 0 || id >= 0xfffffe {
		return nil, errors.New("WireGuard 地址池已用尽")
	}
	pub, err := wgPublic(raw)
	if err != nil {
		return nil, err
	}
	// Never recycle tunnel addresses, even after a batch expires.
	n := id + 1
	ip4 := [4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)}
	p := &wgPeer{route: route, publicKey: pub, ipv4: netip.AddrFrom4(ip4), ipv6: netip.AddrFrom16([16]byte{0xfd, 0x8a, 0x60, 0x21, 12: 10, 13: ip4[1], 14: ip4[2], 15: ip4[3]}), dnsCache: make(map[string]wgDNSCacheEntry), ipToHost: make(map[netip.Addr]string)}
	p.dns = w.dnsClient(route)
	if err := w.device.IpcSet(fmt.Sprintf("public_key=%x\nallowed_ip=%s/32\nallowed_ip=%s/128\n", pub, p.ipv4, p.ipv6)); err != nil {
		return nil, errors.New("WireGuard 添加线路失败")
	}
	w.peers[id] = p
	w.byIP[p.ipv4], w.byIP[p.ipv6] = p, p
	return p, nil
}

func (w *wgService) removePeerID(id int64) {
	p := w.peers[id]
	if p == nil {
		return
	}
	delete(w.peers, id)
	delete(w.byIP, p.ipv4)
	delete(w.byIP, p.ipv6)
	p.dns.CloseIdleConnections()
	_ = w.device.IpcSet(fmt.Sprintf("public_key=%x\nremove=true\n", p.publicKey))
}

func (w *wgService) removeBatch(batch int64) {
	for id, p := range w.peers {
		if p.route.id != batch {
			continue
		}
		w.removePeerID(id)
	}
}
func (w *wgService) close() { w.device.Close() }

func (w *wgService) peer(ip netip.Addr) *wgPeer {
	w.relay.mu.RLock()
	defer w.relay.mu.RUnlock()
	p := w.byIP[ip]
	if p == nil || p.route.ctx.Err() != nil {
		return nil
	}
	return p
}

// Clear cached DNS responses and idle DoH connections for all peers using this route key
// when its upstream exit IP changes (auto-rotation or manual rotation).
func (w *wgService) flushPeerDNSByRouteKey(key string) {
	if w == nil || key == "" {
		return
	}
	w.relay.mu.RLock()
	var matched []*wgPeer
	for _, p := range w.peers {
		if p.route.Key == key {
			matched = append(matched, p)
		}
	}
	w.relay.mu.RUnlock()
	for _, p := range matched {
		p.dnsMu.Lock()
		clear(p.dnsCache)
		p.dnsMu.Unlock()
		if p.dns != nil {
			p.dns.CloseIdleConnections()
		}
	}
}

// Only the authenticated admin may provision or retrieve a private profile.
// Public subscription URLs never expose it.
func (a *app) wireGuardProfile(w http.ResponseWriter, r *http.Request) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	var input struct {
		Line int `json:"line"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if a.relay == nil || a.relay.wg == nil {
		writeError(w, 503, "未配置 RXCONTROL_WG_ADDR，WireGuard 暂不可用")
		return
	}
	if input.Line < 1 {
		writeError(w, 400, "请选择中转线路")
		return
	}
	profile, expires, upstreamRaw, err := a.relay.wg.profile(r.Context(), a.store, id, input.Line-1)
	if errors.Is(err, errWireGuardNotEnabled) {
		writeError(w, 403, err.Error())
		return
	}
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "该中转线路不存在或已过期")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	png, err := qrcode.Encode(profile, qrcode.Medium, -6)
	if err != nil {
		writeError(w, 500, "生成二维码失败")
		return
	}
	writeJSON(w, 200, map[string]any{"line": input.Line, "config": profile, "upstream": upstreamRaw, "expires": expires, "qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)})
}

var errWireGuardNotEnabled = errors.New("该中转订阅未启用 WireGuard")

func (w *wgService) profile(ctx context.Context, s *store, batch int64, pos int) (string, int64, string, error) {
	w.relay.mu.Lock()
	defer w.relay.mu.Unlock()
	routes, expires, formats, err := loadBatch(ctx, s.db, batch)
	if err != nil {
		return "", 0, "", err
	}
	if !hasRelayFormat(formats, "wireguard") {
		return "", 0, "", errWireGuardNotEnabled
	}
	if pos < 0 || pos >= len(routes) {
		return "", 0, "", sql.ErrNoRows
	}
	route, ok := w.relay.routes[routes[pos].Key]
	if !ok || route.id != batch || route.ctx.Err() != nil || (expires > 0 && expires <= time.Now().Unix()) {
		return "", 0, "", sql.ErrNoRows
	}
	var id int64
	var raw []byte
	err = s.db.QueryRowContext(ctx, "SELECT id,private_key FROM wireguard_peers WHERE subscription_id=? AND position=?", batch, pos).Scan(&id, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		raw, err = newWGKey()
		if err != nil {
			return "", 0, "", err
		}
		err = s.db.QueryRowContext(ctx, "INSERT INTO wireguard_peers(subscription_id,position,private_key) VALUES(?,?,?) RETURNING id", batch, pos, raw).Scan(&id)
	}
	if err != nil {
		return "", 0, "", err
	}
	p, err := w.add(id, raw, route)
	if err != nil {
		return "", 0, "", err
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32, %s/128
DNS = 10.0.0.1
MTU = 1280

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`, base64.StdEncoding.EncodeToString(raw), p.ipv4, p.ipv6, w.publicKey, w.endpoint), expires, routes[pos].Upstream.String(), nil
}
