package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/DmLeaves/RXControl/internal/node"
	"github.com/apernet/hysteria/core/v2/server"
)

// Relay routes live outside the regular node pool, including "all" subscriptions.
type relayRoute struct {
	Upstream upstream
	Kind     string
	Key      string
}

type activeRoute struct {
	relayRoute
	ctx context.Context
	id  int64
}

type relayService struct {
	mu        sync.RWMutex
	addr, pin string
	core      server.Server
	wg        *wgService
	routes    map[string]activeRoute
	batches   map[int64]context.CancelFunc
	resolve   func(context.Context, upstream) (string, error)
}

func relayCertificate(dir string) (tls.Certificate, error) {
	path := filepath.Join(dir, "relay.pem")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		template := &x509.Certificate{
			DNSNames:  []string{"tls"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			return tls.Certificate{}, err
		}
		priv, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return tls.Certificate{}, err
		}
		data = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv})...)
		if err := os.WriteFile(path, data, 0600); err != nil {
			return tls.Certificate{}, err
		}
	} else if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(data, data)
}

func startRelay(s *store, dir, addr string) (*relayService, error) {
	host, port, err := net.SplitHostPort(addr)
	n, e := strconv.ParseUint(port, 10, 16)
	if err != nil || !node.ValidServer(host) || e != nil || n == 0 {
		return nil, errors.New("RXCONTROL_RELAY_ADDR 需要填写公网主机名或 IP 及 UDP 端口")
	}
	cert, err := relayCertificate(dir)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenPacket("udp", ":"+port)
	if err != nil {
		return nil, err
	}
	r := &relayService{
		addr: addr, pin: fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0])),
		routes: make(map[string]activeRoute), batches: make(map[int64]context.CancelFunc),
		resolve: upstreamAddress,
	}
	r.core, err = server.NewServer(&server.Config{
		Conn: conn, TLSConfig: server.TLSConfig{Certificates: []tls.Certificate{cert}},
		QUICConfig: server.QUICConfig{
			InitialStreamReceiveWindow: 256 << 10, MaxStreamReceiveWindow: 1 << 20,
			InitialConnectionReceiveWindow: 512 << 10, MaxConnectionReceiveWindow: 4 << 20,
			MaxIncomingStreams: 128,
		},
		DisableUDP: true, Authenticator: r, Outbound: r,
	})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := r.restore(s); err != nil {
		r.close()
		return nil, err
	}
	go func() {
		if err := r.core.Serve(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Print("临时中转监听已停止")
		}
	}()
	return r, nil
}

func (r *relayService) restore(s *store) error {
	rows, err := s.db.Query("SELECT subscription_id,expires,routes FROM relay_batches WHERE expires>?", time.Now().Unix())
	if err != nil {
		return err
	}
	defer rows.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for rows.Next() {
		var id, expires int64
		var raw string
		var routes []relayRoute
		if err := rows.Scan(&id, &expires, &raw); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &routes); err != nil || len(routes) == 0 {
			return errors.New("中转配置无效")
		}
		r.activate(id, expires, routes)
	}
	return rows.Err()
}

// Called under mu. Appending new entries must not interrupt existing connections.
func (r *relayService) activate(id, expires int64, routes []relayRoute) {
	var ctx context.Context
	if route, ok := r.routes[routes[0].Key]; ok && route.id == id {
		ctx = route.ctx
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(context.Background(), time.Unix(expires, 0))
		r.batches[id] = cancel
		context.AfterFunc(ctx, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.revoke(id)
		})
	}
	for _, route := range routes {
		r.routes[route.Key] = activeRoute{route, ctx, id}
	}
}

func (r *relayService) revoke(id int64) {
	if cancel := r.batches[id]; cancel != nil {
		cancel()
		if r.wg != nil {
			r.wg.removeBatch(id)
		}
		delete(r.batches, id)
		for key, item := range r.routes {
			if item.id == id {
				delete(r.routes, key)
			}
		}
	}
}

func (r *relayService) close() {
	r.core.Close()
	r.mu.Lock()
	for id := range r.batches {
		r.revoke(id)
	}
	r.mu.Unlock()
	if r.wg != nil {
		r.wg.close()
	}
}

func (s *store) cleanExpiredRelays(ctx context.Context) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM subscriptions WHERE id IN (SELECT subscription_id FROM relay_batches WHERE expires<=?)", time.Now().Unix()); err != nil && ctx.Err() == nil {
			log.Print("清理过期中转失败")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (r *relayService) feed(ctx context.Context, tx *sql.Tx, id, expires int64) ([]nodeRecord, error) {
	if r == nil || expires <= time.Now().Unix() {
		return nil, sql.ErrNoRows
	}
	var name, raw string
	err := tx.QueryRowContext(ctx, "SELECT s.name,b.routes FROM subscriptions s JOIN relay_batches b ON s.id=b.subscription_id WHERE s.id=?", id).Scan(&name, &raw)
	if err != nil {
		return nil, err
	}
	var routes []relayRoute
	if err := json.Unmarshal([]byte(raw), &routes); err != nil || len(routes) == 0 {
		return nil, errors.New("读取中转配置失败")
	}
	result := make([]nodeRecord, 0, len(routes))
	for i, route := range routes {
		label := fmt.Sprintf("%s-%02d", name, i+1)
		uri := "hysteria2://" + route.Key + "@" + r.addr + "/?sni=tls&insecure=1&pinSHA256=" + r.pin + "#" + url.PathEscape(label)
		result = append(result, nodeRecord{Name: label, Scheme: "hysteria2", URI: uri})
	}
	return result, nil
}

func (r *relayService) lookup(auth string) (activeRoute, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	route, ok := r.routes[auth]
	return route, ok && route.ctx.Err() == nil
}

func (r *relayService) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	route, ok := r.lookup(auth)
	return ok, route.Key
}

// Cancel closes live tunnels on expiry/deletion, including those inside an existing QUIC session.
type relayConn struct {
	net.Conn
	stop func() bool
}

func (c *relayConn) Close() error { c.stop(); return c.Conn.Close() }

func (r *relayService) TCP(info *server.RequestInfo, target string) (net.Conn, error) {
	route, ok := r.lookup(info.AuthID)
	if !ok {
		return nil, errRelayUnavailable
	}
	ctx, cancel := context.WithTimeout(route.ctx, 12*time.Second)
	defer cancel()
	addr, err := r.resolve(ctx, route.Upstream)
	if err != nil {
		return nil, errRelayUnavailable
	}
	c, err := openTunnel(ctx, addr, route.Upstream, route.Kind, target)
	if err != nil {
		return nil, errRelayUnavailable
	}
	stop := context.AfterFunc(route.ctx, func() { c.Close() })
	return &relayConn{c, stop}, nil
}

func (r *relayService) UDP(*server.RequestInfo, string) (server.UDPConn, error) {
	return nil, errRelayUnavailable
}

func (r *relayService) CheckUDP(*server.RequestInfo, string) error { return errRelayUnavailable }
