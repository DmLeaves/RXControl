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
	"net/netip"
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
	mu          sync.RWMutex
	addr, pin   string
	core        server.Server
	wg          *wgService
	routes      map[string]activeRoute
	batches     map[int64]context.CancelFunc
	ipv6Capable map[string]bool
	activeMu    sync.RWMutex
	lastActive  map[string]int64
	monitor     *nodeMonitorLogger
	resolve     func(context.Context, upstream) (string, error)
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
		ipv6Capable: make(map[string]bool),
		lastActive:  make(map[string]int64),
		monitor:     startNodeMonitorLogger(s, dir),
		resolve:     upstreamAddress,
	}
	r.core, err = server.NewServer(&server.Config{
		Conn: conn, TLSConfig: server.TLSConfig{Certificates: []tls.Certificate{cert}},
		QUICConfig: server.QUICConfig{
			InitialStreamReceiveWindow: 1 << 20, MaxStreamReceiveWindow: 4 << 20,
			InitialConnectionReceiveWindow: 2 << 20, MaxConnectionReceiveWindow: 16 << 20,
			MaxIncomingStreams: 1024,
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
			log.Print("中转订阅监听已停止")
		}
	}()
	return r, nil
}

func (r *relayService) routeURI(label, key string) string {
	return "hysteria2://" + key + "@" + r.addr + "/?sni=tls&insecure=1&pinSHA256=" + r.pin + "#" + url.PathEscape(label)
}

func (r *relayService) syncBatchNodes(ctx context.Context, tx *sql.Tx, subID int64, subName string, customTags []string, routes []relayRoute) error {
	if r == nil || len(routes) == 0 {
		return nil
	}
	host, portStr, err := net.SplitHostPort(r.addr)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return err
	}
	var tags []string
	seen := make(map[string]bool)
	for _, t := range customTags {
		if t != "" && !seen[t] {
			tags = append(tags, t)
			seen[t] = true
		}
	}
	if len(tags) == 0 {
		tags = []string{"中转订阅"}
	}
	tagsJSON := encodeTags(tags)

	// Index existing nodes already linked to this subscription by route.Key so
	// renaming the subscription or deleting earlier nodes never creates duplicates.
	existingByKey := make(map[string]int64)
	usedNames := make(map[string]bool)
	existingRows, err := tx.QueryContext(ctx, `SELECT n.id, n.name, n.uri FROM relay_nodes rn
		JOIN nodes n ON n.id=rn.node_id WHERE rn.subscription_id=? ORDER BY n.id ASC`, subID)
	if err != nil {
		return err
	}
	for existingRows.Next() {
		var nid int64
		var nName, nURI string
		if err := existingRows.Scan(&nid, &nName, &nURI); err != nil {
			existingRows.Close()
			return err
		}
		usedNames[nName] = true
		if u, err := url.Parse(nURI); err == nil && u.User != nil {
			key := u.User.Username()
			if key != "" && existingByKey[key] == 0 {
				existingByKey[key] = nid
			}
		}
	}
	if err := existingRows.Err(); err != nil {
		existingRows.Close()
		return err
	}
	existingRows.Close()

	nextNum := 1
	for i, route := range routes {
		if existingByKey[route.Key] > 0 {
			continue
		}
		// Defensive check: if a node with this exact route.Key already exists in nodes, link it instead of duplicating.
		var foundID int64
		if err := tx.QueryRowContext(ctx, "SELECT id FROM nodes WHERE uri LIKE ? ORDER BY id ASC LIMIT 1", "hysteria2://"+route.Key+"@%").Scan(&foundID); err == nil && foundID > 0 {
			if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO relay_nodes(subscription_id,node_id) VALUES(?,?)", subID, foundID); err != nil {
				return err
			}
			existingByKey[route.Key] = foundID
			continue
		}
		label := fmt.Sprintf("%s-%02d", subName, i+1)
		if usedNames[label] {
			for {
				candidate := fmt.Sprintf("%s-%02d", subName, nextNum)
				nextNum++
				if !usedNames[candidate] {
					label = candidate
					break
				}
			}
		}
		uri := r.routeURI(label, route.Key)
		if _, err := tx.ExecContext(ctx, `INSERT INTO nodes(name,scheme,server,port,uri,tags) VALUES(?,?,?,?,?,?)
			ON CONFLICT(uri) DO NOTHING`, label, "hysteria2", host, port, uri, tagsJSON); err != nil {
			return err
		}
		var nodeID int64
		if err := tx.QueryRowContext(ctx, "SELECT id FROM nodes WHERE uri=?", uri).Scan(&nodeID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO relay_nodes(subscription_id,node_id) VALUES(?,?)", subID, nodeID); err != nil {
			return err
		}
		existingByKey[route.Key] = nodeID
		usedNames[label] = true
	}
	return nil
}

// Prune routes from a relay batch whose keys are not in keepKeys, compacting wireguard_peers positions
// so surviving WireGuard peers keep their exact private_key and tunnel IP.
func pruneRelayBatchRoutes(ctx context.Context, tx *sql.Tx, subID int64, keepKeys map[string]bool) (batchDeleted bool, removedKeys []string, removedPeerIDs []int64, err error) {
	var raw string
	if err = tx.QueryRowContext(ctx, "SELECT routes FROM relay_batches WHERE subscription_id=?", subID).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil, nil, nil
		}
		return false, nil, nil, err
	}
	var routes []relayRoute
	if err = json.Unmarshal([]byte(raw), &routes); err != nil {
		return false, nil, nil, err
	}

	surviving := make([]relayRoute, 0, len(routes))
	posShift := make(map[int]int)
	var removedPos []int
	for oldPos, rt := range routes {
		if keepKeys[rt.Key] {
			newPos := len(surviving)
			surviving = append(surviving, rt)
			if oldPos != newPos {
				posShift[oldPos] = newPos
			}
		} else {
			removedKeys = append(removedKeys, rt.Key)
			removedPos = append(removedPos, oldPos)
		}
	}
	if len(removedKeys) == 0 {
		return false, nil, nil, nil
	}

	for _, pos := range removedPos {
		var pid int64
		if scanErr := tx.QueryRowContext(ctx, "SELECT id FROM wireguard_peers WHERE subscription_id=? AND position=?", subID, pos).Scan(&pid); scanErr == nil {
			removedPeerIDs = append(removedPeerIDs, pid)
			if _, err = tx.ExecContext(ctx, "DELETE FROM wireguard_peers WHERE id=?", pid); err != nil {
				return false, nil, nil, err
			}
		}
	}

	if len(surviving) == 0 {
		if _, err = tx.ExecContext(ctx, "DELETE FROM subscriptions WHERE id=?", subID); err != nil {
			return false, nil, nil, err
		}
		return true, removedKeys, removedPeerIDs, nil
	}

	// Two-phase negative staging avoids UNIQUE(subscription_id, position) collisions during compaction.
	for oldPos, newPos := range posShift {
		if _, err = tx.ExecContext(ctx, "UPDATE wireguard_peers SET position=? WHERE subscription_id=? AND position=?", -1-newPos, subID, oldPos); err != nil {
			return false, nil, nil, err
		}
	}
	if len(posShift) > 0 {
		if _, err = tx.ExecContext(ctx, "UPDATE wireguard_peers SET position = -1 - position WHERE subscription_id=? AND position < 0", subID); err != nil {
			return false, nil, nil, err
		}
	}

	updatedRaw, err := json.Marshal(surviving)
	if err != nil {
		return false, nil, nil, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE relay_batches SET routes=? WHERE subscription_id=?", string(updatedRaw), subID); err != nil {
		return false, nil, nil, err
	}
	return false, removedKeys, removedPeerIDs, nil
}

func collectLinkedRelayKeys(ctx context.Context, tx *sql.Tx, subID int64) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT n.uri FROM relay_nodes rn
		JOIN nodes n ON n.id=rn.node_id WHERE rn.subscription_id=?`, subID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make(map[string]bool)
	for rows.Next() {
		var uri string
		if err := rows.Scan(&uri); err != nil {
			return nil, err
		}
		if u, err := url.Parse(uri); err == nil && u.User != nil {
			keys[u.User.Username()] = true
		}
	}
	return keys, rows.Err()
}

func deduplicateBatchNodes(ctx context.Context, tx *sql.Tx, subID int64) error {
	rows, err := tx.QueryContext(ctx, `SELECT n.id, n.uri FROM relay_nodes rn
		JOIN nodes n ON n.id=rn.node_id WHERE rn.subscription_id=? ORDER BY n.id ASC`, subID)
	if err != nil {
		return err
	}
	type dupPair struct {
		keepID int64
		dropID int64
	}
	firstByKey := make(map[string]int64)
	var dups []dupPair
	for rows.Next() {
		var nid int64
		var uri string
		if err := rows.Scan(&nid, &uri); err != nil {
			rows.Close()
			return err
		}
		u, err := url.Parse(uri)
		if err != nil || u.User == nil {
			continue
		}
		key := u.User.Username()
		if key == "" {
			continue
		}
		if keepID, exists := firstByKey[key]; exists {
			dups = append(dups, dupPair{keepID: keepID, dropID: nid})
		} else {
			firstByKey[key] = nid
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, d := range dups {
		// Merge any secondary sub-admin remark tags from the duplicate onto the kept node before deleting.
		tagRows, err := tx.QueryContext(ctx, "SELECT sub_admin_id, tags FROM sub_admin_node_tags WHERE node_id=?", d.dropID)
		if err == nil {
			type subTagEntry struct {
				subAdminID int64
				tags       []string
			}
			var entries []subTagEntry
			for tagRows.Next() {
				var saID int64
				var raw string
				if tagRows.Scan(&saID, &raw) == nil {
					var list []string
					if json.Unmarshal([]byte(raw), &list) == nil && len(list) > 0 {
						entries = append(entries, subTagEntry{subAdminID: saID, tags: list})
					}
				}
			}
			tagRows.Close()
			for _, e := range entries {
				var existingRaw string
				var merged []string
				if tx.QueryRowContext(ctx, "SELECT tags FROM sub_admin_node_tags WHERE sub_admin_id=? AND node_id=?", e.subAdminID, d.keepID).Scan(&existingRaw) == nil {
					_ = json.Unmarshal([]byte(existingRaw), &merged)
				}
				seen := make(map[string]bool, len(merged))
				for _, t := range merged {
					seen[t] = true
				}
				for _, t := range e.tags {
					if t != "" && !seen[t] {
						merged = append(merged, t)
						seen[t] = true
					}
				}
				if len(merged) > 0 {
					_, _ = tx.ExecContext(ctx, `INSERT INTO sub_admin_node_tags(sub_admin_id,node_id,tags) VALUES(?,?,?)
						ON CONFLICT(sub_admin_id,node_id) DO UPDATE SET tags=excluded.tags`, e.subAdminID, d.keepID, encodeTags(merged))
				}
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM nodes WHERE id=?", d.dropID); err != nil {
			return err
		}
	}
	return nil
}

func reconcileRelayBatchesOnRestore(s *store) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query("SELECT subscription_id FROM relay_batches")
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, subID := range ids {
		if err := deduplicateBatchNodes(context.Background(), tx, subID); err != nil {
			return err
		}
		keepKeys, err := collectLinkedRelayKeys(context.Background(), tx, subID)
		if err != nil {
			return err
		}
		if _, _, _, err := pruneRelayBatchRoutes(context.Background(), tx, subID, keepKeys); err != nil {
			return err
		}
	}
	if err := pruneOrphanSubscriptionTags(context.Background(), tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *relayService) restore(s *store) error {
	if err := reconcileRelayBatchesOnRestore(s); err != nil {
		return err
	}
	rows, err := s.db.Query("SELECT b.subscription_id,s.name,s.tags,b.expires,b.routes FROM relay_batches b JOIN subscriptions s ON s.id=b.subscription_id WHERE b.expires<0 OR b.expires>?", time.Now().Unix())
	if err != nil {
		return err
	}
	defer rows.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for rows.Next() {
		var id, expires int64
		var name, tagsRaw, raw string
		var routes []relayRoute
		if err := rows.Scan(&id, &name, &tagsRaw, &expires, &raw); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &routes); err != nil || len(routes) == 0 {
			return errors.New("中转配置无效")
		}
		r.activate(id, expires, routes)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if ipRows, err := s.db.Query(`SELECT n.uri, e.exit_ip FROM node_exit_ips e JOIN nodes n ON n.id=e.node_id WHERE e.exit_ip <> ''`); err == nil {
		for ipRows.Next() {
			var uri, ip string
			if ipRows.Scan(&uri, &ip) == nil {
				if parsedIP, err := netip.ParseAddr(ip); err == nil && parsedIP.Is6() {
					if u, err := url.Parse(uri); err == nil && u.User != nil {
						if k := u.User.Username(); k != "" {
							r.ipv6Capable[k] = true
						}
					}
				}
			}
		}
		ipRows.Close()
	}
	return nil
}

// Called under mu. Appending new entries must not interrupt existing connections.
func (r *relayService) activate(id, expires int64, routes []relayRoute) {
	var ctx context.Context
	if route, ok := r.routes[routes[0].Key]; ok && route.id == id {
		ctx = route.ctx
	} else {
		var cancel context.CancelFunc
		if expires < 0 {
			ctx, cancel = context.WithCancel(context.Background())
		} else {
			ctx, cancel = context.WithDeadline(context.Background(), time.Unix(expires, 0))
		}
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
				delete(r.ipv6Capable, key)
				r.activeMu.Lock()
				delete(r.lastActive, key)
				r.activeMu.Unlock()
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
	if r.monitor != nil {
		r.monitor.close()
	}
}

func (s *store) cleanExpiredRelays(ctx context.Context) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		now := time.Now().Unix()
		if _, err := s.db.ExecContext(ctx, "DELETE FROM nodes WHERE id IN (SELECT rn.node_id FROM relay_nodes rn JOIN relay_batches b ON b.subscription_id=rn.subscription_id WHERE b.expires>0 AND b.expires<=?)", now); err != nil && ctx.Err() == nil {
			log.Print("清理过期中转节点失败")
		}
		if _, err := s.db.ExecContext(ctx, "DELETE FROM subscriptions WHERE id IN (SELECT subscription_id FROM relay_batches WHERE expires>0 AND expires<=?)", now); err != nil && ctx.Err() == nil {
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
	if r == nil || (expires > 0 && expires <= time.Now().Unix()) {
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
		uri := r.routeURI(label, route.Key)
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

func (r *relayService) setRouteIPv6(key string, capable bool) {
	if r == nil || key == "" {
		return
	}
	r.mu.Lock()
	if r.ipv6Capable == nil {
		r.ipv6Capable = make(map[string]bool)
	}
	r.ipv6Capable[key] = capable
	r.mu.Unlock()
}

func (r *relayService) isRouteIPv6(key string) bool {
	if r == nil || key == "" {
		return false
	}
	r.mu.RLock()
	ok := r.ipv6Capable[key]
	r.mu.RUnlock()
	return ok
}

func (r *relayService) markActive(key string) {
	if r == nil || key == "" {
		return
	}
	now := time.Now().Unix()
	r.activeMu.RLock()
	prev := r.lastActive[key]
	r.activeMu.RUnlock()
	if now-prev < 5 {
		return
	}
	r.activeMu.Lock()
	if r.lastActive == nil {
		r.lastActive = make(map[string]int64)
	}
	r.lastActive[key] = now
	r.activeMu.Unlock()
}

func (r *relayService) activeRouteKeys(within time.Duration) map[string]bool {
	if r == nil {
		return nil
	}
	cutoff := time.Now().Add(-within).Unix()
	r.activeMu.RLock()
	defer r.activeMu.RUnlock()
	if len(r.lastActive) == 0 {
		return nil
	}
	out := make(map[string]bool)
	for k, ts := range r.lastActive {
		if ts >= cutoff {
			out[k] = true
		}
	}
	return out
}

func (r *relayService) flushRouteDNS(key string) {
	if r == nil || key == "" {
		return
	}
	r.mu.RLock()
	wg := r.wg
	r.mu.RUnlock()
	if wg != nil {
		wg.flushPeerDNSByRouteKey(key)
	}
}

func (r *relayService) TCP(info *server.RequestInfo, target string) (net.Conn, error) {
	route, ok := r.lookup(info.AuthID)
	if !ok {
		return nil, errRelayUnavailable
	}
	r.markActive(route.Key)
	start := time.Now()
	upstreamLabel := net.JoinHostPort(route.Upstream.Host, strconv.Itoa(route.Upstream.Port))
	ctx, cancel := context.WithTimeout(route.ctx, 12*time.Second)
	defer cancel()
	addr, err := r.resolve(ctx, route.Upstream)
	if err != nil {
		r.monitor.recordTCP(route.Key, upstreamLabel, target, time.Since(start), err)
		return nil, errRelayUnavailable
	}
	// Prefer IPv6 exit for domain targets when this route is confirmed IPv6-capable,
	// falling back seamlessly to the original target (IPv4/domain) if IPv6 fails.
	v6Tried := false
	if r.isRouteIPv6(route.Key) {
		if host, port, splitErr := net.SplitHostPort(target); splitErr == nil {
			if _, parseErr := netip.ParseAddr(host); parseErr != nil {
				dnsCtx, dnsCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				ips, lookupErr := net.DefaultResolver.LookupNetIP(dnsCtx, "ip6", host)
				dnsCancel()
				if lookupErr == nil {
					for _, ip := range ips {
						if ip.Is6() && node.IsPublicProbeAddress(ip) {
							v6Tried = true
							v6Ctx, v6Cancel := context.WithTimeout(ctx, 5*time.Second)
							c, v6Err := openTunnel(v6Ctx, addr, route.Upstream, route.Kind, net.JoinHostPort(ip.String(), port))
							v6Cancel()
							if v6Err == nil {
								r.monitor.recordTCP(route.Key, upstreamLabel, target, time.Since(start), nil)
								stop := context.AfterFunc(route.ctx, func() { c.Close() })
								return &relayConn{c, stop}, nil
							}
							break
						}
					}
				}
			}
		}
	}
	c, err := openTunnel(ctx, addr, route.Upstream, route.Kind, target)
	if err != nil {
		r.monitor.recordTCP(route.Key, upstreamLabel, target, time.Since(start), err)
		return nil, errRelayUnavailable
	}
	if v6Tried {
		// Upstream rejected literal IPv6 (e.g. domain-only SOCKS5 ruleset) while accepting domain target;
		// disable literal-IPv6 probing for this route to avoid wasting an extra RTT on every connection.
		r.setRouteIPv6(route.Key, false)
	}
	r.monitor.recordTCP(route.Key, upstreamLabel, target, time.Since(start), nil)
	stop := context.AfterFunc(route.ctx, func() { c.Close() })
	return &relayConn{c, stop}, nil
}

func (r *relayService) UDP(*server.RequestInfo, string) (server.UDPConn, error) {
	return nil, errRelayUnavailable
}

func (r *relayService) CheckUDP(*server.RequestInfo, string) error { return errRelayUnavailable }
