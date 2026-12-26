package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

type nodeExitIP struct {
	IP        string
	CheckedAt time.Time
}

type exitIPEndpoint struct {
	target string
	host   string
	path   string
}

var defaultExitIPEndpoints = []exitIPEndpoint{
	{target: "api6.ipify.org:80", host: "api6.ipify.org", path: "/"},
	{target: "v6.ident.me:80", host: "v6.ident.me", path: "/"},
	{target: "api.ipify.org:80", host: "api.ipify.org", path: "/"},
	{target: "icanhazip.com:80", host: "icanhazip.com", path: "/"},
}

func (a *app) probeRouteExitIP(ctx context.Context, rt relayRoute) (string, error) {
	if a.exitIPProbe != nil {
		return a.exitIPProbe(ctx, rt)
	}
	if a.relay == nil {
		return "", errRelayUnavailable
	}
	return detectUpstreamExitIP(ctx, a.relay, rt)
}

func detectUpstreamExitIP(ctx context.Context, r *relayService, rt relayRoute) (string, error) {
	if r == nil {
		return "", errRelayUnavailable
	}
	resolveCtx, cancelResolve := context.WithTimeout(ctx, 4*time.Second)
	addr, err := r.resolve(resolveCtx, rt.Upstream)
	cancelResolve()
	if err != nil {
		return "", err
	}
	var lastErr error
	for _, ep := range defaultExitIPEndpoints {
		attemptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ip, err := fetchExitIPThroughTunnel(attemptCtx, addr, rt.Upstream, rt.Kind, ep)
		cancel()
		if err == nil && ip != "" {
			return ip, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("无法获取出口 IP")
	}
	return "", lastErr
}

func fetchExitIPThroughTunnel(ctx context.Context, addr string, u upstream, kind string, ep exitIPEndpoint) (string, error) {
	conn, err := openTunnel(ctx, addr, u, kind, ep.target)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	reqText := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.0\r\nAccept: text/plain\r\nConnection: close\r\n\r\n", ep.path, ep.host)
	if _, err := io.WriteString(conn, reqText); err != nil {
		return "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 8192)), &http.Request{Method: http.MethodGet})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return "", err
	}
	candidate := strings.TrimSpace(string(raw))
	ip, err := netip.ParseAddr(candidate)
	if err != nil || !ip.IsValid() || ip.IsUnspecified() {
		return "", errors.New("出口 IP 响应无效")
	}
	return ip.String(), nil
}

func (s *store) readNodeExitIPs(ctx context.Context) (map[int64]nodeExitIP, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT node_id, exit_ip, checked_at FROM node_exit_ips WHERE exit_ip <> ''")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]nodeExitIP)
	for rows.Next() {
		var id, checked int64
		var ip string
		if err := rows.Scan(&id, &ip, &checked); err != nil {
			return nil, err
		}
		out[id] = nodeExitIP{
			IP:        ip,
			CheckedAt: time.Unix(checked, 0).UTC(),
		}
	}
	return out, rows.Err()
}

func (s *store) saveNodeExitIP(ctx context.Context, nodeID int64, ip string, now time.Time) (string, bool, error) {
	var prev string
	_ = s.db.QueryRowContext(ctx, "SELECT exit_ip FROM node_exit_ips WHERE node_id=?", nodeID).Scan(&prev)
	_, err := s.db.ExecContext(ctx, `INSERT INTO node_exit_ips(node_id, exit_ip, checked_at) VALUES(?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET exit_ip=excluded.exit_ip, checked_at=excluded.checked_at`,
		nodeID, ip, now.Unix())
	if err != nil {
		return "", false, err
	}
	return prev, prev != "" && prev != ip, nil
}

type relayNodeProbeTarget struct {
	NodeID int64
	Route  relayRoute
}

func (s *store) loadRelayProbeTargets(ctx context.Context, filterNodeIDs map[int64]bool) ([]relayNodeProbeTarget, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT rn.node_id, n.uri, b.routes
		FROM relay_nodes rn
		JOIN nodes n ON n.id = rn.node_id
		JOIN relay_batches b ON b.subscription_id = rn.subscription_id
		WHERE b.expires < 0 OR b.expires > ?
		ORDER BY rn.node_id ASC`, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var targets []relayNodeProbeTarget
	for rows.Next() {
		var nid int64
		var uri, routesRaw string
		if err := rows.Scan(&nid, &uri, &routesRaw); err != nil {
			return nil, err
		}
		if len(filterNodeIDs) > 0 && !filterNodeIDs[nid] {
			continue
		}
		u, err := url.Parse(uri)
		if err != nil || u.User == nil {
			continue
		}
		key := u.User.Username()
		var routes []relayRoute
		if json.Unmarshal([]byte(routesRaw), &routes) != nil {
			continue
		}
		for _, rt := range routes {
			if rt.Key == key {
				targets = append(targets, relayNodeProbeTarget{NodeID: nid, Route: rt})
				break
			}
		}
	}
	return targets, rows.Err()
}

func (a *app) probeRelayNodesExitIPs(ctx context.Context, nodeIDs []int64) (checked int, failed int) {
	var filter map[int64]bool
	if len(nodeIDs) > 0 {
		filter = make(map[int64]bool, len(nodeIDs))
		for _, id := range nodeIDs {
			if id > 0 {
				filter[id] = true
			}
		}
	}
	targets, err := a.store.loadRelayProbeTargets(ctx, filter)
	if err != nil || len(targets) == 0 {
		return 0, 0
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(target relayNodeProbeTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			ip, err := a.probeRouteExitIP(ctx, target.Route)
			if err != nil || ip == "" {
				mu.Lock()
				failed++
				mu.Unlock()
				return
			}
			prevIP, changed, saveErr := a.store.saveNodeExitIP(ctx, target.NodeID, ip, a.now())
			if saveErr != nil {
				mu.Lock()
				failed++
				mu.Unlock()
				return
			}
			if a.relay != nil {
				if parsedIP, err := netip.ParseAddr(ip); err == nil {
					a.relay.setRouteIPv6(target.Route.Key, parsedIP.Is6())
				}
				if changed {
					a.relay.flushRouteDNS(target.Route.Key)
					a.relay.monitor.recordExitIPChange(target.Route.Key, prevIP, ip)
				}
			}
			mu.Lock()
			checked++
			mu.Unlock()
		}(t)
	}
	wg.Wait()
	return checked, failed
}

func (a *app) probeBatchExitIPsAsync(subID int64) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		rows, err := a.store.db.QueryContext(ctx, "SELECT node_id FROM relay_nodes WHERE subscription_id=?", subID)
		if err != nil {
			return
		}
		var ids []int64
		for rows.Next() {
			var nid int64
			if rows.Scan(&nid) == nil {
				ids = append(ids, nid)
			}
		}
		rows.Close()
		if len(ids) > 0 {
			a.probeRelayNodesExitIPs(ctx, ids)
		}
	}()
}

// computeDuplicateExitIPs builds per-node collision descriptions across all nodes in the system.
// When visibleSet is nil (Admin view), every colliding peer's name is returned.
// When visibleSet is non-nil (Sub-Admin portal), visible peers are formatted via formatPeer
// and any colliding peers outside the portal's scope are summarized generically to preserve tag isolation.
func computeDuplicateExitIPs(
	allNodes []nodeRecord,
	exitIPs map[int64]nodeExitIP,
	visibleSet map[int64]bool,
	formatPeer func(nodeRecord) string,
) map[int64][]string {
	byIP := make(map[string][]nodeRecord)
	for _, n := range allNodes {
		if info, ok := exitIPs[n.ID]; ok && info.IP != "" {
			byIP[info.IP] = append(byIP[info.IP], n)
		}
	}
	result := make(map[int64][]string)
	for _, group := range byIP {
		if len(group) < 2 {
			continue
		}
		for _, self := range group {
			if visibleSet != nil && !visibleSet[self.ID] {
				continue
			}
			var peers []string
			outsideCount := 0
			for _, other := range group {
				if other.ID == self.ID {
					continue
				}
				if visibleSet != nil && !visibleSet[other.ID] {
					outsideCount++
					continue
				}
				label := other.Name
				if formatPeer != nil {
					label = formatPeer(other)
				}
				peers = append(peers, label)
			}
			if outsideCount == 1 {
				peers = append(peers, "其他分组节点")
			} else if outsideCount > 1 {
				peers = append(peers, fmt.Sprintf("其他分组 %d 个节点", outsideCount))
			}
			if len(peers) > 0 {
				result[self.ID] = peers
			}
		}
	}
	return result
}

func (a *app) checkNodesExitIPs(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeIDs []int64 `json:"nodeIds"`
	}
	if r.ContentLength > 0 {
		if !readJSON(w, r, &body) {
			return
		}
	}
	checked, failed := a.probeRelayNodesExitIPs(r.Context(), body.NodeIDs)
	writeJSON(w, 200, map[string]int{"checked": checked, "failed": failed})
}

func (a *app) portalCheckNodesExitIPs(w http.ResponseWriter, r *http.Request, rec *subAdminRecord) {
	var body struct {
		NodeIDs []int64 `json:"nodeIds"`
	}
	if r.ContentLength > 0 {
		if !readJSON(w, r, &body) {
			return
		}
	}
	visible, _, err := a.store.nodesByTags(r.Context(), rec.Tags)
	if err != nil {
		serverError(w, err)
		return
	}
	allowed := make(map[int64]bool, len(visible))
	allIDs := make([]int64, 0, len(visible))
	for _, n := range visible {
		allowed[n.ID] = true
		allIDs = append(allIDs, n.ID)
	}
	var targetIDs []int64
	if len(body.NodeIDs) > 0 {
		for _, id := range body.NodeIDs {
			if allowed[id] {
				targetIDs = append(targetIDs, id)
			}
		}
	} else {
		targetIDs = allIDs
	}
	if len(targetIDs) == 0 {
		writeJSON(w, 200, map[string]int{"checked": 0, "failed": 0})
		return
	}
	checked, failed := a.probeRelayNodesExitIPs(r.Context(), targetIDs)
	writeJSON(w, 200, map[string]int{"checked": checked, "failed": failed})
}

func (a *app) probeMissingExitIPs(ctx context.Context) {
	rows, err := a.store.db.QueryContext(ctx, `
		SELECT rn.node_id FROM relay_nodes rn
		LEFT JOIN node_exit_ips e ON e.node_id = rn.node_id
		WHERE COALESCE(e.exit_ip, '') = ''`)
	if err != nil {
		return
	}
	var missing []int64
	for rows.Next() {
		var nid int64
		if rows.Scan(&nid) == nil {
			missing = append(missing, nid)
		}
	}
	rows.Close()
	if len(missing) > 0 {
		a.probeRelayNodesExitIPs(ctx, missing)
	}
}

func (a *app) probeActiveRelayExitIPs(ctx context.Context, within time.Duration) {
	if a.relay == nil {
		return
	}
	activeKeys := a.relay.activeRouteKeys(within)
	if len(activeKeys) == 0 {
		return
	}
	targets, err := a.store.loadRelayProbeTargets(ctx, nil)
	if err != nil || len(targets) == 0 {
		return
	}
	var ids []int64
	for _, t := range targets {
		if activeKeys[t.Route.Key] {
			ids = append(ids, t.NodeID)
		}
	}
	if len(ids) > 0 {
		a.probeRelayNodesExitIPs(ctx, ids)
	}
}

func (a *app) runExitIPMonitor(ctx context.Context) {
	// On startup, only probe relay nodes that have no recorded exit IP yet to avoid hammering upstream pools.
	select {
	case <-time.After(3 * time.Second):
		a.probeMissingExitIPs(ctx)
	case <-ctx.Done():
		return
	}
	// Independent background monitor:
	// - Active routes (traffic within last 3m): probe every 30s -> auto-flush WG DNS cache immediately on IP change.
	// - Full pool (including idle routes): gentle sweep every 10m.
	activeTick := time.NewTicker(30 * time.Second)
	fullTick := time.NewTicker(10 * time.Minute)
	defer activeTick.Stop()
	defer fullTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-activeTick.C:
			a.probeActiveRelayExitIPs(ctx, 3*time.Minute)
		case <-fullTick.C:
			a.probeRelayNodesExitIPs(ctx, nil)
		}
	}
}
