package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const maxRelayLines = 500

var allRelayFormats = []string{"shadowrocket", "clash", "v2rayn", "wireguard"}

func decodeRelayFormats(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return append([]string(nil), allRelayFormats...)
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil || len(list) == 0 {
		return append([]string(nil), allRelayFormats...)
	}
	return list
}

func hasRelayFormat(formats []string, target string) bool {
	for _, f := range formats {
		if f == target {
			return true
		}
	}
	return false
}

func cleanRelayFormats(input []string, wgEnabled bool) ([]string, error) {
	if len(input) == 0 {
		if wgEnabled {
			return append([]string(nil), allRelayFormats...), nil
		}
		return []string{"shadowrocket", "clash", "v2rayn"}, nil
	}
	wanted := make(map[string]bool, len(input))
	for _, item := range input {
		item = strings.TrimSpace(strings.ToLower(item))
		switch item {
		case "shadowrocket", "clash", "v2rayn":
			wanted[item] = true
		case "wireguard":
			if !wgEnabled {
				return nil, errors.New("未配置 RXCONTROL_WG_ADDR，无法启用 WireGuard")
			}
			wanted[item] = true
		default:
			return nil, errors.New("订阅类型无效")
		}
	}
	result := make([]string, 0, len(wanted))
	for _, f := range allRelayFormats {
		if wanted[f] {
			result = append(result, f)
		}
	}
	if len(result) == 0 {
		return nil, errors.New("请至少选择一种订阅类型")
	}
	return result, nil
}

type relayInput struct {
	Text    string   `json:"text"`
	Name    string   `json:"name"`
	Mode    string   `json:"mode"`
	Minutes int      `json:"minutes"`
	Formats []string `json:"formats"`
	Tags    []string `json:"tags"`
	ID      int64    `json:"id"`
}

type relayResult struct {
	Line      int    `json:"line"`
	Kind      string `json:"kind,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Duplicate bool   `json:"duplicate,omitempty"`
	route     relayRoute
}

func (a *app) relayStatus(w http.ResponseWriter, _ *http.Request) {
	addr := ""
	if a.relay != nil {
		addr = a.relay.addr
	}
	writeJSON(w, 200, map[string]any{"address": addr, "wireguard": a.relay != nil && a.relay.wg != nil})
}

func (a *app) createRelay(w http.ResponseWriter, r *http.Request) {
	if a.relay == nil {
		writeError(w, 503, "中转尚未启用，请先配置 RXCONTROL_RELAY_ADDR")
		return
	}
	var in relayInput
	if !readJSON(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.ID < 0 || (in.ID == 0 && (!validLabel(in.Name, 80) || in.Minutes < 0 || in.Minutes > 10080)) {
		writeError(w, 400, "请填写订阅名称和有效期（0 为无限期，或 1–10080 分钟）")
		return
	}
	if in.ID == 0 {
		formats, err := cleanRelayFormats(in.Formats, a.relay.wg != nil)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		in.Formats = formats
	}
	tags, err := cleanNodeTags(in.Tags)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	in.Tags = tags
	if in.Mode != "auto" && in.Mode != "socks5" && in.Mode != "http" {
		writeError(w, 400, "请选择自动检测、SOCKS5 或 HTTP")
		return
	}
	var results []relayResult
	for i, line := range strings.Split(in.Text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" {
			continue
		}
		u, valid := parseUpstream(line)
		item := relayResult{Line: i + 1, route: relayRoute{Upstream: u}}
		if !valid {
			item.Reason = "请使用 主机:端口:账号:密码 或 账号:密码@主机:端口"
		}
		results = append(results, item)
	}
	if len(results) == 0 || len(results) > maxRelayLines {
		writeError(w, 400, "每次可输入 1–500 条代理")
		return
	}
	ctx := r.Context()
	if in.ID != 0 {
		if _, _, _, err := loadBatch(ctx, a.store.db, in.ID); err != nil {
			writeMutation(w, err)
			return
		}
	}
	// Probe each unique upstream once, then apply the outcome to all matching lines in input order.
	type probeOutcome struct {
		kind   string
		reason string
	}
	uniqueUpstreams := make([]upstream, 0, len(results))
	outcomes := make(map[upstream]probeOutcome)
	for i := range results {
		if results[i].Reason != "" {
			continue
		}
		u := results[i].route.Upstream
		if _, exists := outcomes[u]; !exists {
			outcomes[u] = probeOutcome{}
			uniqueUpstreams = append(uniqueUpstreams, u)
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 24)
	for _, u := range uniqueUpstreams {
		sem <- struct{}{}
		wg.Add(1)
		go func(target upstream) {
			defer wg.Done()
			defer func() { <-sem }()
			kind, err := a.relay.detect(ctx, target, in.Mode)
			var out probeOutcome
			if err != nil {
				out.reason = err.Error()
			} else {
				out.kind = kind
			}
			mu.Lock()
			outcomes[target] = out
			mu.Unlock()
		}(u)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}
	for i := range results {
		if results[i].Reason != "" {
			continue
		}
		out := outcomes[results[i].route.Upstream]
		if out.reason != "" {
			results[i].Reason = out.reason
		} else {
			results[i].Kind = out.kind
			results[i].route.Kind = out.kind
		}
	}
	id, added, err := a.saveBatch(ctx, in, results)
	if err != nil {
		writeMutation(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "added": added, "results": results})
}

type batchReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func loadBatch(ctx context.Context, db batchReader, id int64) ([]relayRoute, int64, []string, error) {
	var raw, formatsRaw string
	var expires int64
	if err := db.QueryRowContext(ctx, "SELECT routes,expires,COALESCE(formats,'') FROM relay_batches WHERE subscription_id=? AND (expires<0 OR expires>?)", id, time.Now().Unix()).Scan(&raw, &expires, &formatsRaw); err != nil {
		return nil, 0, nil, err
	}
	var routes []relayRoute
	if err := json.Unmarshal([]byte(raw), &routes); err != nil {
		return nil, 0, nil, errors.New("中转配置无效")
	}
	return routes, expires, decodeRelayFormats(formatsRaw), nil
}

func markDuplicates(results []relayResult, routes []relayRoute) {
	existing := make(map[upstream]bool, len(routes))
	for _, route := range routes {
		existing[route.Upstream] = true
	}
	for i := range results {
		if existing[results[i].route.Upstream] {
			results[i].Duplicate = true
		}
	}
}

func (a *app) saveBatch(ctx context.Context, in relayInput, results []relayResult) (int64, int, error) {
	a.relay.mu.Lock()
	defer a.relay.mu.Unlock()
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	id := in.ID
	var subName string
	var subTags []string
	var routes []relayRoute
	var expires int64
	var formats []string
	if id != 0 {
		routes, expires, formats, err = loadBatch(ctx, tx, id)
		if err != nil {
			return 0, 0, err
		}
		var tagsRaw string
		if err := tx.QueryRowContext(ctx, "SELECT name,tags FROM subscriptions WHERE id=?", id).Scan(&subName, &tagsRaw); err != nil {
			return 0, 0, err
		}
		_ = json.Unmarshal([]byte(tagsRaw), &subTags)
		if len(in.Tags) > 0 {
			subTags = in.Tags
		}
	} else {
		subName = in.Name
		subTags = in.Tags
		if in.Minutes == 0 {
			expires = -1
		} else {
			expires = time.Now().Add(time.Duration(in.Minutes) * time.Minute).Unix()
		}
		formats = in.Formats
	}
	added := 0
	for _, item := range results {
		if item.Duplicate || item.Kind == "" {
			continue
		}
		item.route.Key, err = randomToken(32)
		if err != nil {
			return 0, 0, err
		}
		routes = append(routes, item.route)
		added++
	}
	if added == 0 {
		return id, 0, nil
	}
	if id == 0 {
		token, err := randomToken(32)
		if err != nil {
			return 0, 0, err
		}
		res, err := tx.ExecContext(ctx, "INSERT INTO subscriptions(name,mode,tags,token) VALUES(?,'selected',?,?)", in.Name, encodeTags(subTags), token)
		if err != nil {
			return 0, 0, err
		}
		id, err = res.LastInsertId()
		if err != nil {
			return 0, 0, err
		}
	}
	raw, err := json.Marshal(routes)
	if err != nil {
		return 0, 0, err
	}
	formatsJSON, err := json.Marshal(formats)
	if err != nil {
		return 0, 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_batches(subscription_id,expires,routes,formats) VALUES(?,?,?,?)
		ON CONFLICT(subscription_id) DO UPDATE SET routes=excluded.routes`, id, expires, string(raw), string(formatsJSON)); err != nil {
		return 0, 0, err
	}
	if err := a.relay.syncBatchNodes(ctx, tx, id, subName, subTags, routes); err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	a.relay.activate(id, expires, routes)
	a.probeBatchExitIPsAsync(id)
	return id, added, nil
}

func (a *app) updateRelay(w http.ResponseWriter, r *http.Request) {
	if a.relay == nil {
		writeError(w, 503, "中转尚未启用，请先配置 RXCONTROL_RELAY_ADDR")
		return
	}
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	var body struct {
		Name     string   `json:"name"`
		Formats  []string `json:"formats"`
		Minutes  *int     `json:"minutes"`
		Tags     []string `json:"tags"`
		SyncTags bool     `json:"syncTags"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	newName := strings.TrimSpace(body.Name)
	if !validLabel(newName, 80) {
		writeError(w, 400, "订阅名称须为 1–80 个字符")
		return
	}
	var newFormats []string
	if body.Formats != nil {
		var err error
		newFormats, err = cleanRelayFormats(body.Formats, a.relay.wg != nil)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
	}
	var newTags []string
	if body.SyncTags {
		var err error
		newTags, err = cleanNodeTags(body.Tags)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
	}
	if body.Minutes != nil && (*body.Minutes < -1 || *body.Minutes > 10080) {
		writeError(w, 400, "有效期须为 0（无限期）或 1–10080 分钟")
		return
	}

	ctx := r.Context()
	a.relay.mu.Lock()
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		a.relay.mu.Unlock()
		serverError(w, err)
		return
	}
	routes, oldExpires, oldFormats, err := loadBatch(ctx, tx, id)
	if err != nil {
		tx.Rollback()
		a.relay.mu.Unlock()
		writeMutation(w, err)
		return
	}
	var oldName, oldTagsRaw string
	if err := tx.QueryRowContext(ctx, "SELECT name,tags FROM subscriptions WHERE id=?", id).Scan(&oldName, &oldTagsRaw); err != nil {
		tx.Rollback()
		a.relay.mu.Unlock()
		writeMutation(w, err)
		return
	}

	finalFormats := oldFormats
	if newFormats != nil {
		finalFormats = newFormats
	}
	finalExpires := oldExpires
	if body.Minutes != nil && *body.Minutes >= 0 {
		if *body.Minutes == 0 {
			finalExpires = -1
		} else {
			finalExpires = time.Now().Add(time.Duration(*body.Minutes) * time.Minute).Unix()
		}
	}
	finalTagsJSON := oldTagsRaw
	if body.SyncTags {
		finalTagsJSON = encodeTags(newTags)
	}

	if _, err := tx.ExecContext(ctx, "UPDATE subscriptions SET name=?,tags=? WHERE id=?", newName, finalTagsJSON, id); err != nil {
		tx.Rollback()
		a.relay.mu.Unlock()
		serverError(w, err)
		return
	}
	formatsJSON, _ := json.Marshal(finalFormats)
	if _, err := tx.ExecContext(ctx, "UPDATE relay_batches SET expires=?,formats=? WHERE subscription_id=?", finalExpires, string(formatsJSON), id); err != nil {
		tx.Rollback()
		a.relay.mu.Unlock()
		serverError(w, err)
		return
	}

	// Sync linked node pool names (for nodes still using default "<oldName>-XX") and tags if requested.
	if oldName != newName || body.SyncTags {
		keyIndex := make(map[string]int, len(routes))
		for i, rt := range routes {
			keyIndex[rt.Key] = i + 1
		}
		rows, err := tx.QueryContext(ctx, `SELECT n.id,n.name,n.uri FROM nodes n
			JOIN relay_nodes rn ON rn.node_id=n.id WHERE rn.subscription_id=?`, id)
		if err != nil {
			tx.Rollback()
			a.relay.mu.Unlock()
			serverError(w, err)
			return
		}
		type nodePatch struct {
			id   int64
			name string
		}
		var patches []nodePatch
		for rows.Next() {
			var nid int64
			var nName, nURI string
			if err := rows.Scan(&nid, &nName, &nURI); err != nil {
				rows.Close()
				tx.Rollback()
				a.relay.mu.Unlock()
				serverError(w, err)
				return
			}
			updatedName := nName
			if oldName != newName {
				if u, err := url.Parse(nURI); err == nil && u.User != nil {
					if idx := keyIndex[u.User.Username()]; idx > 0 {
						defaultOld := fmt.Sprintf("%s-%02d", oldName, idx)
						if nName == defaultOld {
							updatedName = fmt.Sprintf("%s-%02d", newName, idx)
						}
					}
				}
			}
			patches = append(patches, nodePatch{id: nid, name: updatedName})
		}
		rows.Close()

		var nodeTagsJSON string
		if body.SyncTags {
			if len(newTags) == 0 {
				nodeTagsJSON = encodeTags([]string{"中转订阅"})
			} else {
				nodeTagsJSON = encodeTags(newTags)
			}
		}
		for _, p := range patches {
			if body.SyncTags {
				if _, err := tx.ExecContext(ctx, "UPDATE nodes SET name=?,tags=? WHERE id=?", p.name, nodeTagsJSON, p.id); err != nil {
					tx.Rollback()
					a.relay.mu.Unlock()
					serverError(w, err)
					return
				}
			} else if p.name != "" {
				if _, err := tx.ExecContext(ctx, "UPDATE nodes SET name=? WHERE id=?", p.name, p.id); err != nil {
					tx.Rollback()
					a.relay.mu.Unlock()
					serverError(w, err)
					return
				}
			}
		}
		if err := normalizeRelayDefaultTag(ctx, tx); err != nil {
			tx.Rollback()
			a.relay.mu.Unlock()
			serverError(w, err)
			return
		}
		if err := pruneOrphanSubscriptionTags(ctx, tx); err != nil {
			tx.Rollback()
			a.relay.mu.Unlock()
			serverError(w, err)
			return
		}
	}

	if err := tx.Commit(); err != nil {
		a.relay.mu.Unlock()
		serverError(w, err)
		return
	}

	// Refresh runtime expiry context if expiry changed
	if finalExpires != oldExpires {
		if oldCancel := a.relay.batches[id]; oldCancel != nil {
			delete(a.relay.batches, id)
			for _, rt := range routes {
				delete(a.relay.routes, rt.Key)
			}
			a.relay.activate(id, finalExpires, routes)
			if a.relay.wg != nil {
				for _, peer := range a.relay.wg.peers {
					if peer.route.id == id {
						if updated, ok := a.relay.routes[peer.route.Key]; ok {
							peer.route = updated
						}
					}
				}
			}
			oldCancel()
		} else {
			a.relay.activate(id, finalExpires, routes)
		}
	}
	a.relay.mu.Unlock()

	a.respondSubscription(w, r, id, 200)
}
