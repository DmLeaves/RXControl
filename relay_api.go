package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

const maxRelayLines = 12

type relayInput struct {
	Text    string `json:"text"`
	Name    string `json:"name"`
	Mode    string `json:"mode"`
	Minutes int    `json:"minutes"`
	ID      int64  `json:"id"`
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
	if in.ID < 0 || (in.ID == 0 && (!validLabel(in.Name, 80) || in.Minutes < 1 || in.Minutes > 10080)) {
		writeError(w, 400, "请填写订阅名称和 1–10080 分钟的有效期")
		return
	}
	if in.Mode != "auto" && in.Mode != "socks5" && in.Mode != "http" {
		writeError(w, 400, "请选择自动检测、SOCKS5 或 HTTP")
		return
	}
	var results []relayResult
	seen := make(map[upstream]bool)
	for i, line := range strings.Split(in.Text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" {
			continue
		}
		u, valid := parseUpstream(line)
		item := relayResult{Line: i + 1, route: relayRoute{Upstream: u}}
		switch {
		case !valid:
			item.Reason = "请使用 主机:端口:账号:密码 或 账号:密码@主机:端口"
		case seen[u]:
			item.Duplicate = true
		default:
			seen[u] = true
		}
		results = append(results, item)
	}
	if len(results) == 0 || len(results) > maxRelayLines {
		writeError(w, 400, "每次可输入 1–12 条代理")
		return
	}
	ctx := r.Context()
	if in.ID != 0 {
		routes, _, err := loadBatch(ctx, a.store.db, in.ID)
		if err != nil {
			writeMutation(w, err)
			return
		}
		markDuplicates(results, routes)
	}
	// Keep input order even when handshakes finish in a different order.
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i := range results {
		item := &results[i]
		if item.Reason != "" || item.Duplicate {
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			kind, err := a.relay.detect(ctx, item.route.Upstream, in.Mode)
			if err != nil {
				item.Reason = err.Error()
				return
			}
			item.Kind = kind
			item.route.Kind = kind
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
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

func loadBatch(ctx context.Context, db batchReader, id int64) ([]relayRoute, int64, error) {
	var raw string
	var expires int64
	if err := db.QueryRowContext(ctx, "SELECT routes,expires FROM relay_batches WHERE subscription_id=? AND expires>?", id, time.Now().Unix()).Scan(&raw, &expires); err != nil {
		return nil, 0, err
	}
	var routes []relayRoute
	if err := json.Unmarshal([]byte(raw), &routes); err != nil {
		return nil, 0, errors.New("中转配置无效")
	}
	return routes, expires, nil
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
	var routes []relayRoute
	var expires int64
	if id != 0 {
		routes, expires, err = loadBatch(ctx, tx, id)
		if err != nil {
			return 0, 0, err
		}
		markDuplicates(results, routes)
	} else {
		expires = time.Now().Add(time.Duration(in.Minutes) * time.Minute).Unix()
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
		res, err := tx.ExecContext(ctx, "INSERT INTO subscriptions(name,mode,tags,token) VALUES(?,'selected','[]',?)", in.Name, token)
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
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_batches(subscription_id,expires,routes) VALUES(?,?,?)
		ON CONFLICT(subscription_id) DO UPDATE SET routes=excluded.routes`, id, expires, string(raw)); err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	a.relay.activate(id, expires, routes)
	return id, added, nil
}
