package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DmLeaves/RXControl/internal/node"
	"github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"
)

const (
	defaultRotateEndpoint = "https://miyaip.com/api/ProxyLogic/IpChange"
	portalCookieName      = "rxcontrol_portal"
	portalSessionTTL      = 24 * time.Hour
	portalMaxFailures     = 5
	portalLockDuration    = time.Hour
)

type subAdminRecord struct {
	ID             int64
	Name           string
	Slug           string
	Tags           []string
	PasswordHash   string
	SessionSecret  string
	FailedAttempts int
	LockedUntil    int64
	LastFailedIP   string
	CreatedAt      string
}

type subAdminView struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	Slug           string   `json:"slug"`
	Tags           []string `json:"tags"`
	URL            string   `json:"url"`
	NodeCount      int      `json:"nodeCount"`
	FailedAttempts int      `json:"failedAttempts"`
	Locked         bool     `json:"locked"`
	LockedUntil    int64    `json:"lockedUntil,omitempty"`
	LastFailedIP   string   `json:"lastFailedIP,omitempty"`
	CreatedAt      string   `json:"createdAt"`
}

type rotateItemResult struct {
	NodeID   int64  `json:"nodeId"`
	NodeName string `json:"nodeName"`
	Username string `json:"username,omitempty"`
	Success  bool   `json:"success"`
	Message  string `json:"message"`
}

type portalLoginLimiter struct {
	mu      sync.Mutex
	entries map[string][]time.Time
}

func (l *portalLoginLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries = make(map[string][]time.Time)
	}
	cutoff := now.Add(-5 * time.Minute)
	recent := l.entries[key][:0]
	for _, t := range l.entries[key] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 15 {
		l.entries[key] = recent
		return false
	}
	l.entries[key] = append(recent, now)
	return true
}

func (l *portalLoginLimiter) clear(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func (a *app) rotateURL() string {
	if a.rotateEndpoint != "" {
		return a.rotateEndpoint
	}
	return defaultRotateEndpoint
}

func (a *app) rotateClient() *http.Client {
	if a.rotateHTTP != nil {
		return a.rotateHTTP
	}
	return &http.Client{Timeout: 25 * time.Second}
}

type nodeUpstreamInfo struct {
	NodeID   int64
	NodeName string
	URI      string
	Upstream *upstream
	SubID    int64
	Pos      int
	WGReady  bool
}

func (a *app) lookupNodeUpstream(ctx context.Context, nodeID int64) (*nodeUpstreamInfo, error) {
	var name, uri string
	err := a.store.db.QueryRowContext(ctx, "SELECT name,uri FROM nodes WHERE id=?", nodeID).Scan(&name, &uri)
	if err != nil {
		return nil, err
	}
	info := &nodeUpstreamInfo{NodeID: nodeID, NodeName: name, URI: uri}
	var subID int64
	if err := a.store.db.QueryRowContext(ctx, "SELECT subscription_id FROM relay_nodes WHERE node_id=?", nodeID).Scan(&subID); err == nil {
		if routes, _, formats, err := loadBatch(ctx, a.store.db, subID); err == nil {
			if parsed, err := url.Parse(uri); err == nil && parsed.User != nil {
				key := parsed.User.Username()
				for pos, route := range routes {
					if route.Key == key {
						u := route.Upstream
						info.Upstream = &u
						info.SubID = subID
						info.Pos = pos
						info.WGReady = a.relay != nil && a.relay.wg != nil && hasRelayFormat(formats, "wireguard")
						break
					}
				}
			}
		}
	}
	return info, nil
}

func (a *app) executeRotateCustomURL(ctx context.Context, info *nodeUpstreamInfo) rotateItemResult {
	res := rotateItemResult{NodeID: info.NodeID, NodeName: info.NodeName, Username: info.Upstream.User}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.Upstream.RotateURL, nil)
	if err != nil {
		res.Message = "轮转链接无效"
		return res
	}
	resp, err := a.rotateClient().Do(req)
	if err != nil {
		res.Message = "请求自定义轮转链接失败"
		return res
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.Message = fmt.Sprintf("轮转失败 (HTTP %d)", resp.StatusCode)
		return res
	}
	var parsed struct {
		Success *bool  `json:"success"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &parsed) == nil && parsed.Success != nil {
		res.Success = *parsed.Success
		res.Message = parsed.Message
		if res.Message == "" {
			if res.Success {
				res.Message = "ok"
			} else {
				res.Message = "轮转失败"
			}
		}
		return res
	}
	res.Success = true
	res.Message = "ok"
	return res
}

func (a *app) executeRotateSingle(ctx context.Context, info *nodeUpstreamInfo, asn string) rotateItemResult {
	res := rotateItemResult{NodeID: info.NodeID, NodeName: info.NodeName}
	if info.Upstream == nil {
		res.Message = "该节点不是中转代理节点，无法轮转 IP"
		return res
	}
	if info.Upstream.RotateURL != "" {
		return a.executeRotateCustomURL(ctx, info)
	}
	res.Username = info.Upstream.User
	q := url.Values{}
	q.Set("username", info.Upstream.User)
	q.Set("password", info.Upstream.Password)
	if asn != "" {
		q.Set("Asn", asn)
	}
	endpoint := a.rotateURL()
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+sep+q.Encode(), nil)
	if err != nil {
		res.Message = "构造请求失败"
		return res
	}
	resp, err := a.rotateClient().Do(req)
	if err != nil {
		res.Message = "请求轮转接口失败"
		return res
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	if resp.StatusCode != http.StatusOK {
		res.Message = fmt.Sprintf("轮转失败 (HTTP %d)", resp.StatusCode)
		return res
	}
	// Parse JSON body if present to check item-level success.
	var parsed struct {
		SuccessCount *int `json:"successCount"`
		Items        []struct {
			Success bool   `json:"success"`
			Message string `json:"message"`
		} `json:"items"`
		Success *bool  `json:"success"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &parsed) == nil {
		if len(parsed.Items) > 0 {
			res.Success = parsed.Items[0].Success
			res.Message = parsed.Items[0].Message
			if res.Message == "" {
				if res.Success {
					res.Message = "ok"
				} else {
					res.Message = "轮转失败"
				}
			}
			return res
		}
		if parsed.Success != nil {
			res.Success = *parsed.Success
			res.Message = parsed.Message
			if res.Message == "" {
				if res.Success {
					res.Message = "ok"
				} else {
					res.Message = "轮转失败"
				}
			}
			return res
		}
	}
	res.Success = true
	res.Message = "ok"
	return res
}

func (a *app) executeRotateBatch(ctx context.Context, infos []*nodeUpstreamInfo, asn string) []rotateItemResult {
	results := make([]rotateItemResult, len(infos))
	type batchReqItem struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	var payloadItems []batchReqItem
	var payloadIdx []int
	var customIdx []int
	for i, info := range infos {
		results[i] = rotateItemResult{NodeID: info.NodeID, NodeName: info.NodeName}
		if info.Upstream == nil {
			results[i].Message = "非中转代理节点，已跳过"
			continue
		}
		results[i].Username = info.Upstream.User
		if info.Upstream.RotateURL != "" {
			customIdx = append(customIdx, i)
			continue
		}
		payloadItems = append(payloadItems, batchReqItem{
			Username: info.Upstream.User,
			Password: info.Upstream.Password,
		})
		payloadIdx = append(payloadIdx, i)
	}
	if len(customIdx) > 0 {
		var wg sync.WaitGroup
		sem := make(chan struct{}, 16)
		for _, idx := range customIdx {
			sem <- struct{}{}
			wg.Add(1)
			go func(pos int) {
				defer wg.Done()
				defer func() { <-sem }()
				results[pos] = a.executeRotateCustomURL(ctx, infos[pos])
			}(idx)
		}
		wg.Wait()
	}
	if len(payloadItems) == 0 {
		return results
	}
	if len(payloadItems) == 1 {
		results[payloadIdx[0]] = a.executeRotateSingle(ctx, infos[payloadIdx[0]], asn)
		return results
	}
	endpoint := a.rotateURL()
	if asn != "" {
		sep := "?"
		if strings.Contains(endpoint, "?") {
			sep = "&"
		}
		endpoint += sep + "Asn=" + url.QueryEscape(asn)
	}
	rawBody, err := json.Marshal(map[string]any{"items": payloadItems})
	if err != nil {
		for _, idx := range payloadIdx {
			results[idx].Message = "构造请求失败"
		}
		return results
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		for _, idx := range payloadIdx {
			results[idx].Message = "构造请求失败"
		}
		return results
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.rotateClient().Do(req)
	if err != nil {
		for _, idx := range payloadIdx {
			results[idx].Message = "请求轮转接口失败"
		}
		return results
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("批量轮转失败 (HTTP %d)", resp.StatusCode)
		for _, idx := range payloadIdx {
			results[idx].Message = msg
		}
		return results
	}
	var parsed struct {
		Items []struct {
			Username string `json:"username"`
			Success  bool   `json:"success"`
			Message  string `json:"message"`
		} `json:"items"`
	}
	if json.Unmarshal(body, &parsed) == nil && len(parsed.Items) > 0 {
		byUser := make(map[string][]struct {
			Success bool
			Message string
		})
		for _, item := range parsed.Items {
			byUser[item.Username] = append(byUser[item.Username], struct {
				Success bool
				Message string
			}{item.Success, item.Message})
		}
		for pos, idx := range payloadIdx {
			user := payloadItems[pos].Username
			if pos < len(parsed.Items) && parsed.Items[pos].Username == user {
				results[idx].Success = parsed.Items[pos].Success
				results[idx].Message = parsed.Items[pos].Message
			} else if list := byUser[user]; len(list) > 0 {
				results[idx].Success = list[0].Success
				results[idx].Message = list[0].Message
				byUser[user] = list[1:]
			} else {
				results[idx].Success = true
				results[idx].Message = "ok"
			}
			if results[idx].Message == "" {
				if results[idx].Success {
					results[idx].Message = "ok"
				} else {
					results[idx].Message = "轮转失败"
				}
			}
		}
		return results
	}
	for _, idx := range payloadIdx {
		results[idx].Success = true
		results[idx].Message = "ok"
	}
	return results
}

func summarizeRotation(results []rotateItemResult) map[string]any {
	okCount, failCount := 0, 0
	for _, r := range results {
		if r.Success {
			okCount++
		} else {
			failCount++
		}
	}
	return map[string]any{
		"requestCount": len(results),
		"successCount": okCount,
		"failedCount":  failCount,
		"items":        results,
	}
}

// Admin node IP rotation endpoints.
func (a *app) rotateNodeIP(w http.ResponseWriter, r *http.Request) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	asn := strings.TrimSpace(r.URL.Query().Get("asn"))
	info, err := a.lookupNodeUpstream(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "节点不存在")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	if info.Upstream == nil {
		writeError(w, 400, "该节点不是中转代理节点，无法轮转 IP")
		return
	}
	res := a.executeRotateSingle(r.Context(), info, asn)
	if !res.Success {
		writeError(w, 502, res.Message)
		return
	}
	a.probeRelayNodesExitIPs(r.Context(), []int64{id})
	writeJSON(w, 200, res)
}

func (a *app) rotateNodesBatchIP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeIDs []int64 `json:"nodeIds"`
		Asn     string  `json:"asn"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.NodeIDs) == 0 || len(body.NodeIDs) > maxRelayLines {
		writeError(w, 400, "请选择 1–500 个节点")
		return
	}
	infos := make([]*nodeUpstreamInfo, 0, len(body.NodeIDs))
	seen := make(map[int64]bool)
	for _, id := range body.NodeIDs {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		info, err := a.lookupNodeUpstream(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			serverError(w, err)
			return
		}
		infos = append(infos, info)
	}
	if len(infos) == 0 {
		writeError(w, 404, "未找到可轮转的节点")
		return
	}
	results := a.executeRotateBatch(r.Context(), infos, strings.TrimSpace(body.Asn))
	var rotatedIDs []int64
	for _, item := range results {
		if item.Success && item.NodeID > 0 {
			rotatedIDs = append(rotatedIDs, item.NodeID)
		}
	}
	if len(rotatedIDs) > 0 {
		a.probeRelayNodesExitIPs(r.Context(), rotatedIDs)
	}
	writeJSON(w, 200, summarizeRotation(results))
}

// Sub-admin storage & admin CRUD handlers.
const subAdminColumns = "id,name,slug,tags,password_hash,session_secret,failed_attempts,locked_until,last_failed_ip,created_at"

func (s *store) listSubAdmins(ctx context.Context) ([]subAdminRecord, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+subAdminColumns+" FROM sub_admins ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]subAdminRecord, 0)
	for rows.Next() {
		var rec subAdminRecord
		var tagsRaw string
		if err := rows.Scan(&rec.ID, &rec.Name, &rec.Slug, &tagsRaw, &rec.PasswordHash, &rec.SessionSecret, &rec.FailedAttempts, &rec.LockedUntil, &rec.LastFailedIP, &rec.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tagsRaw), &rec.Tags)
		result = append(result, rec)
	}
	return result, rows.Err()
}

func (s *store) subAdminBySlug(ctx context.Context, slug string) (*subAdminRecord, error) {
	var rec subAdminRecord
	var tagsRaw string
	err := s.db.QueryRowContext(ctx, "SELECT "+subAdminColumns+" FROM sub_admins WHERE slug=?", slug).
		Scan(&rec.ID, &rec.Name, &rec.Slug, &tagsRaw, &rec.PasswordHash, &rec.SessionSecret, &rec.FailedAttempts, &rec.LockedUntil, &rec.LastFailedIP, &rec.CreatedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(tagsRaw), &rec.Tags)
	return &rec, nil
}

func (s *store) subAdminByID(ctx context.Context, id int64) (*subAdminRecord, error) {
	var rec subAdminRecord
	var tagsRaw string
	err := s.db.QueryRowContext(ctx, "SELECT "+subAdminColumns+" FROM sub_admins WHERE id=?", id).
		Scan(&rec.ID, &rec.Name, &rec.Slug, &tagsRaw, &rec.PasswordHash, &rec.SessionSecret, &rec.FailedAttempts, &rec.LockedUntil, &rec.LastFailedIP, &rec.CreatedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(tagsRaw), &rec.Tags)
	return &rec, nil
}

func (s *store) countNodesByTags(ctx context.Context, tags []string) int {
	if len(tags) == 0 {
		return 0
	}
	var count int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM nodes n
		WHERE EXISTS (SELECT 1 FROM json_each(n.tags) t JOIN json_each(?) s ON s.value=t.value)`, encodeTags(tags)).Scan(&count)
	return count
}

func (s *store) nodesByTags(ctx context.Context, tags []string) ([]nodeRecord, map[int64]*nodeHealth, error) {
	if len(tags) == 0 {
		return []nodeRecord{}, map[int64]*nodeHealth{}, nil
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT "+nodeColumns+` FROM nodes n
		WHERE EXISTS (SELECT 1 FROM json_each(n.tags) t JOIN json_each(?) s ON s.value=t.value)
		ORDER BY n.id`, encodeTags(tags))
	if err != nil {
		return nil, nil, err
	}
	nodes, err := readNodes(rows)
	if err != nil {
		return nil, nil, err
	}
	health, err := readNodeHealth(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	return nodes, health, tx.Commit()
}

func (s *store) nodeMatchesTags(ctx context.Context, nodeID int64, tags []string) bool {
	if len(tags) == 0 {
		return false
	}
	var matched int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM nodes n
		WHERE n.id=? AND EXISTS (SELECT 1 FROM json_each(n.tags) t JOIN json_each(?) s ON s.value=t.value)`,
		nodeID, encodeTags(tags)).Scan(&matched)
	return err == nil && matched == 1
}

func (a *app) subAdminView(ctx context.Context, rec subAdminRecord) subAdminView {
	now := a.now().Unix()
	locked := rec.LockedUntil > now
	lockedUntil := int64(0)
	if locked {
		lockedUntil = rec.LockedUntil
	}
	return subAdminView{
		ID:             rec.ID,
		Name:           rec.Name,
		Slug:           rec.Slug,
		Tags:           rec.Tags,
		URL:            a.publicURL + "/p/" + rec.Slug,
		NodeCount:      a.store.countNodesByTags(ctx, rec.Tags),
		FailedAttempts: rec.FailedAttempts,
		Locked:         locked,
		LockedUntil:    lockedUntil,
		LastFailedIP:   rec.LastFailedIP,
		CreatedAt:      rec.CreatedAt,
	}
}

func (a *app) listSubAdmins(w http.ResponseWriter, r *http.Request) {
	items, err := a.store.listSubAdmins(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	out := make([]subAdminView, 0, len(items))
	for _, item := range items {
		out = append(out, a.subAdminView(r.Context(), item))
	}
	writeJSON(w, 200, out)
}

func (a *app) saveSubAdmin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name     string   `json:"name"`
		Tags     []string `json:"tags"`
		Password string   `json:"password"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	if !validLabel(name, 80) {
		writeError(w, 400, "子管理页名称须为 1–80 个字符")
		return
	}
	tags, err := cleanTags(body.Tags)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if len(tags) == 0 {
		writeError(w, 400, "请至少选择一个标签")
		return
	}
	pass := body.Password
	if r.Method == http.MethodPost {
		if len(pass) < 4 || len(pass) > 72 {
			writeError(w, 400, "请设置 4–72 位访问密码")
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
		if err != nil {
			serverError(w, err)
			return
		}
		slug, err := randomToken(12)
		if err != nil {
			serverError(w, err)
			return
		}
		secret, err := randomToken(32)
		if err != nil {
			serverError(w, err)
			return
		}
		res, err := a.store.db.ExecContext(r.Context(),
			"INSERT INTO sub_admins(name,slug,tags,password_hash,session_secret) VALUES(?,?,?,?,?)",
			name, slug, encodeTags(tags), string(hash), secret)
		if err != nil {
			serverError(w, err)
			return
		}
		id, err := res.LastInsertId()
		if err != nil {
			serverError(w, err)
			return
		}
		rec, err := a.store.subAdminByID(r.Context(), id)
		if err != nil {
			serverError(w, err)
			return
		}
		writeJSON(w, 201, a.subAdminView(r.Context(), *rec))
		return
	}

	id, ok := recordID(w, r)
	if !ok {
		return
	}
	if pass != "" {
		if len(pass) < 4 || len(pass) > 72 {
			writeError(w, 400, "密码长度须为 4–72 位")
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
		if err != nil {
			serverError(w, err)
			return
		}
		secret, err := randomToken(32)
		if err != nil {
			serverError(w, err)
			return
		}
		err = oneRow(a.store.db.ExecContext(r.Context(),
			"UPDATE sub_admins SET name=?,tags=?,password_hash=?,session_secret=?,failed_attempts=0,locked_until=0,last_failed_ip='' WHERE id=?",
			name, encodeTags(tags), string(hash), secret, id))
		if err != nil {
			writeMutation(w, err)
			return
		}
	} else {
		err = oneRow(a.store.db.ExecContext(r.Context(),
			"UPDATE sub_admins SET name=?,tags=? WHERE id=?",
			name, encodeTags(tags), id))
		if err != nil {
			writeMutation(w, err)
			return
		}
	}
	rec, err := a.store.subAdminByID(r.Context(), id)
	if err != nil {
		writeMutation(w, err)
		return
	}
	writeJSON(w, 200, a.subAdminView(r.Context(), *rec))
}

func (a *app) rotateSubAdminSlug(w http.ResponseWriter, r *http.Request) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	slug, err := randomToken(12)
	if err != nil {
		serverError(w, err)
		return
	}
	secret, err := randomToken(32)
	if err != nil {
		serverError(w, err)
		return
	}
	if err := oneRow(a.store.db.ExecContext(r.Context(), "UPDATE sub_admins SET slug=?,session_secret=?,failed_attempts=0,locked_until=0,last_failed_ip='' WHERE id=?", slug, secret, id)); err != nil {
		writeMutation(w, err)
		return
	}
	rec, err := a.store.subAdminByID(r.Context(), id)
	if err != nil {
		writeMutation(w, err)
		return
	}
	writeJSON(w, 200, a.subAdminView(r.Context(), *rec))
}

func (a *app) unlockSubAdmin(w http.ResponseWriter, r *http.Request) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	if err := oneRow(a.store.db.ExecContext(r.Context(), "UPDATE sub_admins SET failed_attempts=0,locked_until=0,last_failed_ip='' WHERE id=?", id)); err != nil {
		writeMutation(w, err)
		return
	}
	rec, err := a.store.subAdminByID(r.Context(), id)
	if err != nil {
		writeMutation(w, err)
		return
	}
	writeJSON(w, 200, a.subAdminView(r.Context(), *rec))
}

func (a *app) deleteSubAdmin(w http.ResponseWriter, r *http.Request) {
	if id, ok := recordID(w, r); ok {
		writeMutation(w, oneRow(a.store.db.ExecContext(r.Context(), "DELETE FROM sub_admins WHERE id=?", id)))
	}
}

// Isolated Sub-Admin Portal Authentication & API (/p/{slug}/...).
func portalSign(rec *subAdminRecord, expiry int64) string {
	mac := hmac.New(sha256.New, []byte(rec.SessionSecret))
	fmt.Fprintf(mac, "%d:%s:%d", rec.ID, rec.Slug, expiry)
	return fmt.Sprintf("%d.%s", expiry, hex.EncodeToString(mac.Sum(nil)))
}

func (a *app) portalAuthenticated(r *http.Request, rec *subAdminRecord) bool {
	c, err := r.Cookie(portalCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	expRaw, _, ok := strings.Cut(c.Value, ".")
	if !ok {
		return false
	}
	exp, err := strconv.ParseInt(expRaw, 10, 64)
	if err != nil || exp <= a.now().Unix() {
		return false
	}
	expected := portalSign(rec, exp)
	return hmac.Equal([]byte(c.Value), []byte(expected))
}

func (a *app) setPortalCookie(w http.ResponseWriter, r *http.Request, rec *subAdminRecord, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     portalCookieName,
		Value:    value,
		Path:     "/p/" + rec.Slug,
		HttpOnly: true,
		MaxAge:   maxAge,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil || strings.HasPrefix(a.publicURL, "https://"),
	})
}

func (a *app) lookupPortal(w http.ResponseWriter, r *http.Request) (*subAdminRecord, bool) {
	slug := r.PathValue("slug")
	if slug == "" || len(slug) > 64 {
		writeError(w, 404, "子管理页不存在")
		return nil, false
	}
	rec, err := a.store.subAdminBySlug(r.Context(), slug)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "子管理页不存在")
		return nil, false
	}
	if err != nil {
		serverError(w, err)
		return nil, false
	}
	return rec, true
}

func (a *app) requirePortal(next func(http.ResponseWriter, *http.Request, *subAdminRecord)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec, ok := a.lookupPortal(w, r)
		if !ok {
			return
		}
		if !a.portalAuthenticated(r, rec) {
			writeError(w, 401, "请先输入访问密码")
			return
		}
		next(w, r, rec)
	}
}

func (a *app) portalPage(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if _, err := a.store.subAdminBySlug(r.Context(), slug); errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	serveAsset("portal.html", "text/html; charset=utf-8")(w, r)
}

func (a *app) portalSession(w http.ResponseWriter, r *http.Request) {
	rec, ok := a.lookupPortal(w, r)
	if !ok {
		return
	}
	now := a.now().Unix()
	locked := rec.LockedUntil > now
	authed := !locked && a.portalAuthenticated(r, rec)
	resp := map[string]any{
		"name":          rec.Name,
		"tags":          rec.Tags,
		"authenticated": authed,
		"locked":        locked,
	}
	if locked {
		resp["lockedUntil"] = rec.LockedUntil
	}
	writeJSON(w, 200, resp)
}

func (a *app) portalLogin(w http.ResponseWriter, r *http.Request) {
	rec, ok := a.lookupPortal(w, r)
	if !ok {
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	now := a.now()
	if rec.LockedUntil > now.Unix() {
		mins := int((rec.LockedUntil - now.Unix() + 59) / 60)
		if mins < 1 {
			mins = 1
		}
		writeError(w, 423, fmt.Sprintf("连续输错次数过多，页面已锁定，请 %d 分钟后再试或联系管理员解锁", mins))
		return
	}
	ip := ""
	if addr := a.browserIP(r); addr.IsValid() {
		ip = addr.String()
	}
	if err := bcrypt.CompareHashAndPassword([]byte(rec.PasswordHash), []byte(body.Password)); err != nil {
		attempts := rec.FailedAttempts
		// If a previous lock already expired, start a fresh failure counter.
		if rec.LockedUntil > 0 && rec.LockedUntil <= now.Unix() {
			attempts = 0
		}
		attempts++
		lockedUntil := int64(0)
		if attempts >= portalMaxFailures {
			lockedUntil = now.Add(portalLockDuration).Unix()
		}
		_, _ = a.store.db.ExecContext(r.Context(),
			"UPDATE sub_admins SET failed_attempts=?,locked_until=?,last_failed_ip=? WHERE id=?",
			attempts, lockedUntil, ip, rec.ID)
		if lockedUntil > 0 {
			writeError(w, 423, "连续输错 5 次，页面已锁定 1 小时，请联系管理员解锁")
			return
		}
		writeError(w, 401, fmt.Sprintf("密码错误（还可尝试 %d 次）", portalMaxFailures-attempts))
		return
	}
	if rec.FailedAttempts > 0 || rec.LockedUntil > 0 || rec.LastFailedIP != "" {
		_, _ = a.store.db.ExecContext(r.Context(),
			"UPDATE sub_admins SET failed_attempts=0,locked_until=0,last_failed_ip='' WHERE id=?", rec.ID)
	}
	exp := now.Add(portalSessionTTL).Unix()
	a.setPortalCookie(w, r, rec, portalSign(rec, exp), int(portalSessionTTL/time.Second))
	writeJSON(w, 200, map[string]any{
		"name":          rec.Name,
		"tags":          rec.Tags,
		"authenticated": true,
		"locked":        false,
	})
}

func (a *app) portalLogout(w http.ResponseWriter, r *http.Request) {
	rec, ok := a.lookupPortal(w, r)
	if !ok {
		return
	}
	a.setPortalCookie(w, r, rec, "", -1)
	writeJSON(w, 200, struct{}{})
}

func (a *app) portalListNodes(w http.ResponseWriter, r *http.Request, rec *subAdminRecord) {
	items, health, err := a.store.nodesByTags(r.Context(), rec.Tags)
	if err != nil {
		serverError(w, err)
		return
	}
	// Check which nodes are relay nodes (for enabling rotate button & default WG QR).
	relayNodeIDs := make(map[int64]bool)
	rows, err := a.store.db.QueryContext(r.Context(), "SELECT node_id FROM relay_nodes")
	if err == nil {
		for rows.Next() {
			var nid int64
			if rows.Scan(&nid) == nil {
				relayNodeIDs[nid] = true
			}
		}
		rows.Close()
	}

	subTagsByNode, _ := a.store.readNodeSubTags(r.Context())
	chainsByNode, _ := readNodeChains(r.Context(), a.store.db)

	allNodes, _, _ := a.store.nodes(r.Context())
	exitIPs, _ := a.store.readNodeExitIPs(r.Context())
	visibleSet := make(map[int64]bool, len(items))
	for _, n := range items {
		visibleSet[n.ID] = true
	}
	dupIPs := computeDuplicateExitIPs(allNodes, exitIPs, visibleSet, func(other nodeRecord) string {
		if st := subTagsByNode[other.ID]; len(st) > 0 {
			return fmt.Sprintf("%s(%s)", other.Name, strings.Join(st, "/"))
		}
		return other.Name
	})

	type portalNodeView struct {
		ID              int64            `json:"id"`
		Name            string           `json:"name"`
		URI             string           `json:"uri"`
		Tags            []string         `json:"tags"`
		SubTags         []string         `json:"subTags,omitempty"`
		IsRelay         bool             `json:"isRelay"`
		Chain           *portalChainView `json:"chain,omitempty"`
		Health          *nodeHealth      `json:"health,omitempty"`
		ExitIP          string           `json:"exitIp,omitempty"`
		DuplicateIPWith []string         `json:"duplicateIpWith,omitempty"`
	}
	allowedTags := make(map[string]bool, len(rec.Tags))
	for _, t := range rec.Tags {
		allowedTags[t] = true
	}
	out := make([]portalNodeView, 0, len(items))
	for _, n := range items {
		link := n.URI
		if profile, err := node.Parse(n.URI); err == nil {
			link = profile.Share(n.Name)
		}
		visibleTags := make([]string, 0, len(n.Tags))
		for _, t := range n.Tags {
			if allowedTags[t] {
				visibleTags = append(visibleTags, t)
			}
		}
		var pChain *portalChainView
		if ch := chainsByNode[n.ID]; ch != nil {
			peerLabel := ""
			if ch.Paired {
				var names []string
				hiddenCount := 0
				for _, peer := range ch.Peers {
					if visibleSet[peer.ID] {
						names = append(names, peer.Name)
					} else {
						hiddenCount++
					}
				}
				if hiddenCount > 0 {
					names = append(names, "已配对节点")
				}
				peerLabel = strings.Join(names, "、")
			}
			pChain = &portalChainView{
				ChainID:  ch.ChainID,
				Role:     ch.Role,
				Paired:   ch.Paired,
				PeerName: peerLabel,
			}
		}
		out = append(out, portalNodeView{
			ID:              n.ID,
			Name:            n.Name,
			URI:             link,
			Tags:            visibleTags,
			SubTags:         subTagsByNode[n.ID],
			IsRelay:         relayNodeIDs[n.ID],
			Chain:           pChain,
			Health:          health[n.ID],
			ExitIP:          exitIPs[n.ID].IP,
			DuplicateIPWith: dupIPs[n.ID],
		})
	}
	writeJSON(w, 200, out)
}

func (a *app) portalNodeQRCode(w http.ResponseWriter, r *http.Request, rec *subAdminRecord) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	if !a.store.nodeMatchesTags(r.Context(), id, rec.Tags) {
		writeError(w, 404, "节点不存在")
		return
	}
	info, err := a.lookupNodeUpstream(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "节点不存在")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	link := info.URI
	if profile, err := node.Parse(info.URI); err == nil {
		link = profile.Share(info.NodeName)
	}
	available := []string{"link"}
	if info.WGReady {
		available = []string{"wireguard", "link"}
	}
	reqType := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("type")))
	if reqType == "" {
		if info.WGReady {
			reqType = "wireguard"
		} else {
			reqType = "link"
		}
	}
	if reqType == "wireguard" {
		if !info.WGReady {
			if r.URL.Query().Get("type") != "" {
				writeError(w, 400, "该节点不支持 WireGuard 二维码")
				return
			}
			reqType = "link"
		} else {
			profile, expires, _, err := a.relay.wg.profile(r.Context(), a.store, info.SubID, info.Pos)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					writeError(w, 404, "该中转线路不存在或已过期")
					return
				}
				serverError(w, err)
				return
			}
			png, err := qrcode.Encode(profile, qrcode.Medium, -6)
			if err != nil {
				writeError(w, 500, "生成二维码失败")
				return
			}
			// Note: deliberately omit upstream raw credentials from sub-admin portal responses.
			writeJSON(w, 200, map[string]any{
				"name":           info.NodeName,
				"type":           "wireguard",
				"availableTypes": available,
				"content":        profile,
				"expires":        expires,
				"qr":             "data:image/png;base64," + base64.StdEncoding.EncodeToString(png),
			})
			return
		}
	}
	if reqType != "link" {
		writeError(w, 400, "二维码类型无效")
		return
	}
	png, err := qrcode.Encode(link, qrcode.Medium, -6)
	if err != nil {
		writeError(w, 500, "生成二维码失败")
		return
	}
	writeJSON(w, 200, map[string]any{
		"name":           info.NodeName,
		"type":           "link",
		"availableTypes": available,
		"content":        link,
		"qr":             "data:image/png;base64," + base64.StdEncoding.EncodeToString(png),
	})
}

func (a *app) portalRotateNodeIP(w http.ResponseWriter, r *http.Request, rec *subAdminRecord) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	if !a.store.nodeMatchesTags(r.Context(), id, rec.Tags) {
		writeError(w, 404, "节点不存在")
		return
	}
	asn := strings.TrimSpace(r.URL.Query().Get("asn"))
	info, err := a.lookupNodeUpstream(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "节点不存在")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	if info.Upstream == nil {
		writeError(w, 400, "该节点不支持轮转 IP")
		return
	}
	res := a.executeRotateSingle(r.Context(), info, asn)
	if !res.Success {
		writeError(w, 502, res.Message)
		return
	}
	a.probeRelayNodesExitIPs(r.Context(), []int64{id})
	// Do not expose raw upstream username to sub-admin portal.
	res.Username = ""
	writeJSON(w, 200, res)
}

func (a *app) portalRotateBatchIP(w http.ResponseWriter, r *http.Request, rec *subAdminRecord) {
	var body struct {
		NodeIDs []int64 `json:"nodeIds"`
		Asn     string  `json:"asn"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.NodeIDs) == 0 || len(body.NodeIDs) > maxRelayLines {
		writeError(w, 400, "请选择 1–500 个节点")
		return
	}
	infos := make([]*nodeUpstreamInfo, 0, len(body.NodeIDs))
	seen := make(map[int64]bool)
	for _, id := range body.NodeIDs {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		if !a.store.nodeMatchesTags(r.Context(), id, rec.Tags) {
			continue
		}
		info, err := a.lookupNodeUpstream(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			serverError(w, err)
			return
		}
		infos = append(infos, info)
	}
	if len(infos) == 0 {
		writeError(w, 404, "未找到可轮转的节点")
		return
	}
	results := a.executeRotateBatch(r.Context(), infos, strings.TrimSpace(body.Asn))
	var rotatedIDs []int64
	for i := range results {
		if results[i].Success && results[i].NodeID > 0 {
			rotatedIDs = append(rotatedIDs, results[i].NodeID)
		}
		results[i].Username = ""
	}
	if len(rotatedIDs) > 0 {
		a.probeRelayNodesExitIPs(r.Context(), rotatedIDs)
	}
	writeJSON(w, 200, summarizeRotation(results))
}

func (a *app) portalSetNodeSubTags(w http.ResponseWriter, r *http.Request, rec *subAdminRecord) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	if !a.store.nodeMatchesTags(r.Context(), id, rec.Tags) {
		writeError(w, 404, "节点不存在")
		return
	}
	var body struct {
		Tags []string `json:"tags"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	cleaned, err := cleanTags(body.Tags)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if err := a.store.setNodeSubTags(r.Context(), id, cleaned); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"subTags": cleaned})
}

func (a *app) portalBatchSubTags(w http.ResponseWriter, r *http.Request, rec *subAdminRecord) {
	var body struct {
		NodeIDs []int64  `json:"nodeIds"`
		Mode    string   `json:"mode"`
		Tags    []string `json:"tags"`
		From    string   `json:"from"`
		To      string   `json:"to"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.NodeIDs) == 0 || len(body.NodeIDs) > maxLines {
		writeError(w, 400, "请选择 1–2000 个节点")
		return
	}
	var cleaned []string
	var fromTag, toTag string
	switch body.Mode {
	case "add", "remove":
		var err error
		cleaned, err = cleanTags(body.Tags)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		if len(cleaned) == 0 {
			writeError(w, 400, "请填写至少一个二级标签")
			return
		}
	case "replace":
		var err error
		cleaned, err = cleanTags(body.Tags)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
	case "rename":
		fromTag = strings.TrimSpace(body.From)
		toTag = strings.TrimSpace(body.To)
		if !validLabel(fromTag, 48) || !validLabel(toTag, 48) {
			writeError(w, 400, "原标签与新标签均须为 1–48 个字符")
			return
		}
		if fromTag == toTag {
			writeError(w, 400, "新标签不能与原标签相同")
			return
		}
	default:
		writeError(w, 400, "请选择添加、移除、修改或替换模式")
		return
	}
	updated, err := a.store.batchUpdateNodeSubTags(r.Context(), body.NodeIDs, body.Mode, cleaned, fromTag, toTag, rec.Tags)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]int{"updated": updated})
}
