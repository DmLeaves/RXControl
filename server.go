package main

import (
	"context"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DmLeaves/RXControl/internal/node"
	"github.com/skip2/go-qrcode"
)

//go:embed web/index.html web/app.js web/styles.css web/portal.html web/portal.js
var webFiles embed.FS

const (
	maxRequest  = 2 << 20
	maxLines    = 2000
	maxLinkSize = 16 << 10
)

type app struct {
	relay          *relayService
	store          *store
	publicURL      string
	clientIPHeader string
	now            func() time.Time
	healthWake     chan struct{}
	tagTester      nodeTagTester
	portalLimiter  portalLoginLimiter
	rotateEndpoint string
	rotateHTTP     *http.Client
	exitIPProbe    func(context.Context, relayRoute) (string, error)
}

func newApp(s *store, publicURL string) *app {
	return &app{
		store: s, publicURL: publicURL, now: time.Now, healthWake: make(chan struct{}, 1),
		tagTester: nodeTagTester{ctx: context.Background(), probe: node.Profile.ProbeWithAddress, lookup: lookupNodeGeo},
	}
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", serveAsset("index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /assets/app.js", serveAsset("app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /assets/portal.js", serveAsset("portal.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /assets/styles.css", serveAsset("styles.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/session", a.sessionStatus)
	mux.HandleFunc("POST /api/enroll/prepare", a.prepareEnrollment)
	mux.HandleFunc("POST /api/enroll", func(w http.ResponseWriter, r *http.Request) { a.verifyLogin(w, r, true) })
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) { a.verifyLogin(w, r, false) })
	mux.HandleFunc("POST /api/logout", a.requireAdmin(a.logout))
	mux.HandleFunc("POST /api/authenticator/export", a.exportAuthenticator)
	mux.HandleFunc("GET /api/nodes", a.requireAdmin(a.listNodes))
	mux.HandleFunc("POST /api/nodes/import", a.requireAdmin(a.importNodes))
	mux.HandleFunc("POST /api/nodes/register", a.registerNode)
	mux.HandleFunc("GET /api/nodes/chain-sync", a.chainSync)
	mux.HandleFunc("GET /api/nodes/test-tags", a.requireAdmin(a.nodeTagTestStatus))
	mux.HandleFunc("POST /api/nodes/test-tags", a.requireAdmin(a.startNodeTagTest))
	mux.HandleFunc("POST /api/nodes/batch-rename", a.requireAdmin(a.batchRenameNodes))
	mux.HandleFunc("POST /api/nodes/batch-tags", a.requireAdmin(a.batchUpdateNodeTags))
	mux.HandleFunc("POST /api/nodes/batch-sub-tags", a.requireAdmin(a.adminBatchSubTags))
	mux.HandleFunc("POST /api/nodes/batch-delete", a.requireAdmin(a.batchDeleteNodes))
	mux.HandleFunc("POST /api/nodes/check-exit-ips", a.requireAdmin(a.checkNodesExitIPs))
	mux.HandleFunc("POST /api/nodes/rotate", a.requireAdmin(a.rotateNodesBatchIP))
	mux.HandleFunc("POST /api/nodes/{id}/rotate", a.requireAdmin(a.rotateNodeIP))
	mux.HandleFunc("PUT /api/nodes/{id}/sub-tags", a.requireAdmin(a.adminSetNodeSubTags))
	mux.HandleFunc("GET /api/nodes/{id}/qrcode", a.requireAdmin(a.nodeQRCode))
	mux.HandleFunc("PUT /api/nodes/{id}", a.requireAdmin(a.editNode))
	mux.HandleFunc("DELETE /api/nodes/{id}", a.requireAdmin(a.deleteNode))
	mux.HandleFunc("GET /api/node-settings", a.requireAdmin(a.getNodeSettings))
	mux.HandleFunc("PUT /api/node-settings", a.requireAdmin(a.updateNodeSettings))
	mux.HandleFunc("POST /api/node-settings/registration-token", a.requireAdmin(a.issueRegistrationToken))
	mux.HandleFunc("DELETE /api/node-settings/registration-token", a.requireAdmin(a.revokeRegistrationToken))
	mux.HandleFunc("POST /api/node-settings/deployment-token", a.requireAdmin(a.issueDeploymentToken))
	mux.HandleFunc("POST /api/relays/{id}/wireguard", a.requireAdmin(a.wireGuardProfile))
	mux.HandleFunc("PUT /api/relays/{id}", a.requireAdmin(a.updateRelay))
	mux.HandleFunc("POST /api/relays", a.requireAdmin(a.createRelay))
	mux.HandleFunc("GET /api/relays", a.requireAdmin(a.relayStatus))
	mux.HandleFunc("GET /api/subscriptions", a.requireAdmin(a.listSubscriptions))
	mux.HandleFunc("POST /api/subscriptions", a.requireAdmin(a.saveSubscription))
	mux.HandleFunc("PUT /api/subscriptions/{id}", a.requireAdmin(a.saveSubscription))
	mux.HandleFunc("DELETE /api/subscriptions/{id}", a.requireAdmin(a.deleteSubscription))
	mux.HandleFunc("POST /api/subscriptions/{id}/rotate", a.requireAdmin(a.rotateSubscription))
	mux.HandleFunc("GET /api/sub-admins", a.requireAdmin(a.listSubAdmins))
	mux.HandleFunc("POST /api/sub-admins", a.requireAdmin(a.saveSubAdmin))
	mux.HandleFunc("PUT /api/sub-admins/{id}", a.requireAdmin(a.saveSubAdmin))
	mux.HandleFunc("DELETE /api/sub-admins/{id}", a.requireAdmin(a.deleteSubAdmin))
	mux.HandleFunc("POST /api/sub-admins/{id}/rotate-slug", a.requireAdmin(a.rotateSubAdminSlug))
	mux.HandleFunc("POST /api/sub-admins/{id}/unlock", a.requireAdmin(a.unlockSubAdmin))
	mux.HandleFunc("GET /p/{slug}", a.portalPage)
	mux.HandleFunc("GET /p/{slug}/", a.portalPage)
	mux.HandleFunc("GET /p/{slug}/api/session", a.portalSession)
	mux.HandleFunc("POST /p/{slug}/api/login", a.portalLogin)
	mux.HandleFunc("POST /p/{slug}/api/logout", a.portalLogout)
	mux.HandleFunc("GET /p/{slug}/api/nodes", a.requirePortal(a.portalListNodes))
	mux.HandleFunc("GET /p/{slug}/api/nodes/{id}/qrcode", a.requirePortal(a.portalNodeQRCode))
	mux.HandleFunc("PUT /p/{slug}/api/nodes/{id}/sub-tags", a.requirePortal(a.portalSetNodeSubTags))
	mux.HandleFunc("POST /p/{slug}/api/nodes/batch-sub-tags", a.requirePortal(a.portalBatchSubTags))
	mux.HandleFunc("POST /p/{slug}/api/nodes/check-exit-ips", a.requirePortal(a.portalCheckNodesExitIPs))
	mux.HandleFunc("POST /p/{slug}/api/nodes/{id}/rotate", a.requirePortal(a.portalRotateNodeIP))
	mux.HandleFunc("POST /p/{slug}/api/nodes/rotate", a.requirePortal(a.portalRotateBatchIP))
	mux.HandleFunc("GET /s/{token}/{format}", a.getFeed)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		mux.ServeHTTP(w, r)
	})
}

func serveAsset(filename, contentType string) http.HandlerFunc {
	body, err := webFiles.ReadFile(path.Join("web", filename))
	if err != nil {
		panic(err)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method != http.MethodHead {
			w.Write(body)
		}
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, output any) bool {
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentType != "application/json" {
		writeError(w, 415, "请发送 JSON")
		return false
	}
	limit := int64(64 << 10)
	if r.URL.Path == "/api/nodes/import" || r.URL.Path == "/api/relays" {
		limit = maxRequest
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := decoder.Decode(output); err != nil {
		var size *http.MaxBytesError
		if errors.As(err, &size) {
			writeError(w, 413, "请求内容过多，请分批处理")
		} else {
			writeError(w, 400, "JSON 内容无效")
		}
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		writeError(w, 400, "JSON 内容无效")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func serverError(w http.ResponseWriter, err error) {
	log.Printf("RXControl 请求失败: %v", err)
	writeError(w, 500, "服务处理失败")
}

func writeMutation(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		writeJSON(w, 200, struct{}{})
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, 404, "记录不存在")
	case errors.Is(err, errNodeMissing):
		writeError(w, 400, err.Error())
	default:
		serverError(w, err)
	}
}

func recordID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, 400, "记录编号无效")
		return 0, false
	}
	return id, true
}

func validLabel(text string, max int) bool {
	return text != "" && utf8.ValidString(text) && utf8.RuneCountInString(text) <= max &&
		strings.IndexFunc(text, unicode.IsControl) < 0
}

func cleanTags(tags []string) ([]string, error) {
	return cleanTagsWithLimit(tags, 20)
}

func decodeLinkList(text string) string {
	if strings.Contains(text, "://") {
		return text
	}
	encoded := strings.Join(strings.Fields(text), "")
	for _, format := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := format.DecodeString(encoded); err == nil && strings.Contains(string(decoded), "://") {
			return string(decoded)
		}
	}
	return text
}

type importIssue struct {
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

func (a *app) nodeQRCode(w http.ResponseWriter, r *http.Request) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	var name, uri string
	err := a.store.db.QueryRowContext(r.Context(), "SELECT name,uri FROM nodes WHERE id=?", id).Scan(&name, &uri)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "节点不存在")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	link := uri
	if profile, err := node.Parse(uri); err == nil {
		link = profile.Share(name)
	}

	// Check if this node belongs to an active relay batch (for WireGuard QR & original upstream link).
	wgAvailable := false
	var wgSubID int64
	var wgPos int
	var upstreamRaw string
	var subID int64
	if err := a.store.db.QueryRowContext(r.Context(), "SELECT subscription_id FROM relay_nodes WHERE node_id=?", id).Scan(&subID); err == nil {
		if routes, _, formats, err := loadBatch(r.Context(), a.store.db, subID); err == nil {
			if parsed, err := url.Parse(uri); err == nil && parsed.User != nil {
				key := parsed.User.Username()
				for pos, route := range routes {
					if route.Key == key {
						upstreamRaw = route.Upstream.String()
						if a.relay != nil && a.relay.wg != nil && hasRelayFormat(formats, "wireguard") {
							wgAvailable = true
							wgSubID = subID
							wgPos = pos
						}
						break
					}
				}
			}
		}
	}

	available := []string{"link"}
	if wgAvailable {
		available = []string{"wireguard", "link"}
	}

	reqType := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("type")))
	if reqType == "" {
		if wgAvailable {
			reqType = "wireguard"
		} else {
			reqType = "link"
		}
	}

	if reqType == "wireguard" {
		if !wgAvailable {
			if r.URL.Query().Get("type") != "" {
				writeError(w, 400, "该节点不是支持 WireGuard 的中转节点，请切换为节点分享链接二维码")
				return
			}
			reqType = "link"
		} else {
			profile, expires, _, err := a.relay.wg.profile(r.Context(), a.store, wgSubID, wgPos)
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
			writeJSON(w, 200, map[string]any{
				"name":           name,
				"type":           "wireguard",
				"availableTypes": available,
				"content":        profile,
				"upstream":       upstreamRaw,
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
		"name":           name,
		"type":           "link",
		"availableTypes": available,
		"content":        link,
		"upstream":       upstreamRaw,
		"qr":             "data:image/png;base64," + base64.StdEncoding.EncodeToString(png),
	})
}

func (a *app) importNodes(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text string   `json:"text"`
		Tags []string `json:"tags"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	tags, err := cleanNodeTags(body.Tags)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	body.Text = strings.TrimPrefix(strings.TrimSpace(body.Text), "\ufeff")
	if body.Text == "" {
		writeError(w, 400, "请粘贴节点链接")
		return
	}
	lines := strings.Split(decodeLinkList(body.Text), "\n")
	if len(lines) > maxLines {
		writeError(w, 400, "每次最多导入 2000 行，请分批处理")
		return
	}
	nodes := make([]node.Profile, 0, len(lines))
	issues := make([]importIssue, 0)
	for i, line := range lines {
		raw := strings.TrimPrefix(strings.TrimSpace(line), "\ufeff")
		if raw == "" {
			continue
		}
		if len(raw) > maxLinkSize {
			issues = append(issues, importIssue{i + 1, "链接太长"})
			continue
		}
		profile, err := node.Parse(raw)
		if err != nil {
			issues = append(issues, importIssue{i + 1, err.Error()})
			continue
		}
		profile.Name = strings.TrimSpace(profile.Name)
		if !validLabel(profile.Name, 120) {
			issues = append(issues, importIssue{i + 1, "节点名称无效或超过 120 个字符"})
			continue
		}
		nodes = append(nodes, profile)
	}
	added, err := a.store.importNodes(r.Context(), nodes, tags)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"added": added, "duplicates": len(nodes) - added, "rejected": issues})
}

func (a *app) listNodes(w http.ResponseWriter, r *http.Request) {
	items, health, err := a.store.nodes(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	relayNodeIDs := make(map[int64]bool)
	upstreamByNode := make(map[int64]string)
	rotateURLByNode := make(map[int64]string)
	if rows, err := a.store.db.QueryContext(r.Context(), `
		SELECT rn.node_id, n.uri, b.routes
		FROM relay_nodes rn
		JOIN nodes n ON n.id = rn.node_id
		JOIN relay_batches b ON b.subscription_id = rn.subscription_id`); err == nil {
		for rows.Next() {
			var nid int64
			var uri, routesRaw string
			if rows.Scan(&nid, &uri, &routesRaw) == nil {
				relayNodeIDs[nid] = true
				if parsed, err := url.Parse(uri); err == nil && parsed.User != nil {
					key := parsed.User.Username()
					var routes []relayRoute
					if json.Unmarshal([]byte(routesRaw), &routes) == nil {
						for _, rt := range routes {
							if rt.Key == key {
								upstreamByNode[nid] = rt.Upstream.String()
								rotateURLByNode[nid] = rt.Upstream.RotateURL
								break
							}
						}
					}
				}
			}
		}
		rows.Close()
	}
	exitIPs, _ := a.store.readNodeExitIPs(r.Context())
	subTagsByNode, _ := a.store.readNodeSubTags(r.Context())
	chainsByNode, _ := readNodeChains(r.Context(), a.store.db)
	dupIPs := computeDuplicateExitIPs(items, exitIPs, nil, nil)
	type nodeView struct {
		nodeRecord
		SubTags         []string       `json:"subTags,omitempty"`
		Clash           bool           `json:"clash"`
		IsRelay         bool           `json:"isRelay,omitempty"`
		Upstream        string         `json:"upstream,omitempty"`
		RotateURL       string         `json:"rotateUrl,omitempty"`
		Chain           *nodeChainView `json:"chain,omitempty"`
		Health          *nodeHealth    `json:"health,omitempty"`
		ExitIP          string         `json:"exitIp,omitempty"`
		ExitIPCheckedAt *time.Time     `json:"exitIpCheckedAt,omitempty"`
		DuplicateIPWith []string       `json:"duplicateIpWith,omitempty"`
	}
	result := make([]nodeView, 0, len(items))
	for _, item := range items {
		profile, err := node.Parse(item.URI)
		clash := false
		if err == nil {
			item.URI = profile.Share(item.Name)
			_, err = profile.Clash(item.Name)
			clash = err == nil
		}
		var exitIP string
		var exitChecked *time.Time
		if info, ok := exitIPs[item.ID]; ok && info.IP != "" {
			exitIP = info.IP
			t := info.CheckedAt
			exitChecked = &t
		}
		result = append(result, nodeView{
			nodeRecord:      item,
			SubTags:         subTagsByNode[item.ID],
			Clash:           clash,
			IsRelay:         relayNodeIDs[item.ID],
			Upstream:        upstreamByNode[item.ID],
			RotateURL:       rotateURLByNode[item.ID],
			Chain:           chainsByNode[item.ID],
			Health:          health[item.ID],
			ExitIP:          exitIP,
			ExitIPCheckedAt: exitChecked,
			DuplicateIPWith: dupIPs[item.ID],
		})
	}
	writeJSON(w, 200, result)
}

func (a *app) batchUpdateNodeTags(w http.ResponseWriter, r *http.Request) {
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
	seen := make(map[int64]bool, len(body.NodeIDs))
	ids := make([]int64, 0, len(body.NodeIDs))
	for _, id := range body.NodeIDs {
		if id <= 0 {
			writeError(w, 400, "节点编号无效")
			return
		}
		if !seen[id] {
			ids, seen[id] = append(ids, id), true
		}
	}
	var cleaned []string
	var fromTag, toTag string
	switch body.Mode {
	case "add", "remove":
		var err error
		cleaned, err = cleanNodeTags(body.Tags)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		if len(cleaned) == 0 {
			writeError(w, 400, "请填写至少一个标签")
			return
		}
	case "replace":
		var err error
		cleaned, err = cleanNodeTags(body.Tags)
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
	updated, err := a.store.batchUpdateNodeTags(r.Context(), ids, body.Mode, cleaned, fromTag, toTag)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]int{"updated": updated})
}

func (a *app) adminSetNodeSubTags(w http.ResponseWriter, r *http.Request) {
	id, ok := recordID(w, r)
	if !ok {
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
		writeMutation(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"subTags": cleaned})
}

func (a *app) adminBatchSubTags(w http.ResponseWriter, r *http.Request) {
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
	updated, err := a.store.batchUpdateNodeSubTags(r.Context(), body.NodeIDs, body.Mode, cleaned, fromTag, toTag, nil)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]int{"updated": updated})
}

func (a *app) editNode(w http.ResponseWriter, r *http.Request) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	var body struct {
		Name      string    `json:"name"`
		Tags      []string  `json:"tags"`
		SubTags   *[]string `json:"subTags"`
		RotateURL *string   `json:"rotateUrl"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	if !validLabel(name, 120) {
		writeError(w, 400, "节点名称须为 1–120 个字符")
		return
	}
	tags, err := cleanNodeTags(body.Tags)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	var cleanedSubTags []string
	if body.SubTags != nil {
		cleanedSubTags, err = cleanTags(*body.SubTags)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
	}
	var newRotateURL string
	if body.RotateURL != nil {
		newRotateURL = strings.TrimSpace(*body.RotateURL)
		if newRotateURL != "" {
			if len(newRotateURL) > 2048 || strings.IndexFunc(newRotateURL, unicode.IsControl) >= 0 {
				writeError(w, 400, "自定义轮转链接格式无效")
				return
			}
			parsed, err := url.Parse(newRotateURL)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
				writeError(w, 400, "自定义轮转链接须为有效的 http:// 或 https:// 地址")
				return
			}
		}
	}
	if err := a.store.editNode(r.Context(), id, name, tags); err != nil {
		writeMutation(w, err)
		return
	}
	if body.SubTags != nil {
		if err := a.store.setNodeSubTags(r.Context(), id, cleanedSubTags); err != nil {
			serverError(w, err)
			return
		}
	}
	if body.RotateURL != nil {
		if err := a.updateRelayNodeRotateURL(r.Context(), id, newRotateURL); err != nil {
			serverError(w, err)
			return
		}
	}
	writeJSON(w, 200, struct{}{})
}

func (a *app) updateRelayNodeRotateURL(ctx context.Context, nodeID int64, rotateURL string) error {
	if a.relay != nil {
		a.relay.mu.Lock()
		defer a.relay.mu.Unlock()
	}
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var subID int64
	var uri, routesRaw string
	err = tx.QueryRowContext(ctx, `
		SELECT rn.subscription_id, n.uri, b.routes
		FROM relay_nodes rn
		JOIN nodes n ON n.id = rn.node_id
		JOIN relay_batches b ON b.subscription_id = rn.subscription_id
		WHERE rn.node_id = ?`, nodeID).Scan(&subID, &uri, &routesRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	parsed, err := url.Parse(uri)
	if err != nil || parsed.User == nil {
		return nil
	}
	key := parsed.User.Username()
	var routes []relayRoute
	if err := json.Unmarshal([]byte(routesRaw), &routes); err != nil {
		return err
	}
	changed := false
	for i := range routes {
		if routes[i].Key == key {
			if routes[i].Upstream.RotateURL != rotateURL {
				routes[i].Upstream.RotateURL = rotateURL
				changed = true
			}
			break
		}
	}
	if !changed {
		return nil
	}
	updatedRaw, err := json.Marshal(routes)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE relay_batches SET routes=? WHERE subscription_id=?", string(updatedRaw), subID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if a.relay != nil {
		if active, ok := a.relay.routes[key]; ok {
			active.Upstream.RotateURL = rotateURL
			a.relay.routes[key] = active
		}
	}
	return nil
}

func (a *app) deleteNode(w http.ResponseWriter, r *http.Request) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	if a.relay != nil {
		a.relay.mu.Lock()
		defer a.relay.mu.Unlock()
	}
	ctx := r.Context()
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		serverError(w, err)
		return
	}
	defer tx.Rollback()

	var subID int64
	_ = tx.QueryRowContext(ctx, "SELECT subscription_id FROM relay_nodes WHERE node_id=?", id).Scan(&subID)

	if err := oneRow(tx.ExecContext(ctx, "DELETE FROM nodes WHERE id=?", id)); err != nil {
		writeMutation(w, err)
		return
	}

	var batchDeleted bool
	var removedKeys []string
	var removedPeerIDs []int64
	if subID > 0 {
		keepKeys, err := collectLinkedRelayKeys(ctx, tx, subID)
		if err != nil {
			serverError(w, err)
			return
		}
		batchDeleted, removedKeys, removedPeerIDs, err = pruneRelayBatchRoutes(ctx, tx, subID, keepKeys)
		if err != nil {
			serverError(w, err)
			return
		}
	}
	if err := pruneOrphanSubscriptionTags(ctx, tx); err != nil {
		serverError(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		serverError(w, err)
		return
	}

	if a.relay != nil && subID > 0 {
		if batchDeleted {
			a.relay.revoke(subID)
		} else {
			for _, k := range removedKeys {
				delete(a.relay.routes, k)
			}
			if a.relay.wg != nil {
				for _, pid := range removedPeerIDs {
					a.relay.wg.removePeerID(pid)
				}
			}
		}
	}
	writeJSON(w, 200, struct{}{})
}

func (a *app) batchDeleteNodes(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeIDs []int64 `json:"nodeIds"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.NodeIDs) == 0 || len(body.NodeIDs) > maxLines {
		writeError(w, 400, "请选择 1–2000 个节点")
		return
	}
	seen := make(map[int64]bool, len(body.NodeIDs))
	ids := make([]int64, 0, len(body.NodeIDs))
	for _, id := range body.NodeIDs {
		if id <= 0 {
			writeError(w, 400, "节点编号无效")
			return
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}

	if a.relay != nil {
		a.relay.mu.Lock()
		defer a.relay.mu.Unlock()
	}
	ctx := r.Context()
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		serverError(w, err)
		return
	}
	defer tx.Rollback()

	affectedSubs := make(map[int64]bool)
	deleted := 0
	for _, id := range ids {
		var subID int64
		if tx.QueryRowContext(ctx, "SELECT subscription_id FROM relay_nodes WHERE node_id=?", id).Scan(&subID) == nil && subID > 0 {
			affectedSubs[subID] = true
		}
		res, err := tx.ExecContext(ctx, "DELETE FROM nodes WHERE id=?", id)
		if err != nil {
			serverError(w, err)
			return
		}
		if n, _ := res.RowsAffected(); n > 0 {
			deleted += int(n)
		}
	}

	type subPruneResult struct {
		subID          int64
		batchDeleted   bool
		removedKeys    []string
		removedPeerIDs []int64
	}
	var prunes []subPruneResult
	for subID := range affectedSubs {
		keepKeys, err := collectLinkedRelayKeys(ctx, tx, subID)
		if err != nil {
			serverError(w, err)
			return
		}
		batchDeleted, removedKeys, removedPeerIDs, err := pruneRelayBatchRoutes(ctx, tx, subID, keepKeys)
		if err != nil {
			serverError(w, err)
			return
		}
		prunes = append(prunes, subPruneResult{
			subID:          subID,
			batchDeleted:   batchDeleted,
			removedKeys:    removedKeys,
			removedPeerIDs: removedPeerIDs,
		})
	}
	if err := pruneOrphanSubscriptionTags(ctx, tx); err != nil {
		serverError(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		serverError(w, err)
		return
	}

	if a.relay != nil {
		for _, p := range prunes {
			if p.batchDeleted {
				a.relay.revoke(p.subID)
			} else {
				for _, k := range p.removedKeys {
					delete(a.relay.routes, k)
				}
				if a.relay.wg != nil {
					for _, pid := range p.removedPeerIDs {
						a.relay.wg.removePeerID(pid)
					}
				}
			}
		}
	}
	writeJSON(w, 200, map[string]int{"deleted": deleted})
}
