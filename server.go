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
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DmLeaves/RXControl/internal/node"
)

//go:embed web/index.html web/app.js web/styles.css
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
	mux.HandleFunc("GET /api/nodes/test-tags", a.requireAdmin(a.nodeTagTestStatus))
	mux.HandleFunc("POST /api/nodes/test-tags", a.requireAdmin(a.startNodeTagTest))
	mux.HandleFunc("POST /api/nodes/batch-rename", a.requireAdmin(a.batchRenameNodes))
	mux.HandleFunc("PUT /api/nodes/{id}", a.requireAdmin(a.editNode))
	mux.HandleFunc("DELETE /api/nodes/{id}", a.requireAdmin(a.deleteNode))
	mux.HandleFunc("GET /api/node-settings", a.requireAdmin(a.getNodeSettings))
	mux.HandleFunc("PUT /api/node-settings", a.requireAdmin(a.updateNodeSettings))
	mux.HandleFunc("POST /api/node-settings/registration-token", a.requireAdmin(a.issueRegistrationToken))
	mux.HandleFunc("DELETE /api/node-settings/registration-token", a.requireAdmin(a.revokeRegistrationToken))
	mux.HandleFunc("POST /api/node-settings/deployment-token", a.requireAdmin(a.issueDeploymentToken))
	mux.HandleFunc("POST /api/relays/{id}/wireguard", a.requireAdmin(a.wireGuardProfile))
	mux.HandleFunc("POST /api/relays", a.requireAdmin(a.createRelay))
	mux.HandleFunc("GET /api/relays", a.requireAdmin(a.relayStatus))
	mux.HandleFunc("GET /api/subscriptions", a.requireAdmin(a.listSubscriptions))
	mux.HandleFunc("POST /api/subscriptions", a.requireAdmin(a.saveSubscription))
	mux.HandleFunc("PUT /api/subscriptions/{id}", a.requireAdmin(a.saveSubscription))
	mux.HandleFunc("DELETE /api/subscriptions/{id}", a.requireAdmin(a.deleteSubscription))
	mux.HandleFunc("POST /api/subscriptions/{id}/rotate", a.requireAdmin(a.rotateSubscription))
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
	if r.URL.Path == "/api/nodes/import" {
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
	type nodeView struct {
		nodeRecord
		Clash  bool        `json:"clash"`
		Health *nodeHealth `json:"health,omitempty"`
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
		result = append(result, nodeView{nodeRecord: item, Clash: clash, Health: health[item.ID]})
	}
	writeJSON(w, 200, result)
}

func (a *app) editNode(w http.ResponseWriter, r *http.Request) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	var body struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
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
	writeMutation(w, a.store.editNode(r.Context(), id, name, tags))
}

func (a *app) deleteNode(w http.ResponseWriter, r *http.Request) {
	if id, ok := recordID(w, r); ok {
		writeMutation(w, a.store.deleteNode(r.Context(), id))
	}
}
