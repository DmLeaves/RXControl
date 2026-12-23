package main

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/DmLeaves/RXControl/internal/node"
	"gopkg.in/yaml.v3"
)

type subscriptionView struct {
	RelayExpires    int64    `json:"relayExpires,omitempty"`
	RelayCount      int      `json:"relayCount,omitempty"`
	RelayFormats    []string `json:"relayFormats,omitempty"`
	ID              int64    `json:"id"`
	Name            string   `json:"name"`
	Mode            string   `json:"mode"`
	NodeIDs         []int64  `json:"nodeIds"`
	Tags            []string `json:"tags"`
	V2RayNURL       string   `json:"v2raynURL"`
	ClashURL        string   `json:"clashURL"`
	ShadowrocketURL string   `json:"shadowrocketURL"`
	CreatedAt       string   `json:"createdAt"`
}

func (a *app) subscriptionView(item subscription) subscriptionView {
	prefix := a.publicURL + "/s/" + item.Token + "/"
	v2raynURL := prefix + "v2rayn"
	clashURL := prefix + "clash.yaml"
	shadowrocketURL := prefix + "shadowrocket"
	if item.RelayExpires != 0 {
		item.Mode = "relay"
		if !hasRelayFormat(item.RelayFormats, "v2rayn") {
			v2raynURL = ""
		}
		if !hasRelayFormat(item.RelayFormats, "clash") {
			clashURL = ""
		}
		if !hasRelayFormat(item.RelayFormats, "shadowrocket") {
			shadowrocketURL = ""
		}
	}
	return subscriptionView{
		RelayExpires: item.RelayExpires, RelayCount: item.RelayCount, RelayFormats: item.RelayFormats,
		ID: item.ID, Name: item.Name, Mode: item.Mode, NodeIDs: item.NodeIDs, Tags: item.Tags,
		V2RayNURL: v2raynURL, ClashURL: clashURL,
		ShadowrocketURL: shadowrocketURL, CreatedAt: item.CreatedAt,
	}
}

func (a *app) listSubscriptions(w http.ResponseWriter, r *http.Request) {
	items, err := a.store.subscriptions(r.Context(), 0)
	if err != nil {
		serverError(w, err)
		return
	}
	result := make([]subscriptionView, 0, len(items))
	for _, item := range items {
		result = append(result, a.subscriptionView(item))
	}
	writeJSON(w, 200, result)
}

func (a *app) respondSubscription(w http.ResponseWriter, r *http.Request, id int64, status int) {
	rows, err := a.store.subscriptions(r.Context(), id)
	if err != nil {
		serverError(w, err)
		return
	}
	if len(rows) == 0 {
		writeError(w, 404, "订阅不存在")
		return
	}
	writeJSON(w, status, a.subscriptionView(rows[0]))
}

func (a *app) saveSubscription(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string   `json:"name"`
		Mode    string   `json:"mode"`
		NodeIDs []int64  `json:"nodeIds"`
		Tags    []string `json:"tags"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	item := subscription{Name: strings.TrimSpace(body.Name), Mode: body.Mode}
	if !validLabel(item.Name, 120) {
		writeError(w, 400, "订阅名称须为 1–120 个字符")
		return
	}
	switch body.Mode {
	case "all":
	case "selected":
		if len(body.NodeIDs) == 0 || len(body.NodeIDs) > maxLines {
			writeError(w, 400, "请选择 1–2000 个节点")
			return
		}
		seen := make(map[int64]bool)
		for _, id := range body.NodeIDs {
			if id <= 0 {
				writeError(w, 400, "节点编号无效")
				return
			}
			if !seen[id] {
				item.NodeIDs, seen[id] = append(item.NodeIDs, id), true
			}
		}
	case "tags":
		tags, err := cleanTags(body.Tags)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		if len(tags) == 0 {
			writeError(w, 400, "请至少选择一个标签")
			return
		}
		item.Tags = tags
	default:
		writeError(w, 400, "订阅范围无效")
		return
	}
	status := 200
	if r.Method == http.MethodPut {
		id, ok := recordID(w, r)
		if !ok {
			return
		}
		item.ID = id
	} else {
		token, err := randomToken(32)
		if err != nil {
			serverError(w, err)
			return
		}
		item.Token, status = token, 201
	}
	id, err := a.store.saveSubscription(r.Context(), item)
	if err != nil {
		writeMutation(w, err)
		return
	}
	a.respondSubscription(w, r, id, status)
}

func (a *app) deleteSubscription(w http.ResponseWriter, r *http.Request) {
	if id, ok := recordID(w, r); ok {
		if a.relay != nil {
			a.relay.mu.Lock()
		}
		err := a.store.deleteSubscription(r.Context(), id)
		if a.relay != nil {
			if err == nil {
				a.relay.revoke(id)
			}
			a.relay.mu.Unlock()
		}
		writeMutation(w, err)
	}
}

func (a *app) rotateSubscription(w http.ResponseWriter, r *http.Request) {
	id, ok := recordID(w, r)
	if !ok {
		return
	}
	token, err := randomToken(32)
	if err != nil {
		serverError(w, err)
		return
	}
	if err := a.store.rotateSubscription(r.Context(), id, token); err != nil {
		writeMutation(w, err)
		return
	}
	a.respondSubscription(w, r, id, 200)
}

func (a *app) getFeed(w http.ResponseWriter, r *http.Request) {
	token, format := r.PathValue("token"), r.PathValue("format")
	switch format {
	case "v2rayn", "clash.yaml", "shadowrocket":
	default:
		http.NotFound(w, r)
		return
	}
	if len(token) != base64.RawURLEncoding.EncodedLen(32) {
		http.NotFound(w, r)
		return
	}
	if _, err := base64.RawURLEncoding.DecodeString(token); err != nil {
		http.NotFound(w, r)
		return
	}
	nodes, err := a.store.feed(r.Context(), token, format, a.relay)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	if format != "clash.yaml" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-RXControl-Nodes", strconv.Itoa(len(nodes)))
		lines := make([]string, 0, len(nodes))
		for _, n := range nodes {
			link := n.URI
			if profile, err := node.Parse(link); err == nil {
				link = profile.Share(n.Name)
			}
			lines = append(lines, link)
		}
		fmt.Fprint(w, base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n"))))
		return
	}
	data, count, err := clashFeed(nodes)
	if err != nil {
		serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("X-RXControl-Nodes", strconv.Itoa(count))
	w.Header().Set("X-RXControl-Skipped", strconv.Itoa(len(nodes)-count))
	w.Write(data)
}

func clashFeed(nodes []nodeRecord) ([]byte, int, error) {
	const group = "RXControl"
	used := map[string]bool{
		strings.ToUpper(group): true, "DIRECT": true, "REJECT": true,
		"REJECT-DROP": true, "GLOBAL": true, "PASS": true, "COMPATIBLE": true,
	}
	proxies := make([]map[string]any, 0)
	names := make([]string, 0)
	for _, n := range nodes {
		profile, err := node.Parse(n.URI)
		if err != nil {
			continue
		}
		name := n.Name
		for suffix := 1; used[strings.ToUpper(name)]; suffix++ {
			name = fmt.Sprintf("%s (%d-%d)", n.Name, n.ID, suffix)
		}
		proxy, err := profile.Clash(name)
		if err != nil {
			continue
		}
		used[strings.ToUpper(name)] = true
		proxies, names = append(proxies, proxy), append(names, name)
	}
	if len(names) == 0 {
		names = append(names, "REJECT")
	}
	data, err := yaml.Marshal(map[string]any{
		"mixed-port": 7890, "allow-lan": false, "mode": "rule",
		"proxies": proxies, "rules": []string{"MATCH," + group},
		"proxy-groups": []map[string]any{{"name": group, "type": "select", "proxies": names}},
	})
	return data, len(proxies), err
}
