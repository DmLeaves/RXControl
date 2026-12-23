package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestSubAdminPortalAndIPRotation(t *testing.T) {
	f := startTestApp(t)
	f.enroll()

	// Mock MiyaIP IpChange endpoint
	var mu sync.Mutex
	var gotGET []string
	var gotPOST [][]string
	mockAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet {
			u := r.URL.Query().Get("username")
			p := r.URL.Query().Get("password")
			gotGET = append(gotGET, u+":"+p)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"requestCount": 1, "successCount": 1, "failedCount": 0,
				"items": []map[string]any{{"username": u, "success": true, "message": "ok"}},
			})
			return
		}
		var body struct {
			Items []struct {
				Username string `json:"username"`
				Password string `json:"password"`
			} `json:"items"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		var batch []string
		var respItems []map[string]any
		for _, it := range body.Items {
			batch = append(batch, it.Username+":"+it.Password)
			respItems = append(respItems, map[string]any{"username": it.Username, "success": true, "message": "ok"})
		}
		gotPOST = append(gotPOST, batch)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"requestCount": len(body.Items), "successCount": len(body.Items), "failedCount": 0,
			"items": respItems,
		})
	}))
	defer mockAPI.Close()
	f.app.rotateEndpoint = mockAPI.URL
	f.app.rotateHTTP = mockAPI.Client()

	// Start relay + WireGuard
	proxy := fixtureProxy(t, "http")
	port := func() string {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	dir := t.TempDir()
	r, err := startRelay(f.app.store, dir, port())
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	r.resolve = func(context.Context, upstream) (string, error) { return proxy, nil }
	if err := r.startWireGuard(f.app.store, dir, port()); err != nil {
		t.Fatal(err)
	}
	f.app.relay = r

	// Create two relay batches; first batch also carries an extra unshared tag "内部共享" to test tag stripping
	f.call("POST", "/api/relays", relayInput{
		Name: "福建线路", Mode: "http", Minutes: 0, Tags: []string{"福建组", "内部共享"},
		Text: "u1:fixture-secret@proxy.test:1234\nu2:fixture-secret@proxy.test:1234",
	}, 200, nil)
	f.call("POST", "/api/relays", relayInput{
		Name: "机密线路", Mode: "http", Minutes: 0, Tags: []string{"机密组"},
		Text: "u3:fixture-secret@proxy.test:1234",
	}, 200, nil)

	var allNodes []struct {
		ID      int64    `json:"id"`
		Name    string   `json:"name"`
		Tags    []string `json:"tags"`
		IsRelay bool     `json:"isRelay"`
	}
	f.call("GET", "/api/nodes", nil, 200, &allNodes)
	if len(allNodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(allNodes))
	}
	var fjIDs []int64
	var secretID int64
	for _, n := range allNodes {
		if !n.IsRelay {
			t.Fatalf("expected isRelay=true on %s", n.Name)
		}
		joined := strings.Join(n.Tags, ",")
		if strings.Contains(joined, "福建组") {
			fjIDs = append(fjIDs, n.ID)
		} else {
			secretID = n.ID
		}
	}

	// Admin single rotate & batch rotate
	f.call("POST", fmt.Sprintf("/api/nodes/%d/rotate", fjIDs[0]), map[string]any{}, 200, nil)
	var batchRes struct {
		SuccessCount int `json:"successCount"`
	}
	f.call("POST", "/api/nodes/rotate", map[string]any{"nodeIds": fjIDs}, 200, &batchRes)
	if batchRes.SuccessCount != 2 {
		t.Fatalf("expected admin batch rotate 2, got %d", batchRes.SuccessCount)
	}

	// Admin creates sub-admin portal for tag "福建组"
	var subAdmin subAdminView
	f.call("POST", "/api/sub-admins", map[string]any{
		"name": "福建运维组", "tags": []string{"福建组"}, "password": "secret-pass",
	}, 201, &subAdmin)
	if subAdmin.Slug == "" || subAdmin.NodeCount != 2 {
		t.Fatalf("unexpected subAdmin: %+v", subAdmin)
	}

	// Helper to call portal with its own cookie (NO admin cookie or fingerprint)
	portalCall := func(method, path string, body any, cookie *http.Cookie, want int, out any) *httptest.ResponseRecorder {
		t.Helper()
		var reader *strings.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = strings.NewReader(string(b))
		} else {
			reader = strings.NewReader("")
		}
		req := httptest.NewRequest(method, path, reader)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s -> got %d, want %d: %s", method, path, rec.Code, want, rec.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
		return rec
	}

	base := "/p/" + subAdmin.Slug + "/api"
	portalCall("GET", base+"/nodes", nil, nil, 401, nil)
	portalCall("POST", base+"/login", map[string]string{"password": "wrong"}, nil, 401, nil)

	loginRec := portalCall("POST", base+"/login", map[string]string{"password": "secret-pass"}, nil, 200, nil)
	var pCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == portalCookieName {
			pCookie = c
		}
	}
	if pCookie == nil {
		t.Fatal("missing portal session cookie")
	}

	// Portal cookie CANNOT access admin API
	portalCall("GET", "/api/nodes", nil, pCookie, 401, nil)
	portalCall("GET", "/api/sub-admins", nil, pCookie, 401, nil)

	// Portal sees ONLY "福建组" nodes AND never sees ungranted tags ("内部共享", "US", etc.)
	var pNodes []struct {
		ID   int64    `json:"id"`
		Tags []string `json:"tags"`
	}
	portalCall("GET", base+"/nodes", nil, pCookie, 200, &pNodes)
	if len(pNodes) != 2 {
		t.Fatalf("portal expected 2 nodes, got %d", len(pNodes))
	}
	for _, pn := range pNodes {
		if strings.Join(pn.Tags, ",") != "福建组" {
			t.Fatalf("portal leaked ungranted tags: %v", pn.Tags)
		}
	}

	// Portal QR works for "福建组" (default WireGuard, no upstream leaked), 404 for "机密组"
	var qrResp map[string]any
	portalCall("GET", fmt.Sprintf("%s/nodes/%d/qrcode", base, fjIDs[0]), nil, pCookie, 200, &qrResp)
	if qrResp["type"] != "wireguard" || qrResp["upstream"] != nil {
		t.Fatalf("unexpected portal qr response: %+v", qrResp)
	}
	portalCall("GET", fmt.Sprintf("%s/nodes/%d/qrcode", base, secretID), nil, pCookie, 404, nil)

	// Portal rotate works for "福建组", 404 for "机密组"
	portalCall("POST", fmt.Sprintf("%s/nodes/%d/rotate", base, fjIDs[0]), map[string]any{}, pCookie, 200, nil)
	portalCall("POST", fmt.Sprintf("%s/nodes/%d/rotate", base, secretID), map[string]any{}, pCookie, 404, nil)
	portalCall("POST", base+"/nodes/rotate", map[string]any{"nodeIds": append(fjIDs, secretID)}, pCookie, 200, &batchRes)
	if batchRes.SuccessCount != 2 {
		t.Fatalf("expected portal batch rotate only 2 scoped nodes, got %d", batchRes.SuccessCount)
	}

	// Updating password invalidates old portal cookie immediately
	f.call("PUT", fmt.Sprintf("/api/sub-admins/%d", subAdmin.ID), map[string]any{
		"name": "福建运维组", "tags": []string{"福建组"}, "password": "new-password",
	}, 200, nil)
	portalCall("GET", base+"/nodes", nil, pCookie, 401, nil)

	mu.Lock()
	if len(gotGET) != 2 || len(gotPOST) != 2 {
		t.Fatalf("unexpected mock API calls: GET=%v POST=%v", gotGET, gotPOST)
	}
	mu.Unlock()
}

func TestBatchUpdateNodeTags(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	f.call("POST", "/api/nodes/import", map[string]any{
		"text": "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443#N1\nvless://22222222-2222-2222-2222-222222222222@2.2.2.2:443#N2",
		"tags": []string{"旧标签", "保留"},
	}, 200, nil)
	var nodes []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	ids := []int64{nodes[0].ID, nodes[1].ID}

	// Add
	f.call("POST", "/api/nodes/batch-tags", map[string]any{"nodeIds": ids, "mode": "add", "tags": []string{"新增"}}, 200, nil)
	// Rename
	f.call("POST", "/api/nodes/batch-tags", map[string]any{"nodeIds": ids, "mode": "rename", "from": "旧标签", "to": "新标签"}, 200, nil)
	// Remove
	f.call("POST", "/api/nodes/batch-tags", map[string]any{"nodeIds": ids, "mode": "remove", "tags": []string{"保留"}}, 200, nil)
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	for _, n := range nodes {
		if strings.Join(n.Tags, ",") != "新标签,新增" {
			t.Fatalf("unexpected tags after add/rename/remove: %v", n.Tags)
		}
	}
	// Replace
	f.call("POST", "/api/nodes/batch-tags", map[string]any{"nodeIds": ids, "mode": "replace", "tags": []string{"统一"}}, 200, nil)
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	for _, n := range nodes {
		if strings.Join(n.Tags, ",") != "统一" {
			t.Fatalf("unexpected tags after replace: %v", n.Tags)
		}
	}
}

func TestSubAdminLockoutAndAdminUnlock(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	var subAdmin subAdminView
	f.call("POST", "/api/sub-admins", map[string]any{
		"name": "防爆破测试", "tags": []string{"测试"}, "password": "good-password",
	}, 201, &subAdmin)

	tryLogin := func(pw string, want int) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"password": pw})
		req := httptest.NewRequest("POST", "/p/"+subAdmin.Slug+"/api/login", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("login(%q) -> got %d, want %d: %s", pw, rec.Code, want, rec.Body.String())
		}
	}

	// 4 wrong attempts -> 401
	for i := 0; i < 4; i++ {
		tryLogin("bad", 401)
	}
	// 5th wrong attempt -> 423 Locked (1 hour)
	tryLogin("bad", 423)
	// Even correct password is rejected while locked
	tryLogin("good-password", 423)

	// Admin sees locked status in /api/sub-admins
	var list []subAdminView
	f.call("GET", "/api/sub-admins", nil, 200, &list)
	if len(list) != 1 || !list[0].Locked || list[0].FailedAttempts != 5 || list[0].LockedUntil <= 0 {
		t.Fatalf("expected locked sub-admin in admin list, got %+v", list)
	}

	// Admin unlocks sub-admin page
	var unlocked subAdminView
	f.call("POST", fmt.Sprintf("/api/sub-admins/%d/unlock", subAdmin.ID), map[string]any{}, 200, &unlocked)
	if unlocked.Locked || unlocked.FailedAttempts != 0 {
		t.Fatalf("expected unlocked sub-admin, got %+v", unlocked)
	}
	// Correct password now succeeds
	tryLogin("good-password", 200)
}

func TestPortalIsolatedSubTags(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	f.call("POST", "/api/nodes/import", map[string]any{
		"text": "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443#N1\nvless://22222222-2222-2222-2222-222222222222@2.2.2.2:443#N2",
		"tags": []string{"共享组"},
	}, 200, nil)
	var adminNodes []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &adminNodes)
	n1, n2 := adminNodes[0].ID, adminNodes[1].ID

	var subA, subB subAdminView
	f.call("POST", "/api/sub-admins", map[string]any{"name": "A组", "tags": []string{"共享组"}, "password": "paaa"}, 201, &subA)
	f.call("POST", "/api/sub-admins", map[string]any{"name": "B组", "tags": []string{"共享组"}, "password": "pbbb"}, 201, &subB)

	pCall := func(slug, method, path string, body any, cookie *http.Cookie, want int, out any) *http.Cookie {
		t.Helper()
		var raw string
		if body != nil {
			b, _ := json.Marshal(body)
			raw = string(b)
		}
		req := httptest.NewRequest(method, "/p/"+slug+"/api"+path, strings.NewReader(raw))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s -> got %d, want %d: %s", method, path, rec.Code, want, rec.Body.String())
		}
		if out != nil {
			json.Unmarshal(rec.Body.Bytes(), out)
		}
		for _, c := range rec.Result().Cookies() {
			if c.Name == portalCookieName {
				return c
			}
		}
		return cookie
	}

	cA := pCall(subA.Slug, "POST", "/login", map[string]string{"password": "paaa"}, nil, 200, nil)
	cB := pCall(subB.Slug, "POST", "/login", map[string]string{"password": "pbbb"}, nil, 200, nil)

	// SubA sets single node sub-tags and batch-adds + renames sub-tags
	pCall(subA.Slug, "PUT", fmt.Sprintf("/nodes/%d/sub-tags", n1), map[string]any{"tags": []string{"张三使用", "旧备注"}}, cA, 200, nil)
	pCall(subA.Slug, "POST", "/nodes/batch-sub-tags", map[string]any{"nodeIds": []int64{n1, n2}, "mode": "add", "tags": []string{"旧备注"}}, cA, 200, nil)
	pCall(subA.Slug, "POST", "/nodes/batch-sub-tags", map[string]any{"nodeIds": []int64{n1, n2}, "mode": "rename", "from": "旧备注", "to": "新备注"}, cA, 200, nil)

	var nodesA, nodesB []struct {
		ID      int64    `json:"id"`
		Tags    []string `json:"tags"`
		SubTags []string `json:"subTags"`
	}
	pCall(subA.Slug, "GET", "/nodes", nil, cA, 200, &nodesA)
	pCall(subB.Slug, "GET", "/nodes", nil, cB, 200, &nodesB)

	if strings.Join(nodesA[0].SubTags, ",") != "张三使用,新备注" || strings.Join(nodesA[1].SubTags, ",") != "新备注" {
		t.Fatalf("unexpected subA subTags: %+v", nodesA)
	}
	// Unified secondary tags: Admin Home Page also sees both primary tags and secondary tags
	var adminViews []struct {
		ID      int64    `json:"id"`
		Tags    []string `json:"tags"`
		SubTags []string `json:"subTags"`
	}
	f.call("GET", "/api/nodes", nil, 200, &adminViews)
	for _, an := range adminViews {
		if strings.Join(an.Tags, ",") != "共享组" {
			t.Fatalf("admin primary tags polluted by portal subTags: %v", an.Tags)
		}
		if an.ID == n1 && strings.Join(an.SubTags, ",") != "张三使用,新备注" {
			t.Fatalf("admin home page missing n1 subTags: %+v", an)
		}
		if an.ID == n2 && strings.Join(an.SubTags, ",") != "新备注" {
			t.Fatalf("admin home page missing n2 subTags: %+v", an)
		}
	}
	// Admin can batch-update secondary tags from Home Page and sub-admin sees them
	f.call("POST", "/api/nodes/batch-sub-tags", map[string]any{"nodeIds": []int64{n2}, "mode": "add", "tags": []string{"管理员备注"}}, 200, nil)
	pCall(subB.Slug, "GET", "/nodes", nil, cB, 200, &nodesB)
	if strings.Join(nodesB[1].SubTags, ",") != "新备注,管理员备注" {
		t.Fatalf("subB did not see unified subTags: %+v", nodesB)
	}
}
