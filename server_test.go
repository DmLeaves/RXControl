package main

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type appTest struct {
	*testing.T
	app         *app
	handler     http.Handler
	fingerprint string
	cookie      *http.Cookie
}

func startTestApp(t *testing.T) *appTest {
	t.Helper()
	s, err := openStore(filepath.Join(t.TempDir(), "test #配置.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.db.Close() })
	if err := s.initAuth(); err != nil {
		t.Fatal(err)
	}
	instance, err := newApp(s, "")
	if err != nil {
		t.Fatal(err)
	}
	instance.now = func() time.Time { return time.Unix(1690000010, 0) }
	return &appTest{T: t, app: instance, handler: instance.routes(), fingerprint: strings.Repeat("1a", 32)}
}

func (f *appTest) call(method, path string, payload any, expected int, result any) *httptest.ResponseRecorder {
	f.Helper()
	var body strings.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			f.Fatal(err)
		}
		body.Reset(string(data))
	}
	req := httptest.NewRequest(method, path, &body)
	req.Header.Set(fingerprintHeader, f.fingerprint)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if f.cookie != nil {
		req.AddCookie(f.cookie)
	}
	response := httptest.NewRecorder()
	f.handler.ServeHTTP(response, req)
	if response.Code != expected {
		f.Fatalf("%s %s: got HTTP %d, want %d (%s)", method, path, response.Code, expected, response.Body)
	}
	if result != nil {
		if err := json.Unmarshal(response.Body.Bytes(), result); err != nil {
			f.Fatal(err)
		}
	}
	return response
}

func (f *appTest) enroll() string {
	f.Helper()
	state, err := f.app.store.authState(context.Background())
	if err != nil {
		f.Fatal(err)
	}
	var qr map[string]string
	f.call("POST", "/api/enroll/prepare", map[string]string{"key": "wrong"}, 401, nil)
	f.call("POST", "/api/enroll/prepare", map[string]string{"key": state.EnrollmentKey}, 200, &qr)
	if qr["secret"] != state.Secret || !strings.HasPrefix(qr["qrDataURL"], "data:image/png;base64,") {
		f.Fatal("enrollment QR or secret missing")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(state.Secret)
	if err != nil {
		f.Fatal(err)
	}
	code := totpCode(key, f.app.now().Unix()/30)
	result := f.call("POST", "/api/enroll", map[string]string{"key": state.EnrollmentKey, "code": code}, 200, nil)
	cookies := result.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		f.Fatal("session cookie flags")
	}
	f.cookie = cookies[0]
	f.call("POST", "/api/enroll/prepare", map[string]string{"key": state.EnrollmentKey}, 401, nil)
	return code
}

func TestBrowserBoundTOTP(t *testing.T) {
	f := startTestApp(t)
	f.call("GET", "/api/nodes", nil, 401, nil)
	code := f.enroll()
	f.call("GET", "/api/nodes", nil, 200, nil)
	f.call("POST", "/api/login", map[string]string{"code": code}, 401, nil)
	oldFingerprint := f.fingerprint
	f.fingerprint = strings.Repeat("aa", 32)
	f.call("GET", "/api/nodes", nil, 401, nil)
	f.call("POST", "/api/login", map[string]string{"code": code}, 401, nil)
	f.fingerprint = oldFingerprint
	if err := f.app.store.resetAuth(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.call("GET", "/api/nodes", nil, 401, nil)
	var session map[string]bool
	f.call("GET", "/api/session", nil, 200, &session)
	if session["authenticated"] || !session["enrollmentRequired"] {
		t.Fatal("reset must invalidate sessions and open enrollment")
	}
}

func TestBackupAuthenticatorRequiresFreshCodeAndBoundBrowser(t *testing.T) {
	f := startTestApp(t)
	const endpoint = "/api/authenticator/export"
	f.call("POST", endpoint, map[string]string{"code": "000000"}, 401, nil)
	used := f.enroll()
	f.call("POST", endpoint, map[string]string{"code": used}, 422, nil)
	state, err := f.app.store.authState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(state.Secret)
	if err != nil {
		t.Fatal(err)
	}
	now := f.app.now().Add(time.Minute)
	f.app.now = func() time.Time { return now }
	code := totpCode(key, now.Unix()/30)
	payload := map[string]string{"code": code}
	other := &appTest{T: t, app: f.app, handler: f.handler, fingerprint: strings.Repeat("ab", 32), cookie: f.cookie}
	other.call("POST", endpoint, payload, 401, nil)
	var profile map[string]string
	r := f.call("POST", endpoint, payload, 200, &profile)
	if profile["secret"] != state.Secret || !strings.Contains(profile["otpAuthURL"], "secret="+state.Secret) ||
		!strings.HasPrefix(profile["qrDataURL"], "data:image/png;base64,") || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("expected the existing authenticator profile in an uncached response")
	}
	f.call("POST", endpoint, payload, 422, nil)
	current, err := f.app.store.authState(context.Background())
	if err != nil || current != state {
		t.Fatal("export must keep the existing secret and browser binding")
	}
}

func TestTOTPReference(t *testing.T) {
	// RFC 6238 SHA-1 vector at Unix time 59, reduced to six digits.
	const reference = "12345678901234567890"
	if got := totpCode([]byte(reference), 1); got != "287082" {
		t.Fatalf("wrong TOTP: %s", got)
	}
}

func TestPersistentLoginLock(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	now := f.app.now().Add(60 * time.Second)
	f.app.now = func() time.Time { return now }
	state, err := f.app.store.authState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(state.Secret)
	if err != nil {
		t.Fatal(err)
	}
	wrong := "000000"
	for i := 1; ; i++ {
		if _, match := totpStep(state.Secret, wrong, now); !match {
			break
		}
		wrong = fmt.Sprintf("%06d", i)
	}
	wrongPayload := map[string]string{"code": wrong}
	validPayload := map[string]string{"code": totpCode(key, now.Unix()/30)}
	unbound := &appTest{T: t, app: f.app, handler: f.handler, fingerprint: strings.Repeat("aa", 32)}
	for i := 0; i < 10; i++ {
		unbound.call("POST", "/api/login", wrongPayload, 401, nil)
	}
	f.call("POST", "/api/login", wrongPayload, 401, nil)
	f.call("POST", "/api/login", validPayload, 200, nil)
	for i := 0; i < 9; i++ {
		f.call("POST", "/api/login", wrongPayload, 401, nil)
	}
	f.call("POST", "/api/login", wrongPayload, 423, nil)
	f.call("GET", "/api/nodes", nil, 200, nil)

	restarted, err := newApp(f.app.store, "")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(60 * time.Second)
	restarted.now = func() time.Time { return now }
	verify := &appTest{T: t, app: restarted, handler: restarted.routes(), fingerprint: f.fingerprint}
	validPayload["code"] = totpCode(key, now.Unix()/30)
	verify.call("POST", "/api/login", validPayload, 423, nil)
	var session map[string]bool
	verify.call("GET", "/api/session", nil, 200, &session)
	if !session["locked"] {
		t.Fatal("login lock must persist across restarts")
	}
	if err := restarted.store.unlockAuth(context.Background()); err != nil {
		t.Fatal(err)
	}
	verify.call("POST", "/api/login", validPayload, 200, nil)
}

func TestBatchRenameByTags(t *testing.T) {
	f := startTestApp(t)
	const endpoint = "/api/nodes/batch-rename"
	f.call("POST", endpoint, map[string]any{"nodeIds": []int64{1}}, 401, nil)
	f.enroll()
	f.call("POST", "/api/nodes/import", map[string]any{
		"text": "trojan://pass@one.example.org:443#First\ntrojan://pass@two.example.org:443#Second",
		"tags": []string{"香港", "备用"},
	}, 200, nil)
	f.call("POST", "/api/nodes/import", map[string]any{
		"text": "trojan://pass@three.example.org:443#香港-备用-01\ntrojan://pass@four.example.org:443#Untagged",
	}, 200, nil)
	var nodes []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	var subscription subscriptionView
	f.call("POST", "/api/subscriptions", map[string]any{
		"name": "备用节点", "mode": "tags", "tags": []string{"备用"},
	}, 201, &subscription)
	payload := map[string]any{"nodeIds": []int64{nodes[3].ID, nodes[1].ID, nodes[0].ID}}
	var plan renamePlan
	f.call("POST", endpoint, payload, 200, &plan)
	want := []nodeRename{{nodes[0].ID, "First", "香港-备用-02"}, {nodes[1].ID, "Second", "香港-备用-03"}}
	if !reflect.DeepEqual(plan.Changes, want) || plan.Skipped != 1 || plan.Revision == "" {
		t.Fatalf("unexpected preview: %+v", plan)
	}
	first := fmt.Sprintf("/api/nodes/%d", nodes[0].ID)
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if nodes[0].Name != "First" || nodes[1].Name != "Second" {
		t.Fatal("preview changed the stored names")
	}
	longTags := []string{strings.Repeat("北", 48), strings.Repeat("京", 48), strings.Repeat("点", 48)}
	f.call("PUT", first, map[string]any{"name": "First", "tags": longTags}, 200, nil)
	payload["revision"] = plan.Revision
	f.call("POST", endpoint, payload, 409, nil)
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if nodes[1].Name != "Second" {
		t.Fatal("stale preview partially renamed the selection")
	}
	delete(payload, "revision")
	f.call("POST", endpoint, payload, 200, &plan)
	if len(plan.Changes) != 2 || !validLabel(plan.Changes[0].To, 120) || plan.Changes[1].To != "香港-备用-02" {
		t.Fatalf("unexpected refreshed preview: %+v", plan)
	}
	payload["revision"] = plan.Revision
	f.call("POST", endpoint, payload, 200, nil)
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	const renamedURI = "trojan://pass@two.example.org:443#%E9%A6%99%E6%B8%AF-%E5%A4%87%E7%94%A8-02"
	if nodes[0].Name != plan.Changes[0].To || nodes[1].Name != plan.Changes[1].To || nodes[2].Name != "香港-备用-01" || nodes[3].Name != "Untagged" ||
		!reflect.DeepEqual(nodes[0].Tags, longTags) || nodes[1].URI != renamedURI {
		t.Fatalf("unexpected stored nodes after rename: %+v", nodes)
	}
	delete(payload, "revision")
	f.call("POST", endpoint, payload, 200, &plan)
	if len(plan.Changes) != 0 || plan.Skipped != 1 {
		t.Fatalf("preview of the same selection should have no changes: %+v", plan)
	}
	for _, address := range []string{subscription.V2RayNURL, subscription.ShadowrocketURL} {
		body := f.call("GET", address, nil, 200, nil).Body.String()
		decoded, err := base64.StdEncoding.DecodeString(body)
		if err != nil || string(decoded) != renamedURI {
			t.Fatalf("subscription did not export the new name: %q (%v)", decoded, err)
		}
	}
	var clash struct{ Proxies []map[string]any }
	body := f.call("GET", subscription.ClashURL, nil, 200, nil).Body.Bytes()
	if err := yaml.Unmarshal(body, &clash); err != nil || len(clash.Proxies) != 1 || clash.Proxies[0]["name"] != "香港-备用-02" {
		t.Fatalf("Clash subscription did not export the new name: %+v (%v)", clash, err)
	}
}

func TestSubscriptionsAndRotation(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	const h = "hysteria2://test-password@hy.example.org:443/?insecure=1&pinSHA256=" +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&sni=hy.example.org#Hysteria"
	const v = "vless://9874f775-c5b9-48d4-8bbe-c857da4242e3@vless.example.org:443?security=tls&type=tcp#VLESS"
	var report struct {
		Added, Duplicates int
		Rejected          []importIssue
	}
	f.call("POST", "/api/nodes/import", map[string]any{
		"text": h + "\r\ninvalid\r\n" + h, "tags": []string{"香港", "香港"},
	}, 200, &report)
	if report.Added != 1 || report.Duplicates != 1 || len(report.Rejected) != 1 || report.Rejected[0].Line != 2 {
		t.Fatalf("wrong import result: %+v", report)
	}
	f.call("POST", "/api/nodes/import", map[string]any{
		"text": base64.RawStdEncoding.EncodeToString([]byte(v)), "tags": []string{"日本"},
	}, 200, &report)
	if report.Added != 1 || len(report.Rejected) != 0 {
		t.Fatalf("wrong Base64 import result: %+v", report)
	}
	var nodes []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if len(nodes) != 2 {
		t.Fatal("expected two stored nodes")
	}
	var selected, tagged, all subscriptionView
	f.call("POST", "/api/subscriptions", map[string]any{
		"name": "手选", "mode": "selected", "nodeIds": []int64{nodes[1].ID, nodes[0].ID, nodes[1].ID},
	}, 201, &selected)
	f.call("POST", "/api/subscriptions", map[string]any{
		"name": "分类", "mode": "tags", "tags": []string{"香港", "其它"},
	}, 201, &tagged)
	f.call("POST", "/api/subscriptions", map[string]any{"name": "全部", "mode": "all"}, 201, &all)
	f.call("POST", "/api/subscriptions", map[string]any{
		"name": "不存在", "mode": "selected", "nodeIds": []int64{999999},
	}, 400, nil)

	// Subscriptions should work from clients with no browser session or fingerprint.
	unauth := &appTest{T: t, app: f.app, handler: f.handler}
	checkLinks := func(view subscriptionView, want ...string) {
		t.Helper()
		if !strings.HasSuffix(view.ShadowrocketURL, "/shadowrocket") || !strings.HasSuffix(view.V2RayNURL, "/v2rayn") {
			t.Fatal("share clients must have distinct subscription addresses")
		}
		for _, address := range []string{view.V2RayNURL, view.ShadowrocketURL} {
			response := unauth.call("GET", address, nil, 200, nil)
			raw, err := base64.StdEncoding.DecodeString(response.Body.String())
			if err != nil || string(raw) != strings.Join(want, "\n") {
				t.Fatalf("unexpected subscription body: %q (%v)", raw, err)
			}
			if response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected subscription headers: %v", response.Header())
			}
		}
	}
	checkLinks(selected, v, h)
	checkLinks(tagged, h)
	checkLinks(all, h, v)
	yamlData := unauth.call("GET", tagged.ClashURL, nil, 200, nil)
	var clash struct{ Proxies []map[string]any }
	if err := yaml.Unmarshal(yamlData.Body.Bytes(), &clash); err != nil {
		t.Fatal(err)
	}
	if len(clash.Proxies) != 1 || clash.Proxies[0]["type"] != "hysteria2" || clash.Proxies[0]["fingerprint"] == nil {
		t.Fatalf("pinned proxy missing: %#v", clash.Proxies)
	}
	nodePath := fmt.Sprintf("/api/nodes/%d", nodes[1].ID)
	f.call("PUT", nodePath, map[string]any{"name": "RXControl", "tags": []string{"香港"}}, 200, nil)
	renamed := strings.TrimSuffix(v, "VLESS") + "RXControl"
	checkLinks(tagged, h, renamed)
	clash = struct{ Proxies []map[string]any }{}
	yamlData = unauth.call("GET", tagged.ClashURL, nil, 200, nil)
	if err := yaml.Unmarshal(yamlData.Body.Bytes(), &clash); err != nil {
		t.Fatal(err)
	}
	if len(clash.Proxies) != 2 || clash.Proxies[1]["name"] == "RXControl" {
		t.Fatal("proxy must not collide with its selection group")
	}
	f.call("DELETE", nodePath, nil, 200, nil)
	checkLinks(selected, h)
	var rotated subscriptionView
	f.call("POST", fmt.Sprintf("/api/subscriptions/%d/rotate", selected.ID), struct{}{}, 200, &rotated)
	for _, address := range []string{selected.V2RayNURL, selected.ClashURL, selected.ShadowrocketURL} {
		unauth.call("GET", address, nil, 404, nil)
	}
	checkLinks(rotated, h)
	unauth.call("GET", rotated.ClashURL, nil, 200, nil)
	if !reflect.DeepEqual(rotated.NodeIDs, []int64{nodes[0].ID}) {
		t.Fatal("deleted node must be removed from stored selections")
	}
	f.call("DELETE", fmt.Sprintf("/api/subscriptions/%d", rotated.ID), nil, 200, nil)
	for _, address := range []string{rotated.V2RayNURL, rotated.ClashURL, rotated.ShadowrocketURL} {
		unauth.call("GET", address, nil, 404, nil)
	}
}
