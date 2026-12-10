package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const registrationTokenPath = "/api/node-settings/registration-token"

type registrationResult struct {
	ID     int64  `json:"id"`
	NodeID string `json:"nodeId"`
}

func postRegistration(f *appTest, token string, payload any, wantStatus int) registrationResult {
	f.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		f.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/nodes/register", strings.NewReader(string(data)))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response := httptest.NewRecorder()
	f.handler.ServeHTTP(response, req)
	if response.Code != wantStatus {
		f.Fatalf("registration got HTTP %d, want %d (%s)", response.Code, wantStatus, response.Body)
	}
	var result registrationResult
	if response.Code < 300 {
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			f.Fatal(err)
		}
	}
	return result
}

func issueTestRegistrationToken(f *appTest) string {
	f.Helper()
	var issued map[string]string
	f.call("POST", registrationTokenPath, nil, http.StatusOK, &issued)
	if decoded, err := base64.RawURLEncoding.Strict().DecodeString(issued["token"]); err != nil || len(decoded) != 32 {
		f.Fatal("registration token is not 32 bytes of URL-safe data")
	}
	return issued["token"]
}

func TestNodeRegistrationAuthorization(t *testing.T) {
	f := startTestApp(t)
	f.call("POST", registrationTokenPath, nil, http.StatusUnauthorized, nil)
	f.call("DELETE", registrationTokenPath, nil, http.StatusUnauthorized, nil)
	payload := map[string]any{"nodeId": "edge-A", "uri": "trojan://test-secret@one.example.org:443#One"}
	postRegistration(f, "", payload, http.StatusUnauthorized)
	f.enroll()
	f.call("POST", "/api/nodes/register", payload, http.StatusUnauthorized, nil)

	token := issueTestRegistrationToken(f)
	var saved string
	if err := f.app.store.db.QueryRow("SELECT token_hash FROM node_registration_policy WHERE id=1").Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if saved == token || saved != fmt.Sprintf("%x", sha256.Sum256([]byte(token))) {
		t.Fatal("registration token must be stored as a SHA-256 digest")
	}
	wrong := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	postRegistration(f, wrong, payload, http.StatusUnauthorized)
	postRegistration(f, wrong, nil, http.StatusUnauthorized)
	added := postRegistration(f, token, payload, http.StatusCreated)
	if added.ID <= 0 || added.NodeID != "edge-A" {
		t.Fatalf("unexpected registration result: %#v", added)
	}
	if repeated := postRegistration(f, token, payload, http.StatusOK); repeated != added {
		t.Fatalf("repeated report changed identity: %#v", repeated)
	}
	rotation := issueTestRegistrationToken(f)
	postRegistration(f, token, payload, http.StatusUnauthorized)
	if refreshed := postRegistration(f, rotation, payload, http.StatusOK); refreshed != added {
		t.Fatal("token rotation lost node registration")
	}
	f.call("DELETE", registrationTokenPath, nil, http.StatusOK, nil)
	postRegistration(f, rotation, payload, http.StatusUnauthorized)
	var nodes []nodeRecord
	f.call("GET", "/api/nodes", nil, http.StatusOK, &nodes)
	if len(nodes) != 1 || nodes[0].ID != added.ID {
		t.Fatal("revocation changed the existing node")
	}
}

func TestDeploymentTokenExpiresAndSupportsRegistration(t *testing.T) {
	f := startTestApp(t)
	const path = "/api/node-settings/deployment-token"
	f.call("POST", path, nil, http.StatusUnauthorized, nil)
	f.enroll()
	start := f.app.now()
	var issued struct {
		Token     string
		ExpiresAt time.Time
	}
	response := f.call("POST", path, nil, http.StatusCreated, &issued)
	if !issued.ExpiresAt.Equal(start.Add(24*time.Hour)) || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("deployment credentials must expire and must not be cached")
	}
	var saved string
	if err := f.app.store.db.QueryRow("SELECT token_hash FROM node_deployment_tokens").Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if saved == issued.Token || saved != registrationTokenDigest(issued.Token) {
		t.Fatal("deployment token must be stored as a SHA-256 digest")
	}
	first := map[string]string{"nodeId": "temporary-1", "uri": "trojan://sample@one.example.org:443#One"}
	second := map[string]string{"nodeId": "temporary-2", "uri": "trojan://sample@two.example.org:443#Two"}
	created := postRegistration(f, issued.Token, first, http.StatusCreated)
	postRegistration(f, issued.Token, second, http.StatusCreated)
	longLived := issueTestRegistrationToken(f)
	if repeated := postRegistration(f, issued.Token, first, http.StatusOK); repeated != created {
		t.Fatal("deployment token retries must preserve node identity")
	}
	f.app.now = func() time.Time { return issued.ExpiresAt }
	postRegistration(f, issued.Token, first, http.StatusUnauthorized)
	postRegistration(f, longLived, first, http.StatusOK)
}

func TestNodeRegistrationClaimsAndRefreshesExistingNode(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	token := issueTestRegistrationToken(f)
	const (
		manualURI   = "trojan://test-secret@one.example.org:443#Imported"
		otherURI    = "trojan://test-secret@two.example.org:443#Other"
		updatedURI  = "trojan://second-secret@updated.example.org:8443#Reporter"
		manualAlias = "名称由管理员保留"
	)
	manualTags := []string{"手动", "备用"}
	f.call("POST", "/api/nodes/import", map[string]any{"text": manualURI, "tags": manualTags}, http.StatusOK, nil)
	var nodes []nodeRecord
	f.call("GET", "/api/nodes", nil, http.StatusOK, &nodes)
	if len(nodes) != 1 {
		t.Fatal("expected one manually imported node")
	}
	manualID := nodes[0].ID
	f.call("PUT", fmt.Sprintf("/api/nodes/%d", manualID), map[string]any{"name": manualAlias, "tags": manualTags}, http.StatusOK, nil)
	var sub subscriptionView
	f.call("POST", "/api/subscriptions", map[string]any{
		"name": "已选节点", "mode": "selected", "nodeIds": []int64{manualID},
	}, http.StatusCreated, &sub)

	primary := map[string]any{"nodeId": "edge-A", "uri": manualURI}
	if claimed := postRegistration(f, token, primary, http.StatusOK); claimed.ID != manualID || claimed.NodeID != "edge-A" {
		t.Fatalf("manual node did not keep its identity: %#v", claimed)
	}
	f.call("GET", "/api/nodes", nil, http.StatusOK, &nodes)
	if len(nodes) != 1 || nodes[0].Name != manualAlias || !slices.Equal(nodes[0].Tags, manualTags) {
		t.Fatal("claim changed an existing manually managed alias or tags")
	}
	db := f.app.store.db
	if _, err := db.Exec("INSERT INTO node_health(node_id,status,checked_at) VALUES(?,'offline',10)", manualID); err != nil {
		t.Fatal(err)
	}
	postRegistration(f, token, primary, http.StatusOK)
	postRegistration(f, token, map[string]any{"nodeId": "edge-a", "uri": manualURI}, http.StatusConflict)
	other := postRegistration(f, token, map[string]any{"nodeId": "edge-a", "uri": otherURI}, http.StatusCreated)
	if other.NodeID != "edge-a" || other.ID == manualID {
		t.Fatal("reporter identifiers must distinguish case")
	}
	primary["uri"] = otherURI
	postRegistration(f, token, primary, http.StatusConflict)
	var cached int
	if err := db.QueryRow("SELECT COUNT(*) FROM node_health WHERE node_id=?", manualID).Scan(&cached); err != nil || cached != 1 {
		t.Fatalf("idempotent or conflicting reports cleared existing health: %v", err)
	}

	primary["uri"] = updatedURI
	primary["tags"] = nil
	postRegistration(f, token, primary, http.StatusBadRequest)
	delete(primary, "tags")
	if moved := postRegistration(f, token, primary, http.StatusOK); moved.ID != manualID {
		t.Fatalf("URI refresh changed node identity: %#v", moved)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM node_health WHERE node_id=?", manualID).Scan(&cached); err != nil || cached != 0 {
		t.Fatalf("refresh must clear health from the old URI: %v", err)
	}
	f.call("GET", "/api/nodes", nil, http.StatusOK, &nodes)
	if len(nodes) != 2 || nodes[0].Server != "updated.example.org" || nodes[0].Port != 8443 ||
		nodes[0].Name != manualAlias || !slices.Equal(nodes[0].Tags, manualTags) {
		t.Fatal("URI refresh failed to update the endpoint or preserve administrator metadata")
	}
	primary["tags"] = []string{}
	postRegistration(f, token, primary, http.StatusOK)
	f.call("GET", "/api/nodes", nil, http.StatusOK, &nodes)
	if len(nodes[0].Tags) != 0 {
		t.Fatal("explicit empty tags must clear previous tags")
	}
	feed := f.call("GET", sub.V2RayNURL, nil, http.StatusOK, nil)
	urls, err := base64.StdEncoding.DecodeString(strings.TrimSpace(feed.Body.String()))
	if err != nil || !strings.Contains(string(urls), "@updated.example.org:8443") || strings.Contains(string(urls), "two.example.org") {
		t.Fatal("selected subscription no longer follows the original node identity")
	}
}
