package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type chainRegistrationResult struct {
	ID     int64                   `json:"id"`
	NodeID string                  `json:"nodeId"`
	Chain  *chainRegistrationReply `json:"chain,omitempty"`
}

func postChainRegistration(f *appTest, token string, payload any, wantStatus int) chainRegistrationResult {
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
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != wantStatus {
		f.Fatalf("chain registration got HTTP %d, want %d (%s)", rec.Code, wantStatus, rec.Body)
	}
	var out chainRegistrationResult
	if rec.Code < 300 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			f.Fatal(err)
		}
	}
	return out
}

func getChainSync(f *appTest, syncToken, nodeID string, wantStatus int) map[string]any {
	f.Helper()
	target := "/api/nodes/chain-sync"
	if nodeID != "" {
		target += "?nodeId=" + nodeID
	}
	req := httptest.NewRequest("GET", target, nil)
	if syncToken != "" {
		req.Header.Set("Authorization", "Bearer "+syncToken)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != wantStatus {
		f.Fatalf("chain sync got HTTP %d, want %d (%s)", rec.Code, wantStatus, rec.Body)
	}
	var out map[string]any
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			f.Fatal(err)
		}
	}
	return out
}

func makeSelfSignedExitCert(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		DNSNames:    []string{"tls"},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return certPEM, hex.EncodeToString(sum[:])
}

func TestChainedProxyRegistrationOrderIndependent(t *testing.T) {
	f := startTestApp(t)
	f.enroll()

	var deploy struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	f.call("POST", "/api/node-settings/deployment-token", nil, http.StatusCreated, &deploy)

	// Scenario A: Relay registers FIRST, Exit registers SECOND.
	const chainA = "ch_order_relay_first_01"
	relayRes := postChainRegistration(f, deploy.Token, map[string]any{
		"nodeId":    "rxui-relay-a",
		"uri":       "vless://bf000d23-0752-40b4-affe-68f7707a9661@198.51.100.10:21001?encryption=none&flow=xtls-rprx-vision&security=reality&type=tcp&fp=chrome&sni=www.microsoft.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123456789abcdef#HK-Relay",
		"chainId":   chainA,
		"chainRole": "relay",
		"tags":      []string{"专线A"},
	}, http.StatusCreated)
	if relayRes.Chain == nil || relayRes.Chain.Paired || relayRes.Chain.SyncToken == "" || relayRes.Chain.Revision != "unpaired" {
		t.Fatalf("expected unpaired relay with syncToken, got %+v", relayRes.Chain)
	}

	// Polling chain-sync before exit arrives returns unpaired.
	syncBefore := getChainSync(f, relayRes.Chain.SyncToken, "rxui-relay-a", http.StatusOK)
	if syncBefore["paired"] != false || syncBefore["revision"] != "unpaired" {
		t.Fatalf("expected unpaired sync state, got %#v", syncBefore)
	}
	// Wrong nodeId is rejected.
	getChainSync(f, relayRes.Chain.SyncToken, "wrong-node", http.StatusUnauthorized)

	// Now Exit registers SECOND (even after deployment token rotation/expiry syncToken continues working).
	certPEM, pin := makeSelfSignedExitCert(t)
	exitURI := fmt.Sprintf("hysteria2://exit-pass@203.0.113.20:32002/?sni=tls&insecure=1&pinSHA256=%s#US-Exit", pin)
	exitRes := postChainRegistration(f, deploy.Token, map[string]any{
		"nodeId":    "rxui-exit-a",
		"uri":       exitURI,
		"chainId":   chainA,
		"chainRole": "exit",
		"certPem":   certPEM,
		"tags":      []string{"专线A"},
	}, http.StatusCreated)
	if exitRes.Chain == nil || !exitRes.Chain.Paired || exitRes.Chain.PeerID != relayRes.ID {
		t.Fatalf("expected exit to pair with existing relay, got %+v", exitRes.Chain)
	}

	token := issueTestRegistrationToken(f)
	origNow := f.app.now

	// Even after deployment token expires, relay's dedicated syncToken still syncs the paired exit outbound!
	f.app.now = func() time.Time { return deploy.ExpiresAt.Add(time.Hour) }
	syncAfter := getChainSync(f, relayRes.Chain.SyncToken, "rxui-relay-a", http.StatusOK)
	f.app.now = origNow
	if syncAfter["paired"] != true || syncAfter["peerName"] != "US-Exit" {
		t.Fatalf("expected paired sync state after exit registration, got %#v", syncAfter)
	}
	outbound, ok := syncAfter["outbound"].(map[string]any)
	if !ok || outbound["type"] != "hysteria2" || outbound["tag"] != "chain-exit" {
		t.Fatalf("unexpected synced outbound: %#v", syncAfter["outbound"])
	}
	tlsObj := outbound["tls"].(map[string]any)
	if tlsObj["certificate"] == nil || tlsObj["insecure"] != nil {
		t.Fatalf("expected pinned certificate without insecure in synced outbound: %#v", tlsObj)
	}

	// Scenario B: Exit registers FIRST, Relay registers SECOND.
	const chainB = "ch_order_exit_first_02"
	exitB := postChainRegistration(f, token, map[string]any{
		"nodeId":    "rxui-exit-b",
		"uri":       "vless://bf000d23-0752-40b4-affe-68f7707a9661@203.0.113.55:29000?encryption=none&flow=xtls-rprx-vision&security=reality&type=tcp&fp=chrome&sni=www.microsoft.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123456789abcdef#JP-Exit",
		"chainId":   chainB,
		"chainRole": "exit",
	}, http.StatusCreated)
	if exitB.Chain == nil || exitB.Chain.Paired {
		t.Fatalf("expected unpaired exit initially, got %+v", exitB.Chain)
	}
	relayB := postChainRegistration(f, token, map[string]any{
		"nodeId":    "rxui-relay-b",
		"uri":       fmt.Sprintf("hysteria2://relay-pass@198.51.100.55:21055/?sni=tls&insecure=1&pinSHA256=%s#SG-Relay", pin),
		"chainId":   chainB,
		"chainRole": "relay",
	}, http.StatusCreated)
	if relayB.Chain == nil || !relayB.Chain.Paired || relayB.Chain.PeerID != exitB.ID || relayB.Chain.Outbound == nil {
		t.Fatalf("expected relay to immediately receive paired outbound when exit registered first, got %+v", relayB.Chain)
	}
	if relayB.Chain.Outbound["type"] != "vless" {
		t.Fatalf("expected vless outbound, got %#v", relayB.Chain.Outbound)
	}

	// Verify GET /api/nodes exposes structured chain metadata on all 4 nodes.
	var list []struct {
		ID    int64          `json:"id"`
		Name  string         `json:"name"`
		Chain *nodeChainView `json:"chain"`
	}
	f.call("GET", "/api/nodes", nil, http.StatusOK, &list)
	if len(list) != 4 {
		t.Fatalf("expected 4 registered nodes, got %d", len(list))
	}
	byID := make(map[int64]*nodeChainView)
	for _, item := range list {
		byID[item.ID] = item.Chain
	}
	if byID[relayRes.ID] == nil || !byID[relayRes.ID].Paired || byID[relayRes.ID].PeerID != exitRes.ID || byID[relayRes.ID].Role != "relay" {
		t.Fatalf("unexpected relay chain view: %+v", byID[relayRes.ID])
	}
	if byID[exitRes.ID] == nil || !byID[exitRes.ID].Paired || byID[exitRes.ID].PeerID != relayRes.ID || byID[exitRes.ID].Role != "exit" {
		t.Fatalf("unexpected exit chain view: %+v", byID[exitRes.ID])
	}

	// Deleting exit node unpairs relay node cleanly.
	f.call("DELETE", fmt.Sprintf("/api/nodes/%d", exitRes.ID), nil, http.StatusOK, nil)
	syncUnpaired := getChainSync(f, relayRes.Chain.SyncToken, "rxui-relay-a", http.StatusOK)
	if syncUnpaired["paired"] != false || syncUnpaired["revision"] != "unpaired" {
		t.Fatalf("expected relay to revert to unpaired after exit deletion, got %#v", syncUnpaired)
	}

	// Re-registering relayB without chainId detaches it from chainB.
	postChainRegistration(f, token, map[string]any{
		"nodeId": "rxui-relay-b",
		"uri":    fmt.Sprintf("hysteria2://relay-pass@198.51.100.55:21055/?sni=tls&insecure=1&pinSHA256=%s#SG-Standalone", pin),
	}, http.StatusOK)
	list = nil
	f.call("GET", "/api/nodes", nil, http.StatusOK, &list)
	for _, item := range list {
		if item.ID == relayB.ID && item.Chain != nil {
			t.Fatalf("expected detached node to have nil chain, got %+v", item.Chain)
		}
		if item.ID == exitB.ID && (item.Chain == nil || item.Chain.Paired) {
			t.Fatalf("expected exitB to become unpaired after relayB detached, got %+v", item.Chain)
		}
	}
}

func TestChainMultiRelaySingleExit(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	var deploy struct {
		Token string `json:"token"`
	}
	f.call("POST", "/api/node-settings/deployment-token", nil, http.StatusCreated, &deploy)
	token := deploy.Token
	certPEM, pin := makeSelfSignedExitCert(t)
	chainID := "ch_multi_entry_01"

	// 1. Register exit (landing) node
	exitReg := postChainRegistration(f, token, map[string]any{
		"nodeId":    "rxui-multi-exit",
		"uri":       fmt.Sprintf("hysteria2://exit-pass@203.0.113.88:24743/?sni=tls&insecure=1&pinSHA256=%s#US-Landing", pin),
		"chainId":   chainID,
		"chainRole": "exit",
		"certPem":   certPEM,
	}, http.StatusCreated)
	if exitReg.Chain == nil || exitReg.Chain.Paired {
		t.Fatalf("expected exit initially unpaired, got %+v", exitReg.Chain)
	}

	// 2. Register first relay (entry #1)
	relay1 := postChainRegistration(f, token, map[string]any{
		"nodeId":    "rxui-multi-relay-1",
		"uri":       fmt.Sprintf("hysteria2://r1-pass@198.51.100.11:46928/?sni=tls&insecure=1&pinSHA256=%s#Entry-1", pin),
		"chainId":   chainID,
		"chainRole": "relay",
	}, http.StatusCreated)
	if relay1.Chain == nil || !relay1.Chain.Paired || relay1.Chain.SyncToken == "" || relay1.Chain.Outbound == nil {
		t.Fatalf("expected relay1 paired with exit, got %+v", relay1.Chain)
	}

	// 3. Register second relay (entry #2) with the SAME chainId — must NOT overwrite relay1!
	relay2 := postChainRegistration(f, token, map[string]any{
		"nodeId":    "rxui-multi-relay-2",
		"uri":       fmt.Sprintf("hysteria2://r2-pass@198.51.100.22:46929/?sni=tls&insecure=1&pinSHA256=%s#Entry-2", pin),
		"chainId":   chainID,
		"chainRole": "relay",
	}, http.StatusCreated)
	if relay2.Chain == nil || !relay2.Chain.Paired || relay2.Chain.SyncToken == "" || relay2.Chain.Outbound == nil {
		t.Fatalf("expected relay2 paired with exit, got %+v", relay2.Chain)
	}
	if relay2.Chain.SyncToken == relay1.Chain.SyncToken {
		t.Fatal("expected distinct sync tokens for relay1 and relay2")
	}

	// 4. Both relay1 and relay2 independently succeed on /api/nodes/chain-sync
	for _, tc := range []struct {
		name  string
		token string
		extID string
	}{
		{"relay1", relay1.Chain.SyncToken, "rxui-multi-relay-1"},
		{"relay2", relay2.Chain.SyncToken, "rxui-multi-relay-2"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/nodes/chain-sync?nodeId="+tc.extID, nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s chain-sync failed: %d %s", tc.name, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body["paired"] != true || body["peerName"] != "US-Landing" {
			t.Fatalf("%s unexpected chain-sync body: %#v", tc.name, body)
		}
	}

	// 5. GET /api/nodes shows exit node paired with BOTH relay1 and relay2 in chain.peers
	var list []struct {
		ID    int64          `json:"id"`
		Chain *nodeChainView `json:"chain"`
	}
	f.call("GET", "/api/nodes", nil, http.StatusOK, &list)
	foundExit := false
	foundRelays := 0
	for _, item := range list {
		if item.ID == exitReg.ID {
			foundExit = true
			if item.Chain == nil || !item.Chain.Paired || len(item.Chain.Peers) != 2 {
				t.Fatalf("expected exit paired with 2 relays, got %+v", item.Chain)
			}
		}
		if item.ID == relay1.ID || item.ID == relay2.ID {
			foundRelays++
			if item.Chain == nil || !item.Chain.Paired || item.Chain.PeerID != exitReg.ID {
				t.Fatalf("expected relay %d paired with exit %d, got %+v", item.ID, exitReg.ID, item.Chain)
			}
		}
	}
	if !foundExit || foundRelays != 2 {
		t.Fatalf("expected exit + 2 relays in /api/nodes, got exit=%v relays=%d", foundExit, foundRelays)
	}
}
