package main

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func testBrowserHeader(changed ...int) string {
	var raw [encodedFeatures]byte
	for field := range browserSignals {
		signal := sha256.Sum256([]byte(fmt.Sprintf("feature %d", field)))
		copy(raw[field*signalSize:], signal[:signalSize])
	}
	for _, field := range changed {
		signal := sha256.Sum256([]byte(fmt.Sprintf("modified feature %d", field)))
		copy(raw[field*signalSize:], signal[:signalSize])
	}
	return "v2." + base64.RawURLEncoding.EncodeToString(raw[:])
}

func TestBrowserTrustTiers(t *testing.T) {
	f := startTestApp(t)
	f.fingerprint = testBrowserHeader()
	f.enroll()
	initialCookie := f.cookie
	var status map[string]bool
	checkSession := func(want bool) {
		t.Helper()
		response := f.call("GET", "/api/session", nil, 200, &status)
		if status["authenticated"] != want {
			t.Fatalf("expected authenticated=%v, got %+v", want, status)
		}
		if cookies := response.Result().Cookies(); len(cookies) > 0 {
			f.cookie = cookies[0]
		}
	}

	f.cookie = nil
	f.remoteAddr = "198.51.100.20:5678"
	checkSession(true) // A different IP alone still reaches the high tier.
	f.call("GET", "/api/nodes", nil, 200, nil)
	f.remoteAddr = ""

	f.fingerprint = testBrowserHeader(6)
	f.cookie = nil
	checkSession(false) // One rendering feature changed, so a cookie is required.
	f.cookie = initialCookie
	checkSession(true)
	f.call("GET", "/api/nodes", nil, 200, nil)

	f.fingerprint = testBrowserHeader(6, 7)
	checkSession(false)
	f.call("GET", "/api/nodes", nil, 401, nil)
	settings, err := f.app.store.authState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(settings.Secret)
	if err != nil {
		t.Fatal(err)
	}
	now := f.app.now().Add(time.Minute)
	f.app.now = func() time.Time { return now }
	code := totpCode(key, now.Unix()/30)
	f.call("POST", "/api/login", map[string]string{"code": code}, 200, nil)
	f.cookie = nil
	checkSession(true)
	f.fingerprint = testBrowserHeader()
	f.cookie = nil
	checkSession(true) // Registering another profile retained the original.

	f.app = newApp(f.app.store, "")
	f.app.now = func() time.Time { return now }
	f.handler = f.app.routes()
	f.call("GET", "/api/nodes", nil, 200, nil)
	response := f.call("POST", "/api/logout", nil, 200, nil)
	f.cookie = response.Result().Cookies()[0]
	checkSession(false)
	if err := f.app.store.resetAuth(context.Background()); err != nil {
		t.Fatal(err)
	}
	var profiles int
	if err := f.app.store.db.QueryRow("SELECT count(*) FROM trusted_browsers").Scan(&profiles); err != nil || profiles != 0 {
		t.Fatalf("reset should clear profiles: %d (%v)", profiles, err)
	}
	f.cookie = nil
	checkSession(false)
}

func TestBrowserIPUsesConfiguredLoopbackProxy(t *testing.T) {
	request := httptest.NewRequest("GET", "/api/session", nil)
	request.RemoteAddr = "127.0.0.1:8080"
	request.Header.Set("X-Real-IP", "203.0.113.3")
	app := &app{}
	if app.browserIP(request).IsValid() {
		t.Fatal("an unconfigured proxy header must be ignored")
	}
	app.clientIPHeader = "X-Real-IP"
	if ip := app.browserIP(request).String(); ip != "203.0.113.3" {
		t.Fatalf("configured proxy IP = %s", ip)
	}
	request.RemoteAddr = "192.0.2.4:1234"
	if ip := app.browserIP(request).String(); ip != "192.0.2.4" {
		t.Fatalf("direct connection accepted a header: %s", ip)
	}
}

func TestExistingAuthenticatorCanRecordBrowserVector(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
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
	f.fingerprint, f.cookie = testBrowserHeader(), nil
	var status map[string]bool
	f.call("GET", "/api/session", nil, 200, &status)
	if status["authenticated"] || status["enrollmentRequired"] {
		t.Fatal("upgraded browser should use the existing authenticator code")
	}
	f.call("POST", "/api/login", map[string]string{"code": totpCode(key, now.Unix()/30)}, 200, nil)
	f.call("GET", "/api/session", nil, 200, &status)
	if !status["authenticated"] {
		t.Fatal("verified vector should be trusted without a cookie")
	}
}
