package main

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestNodeHealthRetentionAndSubscriptionDeletion(t *testing.T) {
	f := startTestApp(t)
	f.call("GET", "/api/node-settings", nil, 401, nil)
	f.enroll()
	var settings nodeSettings
	f.call("GET", "/api/node-settings", nil, 200, &settings)
	if settings.IntervalMinutes != 5 || settings.DeleteAfterMinutes != 0 || settings.RegistrationEnabled || settings.RegistrationURL != "/api/nodes/register" {
		t.Fatalf("unexpected default settings: %+v", settings)
	}
	f.call("PUT", "/api/node-settings", map[string]int{"intervalMinutes": -1, "deleteAfterMinutes": 10}, 400, nil)
	const link = "trojan://sample@target.example.org:443#Sample"
	f.call("POST", "/api/nodes/import", map[string]any{"text": link, "tags": []string{"测试"}}, 200, nil)
	var nodes []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if len(nodes) != 1 {
		t.Fatal("expected one imported node")
	}
	id := nodes[0].ID
	var subscriptions []subscriptionView
	for _, scope := range []map[string]any{
		{"mode": "all", "name": "全部"},
		{"mode": "tags", "name": "按标签", "tags": []string{"测试"}},
		{"mode": "selected", "name": "指定节点", "nodeIds": []int64{id}},
	} {
		var sub subscriptionView
		f.call("POST", "/api/subscriptions", scope, 201, &sub)
		subscriptions = append(subscriptions, sub)
	}
	feedsContain := func(present bool) {
		t.Helper()
		wantProxies := 0
		if present {
			wantProxies = 1
		}
		for _, sub := range subscriptions {
			for _, address := range []string{sub.V2RayNURL, sub.ShadowrocketURL} {
				raw := f.call("GET", address, nil, 200, nil).Body.String()
				decoded, err := base64.StdEncoding.DecodeString(raw)
				if err != nil || (present && string(decoded) != link) || (!present && len(decoded) != 0) {
					t.Fatalf("unexpected share feed after health update: %q (%v)", decoded, err)
				}
			}
			var clash struct{ Proxies []map[string]any }
			body := f.call("GET", sub.ClashURL, nil, 200, nil).Body.Bytes()
			if err := yaml.Unmarshal(body, &clash); err != nil || len(clash.Proxies) != wantProxies {
				t.Fatalf("unexpected Clash feed after health update: %+v (%v)", clash, err)
			}
		}
	}
	start := f.app.now()
	check := func(status string, minute int) {
		t.Helper()
		checkedAt := start.Add(time.Duration(minute) * time.Minute)
		if err := f.app.store.saveNodeHealth(context.Background(), id, link, status, 23*time.Millisecond, checkedAt, true); err != nil {
			t.Fatal(err)
		}
	}
	readHealth := func() *nodeHealth {
		t.Helper()
		var result []struct{ Health *nodeHealth }
		f.call("GET", "/api/nodes", nil, 200, &result)
		if len(result) != 1 || result[0].Health == nil {
			t.Fatalf("expected one checked node: %+v", result)
		}
		return result[0].Health
	}
	check("offline", 0)
	check("offline", 1000)
	if offline := readHealth(); offline.Status != "offline" || offline.OfflineSince == nil || !offline.OfflineSince.Equal(start) {
		t.Fatalf("default policy did not retain offline node: %+v", offline)
	}
	feedsContain(true)
	settingsUpdate := func(interval, threshold int) {
		t.Helper()
		f.call("PUT", "/api/node-settings", map[string]int{"intervalMinutes": interval, "deleteAfterMinutes": threshold}, 200, &settings)
		if settings.IntervalMinutes != interval || settings.DeleteAfterMinutes != threshold {
			t.Fatalf("settings not persisted: %+v", settings)
		}
	}
	settingsUpdate(2, 10)
	check("online", 1001)
	if online := readHealth(); online.Status != "online" || online.OfflineSince != nil || online.LatencyMS == nil || *online.LatencyMS != 23 {
		t.Fatalf("success did not reset the offline streak: %+v", online)
	}
	check("offline", 1002)
	settingsUpdate(0, 10)
	check("offline", 1100)
	if paused := readHealth(); paused.OfflineSince != nil {
		t.Fatal("paused monitoring continued the offline streak")
	}
	settingsUpdate(2, 10)
	check("offline", 1101)
	check("unsupported", 1115)
	if skipped := readHealth(); skipped.Status != "unsupported" || skipped.OfflineSince != nil {
		t.Fatalf("skipped probe did not reset the offline streak: %+v", skipped)
	}
	check("offline", 1120)
	check("offline", 1129)
	feedsContain(true)
	check("offline", 1130)
	feedsContain(false)
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if len(nodes) != 0 {
		t.Fatal("node still exists after reaching the offline threshold")
	}
	var saved []subscriptionView
	f.call("GET", "/api/subscriptions", nil, 200, &saved)
	if len(saved) != 3 || saved[0].Mode != "selected" || len(saved[0].NodeIDs) != 0 || saved[0].V2RayNURL != subscriptions[2].V2RayNURL {
		t.Fatalf("subscription membership or URL did not survive node deletion correctly: %+v", saved)
	}
}

func TestNodeMonitorWakesWhenEnabled(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	f.call("POST", "/api/nodes/import", map[string]string{"text": "trojan://sample@127.0.0.1:443#Skip"}, 200, nil)
	ctx, cancel := context.WithCancel(context.Background())
	if err := f.app.store.setMonitorPolicy(ctx, monitorPolicy{}); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.app.runHealthMonitor(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	f.call("PUT", "/api/node-settings", map[string]int{"intervalMinutes": 5, "deleteAfterMinutes": 10}, 200, nil)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, states, err := f.app.store.nodes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, state := range states {
			if state.Status != "unsupported" {
				t.Fatalf("local node must be skipped: %+v", state)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("monitor did not wake after enabling")
}
