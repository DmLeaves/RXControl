package main

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DmLeaves/RXControl/internal/node"
)

const nodeTagTestPath = "/api/nodes/test-tags"

func waitForNodeTagTest(f *appTest) nodeTagTestProgress {
	f.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		var progress nodeTagTestProgress
		f.call("GET", nodeTagTestPath, nil, http.StatusOK, &progress)
		if !progress.Running {
			if progress.Error != "" {
				f.Fatalf("unexpected job error: %s", progress.Error)
			}
			return progress
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.Fatal("node tag test did not finish")
	return nodeTagTestProgress{}
}

func TestNodeTagTestUsesPendingScopeAndPublicMetadata(t *testing.T) {
	f := startTestApp(t)
	f.call("GET", nodeTagTestPath, nil, 401, nil)
	f.call("POST", nodeTagTestPath, map[string]any{}, 401, nil)
	f.enroll()
	const first = "trojan://sample@first.example.org:443#First"
	const second = "trojan://sample@second.example.org:8443#Second"
	const manual = "trojan://sample@manual.example.org:443#Manual"
	f.call("POST", "/api/nodes/import", map[string]any{"text": first + "\n" + second}, 200, nil)
	f.call("POST", "/api/nodes/import", map[string]any{"text": manual, "tags": []string{"手工标签"}}, 200, nil)
	var nodes []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if len(nodes) != 3 || !slices.Equal(nodes[0].Tags, []string{pendingTestTag}) ||
		!slices.Equal(nodes[1].Tags, []string{pendingTestTag}) || !slices.Equal(nodes[2].Tags, []string{"手工标签"}) {
		t.Fatalf("unexpected initial tags: %+v", nodes)
	}
	if err := f.app.store.setMonitorPolicy(context.Background(), monitorPolicy{}); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("1.1.1.1")
	f.app.tagTester.probe = func(p node.Profile, _ context.Context) (time.Duration, netip.Addr, error) {
		if p.Server == "second.example.org" {
			return 0, ip, fmt.Errorf("probe unavailable")
		}
		return 19 * time.Millisecond, ip, nil
	}
	lookups := 0
	f.app.tagTester.lookup = func(_ context.Context, address netip.Addr) (nodeGeo, error) {
		lookups++
		if address != ip {
			return nodeGeo{}, fmt.Errorf("unexpected IP: %v", address)
		}
		return nodeGeo{Country: "Australia", CountryCode: "AU", Region: "Queensland", City: "Brisbane", Timezone: "Australia/Brisbane",
			ISP: "Test Carrier", ASN: "AS13335", Organization: "Different Organization", Datacenter: true}, nil
	}
	var sub subscriptionView
	f.call("POST", "/api/subscriptions", map[string]any{"name": "按运营商", "mode": "tags", "tags": []string{"ISP:Test Carrier"}}, 201, &sub)
	const clashType = "type: trojan"
	if strings.Contains(f.call("GET", sub.ClashURL, nil, 200, nil).Body.String(), clashType) {
		t.Fatal("empty tag feed unexpectedly included a node")
	}
	f.call("POST", nodeTagTestPath, map[string]any{}, 200, nil)
	progress := waitForNodeTagTest(f)
	if progress.Total != 2 || progress.Completed != 2 || progress.Offline != 1 || progress.Incomplete != 0 || lookups != 1 {
		t.Fatalf("unexpected pending job result: %+v, lookups=%d", progress, lookups)
	}
	var views []struct {
		nodeRecord
		Health *nodeHealth
	}
	f.call("GET", "/api/nodes", nil, 200, &views)
	for _, view := range views[:2] {
		if slices.Contains(view.Tags, pendingTestTag) || view.Health == nil {
			t.Fatalf("testing did not finalize tags and health: %+v", view)
		}
		for _, tag := range []string{"IP:1.1.1.1", "IPv4", "ISP:Test Carrier", "ASN:AS13335", "组织:Different Organization", "城市:Brisbane", "数据中心"} {
			if !slices.Contains(view.Tags, tag) {
				t.Fatalf("missing label %q in %v", tag, view.Tags)
			}
		}
	}
	if views[0].Health.Status != "online" || views[1].Health.Status != "offline" || views[2].Health != nil {
		t.Fatal("manual tests must set health even when scheduled monitoring is disabled")
	}
	if output := f.call("GET", sub.ClashURL, nil, 200, nil).Body.String(); strings.Count(output, clashType) != 2 {
		t.Fatalf("tag subscription did not include both newly tagged nodes: %s", output)
	}

	// Selected tests can enrich previously tagged nodes. A temporary lookup failure keeps
	// any existing manual labels and returns the node to the pending list for retry.
	f.app.tagTester.lookup = func(context.Context, netip.Addr) (nodeGeo, error) {
		return nodeGeo{}, errNodeGeoRateLimited
	}
	f.call("POST", nodeTagTestPath, map[string]any{"nodeIds": []int64{nodes[2].ID}}, 200, nil)
	progress = waitForNodeTagTest(f)
	if progress.Total != 1 || progress.Incomplete != 1 || progress.Completed != 0 {
		t.Fatalf("failed lookup should be retryable: %+v", progress)
	}
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if tags := nodes[2].Tags; !slices.Contains(tags, "手工标签") || !slices.Contains(tags, "IP:1.1.1.1") || !slices.Contains(tags, pendingTestTag) {
		t.Fatalf("retry discarded manual or known labels: %v", tags)
	}
	f.app.tagTester.lookup = func(context.Context, netip.Addr) (nodeGeo, error) {
		return nodeGeo{ISP: "New Carrier"}, nil
	}
	f.call("POST", nodeTagTestPath, map[string]any{"nodeIds": []int64{nodes[0].ID, nodes[2].ID}}, 200, nil)
	waitForNodeTagTest(f)
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if slices.Contains(nodes[0].Tags, "ISP:Test Carrier") || !slices.Contains(nodes[0].Tags, "ISP:New Carrier") ||
		slices.Contains(nodes[2].Tags, pendingTestTag) || !slices.Contains(nodes[2].Tags, "手工标签") {
		t.Fatalf("retests did not replace old metadata and preserve manual tags: %+v", nodes)
	}
}

func TestPendingNodeTagsBackfillRunsOnlyOnce(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "migration.db")
	open := func() *store {
		t.Helper()
		s, err := openStore(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.db.Close() })
		return s
	}
	first := open()
	if _, err := first.db.Exec(`INSERT INTO nodes(name,scheme,server,port,uri,tags)
		VALUES('Old','trojan','old.example.org',443,'trojan://sample@old.example.org:443','[]')`); err != nil {
		t.Fatal(err)
	}
	if _, err := first.db.Exec("DELETE FROM schema_migrations WHERE name='pending-node-tags'"); err != nil {
		t.Fatal(err)
	}
	second := open()
	nodes, _, err := second.nodes(ctx)
	if err != nil || len(nodes) != 1 || !slices.Equal(nodes[0].Tags, []string{pendingTestTag}) {
		t.Fatalf("historical untagged node was not migrated: %+v (%v)", nodes, err)
	}
	if err := second.editNode(ctx, nodes[0].ID, nodes[0].Name, nil); err != nil {
		t.Fatal(err)
	}
	third := open()
	nodes, _, err = third.nodes(ctx)
	if err != nil || len(nodes) != 1 || len(nodes[0].Tags) != 0 {
		t.Fatalf("restarting must not restore a manually cleared label: %+v (%v)", nodes, err)
	}
}
