package main

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestBatchRenameWithRule(t *testing.T) {
	f := startTestApp(t)
	f.enroll()
	const endpoint = "/api/nodes/batch-rename"
	f.call("POST", "/api/nodes/import", map[string]any{
		"text": "trojan://pass@one.example.org:443#First\ntrojan://pass@two.example.org:443#Second",
		"tags": []string{"CA", "单IDC", "备用"},
	}, 200, nil)
	f.call("POST", "/api/nodes/import", map[string]any{
		"text": "trojan://pass@three.example.org:443#Edge_Trojan_US_双ISP\ntrojan://pass@four.example.org:443#Pending",
	}, 200, nil)
	var nodes []nodeRecord
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	for _, item := range nodes[:2] {
		var storedURI string
		if err := f.app.store.db.QueryRow("SELECT uri FROM nodes WHERE id=?", item.ID).Scan(&storedURI); err != nil {
			t.Fatal(err)
		}
		applied, err := f.app.store.applyTestTags(context.Background(), item.ID, storedURI,
			[]string{"US", "双ISP", "Trojan"}, nodeGeo{}, true)
		if err != nil || !applied {
			t.Fatalf("set detected tags: %v (%v)", applied, err)
		}
	}
	ids := []int64{nodes[3].ID, nodes[1].ID, nodes[0].ID}
	rule := renameRule{Fields: []string{"protocol", "region", "network"}, Prefix: "Edge", Separator: "_"}
	payload := map[string]any{"nodeIds": ids, "rule": rule}
	var plan renamePlan
	f.call("POST", endpoint, payload, 200, &plan)
	want := []nodeRename{
		{nodes[0].ID, "First", "Edge_Trojan_US_双ISP_01"},
		{nodes[1].ID, "Second", "Edge_Trojan_US_双ISP_02"},
		{nodes[3].ID, "Pending", "Edge_Trojan"},
	}
	if !reflect.DeepEqual(plan.Changes, want) || plan.Skipped != 0 || plan.Revision == "" {
		t.Fatalf("unexpected custom preview: %+v", plan)
	}
	payload["revision"] = plan.Revision
	changedRule := rule
	changedRule.Numbered = true
	payload["rule"] = changedRule
	f.call("POST", endpoint, payload, 409, nil)
	payload["rule"] = rule
	f.call("POST", endpoint, payload, 200, nil)
	f.call("GET", "/api/nodes", nil, 200, &nodes)
	if nodes[0].Name != want[0].To || nodes[1].Name != want[1].To || nodes[3].Name != want[2].To {
		t.Fatalf("names after apply: %q, %q, %q", nodes[0].Name, nodes[1].Name, nodes[3].Name)
	}
	delete(payload, "revision")
	payload["rule"] = renameRule{Fields: []string{"manual"}, Numbered: true}
	f.call("POST", endpoint, payload, 200, &plan)
	if len(plan.Changes) != 2 || plan.Skipped != 1 || plan.Changes[0].To != "CA单IDC备用01" || plan.Changes[1].To != "CA单IDC备用02" {
		t.Fatalf("unexpected manual-tag preview: %+v", plan)
	}
	payload["rule"] = renameRule{Fields: []string{"region", "manual", "tags"}, Separator: "-", Numbered: true}
	f.call("POST", endpoint, payload, 200, &plan)
	if len(plan.Changes) != 2 || !strings.HasPrefix(plan.Changes[0].To, "US-CA-单IDC-备用-双ISP-Trojan-") {
		t.Fatalf("overlapping fields should deduplicate their tags: %+v", plan)
	}
	for _, invalid := range []renameRule{
		{Fields: []string{}},
		{Fields: []string{"region", "region"}},
		{Fields: []string{"host"}},
		{Fields: []string{"protocol"}, Separator: "\n"},
	} {
		payload["rule"] = invalid
		f.call("POST", endpoint, payload, 400, nil)
	}
}
