package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
)

func TestCompactNodeTagMigrationPreservesManualLabelsAndProvenance(t *testing.T) {
	const uriHash = "c2f83b359bc1e8bb250e48a668c2915115eb73a97f82ba0fb4641f44be16f0c57"
	path := filepath.Join(t.TempDir(), "migration.db")
	first, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { first.db.Close() })
	insert := func(s *store, host string, tags, automatic []string) int64 {
		t.Helper()
		res, err := s.db.Exec(`
			INSERT INTO nodes(name,scheme,server,port,uri,tags) VALUES(?,'vless',?,443,?,?)`,
			host, host, "vless://abc@"+host+":443", encodeTags(tags))
		if err != nil {
			t.Fatal(err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		if automatic != nil {
			if _, err := s.db.Exec("INSERT INTO node_auto_tags(node_id,uri_hash,tags) VALUES(?,?,?)", id, uriHash, encodeTags(automatic)); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	assertTags := func(s *store, id int64, want, wantAuto []string, wantHash string) {
		t.Helper()
		var tagsJSON, autoJSON, hash string
		if err := s.db.QueryRow(`
			SELECT n.tags,COALESCE(a.tags,'[]'),COALESCE(a.uri_hash,'')
			FROM nodes n LEFT JOIN node_auto_tags a ON n.id=a.node_id WHERE n.id=?`, id).Scan(&tagsJSON, &autoJSON, &hash); err != nil {
			t.Fatal(err)
		}
		var tags, automatic []string
		if err := json.Unmarshal([]byte(tagsJSON), &tags); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(autoJSON), &automatic); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(tags, want) || !slices.Equal(automatic, wantAuto) || hash != wantHash {
			t.Fatalf("node %d: tags=%v automatic=%v hash=%q", id, tags, automatic, hash)
		}
	}

	manual := []string{"国家或地区:手动", "US", "数据中心"}
	legacy := []string{"地区代码:US", "协议:VLESS", "IP:8.8.8.8", "IPv4", "ISP:旧供应商", "单ISP"}
	firstID := insert(first, "migrate.example.org", append(slices.Clone(manual), legacy...), legacy)
	manualVerbose := []string{"协议:VLESS", "州省:手动", "IPv6"}
	manualID := insert(first, "manual.example.org", manualVerbose, nil)
	compact := []string{"DE", "双IDC", "Trojan"}
	compactID := insert(first, "compact.example.org", compact, compact)
	codes := []string{"地区代码:hk", "协议:Shadowsocks", "移动网络", "国家或地区:香港", "ASN:AS1"}
	codeID := insert(first, "codes.example.org", codes, append(slices.Clone(codes), "地区代码:GB"))

	if _, err := first.db.Exec("DELETE FROM schema_migrations WHERE name=?", compactNodeTagsMigration); err != nil {
		t.Fatal(err)
	}
	if err := first.db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { migrated.db.Close() })
	assertTags(migrated, firstID, append(slices.Clone(manual), "单ISP", "VLESS", pendingTestTag), []string{"单ISP", "VLESS"}, uriHash)
	assertTags(migrated, manualID, manualVerbose, nil, "")
	assertTags(migrated, compactID, compact, compact, uriHash)
	migratedCodes := []string{"HK", nodeProtocolTag("ss")}
	if migratedCodes[1] == "" {
		t.Fatal("Shadowsocks must have a compact protocol label")
	}
	assertTags(migrated, codeID, append(slices.Clone(migratedCodes), pendingTestTag), migratedCodes, uriHash)

	restored := []string{"地区代码:US", "协议:VLESS"}
	restoredID := insert(migrated, "later.example.org", restored, restored)
	if err := migrated.db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.db.Close()
	assertTags(reopened, restoredID, restored, restored, uriHash)
}

func TestCompactNodeTagsLeaveRoomForPendingWithoutDroppingManualLabels(t *testing.T) {
	manual := make([]string, maxNodeTags-1)
	for i := range manual {
		manual[i] = fmt.Sprintf("手动%d", i)
	}
	old := "地区代码:US"
	tags, automatic, matched := compactLegacyNodeTags(append(slices.Clone(manual), old), []string{old})
	if !matched || len(automatic) != 0 || !slices.Equal(tags, append(slices.Clone(manual), pendingTestTag)) {
		t.Fatalf("migration should use the last slot for pending: %v, %v", tags, automatic)
	}
}

func TestLegacyGeneratedTagsDoNotInferISPOrTrustMalformedCodes(t *testing.T) {
	legacy := []string{"地区代码:unsupported", "协议:unsupported", "ISP:China Telecom", "组织:China Telecom", "数据中心", "IPv6"}
	tags, automatic, matched := compactLegacyNodeTags(legacy, legacy)
	if !matched || len(automatic) != 0 || !slices.Equal(tags, []string{pendingTestTag}) {
		t.Fatalf("expected only the pending tag: %v, %v", tags, automatic)
	}
}
