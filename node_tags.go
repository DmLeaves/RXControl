package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	pendingTestTag = "待测试"
	maxNodeTags    = 64
)

type nodeNetworkInfo struct {
	ASNName     string `json:"asnName,omitempty"`
	ASNType     string `json:"asnType,omitempty"`
	CompanyName string `json:"companyName,omitempty"`
	CompanyType string `json:"companyType,omitempty"`
}

func readNodeNetworks(ctx context.Context, tx *sql.Tx) (map[int64]*nodeNetworkInfo, error) {
	rows, err := tx.QueryContext(ctx, "SELECT node_id,asn_name,asn_type,company_name,company_type FROM node_networks")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	networks := make(map[int64]*nodeNetworkInfo)
	for rows.Next() {
		var id int64
		info := &nodeNetworkInfo{}
		if err := rows.Scan(&id, &info.ASNName, &info.ASNType, &info.CompanyName, &info.CompanyType); err != nil {
			return nil, err
		}
		networks[id] = info
	}
	return networks, rows.Err()
}

func cleanNodeTags(tags []string) ([]string, error) {
	return cleanTagsWithLimit(tags, maxNodeTags)
}

func cleanTagsWithLimit(tags []string, limit int) ([]string, error) {
	result := make([]string, 0, len(tags))
	seen := make(map[string]bool)
	for _, label := range tags {
		label = strings.TrimSpace(label)
		if label == "" || seen[label] {
			continue
		}
		if !validLabel(label, 48) {
			return nil, errors.New("标签须为 1–48 个字符")
		}
		if len(result) == limit {
			return nil, fmt.Errorf("最多填写 %d 个标签", limit)
		}
		result, seen[label] = append(result, label), true
	}
	return result, nil
}

func initialNodeTags(tags []string) string {
	if len(tags) == 0 {
		return encodeTags([]string{pendingTestTag})
	}
	return encodeTags(tags)
}

func (s *store) migratePendingNodeTags(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	marker, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations(name) VALUES('pending-node-tags') ON CONFLICT(name) DO NOTHING")
	if err != nil {
		return err
	}
	inserted, err := marker.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 1 {
		_, err = tx.ExecContext(ctx, `
			UPDATE nodes SET tags=? WHERE CASE WHEN json_valid(tags)
				THEN json_type(tags)='array' AND json_array_length(tags)=0
				ELSE 0 END`, initialNodeTags(nil))
		if err != nil {
			return err
		}
	}
	if err := normalizeRelayDefaultTag(ctx, tx); err != nil {
		return err
	}
	if err := pruneOrphanSubscriptionTags(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *store) batchUpdateNodeTags(ctx context.Context, nodeIDs []int64, mode string, tags []string, fromTag, toTag string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	updated := 0
	removeSet := make(map[string]bool, len(tags))
	for _, t := range tags {
		removeSet[t] = true
	}

	for _, id := range nodeIDs {
		var raw string
		err := tx.QueryRowContext(ctx, "SELECT tags FROM nodes WHERE id=?", id).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return 0, err
		}
		var current []string
		if err := json.Unmarshal([]byte(raw), &current); err != nil {
			return 0, err
		}

		var next []string
		switch mode {
		case "add":
			seen := make(map[string]bool, len(current)+len(tags))
			for _, t := range current {
				if !seen[t] {
					next, seen[t] = append(next, t), true
				}
			}
			for _, t := range tags {
				if !seen[t] {
					next, seen[t] = append(next, t), true
				}
			}
			if len(next) > maxNodeTags {
				return 0, fmt.Errorf("单个节点最多保留 %d 个标签", maxNodeTags)
			}
		case "remove":
			for _, t := range current {
				if !removeSet[t] {
					next = append(next, t)
				}
			}
		case "replace":
			next = append([]string(nil), tags...)
		case "rename":
			seen := make(map[string]bool, len(current))
			for _, t := range current {
				if t == fromTag {
					t = toTag
				}
				if t != "" && !seen[t] {
					next, seen[t] = append(next, t), true
				}
			}
		default:
			return 0, errors.New("批量标签模式无效")
		}

		serialized := encodeTags(next)
		if serialized == raw {
			continue
		}
		if _, err := tx.ExecContext(ctx, "UPDATE nodes SET tags=? WHERE id=?", serialized, id); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE node_auto_tags SET tags=COALESCE((
				SELECT json_group_array(old.value) FROM json_each(node_auto_tags.tags) old
				WHERE old.value IN (SELECT value FROM json_each(?))
			), '[]') WHERE node_id=?`, serialized, id); err != nil {
			return 0, err
		}
		updated++
	}
	if err := normalizeRelayDefaultTag(ctx, tx); err != nil {
		return 0, err
	}
	if err := pruneOrphanSubscriptionTags(ctx, tx); err != nil {
		return 0, err
	}
	return updated, tx.Commit()
}

func (s *store) editNode(ctx context.Context, id int64, name string, tags []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	serialized := encodeTags(tags)
	if err := oneRow(tx.ExecContext(ctx, "UPDATE nodes SET name=?,tags=? WHERE id=?", name, serialized, id)); err != nil {
		return err
	}
	// Tags still displayed by the editor keep their existing ownership.
	if _, err := tx.ExecContext(ctx, `
		UPDATE node_auto_tags SET tags=(
			SELECT json_group_array(old.value) FROM json_each(node_auto_tags.tags) old
			WHERE old.value IN (SELECT value FROM json_each(?))
		) WHERE node_id=?`, serialized, id); err != nil {
		return err
	}
	if err := normalizeRelayDefaultTag(ctx, tx); err != nil {
		return err
	}
	if err := pruneOrphanSubscriptionTags(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func clearNodeAutoTags(ctx context.Context, tx *sql.Tx, id int64) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM node_auto_tags WHERE node_id=?", id)
	return err
}

// applyTestTags reports whether the tested URI is still the node's current URI.
func (s *store) applyTestTags(ctx context.Context, id int64, uri string, managedTags []string, geo nodeGeo, complete bool) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	uriHash := fmt.Sprintf("%x", sha256.Sum256([]byte(uri)))
	var savedTags, autoURIHash, savedAuto string
	err = tx.QueryRowContext(ctx, `
		SELECT n.tags,COALESCE(a.uri_hash,''),COALESCE(a.tags,'[]')
		FROM nodes n LEFT JOIN node_auto_tags a ON a.node_id=n.id
		WHERE n.id=? AND n.uri=?`, id, uri).Scan(&savedTags, &autoURIHash, &savedAuto)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var current, previousAuto []string
	if err := json.Unmarshal([]byte(savedTags), &current); err != nil {
		return false, err
	}
	if err := json.Unmarshal([]byte(savedAuto), &previousAuto); err != nil {
		return false, err
	}

	tags, automatic := mergeTestTags(current, previousAuto, managedTags, autoURIHash == uriHash, complete)
	if encoded := encodeTags(tags); encoded != savedTags {
		if _, err := tx.ExecContext(ctx, "UPDATE nodes SET tags=? WHERE id=?", encoded, id); err != nil {
			return false, err
		}
	}
	switch {
	case len(automatic) == 0:
		if err := clearNodeAutoTags(ctx, tx, id); err != nil {
			return false, err
		}
	default:
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO node_auto_tags(node_id,uri_hash,tags) VALUES(?,?,?)
			ON CONFLICT(node_id) DO UPDATE SET uri_hash=excluded.uri_hash,tags=excluded.tags
			WHERE node_auto_tags.uri_hash<>excluded.uri_hash OR node_auto_tags.tags<>excluded.tags`,
			id, uriHash, encodeTags(automatic)); err != nil {
			return false, err
		}
	}
	if err := saveNodeNetwork(ctx, tx, id, geo, complete); err != nil {
		return false, err
	}
	if err := normalizeRelayDefaultTag(ctx, tx); err != nil {
		return false, err
	}
	if err := pruneOrphanSubscriptionTags(ctx, tx); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func saveNodeNetwork(ctx context.Context, tx *sql.Tx, id int64, geo nodeGeo, complete bool) error {
	info := nodeNetworkInfo{ASNName: geo.ASNName, ASNType: normalizeISPType(geo.ASNType),
		CompanyName: geo.CompanyName, CompanyType: normalizeISPType(geo.CompanyType)}
	if info == (nodeNetworkInfo{}) {
		if !complete {
			return nil
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM node_networks WHERE node_id=?", id)
		return err
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO node_networks(node_id,asn_name,asn_type,company_name,company_type) VALUES(?,?,?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET asn_name=excluded.asn_name,asn_type=excluded.asn_type,
		company_name=excluded.company_name,company_type=excluded.company_type
		WHERE ?`, id, info.ASNName, info.ASNType, info.CompanyName, info.CompanyType,
		complete || (info.ASNType != "" && info.CompanyType != ""))
	return err
}

func isNetworkTag(label string) bool {
	switch label {
	case "单ISP", "双ISP", "单IDC", "双IDC":
		return true
	default:
		return false
	}
}

func mergeTestTags(current, previousAuto, managed []string, sameURI, complete bool) ([]string, []string) {
	autoSet := make(map[string]bool, len(previousAuto))
	for _, label := range previousAuto {
		autoSet[label] = true
	}
	visible := make(map[string]bool, len(current))
	seen := map[string]bool{pendingTestTag: true}
	tags := make([]string, 0, len(current))
	for _, label := range current {
		visible[label] = true
		if !autoSet[label] && !seen[label] {
			tags = append(tags, label)
			seen[label] = true
		}
	}

	// Give manual labels priority, with room for the pending status on partial tests.
	available := maxNodeTags - len(tags)
	if !complete {
		available--
	}
	candidates := managed
	if !complete && sameURI {
		candidates = append([]string(nil), managed...)
		var hasCountry, hasNetwork bool
		for _, label := range managed {
			hasCountry = hasCountry || normalizeCountryCode(label) == label
			hasNetwork = hasNetwork || isNetworkTag(label)
		}
		for _, label := range previousAuto {
			if visible[label] && !(hasCountry && normalizeCountryCode(label) == label) && !(hasNetwork && isNetworkTag(label)) {
				candidates = append(candidates, label)
			}
		}
	}
	var automatic []string
	for _, label := range candidates {
		if len(automatic) >= available {
			break
		}
		label = strings.TrimSpace(label)
		if !seen[label] && validLabel(label, 48) {
			automatic = append(automatic, label)
			seen[label] = true
		}
	}
	tags = append(tags, automatic...)
	if !complete && len(tags) < maxNodeTags {
		tags = append(tags, pendingTestTag)
	}
	return tags, automatic
}
