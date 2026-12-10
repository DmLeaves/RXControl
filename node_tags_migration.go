package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

const compactNodeTagsMigration = "compact-generated-node-tags"

func (s *store) migrateCompactNodeTags(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations(name) VALUES(?) ON CONFLICT(name) DO NOTHING", compactNodeTagsMigration)
	if err != nil {
		return err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 0 {
		return tx.Commit()
	}
	// Close each read cursor before writing the batch to keep startup memory bounded.
	for after := int64(0); ; {
		last, err := migrateCompactNodeTagBatch(ctx, tx, after)
		if err != nil {
			return err
		}
		if last == after {
			break
		}
		after = last
	}
	return tx.Commit()
}

func migrateCompactNodeTagBatch(ctx context.Context, tx *sql.Tx, after int64) (int64, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT n.id,n.tags,a.tags
		FROM node_auto_tags a JOIN nodes n ON n.id=a.node_id
		WHERE a.node_id>? ORDER BY a.node_id LIMIT 128`, after)
	if err != nil {
		return after, err
	}
	defer rows.Close()
	type nodeTagUpdate struct {
		id              int64
		tags, automatic string
	}
	var updates []nodeTagUpdate
	last := after
	for rows.Next() {
		var tagsJSON, autoJSON string
		if err := rows.Scan(&last, &tagsJSON, &autoJSON); err != nil {
			return after, err
		}
		var tags, automatic []string
		if err := json.Unmarshal([]byte(tagsJSON), &tags); err != nil {
			return after, err
		}
		if err := json.Unmarshal([]byte(autoJSON), &automatic); err != nil {
			return after, err
		}
		if nextTags, nextAuto, ok := compactLegacyNodeTags(tags, automatic); ok {
			updates = append(updates, nodeTagUpdate{last, encodeTags(nextTags), encodeTags(nextAuto)})
		}
	}
	if err := rows.Err(); err != nil {
		return after, err
	}
	if err := rows.Close(); err != nil {
		return after, err
	}
	for _, update := range updates {
		if _, err := tx.ExecContext(ctx, "UPDATE nodes SET tags=? WHERE id=?", update.tags, update.id); err != nil {
			return after, err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE node_auto_tags SET tags=? WHERE node_id=?", update.automatic, update.id); err != nil {
			return after, err
		}
	}
	return last, nil
}

func compactLegacyNodeTags(tags, automatic []string) ([]string, []string, bool) {
	visible := make(map[string]bool, len(tags))
	for _, label := range tags {
		visible[label] = true
	}
	var keep, convert []string
	var matched bool
	for _, label := range automatic {
		newLabel, legacy := convertLegacyAutoTag(label)
		if legacy {
			matched = true
			if visible[label] && newLabel != "" {
				convert = append(convert, newLabel)
			}
		} else if visible[label] {
			keep = append(keep, label)
		}
	}
	if !matched {
		return nil, nil, false
	}
	// Keep existing compact automatic labels ahead of migrated labels when space is limited.
	nextTags, nextAuto := mergeTestTags(tags, automatic, append(keep, convert...), false, false)
	return nextTags, nextAuto, true
}

func convertLegacyAutoTag(label string) (string, bool) {
	name, value, prefixed := strings.Cut(label, ":")
	if !prefixed {
		switch label {
		case "数据中心", "移动网络", "IPv4", "IPv6":
			return "", true
		default:
			return "", false
		}
	}
	switch name {
	case "地区代码":
		return normalizeCountryCode(value), true
	case "协议":
		scheme := strings.ToLower(strings.TrimSpace(value))
		if scheme == "shadowsocks" {
			scheme = "ss"
		}
		return nodeProtocolTag(scheme), true
	case "国家或地区", "州省", "城市", "时区", "ISP", "ASN", "组织", "IP", "域名", "端口":
		return "", true
	default:
		return "", false
	}
}
