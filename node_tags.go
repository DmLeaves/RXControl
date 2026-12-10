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
	return tx.Commit()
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
	return tx.Commit()
}

func clearNodeAutoTags(ctx context.Context, tx *sql.Tx, id int64) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM node_auto_tags WHERE node_id=?", id)
	return err
}

// applyTestTags reports whether the tested URI is still the node's current URI.
func (s *store) applyTestTags(ctx context.Context, id int64, uri string, managedTags []string, complete bool) (bool, error) {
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
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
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
		for _, label := range previousAuto {
			if visible[label] {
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
