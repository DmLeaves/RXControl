package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

type nodeRename struct {
	ID   int64  `json:"id"`
	From string `json:"from"`
	To   string `json:"to"`
}

type renamePlan struct {
	Changes  []nodeRename `json:"changes"`
	Skipped  int          `json:"skipped"`
	Revision string       `json:"revision"`
}

type renameRule struct {
	Fields    []string `json:"fields"`
	Prefix    string   `json:"prefix"`
	Separator string   `json:"separator"`
	Numbered  bool     `json:"numbered"`
}

var errRenameChanged = errors.New("节点名称、标签或命名规则已变化，请重新预览")

func (rule *renameRule) validate() error {
	if len(rule.Fields) == 0 || len(rule.Fields) > 5 {
		return errors.New("请选择 1–5 个命名字段")
	}
	seen := make(map[string]bool, len(rule.Fields))
	for _, field := range rule.Fields {
		switch field {
		case "region", "network", "protocol", "manual", "tags":
		default:
			return errors.New("命名字段无效")
		}
		if seen[field] {
			return errors.New("命名字段不能重复")
		}
		seen[field] = true
	}
	rule.Prefix = strings.TrimSpace(rule.Prefix)
	if rule.Prefix != "" && !validLabel(rule.Prefix, 48) {
		return errors.New("名称前缀最多 48 个字符，且不能含有控制字符")
	}
	if rule.Separator != "" && !validLabel(rule.Separator, 3) {
		return errors.New("分隔符最多 3 个字符，且不能含有控制字符")
	}
	return nil
}

func (rule renameRule) label(scheme string, tags, automatic []string) string {
	visible := slices.DeleteFunc(tags, func(tag string) bool { return tag == pendingTestTag })
	managed := slices.DeleteFunc(automatic, func(tag string) bool { return !slices.Contains(visible, tag) })
	// Prefer detected labels, with manual labels as a fallback for untested nodes.
	bySource := append(slices.Clone(managed), visible...)
	var parts []string
	add := func(tag string) {
		if tag != "" && !slices.Contains(parts, tag) {
			parts = append(parts, tag)
		}
	}
	for _, field := range rule.Fields {
		switch field {
		case "region":
			for _, tag := range bySource {
				if normalizeCountryCode(tag) == tag && tag != "" {
					add(tag)
					break
				}
			}
		case "network":
			networkTags := managed
			if !slices.ContainsFunc(managed, isNetworkTag) {
				networkTags = visible
			}
			for _, tag := range networkTags {
				if isNetworkTag(tag) {
					add(tag)
				}
			}
		case "protocol":
			add(nodeProtocolTag(scheme))
		case "manual", "tags":
			for _, tag := range visible {
				if field == "tags" || !slices.Contains(managed, tag) {
					add(tag)
				}
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	if rule.Prefix != "" {
		parts = append([]string{rule.Prefix}, parts...)
	}
	return strings.Join(parts, rule.Separator)
}

func (a *app) batchRenameNodes(w http.ResponseWriter, r *http.Request) {
	body := struct {
		NodeIDs  []int64     `json:"nodeIds"`
		Revision string      `json:"revision"`
		Rule     *renameRule `json:"rule"`
	}{Rule: &renameRule{Fields: []string{"tags"}, Separator: "-", Numbered: true}}
	if !readJSON(w, r, &body) {
		return
	}
	if len(body.NodeIDs) == 0 || len(body.NodeIDs) > maxLines {
		writeError(w, 400, "每次请选择 1–2000 个节点")
		return
	}
	selected := make(map[int64]bool, len(body.NodeIDs))
	for _, id := range body.NodeIDs {
		if id <= 0 || selected[id] {
			writeError(w, 400, "所选节点编号无效或重复")
			return
		}
		selected[id] = true
	}
	if body.Rule == nil {
		body.Rule = &renameRule{Fields: []string{"tags"}, Separator: "-", Numbered: true}
	}
	if err := body.Rule.validate(); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	plan, err := a.store.batchRename(r.Context(), selected, *body.Rule, body.Revision)
	switch {
	case err == nil:
		writeJSON(w, 200, plan)
	case errors.Is(err, errNodeMissing), errors.Is(err, errRenameChanged):
		writeError(w, 409, err.Error())
	default:
		serverError(w, err)
	}
}

func (s *store) batchRename(ctx context.Context, selected map[int64]bool, rule renameRule, revision string) (renamePlan, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return renamePlan{}, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
		SELECT n.id,n.name,n.scheme,n.tags,COALESCE(a.tags,'[]')
		FROM nodes n LEFT JOIN node_auto_tags a ON a.node_id=n.id ORDER BY n.id`)
	if err != nil {
		return renamePlan{}, err
	}
	defer rows.Close()
	plan := renamePlan{Changes: make([]nodeRename, 0)}
	type candidate struct {
		id   int64
		name string
		base string
	}
	candidates := make([]candidate, 0, len(selected))
	used := make(map[string]bool)
	for rows.Next() {
		var item candidate
		var scheme, tagsJSON, automaticJSON string
		if err := rows.Scan(&item.id, &item.name, &scheme, &tagsJSON, &automaticJSON); err != nil {
			return renamePlan{}, err
		}
		if selected[item.id] {
			var tags, automatic []string
			if err := json.Unmarshal([]byte(tagsJSON), &tags); err != nil {
				return renamePlan{}, err
			}
			if err := json.Unmarshal([]byte(automaticJSON), &automatic); err != nil {
				return renamePlan{}, err
			}
			item.base = rule.label(scheme, tags, automatic)
			if item.base != "" {
				candidates = append(candidates, item)
				continue
			}
			plan.Skipped++
		}
		used[strings.ToUpper(item.name)] = true
	}
	if err := rows.Err(); err != nil {
		return renamePlan{}, err
	}
	if len(candidates)+plan.Skipped != len(selected) {
		return renamePlan{}, errNodeMissing
	}

	nextNumber := make(map[string]int)
	for _, item := range candidates {
		prefix := []rune(item.base)
		// Leave room for the numeric suffix within the 120-character name limit.
		if len(prefix) > 110 {
			prefix = prefix[:110]
		}
		label := strings.TrimSpace(string(prefix))
		base := strings.ToUpper(label)
		if _, exists := nextNumber[base]; !exists && rule.Numbered {
			nextNumber[base] = 1
		}
		for {
			number := nextNumber[base]
			nextNumber[base]++
			name := label
			if number > 0 {
				name = fmt.Sprintf("%s%s%02d", label, rule.Separator, number)
			}
			key := strings.ToUpper(name)
			if used[key] {
				continue
			}
			used[key] = true
			if item.name != name {
				plan.Changes = append(plan.Changes, nodeRename{ID: item.id, From: item.name, To: name})
			}
			break
		}
	}
	encoded, _ := json.Marshal(struct {
		Rule renameRule
		Plan renamePlan
	}{rule, plan})
	plan.Revision = fmt.Sprintf("%x", sha256.Sum256(encoded))
	if revision == "" {
		return plan, nil
	}
	if revision != plan.Revision {
		return renamePlan{}, errRenameChanged
	}
	for _, change := range plan.Changes {
		if _, err := tx.ExecContext(ctx, "UPDATE nodes SET name=? WHERE id=?", change.To, change.ID); err != nil {
			return renamePlan{}, err
		}
	}
	return plan, tx.Commit()
}
