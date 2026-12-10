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

var errRenameChanged = errors.New("节点名称或标签已变化，请关闭后重新预览")

func (a *app) batchRenameNodes(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeIDs  []int64 `json:"nodeIds"`
		Revision string  `json:"revision"`
	}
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
	plan, err := a.store.batchRename(r.Context(), selected, body.Revision)
	switch {
	case err == nil:
		writeJSON(w, 200, plan)
	case errors.Is(err, errNodeMissing), errors.Is(err, errRenameChanged):
		writeError(w, 409, err.Error())
	default:
		serverError(w, err)
	}
}

func (s *store) batchRename(ctx context.Context, selected map[int64]bool, revision string) (renamePlan, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return renamePlan{}, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, "SELECT id,name,tags FROM nodes ORDER BY id")
	if err != nil {
		return renamePlan{}, err
	}
	defer rows.Close()
	plan := renamePlan{Changes: make([]nodeRename, 0)}
	candidates := make([]nodeRecord, 0, len(selected))
	used := make(map[string]bool)
	for rows.Next() {
		var item nodeRecord
		var tags string
		if err := rows.Scan(&item.ID, &item.Name, &tags); err != nil {
			return renamePlan{}, err
		}
		if selected[item.ID] {
			if err := json.Unmarshal([]byte(tags), &item.Tags); err != nil {
				return renamePlan{}, err
			}
			item.Tags = slices.DeleteFunc(item.Tags, func(tag string) bool { return tag == pendingTestTag })
			if len(item.Tags) > 0 {
				candidates = append(candidates, item)
				continue
			}
			plan.Skipped++
		}
		used[strings.ToUpper(item.Name)] = true
	}
	if err := rows.Err(); err != nil {
		return renamePlan{}, err
	}
	if len(candidates)+plan.Skipped != len(selected) {
		return renamePlan{}, errNodeMissing
	}

	nextNumber := make(map[string]int)
	for _, item := range candidates {
		prefix := []rune(strings.Join(item.Tags, "-"))
		// Leave room for the numeric suffix within the 120-character name limit.
		if len(prefix) > 110 {
			prefix = prefix[:110]
		}
		label := string(prefix)
		base := strings.ToUpper(label)
		for {
			nextNumber[base]++
			name := fmt.Sprintf("%s-%02d", label, nextNumber[base])
			key := strings.ToUpper(name)
			if used[key] {
				continue
			}
			used[key] = true
			if item.Name != name {
				plan.Changes = append(plan.Changes, nodeRename{ID: item.ID, From: item.Name, To: name})
			}
			break
		}
	}
	encoded, _ := json.Marshal(plan)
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
