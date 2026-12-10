package main

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/DmLeaves/RXControl/internal/node"
)

type monitorPolicy struct {
	IntervalMinutes    int `json:"intervalMinutes"`
	DeleteAfterMinutes int `json:"deleteAfterMinutes"`
}

type nodeSettings struct {
	monitorPolicy
	RegistrationEnabled bool   `json:"registrationEnabled"`
	RegistrationURL     string `json:"registrationURL"`
}

type nodeHealth struct {
	Status       string     `json:"status"`
	CheckedAt    time.Time  `json:"checkedAt"`
	OfflineSince *time.Time `json:"offlineSince,omitempty"`
	LatencyMS    *int64     `json:"latencyMs,omitempty"`
}

func (a *app) getNodeSettings(w http.ResponseWriter, r *http.Request) {
	var settings nodeSettings
	err := a.store.db.QueryRowContext(r.Context(), `
		SELECT m.interval_minutes,m.delete_after_minutes,r.token_hash <> ''
		FROM node_monitor_policy m CROSS JOIN node_registration_policy r WHERE m.id=1 AND r.id=1`).
		Scan(&settings.IntervalMinutes, &settings.DeleteAfterMinutes, &settings.RegistrationEnabled)
	if err != nil {
		serverError(w, err)
		return
	}
	settings.RegistrationURL = a.publicURL + "/api/nodes/register"
	writeJSON(w, 200, settings)
}

func (a *app) updateNodeSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IntervalMinutes    *int `json:"intervalMinutes"`
		DeleteAfterMinutes *int `json:"deleteAfterMinutes"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.IntervalMinutes == nil || *body.IntervalMinutes < 0 || *body.IntervalMinutes > 1440 {
		writeError(w, 400, "检测间隔须为 0–1440 分钟，0 为关闭")
		return
	}
	if body.DeleteAfterMinutes == nil || *body.DeleteAfterMinutes < 0 || *body.DeleteAfterMinutes > 525600 {
		writeError(w, 400, "离线删除时长须为 0–525600 分钟，0 为关闭")
		return
	}
	policy := monitorPolicy{IntervalMinutes: *body.IntervalMinutes, DeleteAfterMinutes: *body.DeleteAfterMinutes}
	if err := a.store.setMonitorPolicy(r.Context(), policy); err != nil {
		serverError(w, err)
		return
	}
	select {
	case a.healthWake <- struct{}{}:
	default:
	}
	a.getNodeSettings(w, r)
}

func (s *store) monitorPolicy(ctx context.Context) (monitorPolicy, error) {
	var policy monitorPolicy
	err := s.db.QueryRowContext(ctx, "SELECT interval_minutes,delete_after_minutes FROM node_monitor_policy WHERE id=1").
		Scan(&policy.IntervalMinutes, &policy.DeleteAfterMinutes)
	return policy, err
}

func (s *store) setMonitorPolicy(ctx context.Context, policy monitorPolicy) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE node_monitor_policy SET interval_minutes=?,delete_after_minutes=? WHERE id=1", policy.IntervalMinutes, policy.DeleteAfterMinutes); err != nil {
		return err
	}
	if policy.IntervalMinutes == 0 {
		if _, err := tx.ExecContext(ctx, "UPDATE node_health SET offline_since=NULL WHERE offline_since IS NOT NULL"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func readNodeHealth(ctx context.Context, tx *sql.Tx) (map[int64]*nodeHealth, error) {
	rows, err := tx.QueryContext(ctx, "SELECT node_id,status,checked_at,offline_since,latency_ms FROM node_health")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	states := make(map[int64]*nodeHealth)
	for rows.Next() {
		var id, checked int64
		var offline, latency sql.NullInt64
		state := &nodeHealth{}
		if err := rows.Scan(&id, &state.Status, &checked, &offline, &latency); err != nil {
			return nil, err
		}
		state.CheckedAt = time.Unix(checked, 0).UTC()
		if offline.Valid {
			timestamp := time.Unix(offline.Int64, 0).UTC()
			state.OfflineSince = &timestamp
		}
		if latency.Valid {
			state.LatencyMS = &latency.Int64
		}
		states[id] = state
	}
	return states, rows.Err()
}

func (s *store) saveNodeHealth(ctx context.Context, id int64, uri, status string, latency time.Duration, now time.Time, scheduled bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var interval, deleteAfter int
	var previousOffline sql.NullInt64
	err = tx.QueryRowContext(ctx, `
		SELECT m.interval_minutes,m.delete_after_minutes,h.offline_since
		FROM nodes n CROSS JOIN node_monitor_policy m LEFT JOIN node_health h ON h.node_id=n.id
		WHERE m.id=1 AND n.id=? AND n.uri=?`, id, uri).Scan(&interval, &deleteAfter, &previousOffline)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if scheduled && interval == 0 {
		return nil
	}
	var offlineSince, latencyMS sql.NullInt64
	switch status {
	case "offline":
		if interval == 0 {
			break
		}
		offlineSince = previousOffline
		if !offlineSince.Valid {
			offlineSince = sql.NullInt64{Int64: now.Unix(), Valid: true}
		} else if scheduled && deleteAfter > 0 && now.Unix()-offlineSince.Int64 >= int64(deleteAfter)*60 {
			if _, err := tx.ExecContext(ctx, "DELETE FROM nodes WHERE id=?", id); err != nil {
				return err
			}
			return tx.Commit()
		}
	case "online":
		latencyMS = sql.NullInt64{Int64: latency.Milliseconds(), Valid: true}
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO node_health(node_id,status,checked_at,offline_since,latency_ms) VALUES(?,?,?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET status=excluded.status,checked_at=excluded.checked_at,
		offline_since=excluded.offline_since,latency_ms=excluded.latency_ms`, id, status, now.Unix(), offlineSince, latencyMS); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *app) runHealthMonitor(ctx context.Context) {
	for ctx.Err() == nil {
		policy, err := a.store.monitorPolicy(ctx)
		interval := time.Duration(policy.IntervalMinutes) * time.Minute
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("RXControl 无法读取检测设置: %v", err)
			interval = time.Minute
		} else if interval > 0 && !a.completeHealthRound(ctx) {
			continue
		}
		var tick <-chan time.Time
		var timer *time.Timer
		if interval > 0 {
			timer = time.NewTimer(interval)
			tick = timer.C
		}
		select {
		case <-tick:
		case <-a.healthWake:
		case <-ctx.Done():
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (a *app) completeHealthRound(ctx context.Context) bool {
	round, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := a.checkNodes(round); err != nil && round.Err() == nil {
			log.Printf("RXControl 节点检测失败: %v", err)
		}
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
	case <-a.healthWake:
	}
	cancel()
	<-done
	return false
}

func (a *app) checkNodes(ctx context.Context) error {
	var lastID int64
	if err := a.store.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id),0) FROM nodes").Scan(&lastID); err != nil {
		return err
	}
	for id := int64(0); id < lastID; {
		var uri string
		err := a.store.db.QueryRowContext(ctx, "SELECT id,uri FROM nodes WHERE id>? AND id<=? ORDER BY id LIMIT 1", id, lastID).Scan(&id, &uri)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		profile, err := node.Parse(uri)
		status := "unsupported"
		var latency time.Duration
		if err == nil {
			probe, cancel := context.WithTimeout(ctx, 4*time.Second)
			latency, err = profile.Probe(probe)
			cancel()
			switch {
			case err == nil:
				status = "online"
			case !errors.Is(err, node.ErrProbeUnsupported):
				status = "offline"
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := a.store.saveNodeHealth(ctx, id, uri, status, latency, a.now(), true); err != nil {
			return err
		}
	}
	return nil
}
