package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/DmLeaves/RXControl/internal/node"
	_ "modernc.org/sqlite"
)

type store struct {
	db *sql.DB
}

type nodeRecord struct {
	ID        int64            `json:"id"`
	Name      string           `json:"name"`
	Scheme    string           `json:"scheme"`
	Server    string           `json:"server"`
	Port      int              `json:"port"`
	URI       string           `json:"uri"`
	Tags      []string         `json:"tags"`
	CreatedAt string           `json:"createdAt"`
	Network   *nodeNetworkInfo `json:"network,omitempty"`
}

type subscription struct {
	RelayExpires int64
	RelayCount   int
	ID           int64
	Name         string
	Mode         string
	NodeIDs      []int64
	Tags         []string
	Token        string
	CreatedAt    string
}

var errNodeMissing = errors.New("所选节点已被删除，请重新选择")

func openStore(path string) (*store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(file.Chmod(0600), file.Close()); err != nil {
		return nil, err
	}
	sqlPath := filepath.ToSlash(abs)
	if !strings.HasPrefix(sqlPath, "/") {
		sqlPath = "/" + sqlPath
	}
	dsn := (&url.URL{Scheme: "file", Path: sqlPath,
		RawQuery: "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection avoids write contention and keeps a single SQLite page cache.
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS nodes (
			id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, scheme TEXT NOT NULL,
			server TEXT NOT NULL, port INTEGER NOT NULL, uri TEXT NOT NULL UNIQUE, tags TEXT NOT NULL,
			created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		);
		CREATE TABLE IF NOT EXISTS node_auto_tags (
			node_id INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
			uri_hash TEXT NOT NULL, tags TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS node_networks (
			node_id INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
			asn_name TEXT NOT NULL, asn_type TEXT NOT NULL,
			company_name TEXT NOT NULL, company_type TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS schema_migrations (
			name TEXT PRIMARY KEY
		);
		CREATE TABLE IF NOT EXISTS subscriptions (
			id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, token TEXT NOT NULL UNIQUE,
			mode TEXT NOT NULL CHECK(mode IN ('all','selected','tags')), tags TEXT NOT NULL,
			created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		);
		CREATE TABLE IF NOT EXISTS relay_batches (
			subscription_id INTEGER PRIMARY KEY REFERENCES subscriptions(id) ON DELETE CASCADE,
			expires INTEGER NOT NULL, routes TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS wireguard_peers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subscription_id INTEGER NOT NULL REFERENCES relay_batches(subscription_id) ON DELETE CASCADE,
            position INTEGER NOT NULL, private_key BLOB NOT NULL,
            UNIQUE(subscription_id,position)
        );
        CREATE TABLE IF NOT EXISTS subscription_nodes (
			subscription_id INTEGER NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
			node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
			position INTEGER NOT NULL, PRIMARY KEY(subscription_id,node_id)
		);
		CREATE INDEX IF NOT EXISTS subscription_nodes_node ON subscription_nodes(node_id);
		CREATE TABLE IF NOT EXISTS node_registrations (
			external_id TEXT PRIMARY KEY,
			node_id INTEGER NOT NULL UNIQUE REFERENCES nodes(id) ON DELETE CASCADE
		);
		CREATE TABLE IF NOT EXISTS node_registration_policy (
			id INTEGER PRIMARY KEY CHECK(id=1), token_hash TEXT NOT NULL DEFAULT ''
		);
		INSERT OR IGNORE INTO node_registration_policy(id) VALUES(1);
		CREATE TABLE IF NOT EXISTS node_deployment_tokens (
			token_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS node_monitor_policy (
			id INTEGER PRIMARY KEY CHECK(id=1), interval_minutes INTEGER NOT NULL DEFAULT 5,
			delete_after_minutes INTEGER NOT NULL DEFAULT 0
		);
		INSERT OR IGNORE INTO node_monitor_policy(id) VALUES(1);
		CREATE TABLE IF NOT EXISTS node_health (
			node_id INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
			status TEXT NOT NULL CHECK(status IN ('online','offline','unsupported')),
			checked_at INTEGER NOT NULL, offline_since INTEGER, latency_ms INTEGER
		);
		CREATE TABLE IF NOT EXISTS administrator (
			id INTEGER PRIMARY KEY CHECK(id=1), secret TEXT NOT NULL,
			enrollment_key TEXT NOT NULL, fingerprint TEXT NOT NULL DEFAULT '',
			last_step INTEGER NOT NULL DEFAULT -1
		);
		CREATE TABLE IF NOT EXISTS login_guard (
			id INTEGER PRIMARY KEY CHECK(id=1), failures INTEGER NOT NULL DEFAULT 0
		);
		CREATE TABLE IF NOT EXISTS trusted_browsers (
			id TEXT PRIMARY KEY, vector BLOB NOT NULL
		);
		INSERT OR IGNORE INTO login_guard(id) VALUES(1);
	`)
	if err != nil {
		db.Close()
		return nil, err
	}
	s := &store{db}
	if err := s.migratePendingNodeTags(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.migrateCompactNodeTags(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Store tags as JSON to keep tag ordering and exact display names across exports.
func encodeTags(tags []string) string {
	if len(tags) == 0 {
		return "[]"
	}
	encoded, _ := json.Marshal(tags)
	return string(encoded)
}

const nodeColumns = "n.id,n.name,n.scheme,n.server,n.port,n.uri,n.tags,n.created_at"

func readNodes(rows *sql.Rows) ([]nodeRecord, error) {
	defer rows.Close()
	result := make([]nodeRecord, 0)
	for rows.Next() {
		var n nodeRecord
		var tags string
		if err := rows.Scan(&n.ID, &n.Name, &n.Scheme, &n.Server, &n.Port, &n.URI, &tags, &n.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(tags), &n.Tags); err != nil {
			return nil, err
		}
		result = append(result, n)
	}
	return result, rows.Err()
}

func (s *store) nodes(ctx context.Context) ([]nodeRecord, map[int64]*nodeHealth, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT "+nodeColumns+" FROM nodes n ORDER BY n.id")
	if err != nil {
		return nil, nil, err
	}
	nodes, err := readNodes(rows)
	if err != nil {
		return nil, nil, err
	}
	health, err := readNodeHealth(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	networks, err := readNodeNetworks(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	for i := range nodes {
		nodes[i].Network = networks[nodes[i].ID]
	}
	return nodes, health, tx.Commit()
}

func (s *store) importNodes(ctx context.Context, items []node.Profile, tags []string) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	tagsJSON := initialNodeTags(tags)
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO nodes(name,scheme,server,port,uri,tags) VALUES(?,?,?,?,?,?)
		ON CONFLICT(uri) DO NOTHING`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	added := 0
	for _, item := range items {
		result, err := stmt.ExecContext(ctx, item.Name, item.Scheme, item.Server, item.Port, item.URI, tagsJSON)
		if err != nil {
			return 0, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return 0, err
		}
		added += int(count)
	}
	return added, tx.Commit()
}

func (s *store) deleteNode(ctx context.Context, id int64) error {
	return oneRow(s.db.ExecContext(ctx, "DELETE FROM nodes WHERE id=?", id))
}

func oneRow(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

func (s *store) subscriptions(ctx context.Context, id int64) ([]subscription, error) {
	query := `SELECT s.id,s.name,s.mode,s.tags,s.token,s.created_at,m.node_id,
            COALESCE(b.expires,0),COALESCE(json_array_length(b.routes),0)
        FROM subscriptions s
        LEFT JOIN relay_batches b ON b.subscription_id=s.id
        LEFT JOIN subscription_nodes m ON m.subscription_id=s.id
        WHERE (b.expires IS NULL OR b.expires>unixepoch())`
	var params []any
	if id > 0 {
		query += " AND s.id=?"
		params = append(params, id)
	}
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY s.id DESC,m.position", params...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]subscription, 0)
	for rows.Next() {
		var item subscription
		var tags string
		var member sql.NullInt64
		if err := rows.Scan(&item.ID, &item.Name, &item.Mode, &tags, &item.Token, &item.CreatedAt, &member, &item.RelayExpires, &item.RelayCount); err != nil {
			return nil, err
		}
		if len(items) == 0 || items[len(items)-1].ID != item.ID {
			if err := json.Unmarshal([]byte(tags), &item.Tags); err != nil {
				return nil, err
			}
			item.NodeIDs = make([]int64, 0)
			items = append(items, item)
		}
		if member.Valid {
			last := &items[len(items)-1]
			last.NodeIDs = append(last.NodeIDs, member.Int64)
		}
	}
	return items, rows.Err()
}

func (s *store) saveSubscription(ctx context.Context, item subscription) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if item.ID == 0 {
		result, err := tx.ExecContext(ctx, "INSERT INTO subscriptions(name,mode,tags,token) VALUES(?,?,?,?)",
			item.Name, item.Mode, encodeTags(item.Tags), item.Token)
		if err != nil {
			return 0, err
		}
		item.ID, err = result.LastInsertId()
		if err != nil {
			return 0, err
		}
	} else {
		err := oneRow(tx.ExecContext(ctx, "UPDATE subscriptions SET name=?,mode=?,tags=? WHERE id=? AND id NOT IN (SELECT subscription_id FROM relay_batches)",
			item.Name, item.Mode, encodeTags(item.Tags), item.ID))
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM subscription_nodes WHERE subscription_id=?", item.ID); err != nil {
			return 0, err
		}
	}
	for pos, nodeID := range item.NodeIDs {
		err := oneRow(tx.ExecContext(ctx, `INSERT INTO subscription_nodes(subscription_id,node_id,position)
			SELECT ?,id,? FROM nodes WHERE id=?`, item.ID, pos, nodeID))
		if errors.Is(err, sql.ErrNoRows) {
			return 0, errNodeMissing
		}
		if err != nil {
			return 0, err
		}
	}
	return item.ID, tx.Commit()
}

func (s *store) rotateSubscription(ctx context.Context, id int64, token string) error {
	return oneRow(s.db.ExecContext(ctx, "UPDATE subscriptions SET token=? WHERE id=?", token, id))
}

func (s *store) deleteSubscription(ctx context.Context, id int64) error {
	return oneRow(s.db.ExecContext(ctx, "DELETE FROM subscriptions WHERE id=?", id))
}

func (s *store) feed(ctx context.Context, token string, relay *relayService) ([]nodeRecord, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var item subscription
	var tags string
	var expires int64
	if err := tx.QueryRowContext(ctx, "SELECT s.id,s.mode,s.tags,COALESCE(b.expires,0) FROM subscriptions s LEFT JOIN relay_batches b ON b.subscription_id=s.id WHERE s.token=?", token).
		Scan(&item.ID, &item.Mode, &tags, &expires); err != nil {
		return nil, err
	}
	if expires != 0 {
		return relay.feed(ctx, tx, item.ID, expires)
	}
	var rows *sql.Rows
	switch item.Mode {
	case "selected":
		rows, err = tx.QueryContext(ctx, "SELECT "+nodeColumns+` FROM subscription_nodes m JOIN nodes n ON n.id=m.node_id
			WHERE m.subscription_id=? ORDER BY m.position`, item.ID)
	case "all":
		rows, err = tx.QueryContext(ctx, "SELECT "+nodeColumns+" FROM nodes n ORDER BY n.id")
	case "tags":
		rows, err = tx.QueryContext(ctx, "SELECT "+nodeColumns+` FROM nodes n
			WHERE EXISTS (SELECT 1 FROM json_each(n.tags) t JOIN json_each(?) s ON s.value=t.value)
			ORDER BY n.id`, tags)
	default:
		return nil, fmt.Errorf("未知订阅模式 %q", item.Mode)
	}
	if err != nil {
		return nil, err
	}
	nodes, err := readNodes(rows)
	if err != nil {
		return nil, err
	}
	return nodes, tx.Commit()
}
