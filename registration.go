package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/DmLeaves/RXControl/internal/node"
)

const (
	registrationTokenBytes = 32
	deploymentTokenTTL     = 24 * time.Hour
)

var (
	errRegistrationUnauthorized = errors.New("注册令牌无效或已撤销")
	errRegistrationConflict     = errors.New("该节点链接已被其他记录使用")
)

func registrationTokenDigest(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func registrationBearer(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	scheme, value, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	token := strings.TrimLeft(value, " ")
	if len(token) != base64.RawURLEncoding.EncodedLen(registrationTokenBytes) {
		return ""
	}
	if decoded, err := base64.RawURLEncoding.Strict().DecodeString(token); err != nil || len(decoded) != registrationTokenBytes {
		return ""
	}
	return token
}

func checkRegistrationToken(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, digest string, now time.Time) error {
	var saved string
	var deploymentActive bool
	err := db.QueryRowContext(ctx, `
		SELECT token_hash, EXISTS(SELECT 1 FROM node_deployment_tokens WHERE token_hash=? AND expires_at>?)
		FROM node_registration_policy WHERE id=1`, digest, now.Unix()).Scan(&saved, &deploymentActive)
	if errors.Is(err, sql.ErrNoRows) {
		return errRegistrationUnauthorized
	}
	if err != nil {
		return err
	}
	if !deploymentActive && (saved == "" || subtle.ConstantTimeCompare([]byte(saved), []byte(digest)) != 1) {
		return errRegistrationUnauthorized
	}
	return nil
}

func writeRegistrationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errRegistrationUnauthorized):
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, errRegistrationUnauthorized.Error())
	case errors.Is(err, errRegistrationConflict):
		writeError(w, http.StatusConflict, errRegistrationConflict.Error())
	default:
		serverError(w, err)
	}
}

func (a *app) issueRegistrationToken(w http.ResponseWriter, r *http.Request) {
	token, err := randomToken(registrationTokenBytes)
	if err != nil {
		serverError(w, err)
		return
	}
	if err := a.store.setRegistrationToken(r.Context(), registrationTokenDigest(token)); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func (a *app) revokeRegistrationToken(w http.ResponseWriter, r *http.Request) {
	writeMutation(w, a.store.setRegistrationToken(r.Context(), ""))
}

func (a *app) issueDeploymentToken(w http.ResponseWriter, r *http.Request) {
	token, err := randomToken(registrationTokenBytes)
	if err != nil {
		serverError(w, err)
		return
	}
	now := a.now()
	expiresAt := now.Add(deploymentTokenTTL).UTC()
	if err := a.store.saveDeploymentToken(r.Context(), registrationTokenDigest(token), now, expiresAt); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expiresAt"`
	}{token, expiresAt})
}

func (s *store) saveDeploymentToken(ctx context.Context, digest string, now, expiresAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM node_deployment_tokens WHERE expires_at<=?", now.Unix()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO node_deployment_tokens(token_hash,expires_at) VALUES(?,?)", digest, expiresAt.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *store) setRegistrationToken(ctx context.Context, digest string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO node_registration_policy(id,token_hash) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET token_hash=excluded.token_hash", digest)
	return err
}

func (a *app) registerNode(w http.ResponseWriter, r *http.Request) {
	token := registrationBearer(r)
	if token == "" {
		writeRegistrationError(w, errRegistrationUnauthorized)
		return
	}
	ctx := r.Context()
	digest := registrationTokenDigest(token)
	// Reject unauthorized requests without reading their body or holding a transaction open.
	if err := checkRegistrationToken(ctx, a.store.db, digest, a.now()); err != nil {
		writeRegistrationError(w, err)
		return
	}
	var body struct {
		NodeID    string          `json:"nodeId"`
		URI       string          `json:"uri"`
		Tags      json.RawMessage `json:"tags"`
		ChainID   string          `json:"chainId"`
		ChainRole string          `json:"chainRole"`
		CertPEM   string          `json:"certPem"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.NodeID) == "" || !validLabel(body.NodeID, 120) {
		writeError(w, http.StatusBadRequest, "nodeId 须为 1–120 个有效字符")
		return
	}
	profile, err := node.Parse(body.URI)
	if err != nil {
		writeError(w, http.StatusBadRequest, "节点链接无效或协议不受支持")
		return
	}
	chainSpec, err := parseChainRegistration(body.ChainID, body.ChainRole, body.CertPEM, profile)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var tags *string
	if body.Tags != nil {
		var input []string
		if err := json.Unmarshal(body.Tags, &input); err != nil || input == nil {
			writeError(w, http.StatusBadRequest, "tags 须为标签数组")
			return
		}
		cleaned, err := cleanNodeTags(input)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		encoded := encodeTags(cleaned)
		tags = &encoded
	}
	syncURL := a.publicURL + "/api/nodes/chain-sync"
	id, created, chainReply, err := a.store.saveRegistration(ctx, digest, body.NodeID, profile, tags, chainSpec, syncURL, a.now())
	if err != nil {
		writeRegistrationError(w, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, struct {
		ID     int64                   `json:"id"`
		NodeID string                  `json:"nodeId"`
		Chain  *chainRegistrationReply `json:"chain,omitempty"`
	}{id, body.NodeID, chainReply})
}

func (s *store) saveRegistration(ctx context.Context, digest, externalID string, profile node.Profile, tags *string, chainSpec *chainRegistrationSpec, syncURL string, now time.Time) (int64, bool, *chainRegistrationReply, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, nil, err
	}
	defer tx.Rollback()
	// The token can expire or be rotated while the request body is being read.
	if err := checkRegistrationToken(ctx, tx, digest, now); err != nil {
		return 0, false, nil, err
	}
	var id int64
	var oldURI, oldTags string
	err = tx.QueryRowContext(ctx, `
		SELECT n.id,n.uri,n.tags FROM node_registrations r JOIN nodes n ON n.id=r.node_id
		WHERE r.external_id=?`, externalID).Scan(&id, &oldURI, &oldTags)
	if errors.Is(err, sql.ErrNoRows) {
		id, created, err := attachRegistration(ctx, tx, externalID, profile, tags)
		if err != nil {
			return 0, false, nil, err
		}
		chainReply, err := saveNodeChainTx(ctx, tx, id, chainSpec, syncURL)
		if err != nil {
			return 0, false, nil, err
		}
		return id, created, chainReply, tx.Commit()
	}
	if err != nil {
		return 0, false, nil, err
	}
	if profile.URI != oldURI {
		var conflict bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM nodes WHERE uri=? AND id<>?)", profile.URI, id).Scan(&conflict); err != nil {
			return 0, false, nil, err
		}
		if conflict {
			return 0, false, nil, errRegistrationConflict
		}
		if _, err := tx.ExecContext(ctx, "UPDATE nodes SET scheme=?,server=?,port=?,uri=?,tags=COALESCE(?,tags) WHERE id=?",
			profile.Scheme, profile.Server, profile.Port, profile.URI, tags, id); err != nil {
			return 0, false, nil, err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM node_health WHERE node_id=?", id); err != nil {
			return 0, false, nil, err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM node_networks WHERE node_id=?", id); err != nil {
			return 0, false, nil, err
		}
	} else if tags != nil && *tags != oldTags {
		if _, err := tx.ExecContext(ctx, "UPDATE nodes SET tags=? WHERE id=?", *tags, id); err != nil {
			return 0, false, nil, err
		}
	}
	if tags != nil {
		if err := clearNodeAutoTags(ctx, tx, id); err != nil {
			return 0, false, nil, err
		}
	}
	chainReply, err := saveNodeChainTx(ctx, tx, id, chainSpec, syncURL)
	if err != nil {
		return 0, false, nil, err
	}
	return id, false, chainReply, tx.Commit()
}

func attachRegistration(ctx context.Context, tx *sql.Tx, externalID string, profile node.Profile, tags *string) (int64, bool, error) {
	var id int64
	var owner sql.NullString
	err := tx.QueryRowContext(ctx, `
		SELECT n.id,r.external_id FROM nodes n LEFT JOIN node_registrations r ON r.node_id=n.id
		WHERE n.uri=?`, profile.URI).Scan(&id, &owner)
	created := errors.Is(err, sql.ErrNoRows)
	switch {
	case created:
		name := strings.TrimSpace(profile.Name)
		if !validLabel(name, 120) {
			name = strings.TrimSpace(externalID)
		}
		createdTags := initialNodeTags(nil)
		if tags != nil && *tags != "[]" {
			createdTags = *tags
		}
		res, err := tx.ExecContext(ctx, "INSERT INTO nodes(name,scheme,server,port,uri,tags) VALUES(?,?,?,?,?,?)",
			name, profile.Scheme, profile.Server, profile.Port, profile.URI, createdTags)
		if err != nil {
			return 0, false, err
		}
		id, err = res.LastInsertId()
		if err != nil {
			return 0, false, err
		}
	case err != nil:
		return 0, false, err
	case owner.Valid:
		return 0, false, errRegistrationConflict
	case tags != nil:
		if _, err := tx.ExecContext(ctx, "UPDATE nodes SET tags=? WHERE id=?", *tags, id); err != nil {
			return 0, false, err
		}
		if err := clearNodeAutoTags(ctx, tx, id); err != nil {
			return 0, false, err
		}
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO node_registrations(external_id,node_id) VALUES(?,?)", externalID, id)
	return id, created, err
}
