package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/DmLeaves/RXControl/internal/node"
)

type chainRegistrationSpec struct {
	ChainID string
	Role    string
	CertPEM string
}

type chainRegistrationReply struct {
	ChainID   string         `json:"chainId"`
	Role      string         `json:"role"`
	Paired    bool           `json:"paired"`
	PeerID    int64          `json:"peerId,omitempty"`
	PeerName  string         `json:"peerName,omitempty"`
	SyncToken string         `json:"syncToken,omitempty"`
	SyncURL   string         `json:"syncUrl,omitempty"`
	Revision  string         `json:"revision,omitempty"`
	Outbound  map[string]any `json:"outbound,omitempty"`
}

type nodeChainPeer struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Scheme string `json:"scheme"`
	Server string `json:"server"`
	Port   int    `json:"port"`
}

type nodeChainView struct {
	ChainID    string          `json:"chainId"`
	Role       string          `json:"role"`
	Paired     bool            `json:"paired"`
	PeerID     int64           `json:"peerId,omitempty"`
	PeerName   string          `json:"peerName,omitempty"`
	PeerScheme string          `json:"peerScheme,omitempty"`
	PeerServer string          `json:"peerServer,omitempty"`
	PeerPort   int             `json:"peerPort,omitempty"`
	Peers      []nodeChainPeer `json:"peers,omitempty"`
}

type portalChainView struct {
	ChainID  string `json:"chainId"`
	Role     string `json:"role"`
	Paired   bool   `json:"paired"`
	PeerName string `json:"peerName,omitempty"`
}

func validChainID(value string) bool {
	if len(value) < 8 || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}

func normalizeChainRole(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "relay", "entry", "middle":
		return "relay", true
	case "exit", "landing":
		return "exit", true
	default:
		return "", false
	}
}

func parseChainRegistration(rawID, rawRole, rawCertPEM string, profile node.Profile) (*chainRegistrationSpec, error) {
	chainID := strings.TrimSpace(rawID)
	roleStr := strings.TrimSpace(rawRole)
	certPEM := strings.TrimSpace(rawCertPEM)
	if chainID == "" && roleStr == "" {
		if certPEM != "" {
			return nil, errors.New("非链式落地节点无需附带 certPem")
		}
		return nil, nil
	}
	if chainID == "" || roleStr == "" {
		return nil, errors.New("链式代理需同时提供 chainId 与 chainRole")
	}
	if !validChainID(chainID) {
		return nil, errors.New("chainId 须为 8–64 位字母、数字、下划线或连字符")
	}
	role, ok := normalizeChainRole(roleStr)
	if !ok {
		return nil, errors.New("chainRole 须为 relay（中间节点）或 exit（落地节点）")
	}
	if role != "exit" && certPEM != "" {
		return nil, errors.New("仅链式落地节点可附带自签证书 certPem")
	}
	var normalizedCert string
	if certPEM != "" {
		lines, _, err := node.ValidateCertificatePEM(certPEM)
		if err != nil {
			return nil, err
		}
		normalizedCert = strings.Join(lines, "\n")
	}
	if role == "exit" {
		if _, err := profile.SingBoxOutbound("chain-exit", normalizedCert); err != nil {
			return nil, err
		}
	}
	return &chainRegistrationSpec{
		ChainID: chainID,
		Role:    role,
		CertPEM: normalizedCert,
	}, nil
}

func buildChainExitOutbound(uri, certPEM string) (map[string]any, string, error) {
	profile, err := node.Parse(uri)
	if err != nil {
		return nil, "", err
	}
	outbound, err := profile.SingBoxOutbound("chain-exit", certPEM)
	if err != nil {
		return nil, "", err
	}
	encoded, err := json.Marshal(outbound)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(encoded)
	return outbound, hex.EncodeToString(sum[:]), nil
}

func saveNodeChainTx(ctx context.Context, tx *sql.Tx, nodeID int64, spec *chainRegistrationSpec, syncURL string) (*chainRegistrationReply, error) {
	if spec == nil {
		if _, err := tx.ExecContext(ctx, "DELETE FROM node_chains WHERE node_id=?", nodeID); err != nil {
			return nil, err
		}
		return nil, nil
	}

	// Each chain has at most one exit (landing) node, but may have multiple relay (entry) nodes.
	if spec.Role == "exit" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM node_chains WHERE chain_id=? AND role='exit' AND node_id<>?", spec.ChainID, nodeID); err != nil {
			return nil, err
		}
	}

	var syncToken, syncDigest string
	if spec.Role == "relay" {
		var err error
		syncToken, err = randomToken(registrationTokenBytes)
		if err != nil {
			return nil, err
		}
		syncDigest = registrationTokenDigest(syncToken)
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO node_chains(node_id, chain_id, role, cert_pem, sync_token_hash)
		VALUES(?,?,?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET
			chain_id=excluded.chain_id,
			role=excluded.role,
			cert_pem=excluded.cert_pem,
			sync_token_hash=excluded.sync_token_hash`,
		nodeID, spec.ChainID, spec.Role, spec.CertPEM, syncDigest); err != nil {
		return nil, err
	}

	reply := &chainRegistrationReply{
		ChainID: spec.ChainID,
		Role:    spec.Role,
	}
	if spec.Role == "relay" {
		reply.SyncToken = syncToken
		reply.SyncURL = syncURL
		reply.Revision = "unpaired"
	}

	var peerID int64
	var peerName, peerURI, peerCert string
	err := tx.QueryRowContext(ctx, `
		SELECT n.id, n.name, n.uri, c.cert_pem
		FROM node_chains c
		JOIN nodes n ON n.id = c.node_id
		WHERE c.chain_id=? AND c.role<>?`, spec.ChainID, spec.Role).
		Scan(&peerID, &peerName, &peerURI, &peerCert)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		reply.Paired = true
		reply.PeerID = peerID
		reply.PeerName = peerName
		if spec.Role == "relay" {
			if outbound, rev, outErr := buildChainExitOutbound(peerURI, peerCert); outErr == nil {
				reply.Outbound = outbound
				reply.Revision = rev
			} else {
				reply.Paired = false
			}
		}
	}
	return reply, nil
}

func (a *app) chainSync(w http.ResponseWriter, r *http.Request) {
	token := registrationBearer(r)
	if token == "" {
		writeRegistrationError(w, errRegistrationUnauthorized)
		return
	}
	digest := registrationTokenDigest(token)
	ctx := r.Context()

	var relayNodeID int64
	var chainID, externalID string
	err := a.store.db.QueryRowContext(ctx, `
		SELECT c.node_id, c.chain_id, COALESCE(reg.external_id, '')
		FROM node_chains c
		LEFT JOIN node_registrations reg ON reg.node_id = c.node_id
		WHERE c.role='relay' AND c.sync_token_hash=?`, digest).
		Scan(&relayNodeID, &chainID, &externalID)
	if errors.Is(err, sql.ErrNoRows) {
		writeRegistrationError(w, errRegistrationUnauthorized)
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	if qNodeID := strings.TrimSpace(r.URL.Query().Get("nodeId")); qNodeID != "" && externalID != "" && qNodeID != externalID {
		writeRegistrationError(w, errRegistrationUnauthorized)
		return
	}

	var peerName, peerURI, peerCert string
	err = a.store.db.QueryRowContext(ctx, `
		SELECT n.name, n.uri, c.cert_pem
		FROM node_chains c
		JOIN nodes n ON n.id = c.node_id
		WHERE c.chain_id=? AND c.role='exit'`, chainID).
		Scan(&peerName, &peerURI, &peerCert)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusOK, map[string]any{
			"chainId":  chainID,
			"paired":   false,
			"revision": "unpaired",
		})
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}

	outbound, rev, err := buildChainExitOutbound(peerURI, peerCert)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"chainId":  chainID,
			"paired":   false,
			"revision": "unpaired",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"chainId":  chainID,
		"paired":   true,
		"revision": rev,
		"peerName": peerName,
		"outbound": outbound,
	})
}

type sqlQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func readNodeChains(ctx context.Context, db sqlQueryer) (map[int64]*nodeChainView, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT c.node_id, c.chain_id, c.role, n.name, n.scheme, n.server, n.port
		FROM node_chains c
		JOIN nodes n ON n.id = c.node_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type chainMember struct {
		nodeID int64
		name   string
		scheme string
		server string
		port   int
		role   string
	}
	byChain := make(map[string][]chainMember)
	for rows.Next() {
		var m chainMember
		var chainID string
		if err := rows.Scan(&m.nodeID, &chainID, &m.role, &m.name, &m.scheme, &m.server, &m.port); err != nil {
			return nil, err
		}
		byChain[chainID] = append(byChain[chainID], m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make(map[int64]*nodeChainView)
	for chainID, members := range byChain {
		for i := range members {
			self := members[i]
			view := &nodeChainView{
				ChainID: chainID,
				Role:    self.role,
			}
			for j := range members {
				if i == j || members[j].role == self.role {
					continue
				}
				peer := members[j]
				view.Peers = append(view.Peers, nodeChainPeer{
					ID:     peer.nodeID,
					Name:   peer.name,
					Scheme: peer.scheme,
					Server: peer.server,
					Port:   peer.port,
				})
			}
			if len(view.Peers) > 0 {
				first := view.Peers[0]
				view.Paired = true
				view.PeerID = first.ID
				view.PeerName = first.Name
				view.PeerScheme = first.Scheme
				view.PeerServer = first.Server
				view.PeerPort = first.Port
			}
			out[self.nodeID] = view
		}
	}
	return out, nil
}
