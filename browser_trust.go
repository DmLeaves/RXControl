package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const (
	fullTrust       = 90
	cookieTrust     = 75
	signalSize      = 16
	browserSignals  = 10
	encodedFeatures = browserSignals * signalSize
)

// The last weight is for the server-observed IP. Changing IP alone costs five points.
var featureWeights = [...]int{7, 9, 4, 4, 9, 8, 23, 23, 6, 2, 5}

type browserVector [len(featureWeights)][2 * signalSize]byte

type browserProfile struct {
	id     string
	vector browserVector
	legacy bool
}

func (a *app) browserProfile(r *http.Request, secret string) (browserProfile, bool) {
	value := r.Header.Get(fingerprintHeader)
	if !strings.HasPrefix(value, "v2.") {
		if legacy := browserFingerprint(r); legacy != "" {
			return browserProfile{id: legacy, legacy: true}, true
		}
		return browserProfile{}, false
	}
	encoded := strings.TrimPrefix(value, "v2.")
	if len(encoded) != base64.RawURLEncoding.EncodedLen(encodedFeatures) {
		return browserProfile{}, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != encodedFeatures {
		return browserProfile{}, false
	}
	var profile browserProfile
	for field := range browserSignals {
		signal := raw[field*signalSize : (field+1)*signalSize]
		if [signalSize]byte(signal) != ([signalSize]byte{}) {
			profile.vector[field] = embedFeature(secret, field, signal)
		}
	}
	if profile.vector[0] == ([2 * signalSize]byte{}) || profile.vector[1] == ([2 * signalSize]byte{}) {
		return browserProfile{}, false
	}
	if address := a.browserIP(r); address.IsValid() {
		profile.vector[browserSignals] = embedFeature(secret, browserSignals, address.AsSlice())
	}
	hash := sha256.New()
	for _, field := range profile.vector {
		hash.Write(field[:])
	}
	profile.id = hex.EncodeToString(hash.Sum(nil))
	return profile, true
}

// A frozen projection with paired ReLU activations embeds each categorical field.
// The field-specific keying keeps the stored vector distinct from the browser header.
func embedFeature(secret string, field int, value []byte) [2 * signalSize]byte {
	hash := hmac.New(sha256.New, []byte(secret))
	hash.Write([]byte("rxcontrol-browser-v2"))
	hash.Write([]byte{byte(field)})
	hash.Write(value)
	input := hash.Sum(nil)
	var vector [2 * signalSize]byte
	for i := range signalSize {
		projection := int(input[i]) + int(input[(i+1)%signalSize]) - int(input[signalSize+i]) - 128
		vector[i] = byte(min(255, max(0, projection)))
		vector[signalSize+i] = byte(min(255, max(0, -projection)))
	}
	return vector
}

func (a *app) browserIP(r *http.Request) netip.Addr {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	if !peer.IsLoopback() {
		return peer.Unmap()
	}
	// Only accept a header explicitly configured for the proxy on loopback.
	if a.clientIPHeader != "" {
		if values := r.Header.Values(a.clientIPHeader); len(values) == 1 {
			ip, _ := netip.ParseAddr(strings.TrimSpace(values[0]))
			return ip.Unmap()
		}
	}
	return netip.Addr{}
}

func (vector browserVector) similarity(other browserVector) int {
	points, total := 0, 0
	var absent [2 * signalSize]byte
	for field, weight := range featureWeights {
		if vector[field] == absent && other[field] == absent {
			continue
		}
		total += weight
		if vector[field] == other[field] {
			points += weight
		}
	}
	if total == 0 {
		return 0
	}
	return points * 100 / total
}

func (profile browserProfile) bytes() []byte {
	raw := make([]byte, 0, len(profile.vector)*len(profile.vector[0]))
	for _, field := range profile.vector {
		raw = append(raw, field[:]...)
	}
	return raw
}

func decodeBrowserVector(raw []byte) (browserVector, error) {
	var vector browserVector
	if len(raw) != len(vector)*len(vector[0]) {
		return vector, errors.New("invalid stored browser vector")
	}
	for i := range vector {
		copy(vector[i][:], raw[i*len(vector[i]):])
	}
	return vector, nil
}

func (s *store) bestBrowserMatch(ctx context.Context, current browserProfile) (string, int, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,vector FROM trusted_browsers ORDER BY id")
	if err != nil {
		return "", 0, err
	}
	defer rows.Close()
	var bestID string
	var bestScore int
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return "", 0, err
		}
		vector, err := decodeBrowserVector(raw)
		if err != nil {
			return "", 0, err
		}
		if score := current.vector.similarity(vector); score > bestScore {
			bestID, bestScore = id, score
		}
	}
	return bestID, bestScore, rows.Err()
}

func (s *store) matchesBrowser(ctx context.Context, id string, current browserProfile) (bool, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, "SELECT vector FROM trusted_browsers WHERE id=?", id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	vector, err := decodeBrowserVector(raw)
	return err == nil && current.vector.similarity(vector) >= cookieTrust, err
}
