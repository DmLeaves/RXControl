package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
)

const (
	fingerprintHeader = "X-RXControl-Fingerprint"
	sessionCookie     = "rxcontrol_session"
	loggedOutSession  = "logged-out"
	sessionTTL        = 12 * time.Hour
	maxAuthFailures   = 10
	lockedMessage     = "登录入口已封锁，请在服务器运行 ./manage.sh unlock 手动解锁"
)

type authState struct {
	Secret        string
	EnrollmentKey string
	Fingerprint   string
	Failures      int
}

func (s authState) locked() bool { return s.Failures >= maxAuthFailures }

func initialAuth() (secret, key string, err error) {
	var raw [20]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	key, err = randomToken(24)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:]), key, err
}

func (s *store) initAuth() error {
	secret, key, err := initialAuth()
	if err != nil {
		return err
	}
	_, err = s.db.Exec("INSERT OR IGNORE INTO administrator(id,secret,enrollment_key) VALUES(1,?,?)", secret, key)
	return err
}

func (s *store) resetAuth(ctx context.Context) error {
	secret, key, err := initialAuth()
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := oneRow(tx.ExecContext(ctx, `UPDATE administrator
		SET secret=?,enrollment_key=?,fingerprint='',last_step=-1 WHERE id=1`, secret, key)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE login_guard SET failures=0 WHERE id=1"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM trusted_browsers"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *store) unlockAuth(ctx context.Context) error {
	return oneRow(s.db.ExecContext(ctx, "UPDATE login_guard SET failures=0 WHERE id=1"))
}

func (s *store) authState(ctx context.Context) (authState, error) {
	var state authState
	err := s.db.QueryRowContext(ctx, `SELECT a.secret,a.enrollment_key,a.fingerprint,g.failures
		FROM administrator a JOIN login_guard g ON g.id=a.id WHERE a.id=1`).
		Scan(&state.Secret, &state.EnrollmentKey, &state.Fingerprint, &state.Failures)
	return state, err
}

func (s *store) failOTP(ctx context.Context, state authState) (int, error) {
	var failures int
	err := s.db.QueryRowContext(ctx, `UPDATE login_guard SET failures=min(failures+1,?)
		WHERE id=1 AND EXISTS (SELECT 1 FROM administrator
			WHERE id=1 AND secret=? AND enrollment_key=? AND fingerprint=?)
		RETURNING failures`, maxAuthFailures, state.Secret, state.EnrollmentKey, state.Fingerprint).Scan(&failures)
	return failures, err
}

// Consuming the timestep in SQL makes concurrent verification and auth reset atomic.
func (s *store) consumeOTP(ctx context.Context, state authState, profile *browserProfile, step int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var failures int
	if err := tx.QueryRowContext(ctx, "SELECT failures FROM login_guard WHERE id=1").Scan(&failures); err != nil {
		return err
	}
	if failures >= maxAuthFailures {
		return sql.ErrNoRows
	}
	if state.EnrollmentKey != "" {
		err = oneRow(tx.ExecContext(ctx, `UPDATE administrator
			SET fingerprint=?,enrollment_key='',last_step=? WHERE id=1 AND secret=? AND enrollment_key=?`,
			profile.id, step, state.Secret, state.EnrollmentKey))
	} else {
		err = oneRow(tx.ExecContext(ctx, `UPDATE administrator SET last_step=?
			WHERE id=1 AND secret=? AND enrollment_key='' AND last_step<?`,
			step, state.Secret, step))
	}
	if err != nil {
		return err
	}
	if profile != nil && !profile.legacy {
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO trusted_browsers(id,vector) VALUES(?,?)", profile.id, profile.bytes()); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE login_guard SET failures=0 WHERE id=1"); err != nil {
		return err
	}
	return tx.Commit()
}

func browserFingerprint(r *http.Request) string {
	value := r.Header.Get(fingerprintHeader)
	if len(value) != sha256.Size*2 || strings.ToLower(value) != value {
		return ""
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return ""
	}
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func totpCode(key []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	h := hmac.New(sha1.New, key)
	h.Write(counter[:])
	raw := h.Sum(nil)
	offset := raw[len(raw)-1] & 15
	n := binary.BigEndian.Uint32(raw[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}

func totpStep(secret, code string, now time.Time) (int64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return 0, false
	}
	for _, delta := range []int64{0, -1, 1} {
		step := now.Unix()/30 + delta
		if subtle.ConstantTimeCompare([]byte(totpCode(key, step)), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

func sessionSignature(claims, secret string) string {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte("rxcontrol-session-v2." + claims))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (a *app) isAuthenticated(r *http.Request, state authState, profile browserProfile) (bool, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || profile.id == "" || state.EnrollmentKey != "" {
		return false, nil
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 4 || len(parts[2]) != 2*sha256.Size {
		return false, nil
	}
	expiration, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || a.now().Unix() >= expiration {
		return false, nil
	}
	signature := sessionSignature(strings.Join(parts[:3], "."), state.Secret)
	if !hmac.Equal([]byte(signature), []byte(parts[3])) {
		return false, nil
	}
	if profile.legacy {
		return parts[2] == state.Fingerprint && parts[2] == profile.id, nil
	}
	return a.store.matchesBrowser(r.Context(), parts[2], profile)
}

func (a *app) setSession(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/", HttpOnly: true, MaxAge: maxAge,
		SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil || strings.HasPrefix(a.publicURL, "https://"),
	})
}

func (a *app) issueSession(w http.ResponseWriter, r *http.Request, state authState, profileID, nonce string) {
	claims := strconv.FormatInt(a.now().Add(sessionTTL).Unix(), 10) + "." + nonce + "." + profileID
	a.setSession(w, r, claims+"."+sessionSignature(claims, state.Secret), int(sessionTTL.Seconds()))
}

func (a *app) sessionStatus(w http.ResponseWriter, r *http.Request) {
	state, err := a.store.authState(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	profile, valid := a.browserProfile(r, state.Secret)
	authenticated, err := a.isAuthenticated(r, state, profile)
	if err != nil {
		serverError(w, err)
		return
	}
	previous, _ := r.Cookie(sessionCookie)
	if !authenticated && valid && !profile.legacy && state.EnrollmentKey == "" && !state.locked() &&
		(previous == nil || previous.Value != loggedOutSession) {
		id, score, err := a.store.bestBrowserMatch(r.Context(), profile)
		if err != nil {
			serverError(w, err)
			return
		}
		if score >= fullTrust {
			nonce, err := randomToken(16)
			if err != nil {
				serverError(w, err)
				return
			}
			a.issueSession(w, r, state, id, nonce)
			authenticated = true
		}
	}
	writeJSON(w, 200, map[string]bool{
		"authenticated": authenticated, "enrollmentRequired": state.EnrollmentKey != "", "locked": state.locked(),
	})
}

func (a *app) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state, err := a.store.authState(r.Context())
		if err != nil {
			serverError(w, err)
			return
		}
		profile, _ := a.browserProfile(r, state.Secret)
		authenticated, err := a.isAuthenticated(r, state, profile)
		if err != nil {
			serverError(w, err)
			return
		}
		if !authenticated {
			writeError(w, 401, "请先登录")
			return
		}
		next(w, r)
	}
}

func (a *app) prepareEnrollment(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	state, err := a.store.authState(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	if state.locked() {
		writeError(w, 423, lockedMessage)
		return
	}
	if _, valid := a.browserProfile(r, state.Secret); !valid || state.EnrollmentKey == "" || !hmac.Equal([]byte(strings.TrimSpace(body.Key)), []byte(state.EnrollmentKey)) {
		writeError(w, 401, "绑定密钥无效或已使用")
		return
	}
	writeAuthenticatorProfile(w, state.Secret)
}

func writeAuthenticatorProfile(w http.ResponseWriter, secret string) {
	query := url.Values{"secret": {secret}, "issuer": {"RXControl"}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	otpURL := (&url.URL{Scheme: "otpauth", Host: "totp", Path: "/RXControl:Administrator", RawQuery: query.Encode()}).String()
	qr, err := qrcode.Encode(otpURL, qrcode.Medium, 224)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{
		"secret": secret, "otpAuthURL": otpURL, "qrDataURL": "data:image/png;base64," + base64.StdEncoding.EncodeToString(qr),
	})
}

func (a *app) exportAuthenticator(w http.ResponseWriter, r *http.Request) {
	state, err := a.store.authState(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	profile, _ := a.browserProfile(r, state.Secret)
	authenticated, err := a.isAuthenticated(r, state, profile)
	if err != nil {
		serverError(w, err)
		return
	}
	if !authenticated {
		writeError(w, 401, "请先登录")
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if a.verifyOTP(w, r, state, nil, body.Code, a.now(), http.StatusUnprocessableEntity) {
		writeAuthenticatorProfile(w, state.Secret)
	}
}

func (a *app) verifyLogin(w http.ResponseWriter, r *http.Request, enrolling bool) {
	var body struct {
		Key  string `json:"key"`
		Code string `json:"code"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	state, err := a.store.authState(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	profile, valid := a.browserProfile(r, state.Secret)
	if !valid {
		writeError(w, 400, "无法读取浏览器指纹，请通过 HTTPS 或本机地址访问")
		return
	}
	if enrolling {
		if state.EnrollmentKey == "" || !hmac.Equal([]byte(strings.TrimSpace(body.Key)), []byte(state.EnrollmentKey)) {
			writeError(w, 401, "绑定密钥无效或已使用")
			return
		}
	} else if state.EnrollmentKey != "" || (profile.legacy && profile.id != state.Fingerprint) {
		writeError(w, 401, "请刷新页面，或先完成验证器设置")
		return
	}
	now := a.now()
	nonce, err := randomToken(16)
	if err != nil {
		serverError(w, err)
		return
	}
	if !a.verifyOTP(w, r, state, &profile, body.Code, now, http.StatusUnauthorized) {
		return
	}
	a.issueSession(w, r, state, profile.id, nonce)
	writeJSON(w, 200, map[string]bool{"authenticated": true})
}

func (a *app) verifyOTP(w http.ResponseWriter, r *http.Request, state authState, profile *browserProfile, code string, now time.Time, invalidStatus int) bool {
	if state.locked() {
		writeError(w, 423, lockedMessage)
		return false
	}
	step, valid := totpStep(state.Secret, strings.TrimSpace(code), now)
	if !valid {
		failures, err := a.store.failOTP(r.Context(), state)
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, invalidStatus, "绑定状态已变化，请刷新页面")
		} else if err != nil {
			serverError(w, err)
		} else if failures >= maxAuthFailures {
			writeError(w, 423, lockedMessage)
		} else {
			writeError(w, invalidStatus, fmt.Sprintf("验证码无效或已过期，还可尝试 %d 次", maxAuthFailures-failures))
		}
		return false
	}
	if err := a.store.consumeOTP(r.Context(), state, profile, step); errors.Is(err, sql.ErrNoRows) {
		current, statusErr := a.store.authState(r.Context())
		if statusErr != nil {
			serverError(w, statusErr)
		} else if current.locked() {
			writeError(w, 423, lockedMessage)
		} else {
			writeError(w, invalidStatus, "验证码已使用，请等待验证器刷新")
		}
		return false
	} else if err != nil {
		serverError(w, err)
		return false
	}
	return true
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	a.setSession(w, r, loggedOutSession, 365*24*60*60)
	writeJSON(w, 200, map[string]bool{"authenticated": false})
}
