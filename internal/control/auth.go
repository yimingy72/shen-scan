package control

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	sessionCookieName      = "shen_session"
	sessionTTL             = 7 * 24 * time.Hour
	passwordHashIterations = 210000
	passwordSaltBytes      = 16
	passwordKeyBytes       = 32
	loginRateWindow        = 5 * time.Minute
	loginRateMaxFailures   = 10
	loginRateMaxBuckets    = 4096
)

type adminIdentity struct {
	Username           string
	AuthMode           string
	MustChangePassword bool
	TokenHash          [32]byte
}

type adminIdentityKey struct{}

func adminIdentityFromContext(ctx context.Context) (adminIdentity, bool) {
	v, ok := ctx.Value(adminIdentityKey{}).(adminIdentity)
	return v, ok
}

type loginAttemptBucket struct {
	failures    int
	windowStart time.Time
	lastSeen    time.Time
}

type loginRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*loginAttemptBucket
}

func (l *loginRateLimiter) isBlocked(ip string, now time.Time) bool {
	if ip == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	bucket := l.buckets[ip]
	if bucket == nil {
		return false
	}
	if now.Sub(bucket.windowStart) >= loginRateWindow {
		delete(l.buckets, ip)
		return false
	}
	return bucket.failures >= loginRateMaxFailures
}

func (l *loginRateLimiter) recordFailure(ip string, now time.Time) {
	if ip == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = make(map[string]*loginAttemptBucket)
	}
	if len(l.buckets) >= loginRateMaxBuckets {
		for k, b := range l.buckets {
			if now.Sub(b.windowStart) >= loginRateWindow {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= loginRateMaxBuckets {
			var oldestKey string
			var oldestTime time.Time
			for k, b := range l.buckets {
				if oldestKey == "" || b.lastSeen.Before(oldestTime) {
					oldestKey, oldestTime = k, b.lastSeen
				}
			}
			if oldestKey != "" {
				delete(l.buckets, oldestKey)
			}
		}
	}
	bucket := l.buckets[ip]
	if bucket == nil || now.Sub(bucket.windowStart) >= loginRateWindow {
		l.buckets[ip] = &loginAttemptBucket{failures: 1, windowStart: now, lastSeen: now}
		return
	}
	bucket.failures++
	bucket.lastSeen = now
}

func (l *loginRateLimiter) reset(ip string) {
	if ip == "" {
		return
	}
	l.mu.Lock()
	delete(l.buckets, ip)
	l.mu.Unlock()
}

func hashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	var salt [passwordSaltBytes]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt[:], passwordHashIterations, passwordKeyBytes)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s",
		passwordHashIterations,
		hex.EncodeToString(salt[:]),
		hex.EncodeToString(derived),
	), nil
}

func verifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < 10000 || iterations > 2000000 {
		return false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	expected, err := hex.DecodeString(parts[3])
	if err != nil || len(expected) < 16 {
		return false
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(derived, expected) == 1
}

var dummySalt = []byte("shen-scan-dummy-salt")

func dummyPasswordWork(password string) {
	_, _ = pbkdf2.Key(sha256.New, password, dummySalt, passwordHashIterations, passwordKeyBytes)
}

func seedAdminUser(ctx context.Context, db *pgxpool.Pool, adminToken string) (string, error) {
	username := strings.TrimSpace(os.Getenv("SCAN_ADMIN_USERNAME"))
	if username == "" {
		username = "admin"
	}
	var count int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM admin_users`).Scan(&count); err != nil {
		return "", err
	}
	if count > 0 {
		return username, nil
	}
	initialPassword := os.Getenv("SCAN_ADMIN_PASSWORD")
	if initialPassword == "" {
		initialPassword = adminToken
	}
	passwordHash, err := hashPassword(initialPassword)
	if err != nil {
		return "", err
	}
	_, err = db.Exec(ctx, `INSERT INTO admin_users (username, password_hash, must_change_password)
		VALUES ($1, $2, false) ON CONFLICT (username) DO NOTHING`, username, passwordHash)
	if err != nil {
		return "", err
	}
	return username, nil
}

func (s *Server) resolveAdminUsername(ctx context.Context) string {
	preferred := strings.TrimSpace(s.defaultAdminUser)
	if preferred == "" {
		preferred = "admin"
	}
	if s.db == nil {
		return preferred
	}
	var username string
	if err := s.db.QueryRow(ctx, `SELECT username FROM admin_users WHERE username=$1`, preferred).Scan(&username); err == nil && username != "" {
		return username
	}
	if err := s.db.QueryRow(ctx, `SELECT username FROM admin_users ORDER BY created_at ASC, username ASC LIMIT 1`).Scan(&username); err == nil && username != "" {
		return username
	}
	return preferred
}

func (s *Server) authenticateAdmin(r *http.Request) (adminIdentity, bool) {
	if tokenMatches(r, s.adminHash) {
		return adminIdentity{
			Username: s.resolveAdminUsername(r.Context()),
			AuthMode: "token",
		}, true
	}
	if s.db == nil {
		return adminIdentity{}, false
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return adminIdentity{}, false
	}
	raw := strings.TrimSpace(cookie.Value)
	if len(raw) != 64 {
		return adminIdentity{}, false
	}
	if _, err := hex.DecodeString(raw); err != nil {
		return adminIdentity{}, false
	}
	tokenHash := sha256.Sum256([]byte(raw))
	var username string
	var mustChange bool
	var lastSeen time.Time
	err = s.db.QueryRow(r.Context(), `SELECT u.username, u.must_change_password, s.last_seen_at
		FROM admin_sessions s
		JOIN admin_users u ON u.username = s.username
		WHERE s.token_hash = $1 AND s.expires_at > now()`, tokenHash[:]).Scan(&username, &mustChange, &lastSeen)
	if err != nil {
		return adminIdentity{}, false
	}
	if time.Since(lastSeen) > time.Minute {
		_, _ = s.db.Exec(r.Context(), `UPDATE admin_sessions SET last_seen_at=now() WHERE token_hash=$1`, tokenHash[:])
	}
	return adminIdentity{
		Username:           username,
		AuthMode:           "session",
		MustChangePassword: mustChange,
		TokenHash:          tokenHash,
	}, true
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func validCookieCSRF(r *http.Request) bool {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
		if !strings.EqualFold(sfs, "same-origin") {
			return false
		}
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Host == "" || !matchesRequestHost(parsed.Host, r) {
			return false
		}
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Requested-With")), "XMLHttpRequest") {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "same-origin")
}

func matchesRequestHost(originHost string, r *http.Request) bool {
	if r.Host != "" && strings.EqualFold(originHost, r.Host) {
		return true
	}
	if xfHost := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); xfHost != "" {
		first := strings.TrimSpace(strings.Split(xfHost, ",")[0])
		if first != "" && strings.EqualFold(originHost, first) {
			return true
		}
	}
	return false
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(proto, "https")
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
		Secure:   isHTTPSRequest(r),
	})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		Secure:   isHTTPSRequest(r),
	})
}

func truncateUserAgent(ua string) string {
	ua = strings.TrimSpace(ua)
	if len(ua) > 256 {
		return ua[:256]
	}
	return ua
}

func (s *Server) loginHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Token    string `json:"token"`
	}
	if err := decodeJSONLimit(w, r, &req, 4096); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ip := clientIP(r)
	now := time.Now()
	if s.authRate.isBlocked(ip, now) {
		writeError(w, http.StatusTooManyRequests, "登录失败次数过多，请稍后再试")
		return
	}
	var username string
	var mustChange bool
	token := strings.TrimSpace(req.Token)
	if token != "" {
		got := sha256.Sum256([]byte(token))
		if subtle.ConstantTimeCompare(got[:], s.adminHash[:]) != 1 {
			s.authRate.recordFailure(ip, now)
			writeError(w, http.StatusUnauthorized, "访问令牌不正确")
			return
		}
		username = s.resolveAdminUsername(r.Context())
		if s.db != nil {
			_ = s.db.QueryRow(r.Context(), `SELECT must_change_password FROM admin_users WHERE username=$1`, username).Scan(&mustChange)
		}
	} else {
		username = strings.TrimSpace(req.Username)
		if username == "" || req.Password == "" {
			writeError(w, http.StatusBadRequest, "请输入用户名和密码")
			return
		}
		if s.db == nil {
			writeError(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		var storedHash string
		err := s.db.QueryRow(r.Context(), `SELECT password_hash, must_change_password FROM admin_users WHERE username=$1`, username).
			Scan(&storedHash, &mustChange)
		if errors.Is(err, pgx.ErrNoRows) {
			dummyPasswordWork(req.Password)
			s.authRate.recordFailure(ip, now)
			writeError(w, http.StatusUnauthorized, "用户名或密码错误")
			return
		} else if err != nil {
			writeError(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		if !verifyPassword(req.Password, storedHash) {
			s.authRate.recordFailure(ip, now)
			writeError(w, http.StatusUnauthorized, "用户名或密码错误")
			return
		}
	}
	if s.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	s.authRate.reset(ip)
	_, _ = s.db.Exec(r.Context(), `DELETE FROM admin_sessions WHERE expires_at <= now()`)
	rawToken := newToken()
	tokenHash := sha256.Sum256([]byte(rawToken))
	expiresAt := time.Now().UTC().Add(sessionTTL)
	if _, err := s.db.Exec(r.Context(), `INSERT INTO admin_sessions (token_hash, username, expires_at, user_agent)
		VALUES ($1, $2, $3, $4)`, tokenHash[:], username, expiresAt, truncateUserAgent(r.UserAgent())); err != nil {
		writeError(w, http.StatusServiceUnavailable, "创建登录会话失败")
		return
	}
	setSessionCookie(w, r, rawToken)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":        true,
		"username":             username,
		"auth_mode":            "session",
		"must_change_password": mustChange,
	})
}

func (s *Server) logoutHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cookie, err := r.Cookie(sessionCookieName)
	if err == nil && strings.TrimSpace(cookie.Value) != "" {
		if !tokenMatches(r, s.adminHash) && !validCookieCSRF(r) {
			writeError(w, http.StatusForbidden, "cross-site request rejected")
			return
		}
		if s.db != nil {
			hash := sha256.Sum256([]byte(strings.TrimSpace(cookie.Value)))
			_, _ = s.db.Exec(r.Context(), `DELETE FROM admin_sessions WHERE token_hash=$1`, hash[:])
		}
	}
	clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
}

func (s *Server) authMeHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	identity, ok := s.authenticateAdmin(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":        true,
		"username":             identity.Username,
		"auth_mode":            identity.AuthMode,
		"must_change_password": identity.MustChangePassword,
	})
}

func (s *Server) changePasswordHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	identity, ok := adminIdentityFromContext(r.Context())
	if !ok || identity.Username == "" {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSONLimit(w, r, &req, 4096); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.CurrentPassword == "" {
		writeError(w, http.StatusBadRequest, "请输入当前密码")
		return
	}
	if len(req.NewPassword) < 8 || len(req.NewPassword) > 256 {
		writeError(w, http.StatusBadRequest, "新密码长度须为 8 至 256 位")
		return
	}
	if s.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	var storedHash string
	if err := tx.QueryRow(r.Context(), `SELECT password_hash FROM admin_users WHERE username=$1 FOR UPDATE`, identity.Username).Scan(&storedHash); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	} else if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	if !verifyPassword(req.CurrentPassword, storedHash) {
		writeError(w, http.StatusBadRequest, "当前密码不正确")
		return
	}
	newHash, err := hashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "密码加密失败")
		return
	}
	if _, err := tx.Exec(r.Context(), `UPDATE admin_users SET password_hash=$2, must_change_password=false, updated_at=now() WHERE username=$1`, identity.Username, newHash); err != nil {
		writeError(w, http.StatusServiceUnavailable, "更新密码失败")
		return
	}
	if _, err := tx.Exec(r.Context(), `DELETE FROM admin_sessions WHERE username=$1`, identity.Username); err != nil {
		writeError(w, http.StatusServiceUnavailable, "撤销旧会话失败")
		return
	}
	var rotatedToken string
	if identity.AuthMode == "session" {
		rotatedToken = newToken()
		rotatedHash := sha256.Sum256([]byte(rotatedToken))
		expiresAt := time.Now().UTC().Add(sessionTTL)
		if _, err := tx.Exec(r.Context(), `INSERT INTO admin_sessions (token_hash, username, expires_at, user_agent)
			VALUES ($1, $2, $3, $4)`, rotatedHash[:], identity.Username, expiresAt, truncateUserAgent(r.UserAgent())); err != nil {
			writeError(w, http.StatusServiceUnavailable, "轮换登录会话失败")
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "保存密码失败")
		return
	}
	if rotatedToken != "" {
		setSessionCookie(w, r, rotatedToken)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"changed":  true,
		"username": identity.Username,
	})
}
