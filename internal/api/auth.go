package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "request_engine_session"
	sessionLifetime   = 12 * time.Hour
	loginWindow       = 15 * time.Minute
	loginMaxAttempts  = 5
	passwordRounds    = 310000
)

var (
	defaultPasswordSalt, _ = hex.DecodeString("857cc12c07fa712088cbafccfb95fd0d")
	defaultPasswordHash, _ = hex.DecodeString("a10c1f6a5deac95e4756535ec3cf7a4ccd531329f8ccadaece7475d994227ca1")
)

type AuthManager struct {
	username      string
	passwordSalt  []byte
	passwordHash  []byte
	secureCookies bool

	sessionsMu  sync.RWMutex
	sessions    map[[32]byte]authSession
	loginCSRFMu sync.Mutex
	loginCSRF   map[[32]byte]time.Time
	limitsMu    sync.Mutex
	limits      map[string]loginLimit
}

type authSession struct {
	csrf      string
	expiresAt time.Time
}

type loginLimit struct {
	started time.Time
	count   int
}

type authSessionContextKey struct{}

func NewAuthManager(username, password string, secureCookies bool) (*AuthManager, error) {
	if strings.TrimSpace(username) == "" {
		username = "admin"
	}
	a := &AuthManager{username: username, secureCookies: secureCookies, sessions: make(map[[32]byte]authSession), loginCSRF: make(map[[32]byte]time.Time), limits: make(map[string]loginLimit)}
	if password == "" {
		a.passwordSalt = append([]byte(nil), defaultPasswordSalt...)
		a.passwordHash = append([]byte(nil), defaultPasswordHash...)
		return a, nil
	}
	a.passwordSalt = make([]byte, 16)
	if _, err := rand.Read(a.passwordSalt); err != nil {
		return nil, err
	}
	a.passwordHash = pbkdf2SHA256([]byte(password), a.passwordSalt, passwordRounds, sha256.Size)
	return a, nil
}

func (a *AuthManager) newLoginCSRF() string {
	token := randomToken()
	key := sha256.Sum256([]byte(token))
	now := time.Now()
	a.loginCSRFMu.Lock()
	for existing, expiry := range a.loginCSRF {
		if !now.Before(expiry) {
			delete(a.loginCSRF, existing)
		}
	}
	if len(a.loginCSRF) >= 4096 {
		var oldestKey [32]byte
		var oldest time.Time
		for existing, expiry := range a.loginCSRF {
			if oldest.IsZero() || expiry.Before(oldest) {
				oldestKey, oldest = existing, expiry
			}
		}
		delete(a.loginCSRF, oldestKey)
	}
	a.loginCSRF[key] = now.Add(15 * time.Minute)
	a.loginCSRFMu.Unlock()
	return token
}

func (a *AuthManager) login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	remote := remoteKey(r)
	if !a.allowLogin(remote) {
		w.Header().Set("Retry-After", "900")
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	if !a.validLoginCSRF(r.Header.Get("X-CSRF-Token")) {
		writeError(w, http.StatusForbidden, "login security token is missing or invalid")
		return
	}
	if !isJSONRequest(r) {
		writeError(w, http.StatusUnsupportedMediaType, "login requires a JSON request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	var credentials struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credentials); err != nil {
		writeError(w, http.StatusBadRequest, "invalid login request")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		writeError(w, http.StatusBadRequest, "login request must contain one JSON object")
		return
	}
	if credentials.Password == "" || len(credentials.Password) > 1024 {
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	derived := pbkdf2SHA256([]byte(credentials.Password), a.passwordSalt, passwordRounds, len(a.passwordHash))
	userOK := subtle.ConstantTimeCompare([]byte(credentials.Username), []byte(a.username))
	passOK := subtle.ConstantTimeCompare(derived, a.passwordHash)
	if userOK&passOK != 1 {
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	a.clearLoginLimit(remote)
	sessionToken := randomToken()
	csrf := randomToken()
	key := sha256.Sum256([]byte(sessionToken))
	now := time.Now()
	a.sessionsMu.Lock()
	a.pruneSessionsLocked(now)
	if len(a.sessions) >= 4096 {
		a.sessionsMu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "session capacity reached; try again later")
		return
	}
	a.sessions[key] = authSession{csrf: csrf, expiresAt: now.Add(sessionLifetime)}
	a.sessionsMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: sessionToken, Path: "/", Expires: now.Add(sessionLifetime), MaxAge: int(sessionLifetime.Seconds()), Secure: a.secure(r), HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "authenticated"})
}

func (a *AuthManager) sessionForRequest(r *http.Request) (authSession, [32]byte, bool) {
	var zero [32]byte
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return authSession{}, zero, false
	}
	key := sha256.Sum256([]byte(cookie.Value))
	now := time.Now()
	a.sessionsMu.RLock()
	session, ok := a.sessions[key]
	a.sessionsMu.RUnlock()
	if !ok || !now.Before(session.expiresAt) {
		if ok {
			a.sessionsMu.Lock()
			delete(a.sessions, key)
			a.sessionsMu.Unlock()
		}
		return authSession{}, zero, false
	}
	return session, key, true
}

func (a *AuthManager) requireAPI(csrf bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, key, ok := a.sessionForRequest(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if csrf && (!sameOrigin(r) || !secureEqual(session.csrf, r.Header.Get("X-CSRF-Token"))) {
			writeError(w, http.StatusForbidden, "request security token is missing or invalid")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), authSessionContextKey{}, key)))
	}
}

func authSessionKey(r *http.Request) [32]byte {
	key, _ := r.Context().Value(authSessionContextKey{}).([32]byte)
	return key
}

func (a *AuthManager) logout(w http.ResponseWriter, r *http.Request) {
	key := authSessionKey(r)
	a.sessionsMu.Lock()
	delete(a.sessions, key)
	a.sessionsMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "", Path: "/", Expires: time.Unix(1, 0), MaxAge: -1, Secure: a.secure(r), HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (a *AuthManager) allowLogin(remote string) bool {
	now := time.Now()
	a.limitsMu.Lock()
	defer a.limitsMu.Unlock()
	if len(a.limits) >= 4096 {
		for key, value := range a.limits {
			if now.Sub(value.started) >= loginWindow {
				delete(a.limits, key)
			}
		}
	}
	value, exists := a.limits[remote]
	if !exists {
		if len(a.limits) >= 4096 {
			return false
		}
		value = loginLimit{started: now}
	}
	if now.Sub(value.started) >= loginWindow {
		value = loginLimit{started: now}
	}
	if value.count >= loginMaxAttempts {
		a.limits[remote] = value
		return false
	}
	value.count++
	a.limits[remote] = value
	return true
}

func (a *AuthManager) clearLoginLimit(remote string) {
	a.limitsMu.Lock()
	delete(a.limits, remote)
	a.limitsMu.Unlock()
}

func (a *AuthManager) validLoginCSRF(token string) bool {
	if len(token) != 43 {
		return false
	}
	key := sha256.Sum256([]byte(token))
	now := time.Now()
	a.loginCSRFMu.Lock()
	expires, ok := a.loginCSRF[key]
	if ok && !now.Before(expires) {
		delete(a.loginCSRF, key)
		ok = false
	}
	a.loginCSRFMu.Unlock()
	return ok
}

func (a *AuthManager) pruneSessionsLocked(now time.Time) {
	for key, session := range a.sessions {
		if !now.Before(session.expiresAt) {
			delete(a.sessions, key)
		}
	}
}

func (a *AuthManager) secure(r *http.Request) bool { return a.secureCookies || r.TLS != nil }

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	wantScheme := "http"
	if r.TLS != nil {
		wantScheme = "https"
	}
	return strings.EqualFold(u.Host, r.Host) && strings.EqualFold(u.Scheme, wantScheme)
}

func secureEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomToken() string {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		panic("secure random source unavailable: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(value[:])
}

func remoteKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func isJSONRequest(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]), "application/json")
}

func pbkdf2SHA256(password, salt []byte, rounds, keyLength int) []byte {
	const hashLength = sha256.Size
	blocks := (keyLength + hashLength - 1) / hashLength
	key := make([]byte, 0, blocks*hashLength)
	var index [4]byte
	for block := 1; block <= blocks; block++ {
		index[0] = byte(block >> 24)
		index[1] = byte(block >> 16)
		index[2] = byte(block >> 8)
		index[3] = byte(block)
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(salt)
		_, _ = mac.Write(index[:])
		u := mac.Sum(nil)
		result := append([]byte(nil), u...)
		for i := 1; i < rounds; i++ {
			mac = hmac.New(sha256.New, password)
			_, _ = mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range result {
				result[j] ^= u[j]
			}
		}
		key = append(key, result...)
	}
	return key[:keyLength]
}
