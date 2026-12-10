package handler

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Sydekse/authpad/internal/apptypes"
	"github.com/Sydekse/authpad/internal/domain/auth"
	"github.com/Sydekse/authpad/internal/security"
	"github.com/Sydekse/authpad/internal/service"
	"github.com/Sydekse/authpad/pkg/apierror"
	"github.com/google/uuid"
)

type SessionResponse struct {
	User         UserInfo       `json:"user"`
	Session      SessionInfo    `json:"session"`
	Token        string         `json:"token,omitempty"`
	Organization map[string]any `json:"organization,omitempty"`
	OrgRole      string         `json:"org_role,omitempty"`
}

type UserInfo struct {
	ID            string         `json:"id"`
	Email         string         `json:"email"`
	Name          string         `json:"name"`
	EmailVerified bool           `json:"email_verified"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}

type SessionInfo struct {
	ID        string `json:"id"`
	ExpiresAt string `json:"expires_at"`
}

// clientIP is the caller's address. X-Forwarded-For is trusted only when
// Security.TrustedProxyCIDRs is set and the peer is inside it.
func clientIP(r *http.Request, cfg *apptypes.AppConfig) string {
	var nets []*net.IPNet
	if cfg != nil {
		nets, _ = apptypes.ParseCIDRs(cfg.Security.TrustedProxyCIDRs)
	}
	return security.ClientIP(r, nets)
}

func getSessionToken(r *http.Request, cfg *apptypes.AppConfig) string {
	token, _ := sessionToken(r, cfg)
	return token
}

// sessionToken returns the session token and whether it came from the session
// cookie rather than an Authorization: Bearer header.
func sessionToken(r *http.Request, cfg *apptypes.AppConfig) (string, bool) {
	cookieName := cfg.Session.CookieName
	if cookieName == "" {
		cookieName = "session"
	}
	if c, _ := r.Cookie(cookieName); c != nil {
		return c.Value, true
	}
	if h := r.Header.Get("Authorization"); len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:]), false
	}
	return "", false
}

func setSessionCookie(w http.ResponseWriter, token string, cfg *apptypes.AppConfig, ttl ...time.Duration) {
	maxAge := int(cfg.Session.TTL.Seconds())
	if len(ttl) > 0 && ttl[0] > 0 {
		maxAge = int(ttl[0].Seconds())
	}
	if maxAge <= 0 {
		maxAge = 7 * 24 * 3600
	}
	cookieName := cfg.Session.CookieName
	if cookieName == "" {
		cookieName = "session"
	}
	cookie := &http.Cookie{
		Name:     cookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   cfg.Session.CookieSecure,
	}
	if cfg.Session.CookieDomain != "" {
		cookie.Domain = cfg.Session.CookieDomain
	}
	http.SetCookie(w, cookie)
}

func clearSessionCookie(w http.ResponseWriter, cfg *apptypes.AppConfig) {
	cookieName := cfg.Session.CookieName
	if cookieName == "" {
		cookieName = "session"
	}
	cookie := &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   cfg.Session.CookieSecure,
	}
	if cfg.Session.CookieDomain != "" {
		cookie.Domain = cfg.Session.CookieDomain
	}
	http.SetCookie(w, cookie)
}

func requireSession(w http.ResponseWriter, r *http.Request, authSvc *service.AuthService, cfg *apptypes.AppConfig) (*uuid.UUID, string, *service.AuthService, bool) {
	token := getSessionToken(r, cfg)
	if token == "" {
		apierror.UnauthorizedWithRedirect(w, cfg.Pages.SignInURL, r.URL.RequestURI(), "NO_SESSION", "No session token")
		return nil, "", authSvc, false
	}
	sess, err := authSvc.GetSessionByToken(r.Context(), token)
	if err != nil || sess == nil {
		apierror.UnauthorizedWithRedirect(w, cfg.Pages.SignInURL, r.URL.RequestURI(), "INVALID_SESSION", "Session expired or invalid")
		return nil, "", authSvc, false
	}
	if sess.MFAPending {
		apierror.Forbidden(w, "MFA_REQUIRED", "MFA verification required")
		return nil, "", authSvc, false
	}
	if newToken, _, err := authSvc.RotateSession(r.Context(), sess); err == nil && newToken != "" {
		setSessionCookie(w, newToken, cfg)
		token = newToken
	}
	id := sess.UserID
	return &id, token, authSvc, true
}

func requireFullSession(w http.ResponseWriter, r *http.Request, authSvc *service.AuthService, cfg *apptypes.AppConfig) (*uuid.UUID, *uuid.UUID, string, bool) {
	userID, token, _, ok := requireSession(w, r, authSvc, cfg)
	if !ok {
		return nil, nil, "", false
	}
	sess, err := authSvc.GetSessionByToken(r.Context(), token)
	if err != nil || sess == nil {
		apierror.Unauthorized(w, "INVALID_SESSION", "Session expired or invalid")
		return nil, nil, "", false
	}
	sid := sess.ID
	return userID, &sid, token, true
}

func requirePendingMFASession(w http.ResponseWriter, r *http.Request, authSvc *service.AuthService, cfg *apptypes.AppConfig) (*uuid.UUID, *uuid.UUID, string, bool) {
	token := getSessionToken(r, cfg)
	if token == "" {
		apierror.Unauthorized(w, "NO_SESSION", "No session token")
		return nil, nil, "", false
	}
	sess, err := authSvc.GetSessionByToken(r.Context(), token)
	if err != nil || sess == nil {
		apierror.Unauthorized(w, "INVALID_SESSION", "Session expired or invalid")
		return nil, nil, "", false
	}
	if !sess.MFAPending {
		apierror.BadRequest(w, "MFA_NOT_PENDING", "No MFA challenge is pending")
		return nil, nil, "", false
	}
	uid, sid := sess.UserID, sess.ID
	return &uid, &sid, token, true
}

func isServiceAuthorized(r *http.Request, cfg *apptypes.AppConfig) bool {
	key := strings.TrimSpace(r.Header.Get("X-Service-Key"))
	if key == "" {
		return false
	}
	for _, allowed := range cfg.Security.ServiceKeys {
		if allowed != "" && security.EqualSecret(key, allowed) {
			return true
		}
	}
	return false
}

// fullSession returns the caller's session, or nil when there is none or it
// still owes an MFA code.
func fullSession(r *http.Request, cfg *apptypes.AppConfig, authSvc *service.AuthService) *auth.Session {
	token := getSessionToken(r, cfg)
	if token == "" {
		return nil
	}
	sess, err := authSvc.GetSessionByToken(r.Context(), token)
	if err != nil || sess == nil || sess.MFAPending {
		return nil
	}
	return sess
}

func canAccessUser(r *http.Request, cfg *apptypes.AppConfig, authSvc *service.AuthService, idpSvc *service.IdPService, target uuid.UUID) bool {
	if isServiceAuthorized(r, cfg) {
		return true
	}
	sess := fullSession(r, cfg, authSvc)
	if sess == nil {
		return false
	}
	if sess.UserID == target {
		return true
	}
	if idpSvc == nil {
		return false
	}
	ok, _ := idpSvc.HasRole(r.Context(), sess.UserID, cfg.Security.AdminRoleName)
	return ok
}

func isAdmin(r *http.Request, cfg *apptypes.AppConfig, authSvc *service.AuthService, idpSvc *service.IdPService) (uuid.UUID, bool) {
	if isServiceAuthorized(r, cfg) {
		return uuid.Nil, true
	}
	sess := fullSession(r, cfg, authSvc)
	if sess == nil || idpSvc == nil {
		return uuid.Nil, false
	}
	ok, _ := idpSvc.HasRole(r.Context(), sess.UserID, cfg.Security.AdminRoleName)
	return sess.UserID, ok
}

func appendRedirect(base, returnTo string) string {
	if base == "" {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	if returnTo != "" {
		q := u.Query()
		q.Set("return_to", returnTo)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
