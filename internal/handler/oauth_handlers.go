package handler

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/Sydekse/authpad/internal/apptypes"
	"github.com/Sydekse/authpad/internal/security"
	"github.com/Sydekse/authpad/internal/service"
	"github.com/Sydekse/authpad/pkg/apierror"
	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"
)

type OAuthHandlers struct {
	OAuth *service.OAuthService
	Cfg   *apptypes.AppConfig
}

// oauthStateCookie holds "<state>.<PKCE code verifier>". The state ties a
// sign-in to the browser that started it, so a callback URL from someone
// else's sign-in cannot log this browser in.
const oauthStateCookie = "oauth_state"

func (h *OAuthHandlers) stateCookie(provider, value string, maxAge int) *http.Cookie {
	c := &http.Cookie{
		Name:     oauthStateCookie,
		Value:    value,
		Path:     h.OAuth.CallbackPath(provider),
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.Cfg.Session.CookieSecure,
	}
	if h.Cfg.Session.CookieDomain != "" {
		c.Domain = h.Cfg.Session.CookieDomain
	}
	return c
}

func (h *OAuthHandlers) fail(w http.ResponseWriter, r *http.Request) {
	if h.Cfg.Pages.ErrorURL != "" {
		http.Redirect(w, r, h.Cfg.Pages.ErrorURL+"?error=oauth_failed", http.StatusFound)
		return
	}
	apierror.BadRequest(w, "OAUTH_FAILED", "OAuth sign-in failed")
}

func (h *OAuthHandlers) OAuthInit(w http.ResponseWriter, r *http.Request) {
	provider := chi.URLParam(r, "provider")
	if provider != "google" && provider != "github" {
		apierror.BadRequest(w, "INVALID_PROVIDER", "Unknown OAuth provider")
		return
	}
	redirectURI := strings.TrimSpace(r.URL.Query().Get("redirect_uri"))
	if redirectURI == "" {
		redirectURI = strings.TrimSpace(r.URL.Query().Get("callbackUrl"))
	}
	if redirectURI == "" {
		redirectURI = h.Cfg.Pages.CallbackURL
	}
	if !security.RedirectAllowed(h.Cfg, redirectURI) {
		apierror.BadRequest(w, "INVALID_REDIRECT", "Redirect URI is not allowed")
		return
	}
	callbackBaseURL := getCallbackBaseURL(r)
	authURL, state, verifier, err := h.OAuth.AuthURL(r.Context(), provider, redirectURI, callbackBaseURL)
	if err != nil {
		log.Warn().Err(err).Str("provider", provider).Msg("oauth init")
		apierror.BadRequest(w, "OAUTH_CONFIG", "OAuth is not configured for this provider")
		return
	}
	http.SetCookie(w, h.stateCookie(provider, state+"."+verifier, int(service.OAuthStateTTL.Seconds())))
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (h *OAuthHandlers) OAuthCallback(w http.ResponseWriter, r *http.Request) {
	provider := chi.URLParam(r, "provider")
	if provider != "google" && provider != "github" {
		apierror.BadRequest(w, "INVALID_PROVIDER", "Unknown OAuth provider")
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if code == "" || state == "" {
		apierror.BadRequest(w, "MISSING_PARAMS", "Missing code or state")
		return
	}
	// Checked before the state is consumed, and a mismatch keeps the cookie, so
	// a forged callback cannot spend or break this browser's own sign-in.
	var cookieState, verifier string
	if c, _ := r.Cookie(oauthStateCookie); c != nil {
		cookieState, verifier, _ = strings.Cut(c.Value, ".")
	}
	if cookieState == "" || verifier == "" || !security.EqualSecret(cookieState, state) {
		log.Warn().Str("provider", provider).Msg("oauth callback: state was not issued to this browser")
		h.fail(w, r)
		return
	}
	http.SetCookie(w, h.stateCookie(provider, "", -1))
	callbackBaseURL := getCallbackBaseURL(r)
	ip := clientIP(r, h.Cfg)
	ua := r.Header.Get("User-Agent")
	redirectURI, result, err := h.OAuth.Callback(r.Context(), provider, code, state, verifier, callbackBaseURL, ip, ua)
	if err != nil {
		log.Warn().Err(err).Str("provider", provider).Msg("oauth callback")
		if errors.Is(err, service.ErrAccountLocked) {
			if h.Cfg.Pages.ErrorURL != "" {
				http.Redirect(w, r, h.Cfg.Pages.ErrorURL+"?error=account_locked", http.StatusFound)
				return
			}
			apierror.Forbidden(w, "ACCOUNT_LOCKED", "This account is locked. Contact an administrator.")
			return
		}
		h.fail(w, r)
		return
	}
	setSessionCookie(w, result.Token, h.Cfg)
	finalRedirect := redirectURI
	if result.MFARequired {
		if h.Cfg.Pages.SignInURL != "" {
			u, err := url.Parse(h.Cfg.Pages.SignInURL)
			if err == nil {
				q := u.Query()
				q.Set("mfa_required", "1")
				u.RawQuery = q.Encode()
				finalRedirect = u.String()
			}
		}
	}
	http.Redirect(w, r, finalRedirect, http.StatusFound)
}

func getCallbackBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = proto
	}
	return scheme + "://" + r.Host
}
