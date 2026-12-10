package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Sydekse/authpad/internal/apptypes"
	"github.com/Sydekse/authpad/internal/service"
	"github.com/Sydekse/authpad/pkg/apierror"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

type AuthHandlers struct {
	Account *service.AccountService
	Auth    *service.AuthService
	IdP     *service.IdPService
	MFA     *service.MFAService
	Email   apptypes.Mailer
	Audit   *service.AuditService
	Orgs    *service.OrgService
	Cfg     *apptypes.AppConfig
}

type signupRequest struct {
	Email            string         `json:"email"`
	Password         string         `json:"password"`
	Name             string         `json:"name"`
	Profile          map[string]any `json:"profile"`
	OrganizationName string         `json:"organization_name"`
	OrganizationSlug string         `json:"organization_slug"`
	OrgInviteToken   string         `json:"org_invite_token"`
}

type loginRequest struct {
	Email      string `json:"email"`
	Password   string `json:"password"`
	RememberMe bool   `json:"remember_me"`
}

type passwordResetRequestBody struct {
	Email string `json:"email"`
}

type passwordResetBody struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

func (h *AuthHandlers) Signup(w http.ResponseWriter, r *http.Request) {
	var req signupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest(w, "INVALID_BODY", "Invalid request body")
		return
	}
	profile := req.Profile
	if profile == nil {
		profile = map[string]any{}
	}
	if req.Name != "" {
		profile["name"] = req.Name
	}

	ip := clientIP(r, h.Cfg)
	ua := r.Header.Get("User-Agent")

	result, err := h.Account.CreateAccount(r.Context(), service.CreateAccountRequest{
		Email:    strings.TrimSpace(req.Email),
		Password: req.Password,
		Profile:  profile,
	}, ip, ua)
	if err != nil {
		if err == service.ErrEmailTaken {
			apierror.Conflict(w, "EMAIL_TAKEN", "An account with this email already exists")
			return
		}
		if err == service.ErrWeakPassword {
			apierror.BadRequest(w, "WEAK_PASSWORD", err.Error())
			return
		}
		apierror.BadRequest(w, "SIGNUP_FAILED", err.Error())
		return
	}

	var orgPayload map[string]any
	if h.Orgs != nil && h.Cfg.Tenancy.Enabled {
		org, orgRole, err := h.Orgs.CompleteOnSignup(r.Context(), result.UserID, req.OrganizationName, req.OrganizationSlug, req.OrgInviteToken)
		if err != nil {
			_ = h.Account.DeleteAccount(r.Context(), result.UserID, ip, ua)
			if errors.Is(err, service.ErrOrgRequired) {
				apierror.BadRequest(w, "ORG_REQUIRED", "Create or join an organization to finish signup")
				return
			}
			apierror.BadRequest(w, "ORG_FAILED", err.Error())
			return
		}
		if org != nil {
			if result.SessionID != uuid.Nil {
				_ = h.Orgs.SwitchActive(r.Context(), result.SessionID, result.UserID, org.ID)
			}
			orgPayload = map[string]any{"id": org.ID.String(), "slug": org.Slug, "name": org.Name, "org_role": orgRole}
		}
	}

	if h.Cfg.Email.RequireVerification {
		if token, err := h.Auth.CreateEmailVerificationToken(r.Context(), result.UserID); err == nil && h.Email != nil {
			_ = h.Email.SendEmailVerification(result.Email, service.BuildVerifyURL(h.Cfg.Pages, token))
		}
		// Do not log the user in until email is verified.
		if result.SessionID != uuid.Nil {
			_ = h.Auth.RevokeSession(r.Context(), result.SessionID)
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"ok":                    true,
			"email":                 result.Email,
			"requires_verification": true,
			"organization":          orgPayload,
		})
		return
	}

	setSessionCookie(w, result.Token, h.Cfg)
	resp := SessionResponse{
		User:    UserInfo{ID: result.UserID.String(), Email: result.Email, Name: result.Name},
		Session: SessionInfo{ID: result.SessionID.String(), ExpiresAt: result.ExpiresAt},
		Token:   result.Token,
	}
	if orgPayload != nil {
		resp.Organization = orgPayload
		if role, ok := orgPayload["org_role"].(string); ok {
			resp.OrgRole = role
		}
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (h *AuthHandlers) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest(w, "INVALID_BODY", "Invalid request body")
		return
	}

	user, err := h.Auth.ValidatePassword(r.Context(), strings.TrimSpace(req.Email), req.Password)
	if err != nil {
		if err == service.ErrEmailNotVerified {
			apierror.Forbidden(w, "EMAIL_NOT_VERIFIED", "Email verification required")
			return
		}
		if errors.Is(err, service.ErrAccountLocked) {
			apierror.Forbidden(w, "ACCOUNT_LOCKED", "This account is locked. Contact an administrator.")
			return
		}
		apierror.Unauthorized(w, "INVALID_CREDENTIALS", "Invalid email or password")
		return
	}
	needMFA := false
	if h.MFA != nil {
		if needMFA, err = h.MFA.UserHasMFA(r.Context(), user.ID); err != nil {
			apierror.Internal(w, "LOGIN_FAILED", "Could not check MFA factors")
			return
		}
	}

	ip := clientIP(r, h.Cfg)
	ua := r.Header.Get("User-Agent")
	ttl := h.Cfg.Session.TTL
	if req.RememberMe {
		ttl = h.Cfg.Session.RememberMeTTL
		if ttl <= 0 {
			ttl = 30 * 24 * time.Hour
		}
	}
	token, sess, err := h.Auth.CreateSessionWithTTL(r.Context(), user.ID, ip, ua, ttl, needMFA)
	if err != nil {
		apierror.Internal(w, "LOGIN_FAILED", "Could not create session")
		return
	}

	name := user.Email
	if h.IdP != nil {
		if profile, _ := h.IdP.GetProfile(r.Context(), user.ID); profile != nil {
			name = profile.Name
		}
	}

	if needMFA {
		setSessionCookie(w, token, h.Cfg, ttl)
		writeJSON(w, http.StatusOK, map[string]any{
			"mfa_required": true,
			"token":        token,
			"user":         UserInfo{ID: user.ID.String(), Email: user.Email, Name: name, EmailVerified: user.EmailVerified},
		})
		return
	}

	if h.Audit != nil {
		h.Audit.LogAuth(r.Context(), &user.ID, "login.success", ip, ua, map[string]any{"remember_me": req.RememberMe})
	}
	if h.Cfg.Hooks.OnLogin != nil {
		if err := h.Cfg.Hooks.OnLogin(r.Context(), user.ID); err != nil {
			_ = h.Auth.RevokeSession(r.Context(), sess.ID)
			apierror.Internal(w, "LOGIN_HOOK_FAILED", "Login hook failed")
			return
		}
	}

	setSessionCookie(w, token, h.Cfg, ttl)
	writeJSON(w, http.StatusOK, SessionResponse{
		User:    UserInfo{ID: user.ID.String(), Email: user.Email, Name: name, EmailVerified: user.EmailVerified},
		Session: SessionInfo{ID: sess.ID.String(), ExpiresAt: sess.ExpiresAt.Format(time.RFC3339)},
		Token:   token,
	})
}

func (h *AuthHandlers) PasswordResetRequest(w http.ResponseWriter, r *http.Request) {
	var req passwordResetRequestBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest(w, "INVALID_BODY", "Invalid request body")
		return
	}
	email := strings.TrimSpace(req.Email)
	if email == "" {
		apierror.BadRequest(w, "INVALID_EMAIL", "Email is required")
		return
	}
	token, err := h.Auth.CreatePasswordResetToken(r.Context(), email)
	if err != nil {
		apierror.Internal(w, "RESET_REQUEST_FAILED", "Could not process request")
		return
	}
	if token != "" && h.Email != nil {
		resetURL := service.BuildResetURL(h.Cfg.Pages, token)
		if err := h.Email.SendPasswordReset(email, resetURL); err != nil {
			log.Error().Err(err).Msg("password reset email failed")
		}
		if h.Cfg.Env != "production" {
			log.Info().Str("reset_link", resetURL).Msg("password reset token created")
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *AuthHandlers) PasswordReset(w http.ResponseWriter, r *http.Request) {
	var req passwordResetBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest(w, "INVALID_BODY", "Invalid request body")
		return
	}
	if strings.TrimSpace(req.Token) == "" {
		apierror.BadRequest(w, "INVALID_TOKEN", "Token is required")
		return
	}
	if err := h.Auth.ResetPassword(r.Context(), req.Token, req.NewPassword); err != nil {
		if err == service.ErrResetTokenInvalid || err == service.ErrNoPasswordCredential {
			apierror.BadRequest(w, "INVALID_OR_EXPIRED_TOKEN", "This reset link is invalid or has expired")
			return
		}
		if err == service.ErrWeakPassword {
			apierror.BadRequest(w, "WEAK_PASSWORD", err.Error())
			return
		}
		if err == service.ErrAccountInactive {
			apierror.Forbidden(w, "ACCOUNT_INACTIVE", "This account is not active")
			return
		}
		apierror.Internal(w, "RESET_FAILED", "Could not reset password")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type setPasswordBody struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// SetPassword lets a signed-in user set a password (accounts without one, on a
// recent session) or change it (current_password required). Other sessions are
// revoked. 204 on success.
func (h *AuthHandlers) SetPassword(w http.ResponseWriter, r *http.Request) {
	userID, token, _, ok := requireSession(w, r, h.Auth, h.Cfg)
	if !ok {
		return
	}
	sess, err := h.Auth.GetSessionByToken(r.Context(), token)
	if err != nil || sess == nil {
		apierror.Unauthorized(w, "INVALID_SESSION", "Session expired or invalid")
		return
	}
	var req setPasswordBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest(w, "INVALID_BODY", "Invalid request body")
		return
	}
	ip, ua := clientIP(r, h.Cfg), r.Header.Get("User-Agent")
	created, err := h.Auth.SetPassword(r.Context(), sess, req.CurrentPassword, req.NewPassword)
	if err != nil {
		reason := "error"
		switch {
		case errors.Is(err, service.ErrWeakPassword):
			reason = "weak_password"
			apierror.BadRequest(w, "WEAK_PASSWORD", err.Error())
		case errors.Is(err, service.ErrInvalidCredentials):
			reason = "invalid_current_password"
			apierror.BadRequest(w, "INVALID_CURRENT_PASSWORD", "Current password is not right")
		case errors.Is(err, service.ErrReauthRequired):
			reason = "reauth_required"
			apierror.Forbidden(w, "REAUTH_REQUIRED", "Sign in again, then set your password")
		case errors.Is(err, service.ErrEmailNotVerified):
			reason = "email_not_verified"
			apierror.Forbidden(w, "EMAIL_NOT_VERIFIED", "Email verification required")
		case errors.Is(err, service.ErrAccountInactive):
			reason = "inactive"
			apierror.Forbidden(w, "ACCOUNT_INACTIVE", "This account is not active")
		default:
			apierror.Internal(w, "SET_PASSWORD_FAILED", "Could not set password")
		}
		if h.Audit != nil {
			h.Audit.LogAuth(r.Context(), userID, "password.change.failed", ip, ua, map[string]any{"reason": reason})
		}
		return
	}
	if h.Audit != nil {
		action := "password.change"
		if created {
			action = "password.set"
		}
		h.Audit.LogAuth(r.Context(), userID, action, ip, ua, nil)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandlers) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		apierror.BadRequest(w, "INVALID_TOKEN", "Token is required")
		return
	}
	if err := h.Auth.VerifyEmail(r.Context(), token); err != nil {
		apierror.BadRequest(w, "INVALID_OR_EXPIRED_TOKEN", "Verification link is invalid or expired")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *AuthHandlers) ResendVerification(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apierror.BadRequest(w, "INVALID_BODY", "Invalid request body")
		return
	}
	emailAddr := strings.TrimSpace(body.Email)
	if emailAddr == "" {
		apierror.BadRequest(w, "INVALID_EMAIL", "Email is required")
		return
	}
	// Always return ok to avoid account enumeration.
	defer writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	user, err := h.Auth.GetUserByEmail(r.Context(), emailAddr)
	if err != nil || user == nil || user.EmailVerified {
		return
	}
	token, err := h.Auth.CreateEmailVerificationToken(r.Context(), user.ID)
	if err != nil || h.Email == nil {
		return
	}
	_ = h.Email.SendEmailVerification(user.Email, service.BuildVerifyURL(h.Cfg.Pages, token))
}

func (h *AuthHandlers) Logout(w http.ResponseWriter, r *http.Request) {
	token := getSessionToken(r, h.Cfg)
	if token != "" {
		if sess, _ := h.Auth.GetSessionByToken(r.Context(), token); sess != nil {
			_ = h.Auth.RevokeSession(r.Context(), sess.ID)
			if h.Audit != nil {
				h.Audit.LogAuth(r.Context(), &sess.UserID, "logout", clientIP(r, h.Cfg), r.Header.Get("User-Agent"), nil)
			}
		}
	}
	clearSessionCookie(w, h.Cfg)
	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandlers) LogoutAll(w http.ResponseWriter, r *http.Request) {
	token := getSessionToken(r, h.Cfg)
	if token != "" {
		if sess, _ := h.Auth.GetSessionByToken(r.Context(), token); sess != nil {
			_, _ = h.Auth.RevokeAllSessionsForUser(r.Context(), sess.UserID)
			if h.Audit != nil {
				h.Audit.LogAuth(r.Context(), &sess.UserID, "logout.all", clientIP(r, h.Cfg), r.Header.Get("User-Agent"), nil)
			}
		}
	}
	clearSessionCookie(w, h.Cfg)
	w.WriteHeader(http.StatusNoContent)
}

func (h *AuthHandlers) Session(w http.ResponseWriter, r *http.Request) {
	token, fromCookie := sessionToken(r, h.Cfg)
	if token == "" {
		apierror.UnauthorizedWithRedirect(w, h.Cfg.Pages.SignInURL, r.URL.RequestURI(), "NO_SESSION", "No session token")
		return
	}
	sess, err := h.Auth.GetSessionByToken(r.Context(), token)
	if err != nil || sess == nil {
		apierror.UnauthorizedWithRedirect(w, h.Cfg.Pages.SignInURL, r.URL.RequestURI(), "INVALID_SESSION", "Session expired or invalid")
		return
	}
	if sess.MFAPending {
		apierror.Forbidden(w, "MFA_REQUIRED", "MFA verification required")
		return
	}
	if newToken, _, err := h.Auth.RotateSession(r.Context(), sess); err == nil && newToken != "" {
		setSessionCookie(w, newToken, h.Cfg)
		token = newToken
	}
	out := map[string]any{
		"valid": true,
		"user":  map[string]string{"id": sess.UserID.String()},
		"session": map[string]any{
			"id":         sess.ID.String(),
			"created_at": sess.CreatedAt.Format(time.RFC3339),
			"expires_at": sess.ExpiresAt.Format(time.RFC3339),
		},
	}
	// A cookie token is HttpOnly so page script cannot read it; echoing it would undo that.
	if !fromCookie {
		out["token"] = token
	}
	if h.Orgs != nil {
		if payload := h.Orgs.ActivePayload(r.Context(), sess.UserID, sess.ActiveOrganizationID); payload != nil {
			out["organization"] = payload
			if role, ok := payload["org_role"].(string); ok {
				out["org_role"] = role
			}
		}
	} else if sess.ActiveOrganizationID != nil {
		out["organization"] = map[string]any{"id": sess.ActiveOrganizationID.String()}
	}
	writeJSON(w, http.StatusOK, out)
}
