package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Sydekse/authpad/internal/apptypes"
	"github.com/Sydekse/authpad/internal/domain/auth"
	auth_repo "github.com/Sydekse/authpad/internal/repository/auth"
	"github.com/Sydekse/authpad/internal/security"
	"github.com/google/uuid"
)

const (
	ProviderGoogle = "google"
	ProviderGitHub = "github"

	OAuthStateTTL = 10 * time.Minute
)

var (
	ErrProviderEmailUnverified = errors.New("provider has not verified the email address")
	ErrPublicSignupDisabled    = errors.New("public signup is disabled")
)

var (
	googleAuthURL   = "https://accounts.google.com/o/oauth2/v2/auth"
	googleTokenURL  = "https://oauth2.googleapis.com/token"
	googleUserURL   = "https://www.googleapis.com/oauth2/v2/userinfo"
	githubAuthURL   = "https://github.com/login/oauth/authorize"
	githubTokenURL  = "https://github.com/login/oauth/access_token"
	githubUserURL   = "https://api.github.com/user"
	githubEmailsURL = "https://api.github.com/user/emails"
)

// OAuthService handles OAuth initiate and callback flows.
type OAuthService struct {
	cfg        *apptypes.AppConfig
	authSvc    *AuthService
	idpSvc     *IdPService
	mfaSvc     *MFAService
	userRepo   *auth_repo.UserAuthRepo
	oauthRepo  *auth_repo.OAuthAccountRepo
	stateRepo  *auth_repo.OAuthStateRepo
	auditSvc   *AuditService
	orgSvc     *OrgService
	httpClient *http.Client
}

func NewOAuthService(cfg *apptypes.AppConfig, authSvc *AuthService, idpSvc *IdPService, mfaSvc *MFAService, userRepo *auth_repo.UserAuthRepo, oauthRepo *auth_repo.OAuthAccountRepo, stateRepo *auth_repo.OAuthStateRepo, auditSvc *AuditService, orgSvc *OrgService) *OAuthService {
	return &OAuthService{
		cfg:        cfg,
		authSvc:    authSvc,
		idpSvc:     idpSvc,
		mfaSvc:     mfaSvc,
		userRepo:   userRepo,
		oauthRepo:  oauthRepo,
		stateRepo:  stateRepo,
		auditSvc:   auditSvc,
		orgSvc:     orgSvc,
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}
}

// CallbackPath is the path the provider sends the browser back to.
func (s *OAuthService) CallbackPath(provider string) string {
	api := strings.TrimSuffix(s.cfg.APIBasePath, "/")
	if api == "" {
		api = "/api/v1"
	}
	if !strings.HasPrefix(api, "/") {
		api = "/" + api
	}
	return api + "/auth/oauth/" + provider + "/callback"
}

func (s *OAuthService) providerCallbackURL(callbackBaseURL, provider string) string {
	return strings.TrimSuffix(callbackBaseURL, "/") + s.CallbackPath(provider)
}

// AuthURL returns the provider authorization URL, its state, and the PKCE code
// verifier that Callback must be given, for the given redirect_uri (frontend URL).
func (s *OAuthService) AuthURL(ctx context.Context, provider, redirectURI, callbackBaseURL string) (authURL, state, codeVerifier string, err error) {
	redirectURI = strings.TrimSpace(redirectURI)
	if !security.RedirectAllowed(s.cfg, redirectURI) {
		return "", "", "", fmt.Errorf("redirect uri is not allowed")
	}
	verifierBytes := make([]byte, 32)
	if _, err := rand.Read(verifierBytes); err != nil {
		return "", "", "", err
	}
	codeVerifier = base64.RawURLEncoding.EncodeToString(verifierBytes)
	challenge := sha256.Sum256([]byte(codeVerifier))
	state, err = s.stateRepo.Create(ctx, redirectURI, OAuthStateTTL)
	if err != nil {
		return "", "", "", err
	}
	callbackURL := s.providerCallbackURL(callbackBaseURL, provider)

	switch provider {
	case ProviderGoogle:
		if s.cfg.OAuth.GoogleClientID == "" {
			return "", "", "", fmt.Errorf("google oauth not configured")
		}
		u, _ := url.Parse(googleAuthURL)
		q := u.Query()
		q.Set("client_id", s.cfg.OAuth.GoogleClientID)
		q.Set("redirect_uri", callbackURL)
		q.Set("response_type", "code")
		q.Set("scope", "openid email profile")
		q.Set("state", state)
		q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
		q.Set("code_challenge_method", "S256")
		u.RawQuery = q.Encode()
		return u.String(), state, codeVerifier, nil
	case ProviderGitHub:
		if s.cfg.OAuth.GitHubClientID == "" {
			return "", "", "", fmt.Errorf("github oauth not configured")
		}
		u, _ := url.Parse(githubAuthURL)
		q := u.Query()
		q.Set("client_id", s.cfg.OAuth.GitHubClientID)
		q.Set("redirect_uri", callbackURL)
		q.Set("scope", "user:email read:user")
		q.Set("state", state)
		q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
		q.Set("code_challenge_method", "S256")
		u.RawQuery = q.Encode()
		return u.String(), state, codeVerifier, nil
	default:
		return "", "", "", fmt.Errorf("unknown provider: %s", provider)
	}
}

// TokenAndUser holds session result for OAuth callback.
type TokenAndUser struct {
	Token       string
	SessionID   uuid.UUID
	ExpiresAt   time.Time
	MFARequired bool
}

// activeUser loads userID and fails unless the account may sign in.
func (s *OAuthService) activeUser(ctx context.Context, userID uuid.UUID) (*auth.UserAuth, error) {
	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if err := signInErr(u); err != nil {
		return nil, err
	}
	return u, nil
}

func (s *OAuthService) finishSession(ctx context.Context, userID uuid.UUID, ipAddress, userAgent string) (*TokenAndUser, error) {
	if _, err := s.activeUser(ctx, userID); err != nil {
		return nil, err
	}
	needMFA := false
	if s.mfaSvc != nil {
		var err error
		if needMFA, err = s.mfaSvc.UserHasMFA(ctx, userID); err != nil {
			return nil, err
		}
	}
	token, sess, err := s.authSvc.CreateSession(ctx, userID, ipAddress, userAgent, needMFA)
	if err != nil {
		return nil, err
	}
	out := &TokenAndUser{Token: token, SessionID: sess.ID, ExpiresAt: sess.ExpiresAt}
	if needMFA {
		out.MFARequired = true
		return out, nil
	}
	if s.cfg.Hooks.OnLogin != nil {
		if err := s.cfg.Hooks.OnLogin(ctx, userID); err != nil {
			_ = s.authSvc.RevokeSession(ctx, sess.ID)
			return nil, err
		}
	}
	return out, nil
}

// Callback exchanges code for token, fetches provider user, creates or links account, creates session.
func (s *OAuthService) Callback(ctx context.Context, provider, code, state, codeVerifier, callbackBaseURL, ipAddress, userAgent string) (redirectURI string, result *TokenAndUser, err error) {
	redirectURI, ok := s.stateRepo.Consume(ctx, state)
	if !ok {
		return "", nil, fmt.Errorf("invalid state")
	}
	if !security.RedirectAllowed(s.cfg, redirectURI) {
		return "", nil, fmt.Errorf("redirect uri is not allowed")
	}
	callbackURL := s.providerCallbackURL(callbackBaseURL, provider)

	var accessToken string
	var providerUserID, email, name, imageURL string

	switch provider {
	case ProviderGoogle:
		accessToken, err = s.exchangeGoogle(ctx, code, codeVerifier, callbackURL)
		if err != nil {
			return redirectURI, nil, err
		}
		providerUserID, email, name, imageURL, err = s.fetchGoogleUser(ctx, accessToken)
	case ProviderGitHub:
		accessToken, err = s.exchangeGitHub(ctx, code, codeVerifier, callbackURL)
		if err != nil {
			return redirectURI, nil, err
		}
		providerUserID, email, name, imageURL, err = s.fetchGitHubUser(ctx, accessToken)
	default:
		return redirectURI, nil, fmt.Errorf("unknown provider: %s", provider)
	}
	if err != nil {
		return redirectURI, nil, err
	}
	if providerUserID == "" || email == "" {
		return redirectURI, nil, fmt.Errorf("provider did not return user id or email")
	}

	// Find existing OAuth link
	existing, _ := s.oauthRepo.GetByProviderAndAccountID(ctx, provider, providerUserID)
	if existing != nil {
		u, err := s.activeUser(ctx, existing.UserID)
		if err != nil {
			return redirectURI, nil, err
		}
		if !u.EmailVerified {
			_ = s.authSvc.MarkEmailVerified(ctx, existing.UserID)
		}
		if s.cfg.Hooks.OnOAuthSignup != nil {
			roles, _ := s.idpSvc.GetRoleNames(ctx, existing.UserID)
			if len(roles) == 0 {
				userEmail := email
				if u.Email != "" {
					userEmail = u.Email
				}
				if err := s.cfg.Hooks.OnOAuthSignup(ctx, existing.UserID, userEmail, false); err != nil {
					return redirectURI, nil, err
				}
			}
		}
		result, err := s.finishSession(ctx, existing.UserID, ipAddress, userAgent)
		if err != nil {
			return redirectURI, nil, err
		}
		return redirectURI, result, nil
	}

	// Find existing user by email and link
	user, _ := s.userRepo.GetByEmail(ctx, email)
	if user != nil {
		// Whoever registered an unverified address never proved they own it.
		if !user.EmailVerified {
			return redirectURI, nil, ErrEmailNotVerified
		}
		if err := signInErr(user); err != nil {
			return redirectURI, nil, err
		}
		now := time.Now()
		oa := &auth.OAuthAccount{
			ID:                uuid.New(),
			UserID:            user.ID,
			Provider:          provider,
			ProviderAccountID: providerUserID,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if err := s.oauthRepo.Create(ctx, oa); err != nil {
			return redirectURI, nil, err
		}
		// Ensure IdP profile exists so GET /account does not 404
		profile, _ := s.idpSvc.GetProfile(ctx, user.ID)
		if profile == nil {
			profileName := name
			if profileName == "" {
				profileName = email
			}
			if err := s.idpSvc.CreateProfile(ctx, user.ID, apptypes.ProfileInput{Name: profileName}); err != nil {
				return redirectURI, nil, err
			}
		}
		if imageURL != "" {
			_ = s.idpSvc.UpdateProfile(ctx, user.ID, apptypes.ProfileInput{ImageURL: imageURL})
		}
		if s.cfg.Hooks.OnOAuthSignup != nil {
			if err := s.cfg.Hooks.OnOAuthSignup(ctx, user.ID, email, false); err != nil {
				return redirectURI, nil, err
			}
		}
		result, err := s.finishSession(ctx, user.ID, ipAddress, userAgent)
		if err != nil {
			return redirectURI, nil, err
		}
		return redirectURI, result, nil
	}

	if s.cfg.DisablePublicSignup {
		return redirectURI, nil, ErrPublicSignupDisabled
	}

	// Create new user + profile + oauth link + session
	userID := uuid.New()
	if err := s.authSvc.CreateUserAuth(ctx, userID, email); err != nil {
		return redirectURI, nil, err
	}
	// OAuth providers already verified the email address.
	_ = s.authSvc.MarkEmailVerified(ctx, userID)
	if name == "" {
		name = email
	}
	if err := s.idpSvc.CreateProfile(ctx, userID, apptypes.ProfileInput{Name: name}); err != nil {
		return redirectURI, nil, err
	}
	now := time.Now()
	oa := &auth.OAuthAccount{
		ID:                uuid.New(),
		UserID:            userID,
		Provider:          provider,
		ProviderAccountID: providerUserID,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := s.oauthRepo.Create(ctx, oa); err != nil {
		return redirectURI, nil, err
	}
	// Optionally update profile image from provider
	if imageURL != "" {
		_ = s.idpSvc.UpdateProfile(ctx, userID, apptypes.ProfileInput{ImageURL: imageURL})
	}
	if s.cfg.Hooks.OnOAuthSignup != nil {
		if err := s.cfg.Hooks.OnOAuthSignup(ctx, userID, email, true); err != nil {
			return redirectURI, nil, err
		}
	}
	result, err = s.finishSession(ctx, userID, ipAddress, userAgent)
	if err != nil {
		return redirectURI, nil, err
	}
	if err := s.completeTenancy(ctx, userID, name, email, result); err != nil {
		return redirectURI, nil, err
	}
	return redirectURI, result, nil
}

func (s *OAuthService) completeTenancy(ctx context.Context, userID uuid.UUID, name, email string, result *TokenAndUser) error {
	if s.orgSvc == nil || s.cfg == nil || !s.cfg.Tenancy.Enabled || !s.cfg.Tenancy.RequireOnSignup {
		return nil
	}
	orgName := strings.TrimSpace(name)
	if orgName == "" {
		orgName = strings.TrimSpace(email)
	}
	org, _, err := s.orgSvc.CompleteOnSignup(ctx, userID, orgName, "", "")
	if err != nil {
		return err
	}
	if org != nil && result != nil {
		return s.orgSvc.SwitchActive(ctx, result.SessionID, userID, org.ID)
	}
	return nil
}

func (s *OAuthService) exchangeGoogle(ctx context.Context, code, codeVerifier, callbackURL string) (string, error) {
	data := url.Values{}
	data.Set("code", code)
	data.Set("code_verifier", codeVerifier)
	data.Set("client_id", s.cfg.OAuth.GoogleClientID)
	data.Set("client_secret", s.cfg.OAuth.GoogleClientSecret)
	data.Set("redirect_uri", callbackURL)
	data.Set("grant_type", "authorization_code")
	req, _ := http.NewRequestWithContext(ctx, "POST", googleTokenURL, strings.NewReader(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("google token exchange: %s", string(body))
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	return out.AccessToken, nil
}

func (s *OAuthService) fetchGoogleUser(ctx context.Context, accessToken string) (id, email, name, imageURL string, err error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", googleUserURL, nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", "", "", "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", "", "", "", fmt.Errorf("google userinfo: %s", string(body))
	}
	var u struct {
		ID            string `json:"id"`
		Email         string `json:"email"`
		VerifiedEmail bool   `json:"verified_email"`
		Name          string `json:"name"`
		Picture       string `json:"picture"`
	}
	if err := json.Unmarshal(body, &u); err != nil {
		return "", "", "", "", err
	}
	if !u.VerifiedEmail {
		return "", "", "", "", ErrProviderEmailUnverified
	}
	return u.ID, u.Email, u.Name, u.Picture, nil
}

func (s *OAuthService) exchangeGitHub(ctx context.Context, code, codeVerifier, callbackURL string) (string, error) {
	data := url.Values{}
	data.Set("code", code)
	data.Set("code_verifier", codeVerifier)
	data.Set("client_id", s.cfg.OAuth.GitHubClientID)
	data.Set("client_secret", s.cfg.OAuth.GitHubClientSecret)
	data.Set("redirect_uri", callbackURL)
	req, _ := http.NewRequestWithContext(ctx, "POST", githubTokenURL, strings.NewReader(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("github token exchange: %s", string(body))
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	return out.AccessToken, nil
}

func (s *OAuthService) fetchGitHubUser(ctx context.Context, accessToken string) (id, email, name, imageURL string, err error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", githubUserURL, nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", "", "", "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", "", "", "", fmt.Errorf("github user: %s", string(body))
	}
	var u struct {
		ID     int    `json:"id"`
		Login  string `json:"login"`
		Name   string `json:"name"`
		Avatar string `json:"avatar_url"`
	}
	if err := json.Unmarshal(body, &u); err != nil {
		return "", "", "", "", err
	}
	idStr := fmt.Sprintf("%d", u.ID)
	name = u.Name
	if name == "" {
		name = u.Login
	}
	imageURL = u.Avatar
	// The /user email says nothing about verification, so only /user/emails is used.
	email, err = s.fetchGitHubVerifiedEmail(ctx, accessToken)
	if err != nil {
		return "", "", "", "", err
	}
	return idStr, email, name, imageURL, nil
}

// fetchGitHubVerifiedEmail returns the primary address when GitHub has verified
// it, otherwise the first verified one.
func (s *OAuthService) fetchGitHubVerifiedEmail(ctx context.Context, accessToken string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", githubEmailsURL, nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("github emails: %s", string(body))
	}
	var list []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return "", err
	}
	verified := ""
	for _, e := range list {
		if !e.Verified || e.Email == "" {
			continue
		}
		if e.Primary {
			return e.Email, nil
		}
		if verified == "" {
			verified = e.Email
		}
	}
	if verified == "" {
		return "", ErrProviderEmailUnverified
	}
	return verified, nil
}
