package service

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
	"unicode"

	"github.com/Sydekse/authpad/internal/apptypes"
	"github.com/Sydekse/authpad/internal/domain/auth"
	auth_repo "github.com/Sydekse/authpad/internal/repository/auth"
	"github.com/Sydekse/authpad/internal/security"
	"github.com/google/uuid"
)

var (
	ErrInvalidCredentials   = errors.New("invalid credentials")
	ErrUserNotFound         = errors.New("user not found")
	ErrSessionNotFound      = errors.New("session not found")
	ErrResetTokenInvalid    = errors.New("reset token invalid or expired")
	ErrNoPasswordCredential = errors.New("user has no password credential")
	ErrEmailNotVerified     = errors.New("email not verified")
	ErrVerifyTokenInvalid   = errors.New("verification token invalid or expired")
	ErrWeakPassword         = errors.New("password does not meet policy")
	ErrAccountLocked        = errors.New("account locked")
	ErrAccountNotLocked     = errors.New("account is not locked")
	ErrReauthRequired       = errors.New("recent sign-in required")
	ErrAccountInactive      = errors.New("account is not active")
	ErrInvalidEmail         = errors.New("invalid email")
)

// StaffFunc reports whether a user should receive the shorter staff idle timeout.
type StaffFunc func(ctx context.Context, userID uuid.UUID) (bool, error)

// AuthService handles authentication (Auth DB only).
type AuthService struct {
	userRepo            *auth_repo.UserAuthRepo
	credRepo            *auth_repo.CredentialRepo
	sessionRepo         *auth_repo.SessionRepo
	resetTokenRepo      *auth_repo.PasswordResetTokenRepo
	verifyRepo          *auth_repo.EmailVerificationRepo
	factorRepo          *auth_repo.FactorRepo
	password            *security.PasswordService
	sessionCfg          apptypes.SessionConfig
	passwordPolicy      apptypes.PasswordPolicy
	requireVerification bool
	resetTokenTTL       time.Duration
	staff               StaffFunc
}

func NewAuthService(
	userRepo *auth_repo.UserAuthRepo,
	credRepo *auth_repo.CredentialRepo,
	sessionRepo *auth_repo.SessionRepo,
	resetTokenRepo *auth_repo.PasswordResetTokenRepo,
	verifyRepo *auth_repo.EmailVerificationRepo,
	factorRepo *auth_repo.FactorRepo,
	password *security.PasswordService,
	sessionCfg apptypes.SessionConfig,
	passwordPolicy apptypes.PasswordPolicy,
	requireVerification bool,
) *AuthService {
	if sessionCfg.TTL == 0 {
		sessionCfg.TTL = 7 * 24 * time.Hour
	}
	return &AuthService{
		userRepo:            userRepo,
		credRepo:            credRepo,
		sessionRepo:         sessionRepo,
		resetTokenRepo:      resetTokenRepo,
		verifyRepo:          verifyRepo,
		factorRepo:          factorRepo,
		password:            password,
		sessionCfg:          sessionCfg,
		passwordPolicy:      passwordPolicy,
		requireVerification: requireVerification,
		resetTokenTTL:       PasswordResetTTL,
	}
}

func (s *AuthService) ValidatePasswordPolicy(password string) error {
	if len(password) < s.passwordPolicy.MinLength {
		return fmt.Errorf("%w: minimum length is %d", ErrWeakPassword, s.passwordPolicy.MinLength)
	}
	var upper, lower, number, special bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsNumber(r):
			number = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			special = true
		}
	}
	if s.passwordPolicy.RequireUppercase && !upper {
		return fmt.Errorf("%w: requires uppercase letter", ErrWeakPassword)
	}
	if s.passwordPolicy.RequireLowercase && !lower {
		return fmt.Errorf("%w: requires lowercase letter", ErrWeakPassword)
	}
	if s.passwordPolicy.RequireNumber && !number {
		return fmt.Errorf("%w: requires number", ErrWeakPassword)
	}
	if s.passwordPolicy.RequireSpecial && !special {
		return fmt.Errorf("%w: requires special character", ErrWeakPassword)
	}
	return nil
}

func (s *AuthService) CreateUserAuth(ctx context.Context, userID uuid.UUID, email string) error {
	now := time.Now()
	u := &auth.UserAuth{
		ID:            userID,
		Email:         email,
		EmailVerified: false,
		Status:        "active",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	return s.userRepo.Create(ctx, u)
}

// SetStaffFunc classifies users when a session is created. Nil means nobody is staff.
func (s *AuthService) SetStaffFunc(fn StaffFunc) {
	if s == nil {
		return
	}
	s.staff = fn
}

// SetStatus sets users_auth.status. Allowed: active, suspended, pending_deletion, locked.
// Any status but active also revokes every session of the user.
func (s *AuthService) SetStatus(ctx context.Context, userID uuid.UUID, status string) error {
	switch status {
	case "active", "suspended", "pending_deletion", "locked":
	default:
		return fmt.Errorf("invalid status %q", status)
	}
	if err := s.userRepo.UpdateStatus(ctx, userID, status, nil); err != nil {
		return err
	}
	if status == "active" {
		return nil
	}
	_, err := s.sessionRepo.RevokeAllForUser(ctx, userID)
	return err
}

// signInErr reports why u may not sign in or keep a session, or nil when it is active.
func signInErr(u *auth.UserAuth) error {
	switch {
	case u == nil:
		return ErrUserNotFound
	case u.Status == "active":
		return nil
	case u.Status == "locked":
		return ErrAccountLocked
	default:
		return ErrAccountInactive
	}
}

// LockUser marks the account locked and revokes every session.
func (s *AuthService) LockUser(ctx context.Context, userID uuid.UUID) error {
	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil || u.DeletedAt != nil {
		return ErrUserNotFound
	}
	return s.SetStatus(ctx, userID, "locked")
}

// UnlockUser returns a locked account to active. It does not clear suspension.
func (s *AuthService) UnlockUser(ctx context.Context, userID uuid.UUID) error {
	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return err
	}
	if u == nil || u.DeletedAt != nil {
		return ErrUserNotFound
	}
	if u.Status != "locked" {
		return ErrAccountNotLocked
	}
	return s.SetStatus(ctx, userID, "active")
}

// ImportCredential stores an already-encoded password hash (argon2id or bcrypt) without rehashing.
func (s *AuthService) ImportCredential(ctx context.Context, userID uuid.UUID, passwordHash string) error {
	if strings.TrimSpace(passwordHash) == "" {
		return ErrInvalidCredentials
	}
	now := time.Now()
	version := 2
	if strings.HasPrefix(passwordHash, "$2") {
		version = 1
	}
	c := &auth.Credential{
		ID:             uuid.New(),
		UserID:         userID,
		CredentialType: "password",
		PasswordHash:   passwordHash,
		HashVersion:    version,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	return s.credRepo.Create(ctx, c)
}

func (s *AuthService) CreateCredential(ctx context.Context, userID uuid.UUID, plainPassword string) error {
	if err := s.ValidatePasswordPolicy(plainPassword); err != nil {
		return err
	}
	hash, err := s.password.Hash(plainPassword)
	if err != nil {
		return err
	}
	now := time.Now()
	c := &auth.Credential{
		ID:             uuid.New(),
		UserID:         userID,
		CredentialType: "password",
		PasswordHash:   hash,
		HashVersion:    2,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	return s.credRepo.Create(ctx, c)
}

func (s *AuthService) ValidatePassword(ctx context.Context, email, password string) (*auth.UserAuth, error) {
	u, err := s.userRepo.GetByEmail(ctx, email)
	if err != nil || u == nil {
		return nil, ErrInvalidCredentials
	}
	cred, err := s.credRepo.GetByUserID(ctx, u.ID)
	if err != nil || cred == nil {
		return nil, ErrInvalidCredentials
	}
	ok, err := s.password.Verify(password, cred.PasswordHash)
	if err != nil || !ok {
		return nil, ErrInvalidCredentials
	}
	if u.Status == "locked" {
		return nil, ErrAccountLocked
	}
	if u.Status != "active" {
		return nil, ErrInvalidCredentials
	}
	if s.requireVerification && !u.EmailVerified {
		return nil, ErrEmailNotVerified
	}
	return u, nil
}

func (s *AuthService) GetUserByEmail(ctx context.Context, email string) (*auth.UserAuth, error) {
	return s.userRepo.GetByEmail(ctx, email)
}

func (s *AuthService) MarkEmailVerified(ctx context.Context, userID uuid.UUID) error {
	return s.userRepo.SetEmailVerified(ctx, userID)
}

func (s *AuthService) CreateSession(ctx context.Context, userID uuid.UUID, ipAddress, userAgent string, mfaPending bool) (token string, sess *auth.Session, err error) {
	return s.CreateSessionWithTTL(ctx, userID, ipAddress, userAgent, s.sessionCfg.TTL, mfaPending)
}

// CreateSessionWithTTL creates a session that expires after ttl.
// Pass Session.RememberMeTTL for "remember me" logins (typically 30 days).
// An mfaPending session is inserted pending, so no full session ever exists
// for a user who still owes an MFA code.
func (s *AuthService) CreateSessionWithTTL(ctx context.Context, userID uuid.UUID, ipAddress, userAgent string, ttl time.Duration, mfaPending bool) (token string, sess *auth.Session, err error) {
	token, err = security.GenerateOpaqueToken()
	if err != nil {
		return "", nil, err
	}
	tokenHash := security.HashToken(token)
	now := time.Now()
	if ttl <= 0 {
		ttl = s.sessionCfg.TTL
	}
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	expiresAt := now.Add(ttl)
	// Cap by MaxLifetime unless the requested TTL is explicitly longer (remember-me).
	if s.sessionCfg.MaxLifetime > 0 && ttl <= s.sessionCfg.MaxLifetime && expiresAt.After(now.Add(s.sessionCfg.MaxLifetime)) {
		expiresAt = now.Add(s.sessionCfg.MaxLifetime)
	}
	staff, err := s.sessionIsStaff(ctx, userID)
	if err != nil {
		return "", nil, err
	}
	sess = &auth.Session{
		ID:           uuid.New(),
		UserID:       userID,
		TokenHash:    tokenHash,
		IPAddress:    ipAddress,
		UserAgent:    userAgent,
		CreatedAt:    now,
		ExpiresAt:    expiresAt,
		LastActiveAt: now,
		Revoked:      false,
		MFAPending:   mfaPending,
		Staff:        staff,
	}
	if err := s.sessionRepo.Create(ctx, sess); err != nil {
		return "", nil, err
	}
	return token, sess, nil
}

// IssueSession starts a session for a user the caller has already verified.
// It refuses a user who is missing or not active. mfaPending leaves the session
// waiting for its MFA code.
func (s *AuthService) IssueSession(ctx context.Context, userID uuid.UUID, ipAddress, userAgent string, mfaPending bool) (string, *auth.Session, error) {
	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return "", nil, err
	}
	if err := signInErr(u); err != nil {
		return "", nil, err
	}
	return s.CreateSession(ctx, userID, ipAddress, userAgent, mfaPending)
}

// SetEmail changes a user's email and verified flag. The email is trimmed, as at signup.
// An address another account uses returns ErrEmailTaken.
func (s *AuthService) SetEmail(ctx context.Context, userID uuid.UUID, email string, verified bool) error {
	email = strings.TrimSpace(email)
	if addr, err := mail.ParseAddress(email); err != nil || addr.Address != email || len(email) > 255 {
		return ErrInvalidEmail
	}
	other, err := s.userRepo.GetByEmail(ctx, email)
	if err != nil {
		return err
	}
	if other != nil && other.ID != userID {
		return ErrEmailTaken
	}
	updated, err := s.userRepo.UpdateEmail(ctx, userID, email, verified)
	if isUniqueViolation(err) {
		return ErrEmailTaken
	}
	if err != nil {
		return err
	}
	if !updated {
		return ErrUserNotFound
	}
	return nil
}

func (s *AuthService) GetUserByID(ctx context.Context, id uuid.UUID) (*auth.UserAuth, error) {
	return s.userRepo.GetByID(ctx, id)
}

func (s *AuthService) GetSessionByToken(ctx context.Context, token string) (*auth.Session, error) {
	tokenHash := security.HashToken(token)
	sess, err := s.sessionRepo.GetByTokenHash(ctx, tokenHash)
	if err != nil {
		return nil, err
	}
	if sess == nil {
		return nil, ErrSessionNotFound
	}
	u, err := s.userRepo.GetByID(ctx, sess.UserID)
	if err != nil {
		return nil, err
	}
	if err := signInErr(u); err != nil {
		_ = s.sessionRepo.RevokeByID(ctx, sess.ID)
		if errors.Is(err, ErrAccountLocked) {
			return nil, err
		}
		return nil, ErrSessionNotFound
	}
	// Remember-me sessions (≈30d lifetime) ignore the normal idle timeout.
	// Staff sessions still use StaffIdleTimeout.
	rememberMe := sess.ExpiresAt.Sub(sess.CreatedAt) >= 20*24*time.Hour
	if limit := sessionIdleLimit(s.sessionCfg, sess.Staff, rememberMe); limit > 0 && time.Since(sess.LastActiveAt) > limit {
		_ = s.sessionRepo.RevokeByID(ctx, sess.ID)
		return nil, ErrSessionNotFound
	}
	if !rememberMe && s.sessionCfg.MaxLifetime > 0 && time.Since(sess.CreatedAt) > s.sessionCfg.MaxLifetime {
		_ = s.sessionRepo.RevokeByID(ctx, sess.ID)
		return nil, ErrSessionNotFound
	}
	_ = s.sessionRepo.UpdateLastActive(ctx, sess.ID)
	return sess, nil
}

func (s *AuthService) RotateSession(ctx context.Context, sess *auth.Session) (string, *auth.Session, error) {
	if s.sessionCfg.RotateInterval <= 0 {
		return "", sess, nil
	}
	if time.Since(sess.CreatedAt) < s.sessionCfg.RotateInterval {
		return "", sess, nil
	}
	token, err := security.GenerateOpaqueToken()
	if err != nil {
		return "", nil, err
	}
	expiresAt := time.Now().Add(s.sessionCfg.TTL)
	if err := s.sessionRepo.RotateToken(ctx, sess.ID, security.HashToken(token), expiresAt); err != nil {
		return "", nil, err
	}
	sess.ExpiresAt = expiresAt
	return token, sess, nil
}

// IssueSessionToken replaces the bearer token of a live session with a fresh
// one and returns it. The previous token stops working. Expiry is unchanged.
// Used by the magic-link code exchange, which never has the original token
// (only its hash is stored).
func (s *AuthService) IssueSessionToken(ctx context.Context, sessionID uuid.UUID) (token string, userID uuid.UUID, expiresAt time.Time, mfaPending bool, err error) {
	token, err = security.GenerateOpaqueToken()
	if err != nil {
		return "", uuid.Nil, time.Time{}, false, err
	}
	userID, expiresAt, mfaPending, ok, err := s.sessionRepo.IssueToken(ctx, sessionID, security.HashToken(token))
	if err != nil {
		return "", uuid.Nil, time.Time{}, false, err
	}
	if !ok {
		return "", uuid.Nil, time.Time{}, false, ErrSessionNotFound
	}
	return token, userID, expiresAt, mfaPending, nil
}

func (s *AuthService) RevokeSession(ctx context.Context, sessionID uuid.UUID) error {
	return s.sessionRepo.RevokeByID(ctx, sessionID)
}

func (s *AuthService) RevokeAllSessionsForUser(ctx context.Context, userID uuid.UUID) (int64, error) {
	return s.sessionRepo.RevokeAllForUser(ctx, userID)
}

func (s *AuthService) ListSessions(ctx context.Context, userID uuid.UUID) ([]auth.Session, error) {
	return s.sessionRepo.ListByUserID(ctx, userID)
}

// HasPassword reports whether the user has a password credential.
func (s *AuthService) HasPassword(ctx context.Context, userID uuid.UUID) (bool, error) {
	cred, err := s.credRepo.GetByUserID(ctx, userID)
	return cred != nil, err
}

// PasswordSetMaxSessionAge is how fresh a session must be to add a first
// password to an account that has none. A first password needs no current
// password, so an old (possibly stolen) session must not be enough: the user
// signs in again (magic link) and sets it right away.
const PasswordSetMaxSessionAge = 30 * time.Minute

// SetPassword sets or changes the password of the user behind sess. An account
// that already has a password must present it (currentPassword). An account
// without one (magic-link or OAuth sign-up) may set one only when its address is
// verified and sess is recent (PasswordSetMaxSessionAge). On success every other
// session of the user is revoked; sess stays signed in. No email is sent.
// Returns created=true when a new credential was added.
func (s *AuthService) SetPassword(ctx context.Context, sess *auth.Session, currentPassword, newPassword string) (created bool, err error) {
	userID := sess.UserID
	if err := s.ValidatePasswordPolicy(newPassword); err != nil {
		return false, err
	}
	u, err := s.userRepo.GetByID(ctx, userID)
	if err != nil || u == nil {
		return false, ErrUserNotFound
	}
	if u.Status != "active" {
		return false, ErrAccountInactive
	}
	cred, err := s.credRepo.GetByUserID(ctx, userID)
	if err != nil {
		return false, err
	}
	if cred == nil {
		if !u.EmailVerified {
			return false, ErrEmailNotVerified
		}
		if time.Since(sess.CreatedAt) > PasswordSetMaxSessionAge {
			return false, ErrReauthRequired
		}
		if err := s.CreateCredential(ctx, userID, newPassword); err != nil {
			return false, err
		}
		created = true
	} else {
		ok, err := s.password.Verify(currentPassword, cred.PasswordHash)
		if err != nil || !ok {
			return false, ErrInvalidCredentials
		}
		hash, err := s.password.Hash(newPassword)
		if err != nil {
			return false, err
		}
		if err := s.credRepo.UpdateHash(ctx, cred.ID, hash, 2); err != nil {
			return false, err
		}
	}
	if _, err := s.sessionRepo.RevokeOthersForUser(ctx, userID, sess.ID); err != nil {
		return created, err
	}
	return created, nil
}

func (s *AuthService) CreatePasswordResetToken(ctx context.Context, email string) (token string, err error) {
	u, err := s.userRepo.GetByEmail(ctx, email)
	if err != nil || u == nil {
		return "", nil
	}
	if u.Status != "active" {
		return "", nil
	}
	cred, err := s.credRepo.GetByUserID(ctx, u.ID)
	if err != nil {
		return "", nil
	}
	// An account without a password (magic-link or OAuth sign-up, or one whose
	// password was removed when a magic link took it over) can set one through a
	// reset, but only once its address is verified.
	if cred == nil && !u.EmailVerified {
		return "", nil
	}
	rawToken, err := security.GenerateOpaqueToken()
	if err != nil {
		return "", err
	}
	tokenHash := security.HashToken(rawToken)
	now := time.Now()
	t := &auth.PasswordResetToken{
		ID:        uuid.New(),
		UserID:    u.ID,
		TokenHash: tokenHash,
		ExpiresAt: now.Add(s.resetTokenTTL),
		CreatedAt: now,
	}
	if err := s.resetTokenRepo.Create(ctx, t); err != nil {
		return "", err
	}
	return rawToken, nil
}

// ResetPassword sets a new password with a reset token. The token is spent once
// it passes the policy check, even if the reset then fails. On success every
// session and every other reset token of the user is revoked.
func (s *AuthService) ResetPassword(ctx context.Context, rawToken, newPassword string) error {
	if err := s.ValidatePasswordPolicy(newPassword); err != nil {
		return err
	}
	t, err := s.resetTokenRepo.Consume(ctx, security.HashToken(rawToken))
	if err != nil || t == nil {
		return ErrResetTokenInvalid
	}
	u, err := s.userRepo.GetByID(ctx, t.UserID)
	if err != nil || u == nil {
		return ErrResetTokenInvalid
	}
	if u.Status != "active" {
		return ErrAccountInactive
	}
	cred, err := s.credRepo.GetByUserID(ctx, t.UserID)
	if err != nil {
		return ErrNoPasswordCredential
	}
	if cred == nil {
		if !u.EmailVerified {
			return ErrNoPasswordCredential
		}
		if err := s.CreateCredential(ctx, t.UserID, newPassword); err != nil {
			return err
		}
	} else {
		hash, err := s.password.Hash(newPassword)
		if err != nil {
			return err
		}
		if err := s.credRepo.UpdateHash(ctx, cred.ID, hash, 2); err != nil {
			return err
		}
	}
	if _, err := s.RevokeAllSessionsForUser(ctx, t.UserID); err != nil {
		return err
	}
	return s.resetTokenRepo.DeleteByUserID(ctx, t.UserID)
}

func (s *AuthService) CreateEmailVerificationToken(ctx context.Context, userID uuid.UUID) (string, error) {
	rawToken, err := security.GenerateOpaqueToken()
	if err != nil {
		return "", err
	}
	if err := s.verifyRepo.Create(ctx, userID, security.HashToken(rawToken), time.Now().Add(EmailVerificationTTL)); err != nil {
		return "", err
	}
	return rawToken, nil
}

func (s *AuthService) VerifyEmail(ctx context.Context, rawToken string) error {
	userID, err := s.verifyRepo.GetByTokenHash(ctx, security.HashToken(strings.TrimSpace(rawToken)))
	if err != nil || userID == uuid.Nil {
		return ErrVerifyTokenInvalid
	}
	if err := s.userRepo.SetEmailVerified(ctx, userID); err != nil {
		return err
	}
	return s.verifyRepo.DeleteByUserID(ctx, userID)
}

func (s *AuthService) DeleteUserAuth(ctx context.Context, userID uuid.UUID) error {
	return s.userRepo.Anonymize(ctx, userID)
}

func (s *AuthService) RollbackUser(ctx context.Context, userID uuid.UUID) {
	_ = s.credRepo.DeleteByUserID(ctx, userID)
	_ = s.userRepo.Delete(ctx, userID)
}

func (s *AuthService) SetSessionMFAPending(ctx context.Context, sessionID uuid.UUID, pending bool) error {
	return s.sessionRepo.SetMFAPending(ctx, sessionID, pending)
}

// CountMFAAttempt records one MFA code tried against a live session of userID
// and returns how many the session has now tried.
func (s *AuthService) CountMFAAttempt(ctx context.Context, sessionID, userID uuid.UUID) (int, error) {
	n, ok, err := s.sessionRepo.CountMFAAttempt(ctx, sessionID, userID)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, ErrSessionNotFound
	}
	return n, nil
}

func (s *AuthService) SetSessionActiveOrganization(ctx context.Context, sessionID uuid.UUID, orgID *uuid.UUID) error {
	return s.sessionRepo.SetActiveOrganization(ctx, sessionID, orgID)
}

// ClearActiveOrganization unsets orgID on every session of userID that has it active.
func (s *AuthService) ClearActiveOrganization(ctx context.Context, userID, orgID uuid.UUID) error {
	return s.sessionRepo.ClearActiveOrganization(ctx, userID, orgID)
}

func (s *AuthService) PasswordService() *security.PasswordService {
	return s.password
}

func (s *AuthService) sessionIsStaff(ctx context.Context, userID uuid.UUID) (bool, error) {
	if s == nil || s.staff == nil {
		return false, nil
	}
	return s.staff(ctx, userID)
}

// sessionIdleLimit is the idle window for a session. Zero means idle does not apply.
// Staff sessions use StaffIdleTimeout even when remember-me would otherwise skip idle.
func sessionIdleLimit(cfg apptypes.SessionConfig, staff, rememberMe bool) time.Duration {
	if staff && cfg.StaffIdleTimeout > 0 {
		return cfg.StaffIdleTimeout
	}
	if rememberMe {
		return 0
	}
	return cfg.IdleTimeout
}
