package service

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Sydekse/authpad/internal/domain/auth"
	auth_repo "github.com/Sydekse/authpad/internal/repository/auth"
	"github.com/Sydekse/authpad/internal/security"
	"github.com/google/uuid"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"
)

var ErrMFARequired = errors.New("mfa verification required")
var ErrMFAInvalid = errors.New("invalid mfa code")
var ErrMFANotConfigured = errors.New("totp mfa needs Security.SessionSecret to encrypt secrets")
var ErrMFAAttemptsExceeded = errors.New("too many mfa attempts")

// MaxMFAAttempts is how many codes one MFA-pending session may try.
const MaxMFAAttempts = 5

type MFAService struct {
	factorRepo *auth_repo.FactorRepo
	authSvc    *AuthService
	auditSvc   *AuditService
	// totpKey seals TOTP secrets in factors.secret_enc and recoveryKey keys
	// recovery code hashes. Both are nil when SessionSecret is empty (allowed
	// outside production); enrollment is then refused.
	totpKey     []byte
	recoveryKey []byte
	issuer      string
}

func NewMFAService(factorRepo *auth_repo.FactorRepo, authSvc *AuthService, auditSvc *AuditService, sessionSecret, issuer string) *MFAService {
	if strings.TrimSpace(issuer) == "" {
		issuer = "Sydek Auth"
	}
	totpKey, _ := security.DeriveKey(sessionSecret, "authpad/mfa/totp-secret/v1")
	recoveryKey, _ := security.DeriveKey(sessionSecret, "authpad/mfa/recovery-code/v1")
	return &MFAService{factorRepo: factorRepo, authSvc: authSvc, auditSvc: auditSvc, totpKey: totpKey, recoveryKey: recoveryKey, issuer: issuer}
}

type TOTPEnrollResult struct {
	FactorID string `json:"factor_id"`
	Secret   string `json:"secret"`
	URI      string `json:"uri"`
}

func (s *MFAService) EnrollTOTP(ctx context.Context, userID uuid.UUID, label string) (*TOTPEnrollResult, error) {
	if s.totpKey == nil {
		return nil, ErrMFANotConfigured
	}
	accountName := strings.TrimSpace(label)
	if accountName == "" {
		accountName = "account"
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      s.issuer,
		AccountName: accountName,
	})
	if err != nil {
		return nil, err
	}
	factorID := uuid.New()
	sealed, err := security.Seal(s.totpKey, key.Secret(), factorID.String())
	if err != nil {
		return nil, err
	}
	f := &auth.Factor{
		ID:         factorID,
		UserID:     userID,
		FactorType: "totp",
		SecretEnc:  sealed,
		Label:      label,
		Verified:   false,
		CreatedAt:  time.Now(),
	}
	if err := s.factorRepo.Create(ctx, f); err != nil {
		return nil, err
	}
	return &TOTPEnrollResult{
		FactorID: factorID.String(),
		Secret:   key.Secret(),
		URI:      key.URL(),
	}, nil
}

// VerifyTOTP checks a code for one of the user's TOTP factors. The code that
// confirms an unconfirmed factor also replaces the user's recovery codes, and
// the new codes are returned; they are shown once and stored only as keyed
// hashes. A confirmed factor returns no codes.
func (s *MFAService) VerifyTOTP(ctx context.Context, userID uuid.UUID, factorID uuid.UUID, code string) ([]string, error) {
	f, err := s.factorRepo.GetByID(ctx, factorID)
	if err != nil || f == nil || f.UserID != userID || f.FactorType != "totp" {
		return nil, ErrMFAInvalid
	}
	if ok, err := s.useTOTP(ctx, f, code); err != nil || !ok {
		return nil, ErrMFAInvalid
	}
	if f.Verified {
		return nil, nil
	}
	codes, hashes, err := s.newRecoveryCodes(8)
	if err != nil {
		return nil, err
	}
	confirmed, err := s.factorRepo.Confirm(ctx, factorID, userID, hashes)
	if err != nil || !confirmed {
		return nil, err
	}
	if s.auditSvc != nil {
		s.auditSvc.LogAuth(ctx, &userID, "mfa.enrolled", "", "", map[string]any{"type": "totp"})
	}
	return codes, nil
}

// useTOTP reports whether code is valid for the TOTP factor f and newer than
// every code it accepted before, so no code is accepted twice. Rows written
// before secrets were encrypted hold the base32 secret itself; a valid code
// seals it. Sealing is best effort: the next valid code tries again.
func (s *MFAService) useTOTP(ctx context.Context, f *auth.Factor, code string) (bool, error) {
	secret, legacy := f.SecretEnc, !security.IsSealed(f.SecretEnc)
	if !legacy {
		var err error
		if secret, err = security.Open(s.totpKey, f.SecretEnc, f.ID.String()); err != nil {
			return false, err
		}
	}
	step, ok := totpStep(code, secret, time.Now())
	if !ok {
		return false, nil
	}
	if fresh, err := s.factorRepo.UseTOTPStep(ctx, f.ID, step); err != nil || !fresh {
		return false, err
	}
	if legacy && s.totpKey != nil {
		if sealed, err := security.Seal(s.totpKey, secret, f.ID.String()); err == nil {
			_ = s.factorRepo.SealSecret(ctx, f.ID, secret, sealed)
		}
	}
	return true, nil
}

func (s *MFAService) DeleteFactor(ctx context.Context, userID, factorID uuid.UUID) error {
	if err := s.factorRepo.Delete(ctx, factorID, userID); err != nil {
		return err
	}
	if s.auditSvc != nil {
		s.auditSvc.LogAuth(ctx, &userID, "mfa.removed", "", "", map[string]any{"factor_id": factorID.String()})
	}
	return nil
}

// totpStep returns the 30-second step, within one step of now, whose code is
// code. That is the window totp.Validate accepts.
func totpStep(code, secret string, now time.Time) (int64, bool) {
	cur := now.Unix() / 30
	for _, step := range []int64{cur - 1, cur, cur + 1} {
		if hotp.Validate(code, uint64(step), secret) {
			return step, true
		}
	}
	return 0, false
}

// newRecoveryCodes returns count codes of 80 random bits each, and their keyed
// hashes.
func (s *MFAService) newRecoveryCodes(count int) (codes, hashes []string, err error) {
	if s.recoveryKey == nil {
		return nil, nil, ErrMFANotConfigured
	}
	for i := 0; i < count; i++ {
		buf := make([]byte, 10)
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		code := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)
		codes = append(codes, code)
		hashes = append(hashes, security.KeyedHashToken(s.recoveryKey, code))
	}
	return codes, hashes, nil
}

// UseRecoveryCode spends one of the user's unused recovery codes. Codes issued
// before recovery codes were keyed are stored as a plain SHA-256 and still work.
func (s *MFAService) UseRecoveryCode(ctx context.Context, userID uuid.UUID, code string) (bool, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	hashes := []string{security.HashToken(code)}
	if s.recoveryKey != nil {
		hashes = append(hashes, security.KeyedHashToken(s.recoveryKey, code))
	}
	return s.factorRepo.UseRecoveryCode(ctx, userID, hashes)
}

func (s *MFAService) ListFactors(ctx context.Context, userID uuid.UUID) ([]auth.Factor, error) {
	return s.factorRepo.ListByUserID(ctx, userID)
}

func (s *MFAService) StoreWebAuthnFactor(ctx context.Context, userID uuid.UUID, label, credentialID, publicKey string) (*auth.Factor, error) {
	f := &auth.Factor{
		ID:           uuid.New(),
		UserID:       userID,
		FactorType:   "webauthn",
		Label:        label,
		CredentialID: credentialID,
		PublicKey:    publicKey,
		Verified:     true,
		CreatedAt:    time.Now(),
	}
	if err := s.factorRepo.Create(ctx, f); err != nil {
		return nil, err
	}
	if s.auditSvc != nil {
		s.auditSvc.LogAuth(ctx, &userID, "mfa.enrolled", "", "", map[string]any{"type": "webauthn"})
	}
	return f, nil
}

func RandomChallenge() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// VerifyLoginChallenge checks a login code for an MFA-pending session. A
// session may try MaxMFAAttempts codes; a wrong one that uses up the last try
// revokes the session, so guessing must start again from the password.
func (s *MFAService) VerifyLoginChallenge(ctx context.Context, sessionID, userID uuid.UUID, factorID *uuid.UUID, code string) error {
	n, err := s.authSvc.CountMFAAttempt(ctx, sessionID, userID)
	if err != nil {
		return err
	}
	if n > MaxMFAAttempts {
		_ = s.authSvc.RevokeSession(ctx, sessionID)
		return ErrMFAAttemptsExceeded
	}
	if err := s.VerifyLoginCode(ctx, userID, factorID, code); err != nil {
		if n == MaxMFAAttempts {
			_ = s.authSvc.RevokeSession(ctx, sessionID)
			return ErrMFAAttemptsExceeded
		}
		return err
	}
	return nil
}

// VerifyLoginCode accepts a code from a confirmed TOTP factor (factorID, or
// any of the user's) or an unused recovery code.
func (s *MFAService) VerifyLoginCode(ctx context.Context, userID uuid.UUID, factorID *uuid.UUID, code string) error {
	code = strings.TrimSpace(code)
	if code == "" {
		return ErrMFAInvalid
	}
	if factorID != nil && *factorID != uuid.Nil {
		f, err := s.factorRepo.GetByID(ctx, *factorID)
		if err == nil && f != nil && f.UserID == userID && f.Verified && f.FactorType == "totp" {
			if ok, _ := s.useTOTP(ctx, f, code); ok {
				return nil
			}
		}
	} else {
		factors, err := s.factorRepo.ListByUserID(ctx, userID)
		if err != nil {
			return err
		}
		for _, f := range factors {
			if f.Verified && f.FactorType == "totp" {
				if ok, _ := s.useTOTP(ctx, &f, code); ok {
					return nil
				}
			}
		}
	}
	ok, err := s.UseRecoveryCode(ctx, userID, code)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	return ErrMFAInvalid
}

func (s *MFAService) UserHasMFA(ctx context.Context, userID uuid.UUID) (bool, error) {
	factors, err := s.factorRepo.ListByUserID(ctx, userID)
	if err != nil {
		return false, err
	}
	for _, f := range factors {
		if f.Verified {
			return true, nil
		}
	}
	return false, nil
}

func (s *MFAService) FormatError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w", err)
}
