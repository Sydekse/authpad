package auth_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Sydekse/authpad/pkg/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"
)

func TestTOTPSecretIsEncryptedAtRest(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	email, userID, enroll := confirmedTOTPUser(t, a)

	stored := storedTOTPSecret(t, enroll.FactorID)
	if strings.Contains(stored, enroll.Secret) {
		t.Fatalf("factors.secret_enc holds the TOTP secret in plaintext: %q", stored)
	}
	if !strings.HasPrefix(stored, "v1:") {
		t.Fatalf("factors.secret_enc = %q, want a v1: ciphertext", stored)
	}

	login, err := a.Login(ctx, email, "password1", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.CompleteMFA(ctx, login.SessionID, userID, nextCode(t, enroll.Secret)); err != nil {
		t.Fatalf("encrypted factor rejected a valid code: %v", err)
	}
}

func TestTOTPSecretNeedsTheSessionSecretItWasSealedWith(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	email, userID, enroll := confirmedTOTPUser(t, a)

	other, _ := testAuthWith(t, func(c *auth.Config) {
		c.Security.SessionSecret = "a-different-session-secret-32-chars!"
	})
	login, err := other.Login(ctx, email, "password1", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := other.CompleteMFA(ctx, login.SessionID, userID, nextCode(t, enroll.Secret)); err == nil {
		t.Fatal("a server with another SessionSecret read the TOTP secret")
	}
}

func TestLegacyPlaintextTOTPSecretStillWorksAndIsSealedOnUse(t *testing.T) {
	a, _ := testAuth(t)
	ctx := context.Background()
	email, userID, enroll := confirmedTOTPUser(t, a)
	execSQL(t, `UPDATE factors SET secret_enc = $1 WHERE id = $2`, enroll.Secret, enroll.FactorID)

	login, err := a.Login(ctx, email, "password1", "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.CompleteMFA(ctx, login.SessionID, userID, nextCode(t, enroll.Secret)); err != nil {
		t.Fatalf("legacy plaintext factor rejected a valid code: %v", err)
	}
	if stored := storedTOTPSecret(t, enroll.FactorID); !strings.HasPrefix(stored, "v1:") {
		t.Fatalf("legacy plaintext secret was not sealed after use: %q", stored)
	}
}

func TestTOTPEnrollRefusedWithoutSessionSecret(t *testing.T) {
	a, _ := testAuthWith(t, func(c *auth.Config) { c.Security.SessionSecret = "" })
	ctx := context.Background()
	created, err := a.CreateAccount(ctx, auth.CreateAccountRequest{Email: uniqueEmail(), Password: "password1", Profile: map[string]any{"name": "No Key"}, SkipSession: true}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.EnrollTOTP(ctx, created.UserID, "Authenticator"); err == nil {
		t.Fatal("TOTP enrollment stored a secret without an encryption key")
	}
	if n := countRows(t, `SELECT count(*) FROM factors WHERE user_id = $1`, created.UserID); n != 0 {
		t.Fatalf("enrollment without a key left %d factor row(s)", n)
	}
}

func storedTOTPSecret(t *testing.T, factorID uuid.UUID) string {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var s string
	if err := conn.QueryRow(ctx, `SELECT secret_enc FROM factors WHERE id = $1`, factorID).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// nextCode is the code for the next 30-second step. It is still inside the
// validation window, and unlike the current code it was not used to confirm
// the factor.
func nextCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return code
}
